"""Optional OIDC login. Tokens stay on the server; browser sessions are opaque."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from http.cookies import SimpleCookie
from pathlib import Path
from threading import RLock
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler


class LoginError(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def https_url(value, origin_only=False):
    p = urlsplit(value)
    if (p.scheme != 'https' or not p.hostname or p.username is not None or
            p.password is not None or p.query or p.fragment or
            (origin_only and p.path not in ('', '/'))):
        raise ValueError('OIDC requires an HTTPS URL without credentials, query or fragment.')
    p.port
    return value.rstrip('/') if origin_only else value


def origin(url):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or 443


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class Config:
    issuer: str
    client_id: str
    client_secret: str
    base_url: str
    allowed_users: frozenset
    allowed_groups: frozenset
    session_seconds: int = 28800

    @classmethod
    def from_env(cls):
        if os.getenv('ARC_OIDC_ENABLED') != '1':
            return None
        users = frozenset(v.strip() for v in os.getenv('ARC_OIDC_ALLOWED_USERS', '').split(',') if v.strip())
        groups = frozenset(v.strip() for v in os.getenv('ARC_OIDC_ALLOWED_GROUPS', '').split(',') if v.strip())
        secret = Path(os.environ['ARC_OIDC_CLIENT_SECRET_FILE']).read_text().strip()
        if not users and not groups:
            raise ValueError('Configure an explicit OIDC user or group allowlist.')
        if not secret or not os.environ.get('ARC_OIDC_CLIENT_ID'):
            raise ValueError('OIDC client credentials are required.')
        return cls(https_url(os.environ['ARC_OIDC_ISSUER']), os.environ['ARC_OIDC_CLIENT_ID'],
                   secret, https_url(os.environ['ARC_OIDC_BASE_URL'], True), users, groups)

    @property
    def callback(self):
        return self.base_url + '/auth/oidc/callback'


class OIDC:
    SESSION_COOKIE = '__Host-arc_session'
    STATE_COOKIE = '__Host-arc_oidc'

    def __init__(self, config):
        import jwt
        self.jwt = jwt
        self.config = config
        self.pending, self.sessions, self.confirmations = {}, {}, {}
        self.lock = RLock()
        self.metadata, self.keys, self.cached_until = None, None, 0

    def json_request(self, url, data=None, headers=None):
        https_url(url)
        if origin(url) != origin(self.config.issuer):
            raise LoginError('OIDC endpoints must share the configured issuer origin.')
        request = Request(url, data=data, headers={'Accept': 'application/json', **(headers or {})})
        with build_opener(NoRedirect).open(request, timeout=10) as response:
            raw = response.read(1048577)
        if len(raw) > 1048576:
            raise LoginError('OIDC response exceeded the size limit.')
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise LoginError('Invalid OIDC response.')
        return result

    def discovery(self):
        with self.lock:
            if self.metadata is None or time.time() >= self.cached_until:
                d = self.json_request(self.config.issuer.rstrip('/') + '/.well-known/openid-configuration')
                if d.get('issuer') != self.config.issuer or 'S256' not in d.get('code_challenge_methods_supported', []):
                    raise LoginError('Issuer discovery or PKCE support did not match configuration.')
                for name in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
                    https_url(d[name])
                    if origin(d[name]) != origin(self.config.issuer):
                        raise LoginError('Unexpected OIDC endpoint origin.')
                self.metadata, self.keys, self.cached_until = d, None, time.time() + 300
            return self.metadata

    @staticmethod
    def cookie(name, value, age):
        return f'{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax'

    @staticmethod
    def read_cookie(headers, name):
        try:
            c = SimpleCookie(headers.get('Cookie', ''))
            return c[name].value if name in c else ''
        except Exception:
            return ''

    def prune(self):
        now = time.time()
        for table in (self.pending, self.sessions, self.confirmations):
            for key in [k for k, v in table.items() if v['expires'] <= now]:
                del table[key]

    def start(self, confirmation=None):
        d = self.discovery()
        state, binding, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        with self.lock:
            self.prune()
            if len(self.pending) >= 1024:
                raise LoginError('Too many pending sign-ins. Try again shortly.')
            self.pending[digest(state)] = dict(binding=digest(binding), nonce=nonce,
                                               verifier=verifier, expires=time.time() + 600,
                                               started=time.time(), confirmation=confirmation)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
        url = d['authorization_endpoint'] + '?' + urlencode(dict(response_type='code',
            client_id=self.config.client_id, redirect_uri=self.config.callback, scope='openid email profile',
            state=state, nonce=nonce, code_challenge=challenge, code_challenge_method='S256'))
        if confirmation:
            url += '&' + urlencode({'prompt': 'login', 'max_age': '1'})
        return url, self.cookie(self.STATE_COOKIE, binding, 600)

    @staticmethod
    def action_digest(path, change):
        # Credentials and the one-use receipt are not part of the reviewed action.
        body = {k: v for k, v in change.items() if k not in ('password', 'confirmation')}
        return digest(json.dumps([path, body], sort_keys=True, separators=(',', ':'), allow_nan=False))

    def begin_confirmation(self, headers, path, change):
        session = self.session(headers)
        if not session or not self.csrf_valid(headers, session):
            raise LoginError('Sign in with SSO before confirming this action.')
        if not isinstance(path, str) or not path.startswith('/') or path.startswith('/auth/') or not isinstance(change, dict):
            raise LoginError('Invalid action confirmation.')
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.prune()
            if len(self.confirmations) >= 1024:
                raise LoginError('Too many pending confirmations.')
            self.confirmations[digest(token)] = dict(
                sid=digest(self.read_cookie(headers, self.SESSION_COOKIE)),
                sub=session['identity']['sub'], action=self.action_digest(path, change),
                approved=False, expires=time.time() + 600)
        try:
            url, cookie = self.start(digest(token))
        except Exception:
            with self.lock:
                self.confirmations.pop(digest(token), None)
            raise
        return token, url, cookie

    def confirmation_status(self, headers, token):
        session = self.session(headers)
        with self.lock:
            self.prune()
            grant = self.confirmations.get(digest(token))
            if not session or not grant or grant['sid'] != digest(self.read_cookie(headers, self.SESSION_COOKIE)):
                raise LoginError('Confirmation expired. No changes were applied.')
            return {'approved': grant['approved'], 'failed': bool(grant.get('failed'))}

    def consume_confirmation(self, headers, token, path, change):
        if not isinstance(token, str) or not token:
            raise LoginError('A fresh confirmation is required.')
        session = self.session(headers)
        with self.lock:
            self.prune()
            grant = self.confirmations.pop(digest(token), None)
            if (not session or not self.csrf_valid(headers, session) or not grant or not grant['approved'] or
                    grant['sid'] != digest(self.read_cookie(headers, self.SESSION_COOKIE)) or
                    grant['sub'] != session['identity']['sub'] or
                    grant['action'] != self.action_digest(path, change)):
                raise LoginError('Confirmation expired or did not match this action. No changes were applied.')

    def validate_token(self, token, nonce):
        d = self.discovery()
        header = self.jwt.get_unverified_header(token)
        if header.get('alg') != 'RS256' or not isinstance(header.get('kid'), str):
            raise LoginError('Unsupported identity token signature.')
        with self.lock:
            if self.keys is None or header['kid'] not in self.keys:
                jwks = self.json_request(d['jwks_uri'])
                self.keys = {k['kid']: k for k in jwks.get('keys', []) if
                             k.get('kid') and k.get('kty') == 'RSA' and
                             k.get('use', 'sig') == 'sig' and k.get('alg', 'RS256') == 'RS256'}
            key = self.jwt.PyJWK.from_dict(self.keys[header['kid']], algorithm='RS256').key
        if key.key_size < 2048:
            raise LoginError('OIDC signing keys must be at least 2048 bits.')
        claims = self.jwt.decode(token, key, algorithms=['RS256'], audience=self.config.client_id,
            issuer=self.config.issuer, leeway=30,
            options={'require': ['exp', 'iat', 'iss', 'aud', 'sub', 'nonce']})
        if not isinstance(claims['sub'], str) or not claims['sub'] or not isinstance(claims['nonce'], str):
            raise LoginError('Invalid identity claims.')
        if not hmac.compare_digest(claims['nonce'], nonce):
            raise LoginError('Identity nonce did not match.')
        audiences = claims['aud']
        if ('azp' in claims or isinstance(audiences, list) and len(audiences) > 1) and claims.get('azp') != self.config.client_id:
            raise LoginError('Unexpected authorized party.')
        user, groups = claims.get('preferred_username'), claims.get('groups', [])
        if not isinstance(groups, list) or not all(isinstance(v, str) for v in groups):
            groups = []
        if user not in self.config.allowed_users and not self.config.allowed_groups.intersection(groups):
            raise LoginError('This account is not allowed to use ARC.')
        return {'sub': claims['sub'], 'username': user or claims['sub'], 'name': str(claims.get('name') or user or 'Administrator')[:160]}

    def callback(self, params, headers):
        # Consume state before any network operation: callbacks cannot be replayed.
        state, code = params.get('state', []), params.get('code', [])
        if len(state) != 1 or len(code) != 1 or not 1 <= len(code[0]) <= 8192:
            raise LoginError('Invalid sign-in callback.')
        binding = self.read_cookie(headers, self.STATE_COOKIE)
        with self.lock:
            self.prune()
            flow = self.pending.pop(digest(state[0]), None)
        if not flow or not binding or not hmac.compare_digest(flow['binding'], digest(binding)):
            raise LoginError('Sign-in expired or did not start in this browser.')
        if flow.get('confirmation'):
            # Mark failed until all token, freshness, identity and session checks pass.
            with self.lock:
                grant = self.confirmations.get(flow['confirmation'])
                if grant:
                    grant['failed'] = True
        basic = base64.b64encode((self.config.client_id + ':' + self.config.client_secret).encode()).decode()
        result = self.json_request(self.discovery()['token_endpoint'],
            urlencode(dict(grant_type='authorization_code', code=code[0], redirect_uri=self.config.callback,
                           code_verifier=flow['verifier'])).encode(),
            {'Content-Type': 'application/x-www-form-urlencoded', 'Authorization': 'Basic ' + basic})
        identity = self.validate_token(result['id_token'], flow['nonce'])
        claims = self.jwt.decode(result['id_token'], options={'verify_signature': False})
        if 'at_hash' in claims:
            access = result.get('access_token', '')
            expected = base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).rstrip(b'=').decode()
            if not access or not isinstance(claims['at_hash'], str) or not hmac.compare_digest(claims['at_hash'], expected):
                raise LoginError('Access token hash did not match.')
        if flow.get('confirmation'):
            auth_time = claims.get('auth_time')
            session = self.session(headers)
            with self.lock:
                grant = self.confirmations.get(flow['confirmation'])
                if (not grant or not session or
                        grant['sid'] != digest(self.read_cookie(headers, self.SESSION_COOKIE)) or
                        identity['sub'] != grant['sub'] or identity['sub'] != session['identity']['sub'] or
                        isinstance(auth_time, bool) or not isinstance(auth_time, (int, float)) or
                        not flow['started'] - 5 <= auth_time <= time.time() + 5):
                    raise LoginError('The provider could not confirm a fresh sign-in by the same user. Use ARC administrator password instead.')
                grant.update(approved=True, failed=False, expires=time.time() + 90)
            return None
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.prune()
            if len(self.sessions) >= 4096:
                raise LoginError('Too many active sessions.')
            self.sessions[digest(sid)] = dict(identity=identity, csrf=secrets.token_urlsafe(32),
                                             expires=time.time() + self.config.session_seconds)
        return self.cookie(self.SESSION_COOKIE, sid, self.config.session_seconds)

    def session(self, headers):
        sid = self.read_cookie(headers, self.SESSION_COOKIE)
        with self.lock:
            self.prune()
            return self.sessions.get(digest(sid)) if sid else None

    def csrf_valid(self, headers, session):
        if headers.get('Origin') != self.config.base_url:
            return False
        return session is None or hmac.compare_digest(headers.get('X-ARC-CSRF', ''), session['csrf'])

    def logout(self, headers):
        with self.lock:
            sid = digest(self.read_cookie(headers, self.SESSION_COOKIE))
            self.sessions.pop(sid, None)
            for key in [k for k, v in self.confirmations.items() if v['sid'] == sid]:
                del self.confirmations[key]
        return self.cookie(self.SESSION_COOKIE, '', 0)


CONFIG = Config.from_env()
AUTH = OIDC(CONFIG) if CONFIG else None

