"""OIDC protocol rejection cases and HTTP write guards; no live providers."""
import base64
import copy
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO='0', EDITOR_PASSWORD='fixture-admin', LIVE_WRITE='1')
os.environ.pop('ARC_OIDC_ENABLED', None)
import app
import oidc_auth as oidc
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Tests(unittest.TestCase):
    def setUp(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwk.update(kid='fixture', alg='RS256', use='sig')
        self.cfg = oidc.Config('https://idp.example/application/o/arc-dev/', 'arc-dev', 'secret',
                              'https://arc-dev.example', frozenset(['testuser']), frozenset())
        self.auth = oidc.OIDC(self.cfg)
        self.metadata = dict(issuer=self.cfg.issuer, authorization_endpoint='https://idp.example/authorize',
                             token_endpoint='https://idp.example/token', jwks_uri='https://idp.example/jwks',
                             code_challenge_methods_supported=['S256'])
        self.token_changes = {}
        self.exchanges = []
        self.auth.json_request = self.idp

    def token(self, nonce, **changes):
        claims = dict(iss=self.cfg.issuer, aud=self.cfg.client_id, sub='stable-sub', iat=int(time.time()),
                      exp=int(time.time())+300, nonce=nonce, preferred_username='testuser', name='Test User')
        claims.update(changes)
        return jwt.encode(claims, self.key, algorithm='RS256', headers={'kid': 'fixture'})

    def idp(self, url, data=None, headers=None):
        if url.endswith('openid-configuration'):
            return copy.deepcopy(self.metadata)
        if url.endswith('jwks'):
            return {'keys': [self.jwk]}
        if url.endswith('token'):
            payload = parse_qs(data.decode());self.exchanges.append(payload)
            flow = self.flow
            self.assertEqual(payload['redirect_uri'], [self.cfg.callback])
            self.assertEqual(payload['code_verifier'], [flow['verifier']])
            return {'id_token': self.token(flow['nonce'], **self.token_changes)}
        raise AssertionError(url)

    def begin(self):
        url, cookie = self.auth.start()
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query['code_challenge_method'], ['S256'])
        self.assertEqual(query['redirect_uri'], [self.cfg.callback])
        self.flow = self.auth.pending[oidc.digest(query['state'][0])].copy()
        return {'state': query['state'], 'code': ['fixture-code']}, {'Cookie': cookie.split(';')[0]}

    def test_protocol_rejections_and_session(self):
        for field, value in [('iss', 'https://wrong.example'), ('aud', 'wrong-client'),
                             ('nonce', 'wrong-nonce'), ('exp', int(time.time())-60),
                             ('iat', int(time.time())+60), ('preferred_username', 'unbound'),
                             ('azp', 'wrong-client')]:
            with self.subTest(field=field):
                args, headers = self.begin();self.token_changes = {field: value}
                with self.assertRaises(Exception):self.auth.callback(args, headers)
        self.token_changes = {}
        args, headers = self.begin()
        with self.assertRaises(oidc.LoginError):self.auth.callback(args, {})
        with self.assertRaises(oidc.LoginError):self.auth.callback(args, headers)
        args, headers = self.begin()
        with self.assertRaises(oidc.LoginError):self.auth.callback({**args, 'state': args['state']*2}, headers)
        self.auth.pending[oidc.digest(args['state'][0])]['expires'] = 0
        with self.assertRaises(oidc.LoginError):self.auth.callback(args, headers)
        args, headers = self.begin();cookie = self.auth.callback(args, headers)
        self.assertIn('Secure; HttpOnly; SameSite=Lax', cookie)
        browser = {'Cookie': cookie.split(';')[0]};session = self.auth.session(browser)
        self.assertEqual(session['identity']['username'], 'testuser')
        self.assertNotIn('id_token', session)
        with self.assertRaises(oidc.LoginError):self.auth.callback(args, headers)
        self.assertFalse(self.auth.csrf_valid({'Origin': self.cfg.base_url}, session))
        self.assertFalse(self.auth.csrf_valid({'Origin': 'https://attacker.example', 'X-ARC-CSRF': session['csrf']}, session))
        self.auth.logout(browser);self.assertIsNone(self.auth.session(browser))

    def test_signature_algorithm_and_discovery(self):
        with self.assertRaises(Exception):self.auth.validate_token(jwt.encode({'sub':'x'}, 'wrong', algorithm='HS256', headers={'kid':'fixture'}), 'n')
        other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        claims=jwt.decode(self.token('n'),options={'verify_signature':False})
        with self.assertRaises(Exception):self.auth.validate_token(jwt.encode(claims,other,algorithm='RS256',headers={'kid':'fixture'}),'n')
        self.auth.metadata=None;self.metadata['issuer']='https://wrong.example'
        with self.assertRaises(oidc.LoginError):self.auth.discovery()
        self.metadata['issuer']=self.cfg.issuer;self.metadata['token_endpoint']='https://attacker.example/token'
        with self.assertRaises(oidc.LoginError):self.auth.discovery()

    def confirmation(self, token_changes=None):
        args, h = self.begin()
        self.token_changes = {}
        cookie = self.auth.callback(args, h)
        browser = {'Cookie': cookie.split(';')[0], 'Origin': self.cfg.base_url}
        browser['X-ARC-CSRF'] = self.auth.session(browser)['csrf']
        action = {'plan_id': 'reviewed-fixture'}
        token, url, binding = self.auth.begin_confirmation(browser, '/service-commit', action)
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query['prompt'], ['login'])
        self.assertEqual(query['max_age'], ['1'])
        self.flow = self.auth.pending[oidc.digest(query['state'][0])].copy()
        self.token_changes = token_changes if token_changes is not None else {'auth_time': int(time.time())}
        callback_headers = {**browser, 'Cookie': browser['Cookie'] + '; ' + binding.split(';')[0]}
        return token, action, browser, {'state': query['state'], 'code': ['fresh-code']}, callback_headers

    def test_step_up_identity_freshness_binding_expiry_and_replay(self):
        for changes in ({}, {'auth_time': int(time.time())-600}, {'auth_time': int(time.time())+60},
                        {'auth_time': True}, {'auth_time': int(time.time()), 'sub': 'different-user'},
                        {'auth_time': int(time.time()), 'preferred_username': 'not-allowed'}):
            with self.subTest(changes=changes):
                token, action, browser, args, h = self.confirmation(changes)
                with self.assertRaises(Exception):self.auth.callback(args, h)
                with self.assertRaises(oidc.LoginError):self.auth.consume_confirmation(browser, token, '/service-commit', action)
        for mismatch in ('payload', 'path', 'session', 'expiry', 'csrf', 'logout'):
            token, action, browser, args, h = self.confirmation()
            self.assertIsNone(self.auth.callback(args, h))
            self.assertTrue(self.auth.confirmation_status(browser, token)['approved'])
            path = '/service-commit'
            if mismatch == 'payload':action['plan_id'] = 'unreviewed'
            if mismatch == 'path':path = '/provider-commit'
            if mismatch == 'session':browser = {**browser, 'Cookie': ''}
            if mismatch == 'expiry':self.auth.confirmations[oidc.digest(token)]['expires'] = 0
            if mismatch == 'csrf':browser['X-ARC-CSRF'] = 'wrong'
            if mismatch == 'logout':self.auth.logout(browser)
            with self.assertRaises(oidc.LoginError):self.auth.consume_confirmation(browser, token, path, action)
        token, action, browser, args, h = self.confirmation()
        self.assertIsNone(self.auth.callback(args, h))
        self.auth.consume_confirmation(browser, token, '/service-commit', action)
        with self.assertRaises(oidc.LoginError):self.auth.consume_confirmation(browser, token, '/service-commit', action)
        with self.assertRaises(oidc.LoginError):self.auth.begin_confirmation({}, '/service-commit', action)

    def test_http_login_csrf_recovery_and_live_password(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler)
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        base='http://127.0.0.1:'+str(server.server_address[1])
        opener=build_opener(NoRedirect)
        def request(path,data=None,headers=None):
            h={'Content-Type':'application/json',**(headers or {})}
            try:r=opener.open(Request(base+path,data=None if data is None else json.dumps(data).encode(),headers=h))
            except HTTPError as e:r=e
            with r:return r.code,r.headers,r.read()
        try:
            with tempfile.TemporaryDirectory() as tmp,patch.object(oidc,'AUTH',self.auth),patch.object(app,'SETTINGS',Path(tmp)/'required'),patch.object(app.login_branding,'SETTINGS',Path(tmp)/'branding.json'),patch.object(app,'AUDIT_DB',str(Path(tmp)/'audit.sqlite3')),patch.object(app.service_workflow,'commit',return_value={'ok':True}) as commit:
                app.SETTINGS.write_text('off');self.assertTrue(app.password_required())
                status,_,html=request('/auth/login');self.assertEqual(status,200)
                self.assertIn(b'Sign in with SSO',html);self.assertIn(b'ARC administrator password',html)
                self.assertNotIn(b'https://idp.example',html)
                self.assertEqual(request('/login-branding')[0],401)
                self.assertEqual(request('/')[0],303)
                self.assertEqual(request('/service-options')[0],401)
                self.assertEqual(request('/auth/local')[0],401)
                basic={'Authorization':'Basic '+base64.b64encode(b'admin:fixture-admin').decode()}
                self.assertEqual(request('/auth/local',headers=basic)[0],303)
                status,h,_=request('/auth/oidc/start');self.assertEqual(status,303)
                q=parse_qs(urlsplit(h['Location']).query);self.flow=self.auth.pending[oidc.digest(q['state'][0])].copy()
                path='/auth/oidc/callback?state='+q['state'][0]+'&code=fixture-code'
                logs=io.StringIO()
                with redirect_stderr(logs):status,h,_=request(path,headers={'Cookie':h['Set-Cookie'].split(';')[0]})
                self.assertEqual(status,303);self.assertNotIn('fixture-code',logs.getvalue());self.assertNotIn(q['state'][0],logs.getvalue())
                cookie=h.get_all('Set-Cookie')[0].split(';')[0]
                status,_,body=request('/auth/session',headers={'Cookie':cookie});self.assertEqual(status,200)
                info=json.loads(body);headers={'Cookie':cookie,'Origin':self.cfg.base_url,'X-ARC-CSRF':info['csrf']}
                self.assertEqual(request('/login-branding',headers=headers)[0],200)
                self.assertEqual(request('/login-branding-admin',{'preset':'keycloak','provider_name':''},headers)[0],403)
                status,_,body=request('/login-branding-admin',{'preset':'keycloak','provider_name':'','password':'fixture-admin'},headers)
                self.assertEqual(status,200);self.assertEqual(json.loads(body)['button_label'],'Sign in with Keycloak SSO')
                self.assertEqual(app.login_branding.SETTINGS.stat().st_mode & 0o777,0o600)
                self.assertIn(b'Sign in with Keycloak SSO',request('/auth/login')[2])
                self.assertEqual(self.auth.config.issuer,self.cfg.issuer)
                for bad in ({'preset':'unknown'},{'preset':'custom','provider_name':'<script>'},{'preset':'custom','provider_name':''}):
                    self.assertEqual(request('/login-branding-admin',{**bad,'password':'fixture-admin'},headers)[0],400)
                request('/login-branding-admin',{'preset':'custom','provider_name':'Identity & Access','password':'fixture-admin'},headers)
                self.assertIn(b'Identity &amp; Access SSO',request('/auth/login')[2])
                self.assertEqual(request('/service-commit',{'password':'fixture-admin'},headers={'Cookie':cookie})[0],403)
                for password in ['', 'wrong']:
                    self.assertEqual(request('/service-commit',{'password':password},headers)[0],403)
                commit.assert_not_called()
                self.assertEqual(request('/service-commit',{'password':'fixture-admin'},headers)[0],200);commit.assert_called_once()
                self.assertEqual(request('/live-admin',{'required':False,'password':'fixture-admin'},headers)[0],403)
                self.assertTrue(app.password_required())
                action = {'plan_id': 'reviewed-fixture'}
                self.assertEqual(request('/auth/confirm/start',{'path':'/service-commit','change':action},basic)[0],403)
                status, binding, body = request('/auth/confirm/start',{'path':'/service-commit','change':action},headers)
                self.assertEqual(status,200)
                receipt = json.loads(body)
                query = parse_qs(urlsplit(receipt['url']).query)
                self.flow = self.auth.pending[oidc.digest(query['state'][0])].copy()
                self.token_changes = {'auth_time': int(time.time())}
                self.assertFalse(json.loads(request('/auth/confirm/status',{'confirmation':receipt['confirmation']},headers)[2])['approved'])
                callback_headers = {'Cookie':cookie+'; '+binding['Set-Cookie'].split(';')[0]}
                self.assertEqual(request('/auth/oidc/callback?state='+query['state'][0]+'&code=fresh-code',headers=callback_headers)[0],200)
                commit.reset_mock()
                self.assertEqual(request('/service-commit',{**action,'confirmation':receipt['confirmation']},headers)[0],200)
                commit.assert_called_once()
                self.assertEqual(request('/service-commit',{**action,'confirmation':receipt['confirmation']},headers)[0],403)
                commit.assert_called_once()
                with patch.object(oidc,'AUTH',None):
                    app.SETTINGS.write_text('on')
                    self.assertEqual(request('/login-branding',headers=basic)[0],404)
                    self.assertEqual(request('/login-branding-admin',{'preset':'keycloak','password':'fixture-admin'},basic)[0],404)
                    self.assertEqual(request('/auth/confirm/start',{'path':'/service-commit','change':action},basic)[0],404)
                    self.assertEqual(request('/service-commit',{'password':'wrong'},basic)[0],403)
                    self.assertEqual(request('/service-commit',{'password':'fixture-admin'},basic)[0],200)
                self.assertEqual(request('/auth/logout',{},headers)[0],303)
                self.assertEqual(request('/auth/session',headers={'Cookie':cookie})[0],401)
        finally:server.shutdown();server.server_close();thread.join()


if __name__=='__main__':unittest.main()

