"""Presentation-only login branding. Never changes OIDC endpoints or permissions."""
import base64
import html
import json
import os
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from string import Template

SETTINGS = Path('/state/login-branding.json')
ROOT = Path(__file__).resolve().parent
PRESETS = {'generic': 'SSO provider', 'authentik': 'authentik', 'keycloak': 'Keycloak', 'custom': 'Custom provider'}


def defaults(issuer=''):
    preset = 'authentik' if 'authentik' in issuer.lower() else 'keycloak' if 'keycloak' in issuer.lower() else 'generic'
    return {'preset': preset, 'provider_name': ''}


def validate(settings):
    if not isinstance(settings, dict) or set(settings) - {'preset', 'provider_name'}:
        raise ValueError('Choose a provider preset and optional display name.')
    preset, name = settings.get('preset'), settings.get('provider_name', '')
    if preset not in PRESETS or not isinstance(name, str):
        raise ValueError('Choose a supported provider preset.')
    name = name.strip()
    if len(name) > 40 or any(ord(c) < 32 or c in '<>' for c in name):
        raise ValueError('Provider name must be plain text, up to 40 characters.')
    if preset == 'custom' and not name:
        raise ValueError('Enter your SSO provider’s display name.')
    return {'preset': preset, 'provider_name': name if preset == 'custom' else ''}


def load(issuer=''):
    try:
        return validate(json.loads(SETTINGS.read_text()))
    except (OSError, ValueError, TypeError):
        return defaults(issuer)


def public(settings):
    preset = settings['preset']
    name = settings['provider_name'] if preset == 'custom' else PRESETS[preset]
    label = 'Sign in with SSO' if preset == 'generic' else 'Sign in with ' + name + ' SSO'
    return {**settings, 'button_label': label}


def save(settings):
    clean = validate(settings)
    SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(prefix='.login-branding-', dir=str(SETTINGS.parent))
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(clean, stream)
        os.replace(filename, SETTINGS)
    finally:
        if os.path.exists(filename):
            os.unlink(filename)
    return public(clean)


class Artwork(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = {}

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'img':
            for name in ('arc-logo-dark', 'parent-logo-dark', 'arc-support-dark'):
                if name in attrs.get('class', '').split():
                    self.assets[name] = attrs['src']
        if tag == 'link' and attrs.get('id') == 'arc-favicon-dark':
            self.assets['favicon'] = attrs['href']


def render(issuer='', environment=''):
    artwork = Artwork()
    artwork.feed((ROOT / 'index.html').read_text())
    settings = public(load(issuer))
    icons = json.loads((ROOT / 'provider-icons.json').read_text())
    icon = icons.get(settings['preset'], '')
    values = {
        'arc_logo': artwork.assets['arc-logo-dark'], 'parent_logo': artwork.assets['parent-logo-dark'],
        'support_logo': artwork.assets['arc-support-dark'], 'favicon': artwork.assets['favicon'],
        'provider_class': settings['preset'], 'button_label': settings['button_label'],
        'provider_icon': '<img class="provider-icon" src="' + html.escape(icon, quote=True) + '" alt="" width="28" height="28">' if icon else '<span class="sso-symbol" aria-hidden="true">↗</span>',
        'environment': '<span class="environment">' + html.escape(environment) + '</span>' if environment in ('DEV', 'TEST') else '',
    }
    for key in ('arc_logo', 'parent_logo', 'support_logo', 'favicon', 'provider_class', 'button_label'):
        values[key] = html.escape(values[key], quote=True)
    return Template((ROOT / 'login.html').read_text()).substitute(values).encode()

