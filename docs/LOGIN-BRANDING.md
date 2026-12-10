# Login branding

ARC and SysAdDad marks and favicon are reused unchanged from the approved
artwork embedded in index.html; APP-BRAND-STANDARD.md governs their use.

Bundled provider icons are served locally with no browser requests to vendors:
- authentik: https://goauthentik.io/img/press-kit/icon-color.svg
  Source and usage: https://goauthentik.io/press/
- Keycloak: https://www.keycloak.org/resources/favicon.svg
  Source: https://www.keycloak.org/

Provider trademarks belong to their respective owners. Presets affect only
button appearance and text, not issuer, callback, permissions or authentication.
Custom names are plain text; arbitrary HTML, image URLs and CSS are not accepted.
Branding is saved privately in /state/login-branding.json after ARC administrator
password or same-user SSO confirmation. The section is hidden when SSO is off.

