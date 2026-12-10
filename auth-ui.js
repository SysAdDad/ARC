// Loaded before the workspace so every same-origin write carries session CSRF.
(() => {
  const originalFetch = window.fetch.bind(window);
  const session = originalFetch('/auth/session').then(async response => {
    if (!response.ok) throw Error('Sign-in required.');
    return response.json();
  });
  window.arcAuthReady = session.then(info => { window.arcSSOConfirmation = info.sso_confirmation === true; }).catch(() => {});
  let confirmationWindow = null;
  window.arcOpenConfirmation = () => {
    if (confirmationWindow && !confirmationWindow.closed) return null;
    confirmationWindow = window.open('about:blank', '_blank', 'popup,width=600,height=760');
    if (!confirmationWindow) return null;
    confirmationWindow.opener = null;
    return {arc_sso: true};
  };
  async function confirmAction(path, change, info) {
    const popup = confirmationWindow;
    if (!info.sso_confirmation || !popup || popup.closed) throw Error('SSO confirmation was canceled. No changes were applied.');
    const call = async (url, body) => {
      const response = await originalFetch(url, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-ARC-CSRF': info.csrf}, body: JSON.stringify(body)});
      const result = await response.json();
      if (!response.ok) throw Error(result.error || 'SSO confirmation failed. Use ARC administrator password instead.');
      return result;
    };
    try {
      const started = await call('/auth/confirm/start', {path, change});
      popup.location = started.url;
      const expires = Date.now() + 600000;
      while (Date.now() < expires) {
        const status = await call('/auth/confirm/status', {confirmation: started.confirmation});
        if (status.approved) return started.confirmation;
        if (status.failed) throw Error('The provider could not confirm a fresh sign-in by the same user. Use ARC administrator password instead. No changes were applied.');
        if (popup.closed) throw Error('SSO confirmation canceled. No changes were applied.');
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
      throw Error('SSO confirmation expired. No changes were applied.');
    } finally {
      popup.close();
      confirmationWindow = null;
    }
  }
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).origin === location.origin && !['GET', 'HEAD'].includes(request.method)) {
      const info = await session;
      const headers = new Headers(request.headers);
      headers.set('X-ARC-CSRF', info.csrf);
      if (request.headers.get('Content-Type')?.includes('application/json')) {
        const change = await request.clone().json();
        if (change.password?.arc_sso === true) {
          delete change.password;
          try {
            change.confirmation = await confirmAction(new URL(request.url).pathname, change, info);
          } catch (error) {
            return new Response(JSON.stringify({error: error.message}), {status: 403, headers: {'Content-Type': 'application/json'}});
          }
          return originalFetch(new Request(request, {headers, body: JSON.stringify(change)}));
        }
      }
      return originalFetch(new Request(request, {headers}));
    }
    const response = await originalFetch(request);
    if (response.status === 401 && new URL(request.url).origin === location.origin) location.assign('/auth/login');
    return response;
  };
  session.then(async info => {
    const controls = document.querySelector('.header-controls');
    const label = document.createElement('span');
    label.textContent = 'Signed in as ' + info.identity.name;
    controls.append(label);
    if (info.csrf) {
      const button = document.createElement('button');
      button.textContent = 'Sign out';
      button.onclick = async () => {
        const response = await originalFetch('/auth/logout', {method: 'POST', headers: {'X-ARC-CSRF': info.csrf}});
        if (response.ok) location.assign('/auth/login');
      };
      controls.append(button);
    }
    document.getElementById('require-confirmation-label').textContent = 'Require identity confirmation before applying changes';
    document.getElementById('require-password').checked = true;
    document.getElementById('require-password').disabled = true;
    document.getElementById('save-admin').hidden = true;
    document.getElementById('admin-status').textContent = 'Live changes require SSO identity confirmation or ARC administrator password.';
    const panel = document.getElementById('sso-branding-settings');
    if (!panel) return;
    panel.hidden = false;
    const preset = document.getElementById('sso-branding-preset');
    const name = document.getElementById('sso-branding-name');
    const status = document.getElementById('sso-branding-status');
    try {
      const response = await window.fetch('/login-branding');
      if (!response.ok) throw Error('Login appearance could not be loaded.');
      const branding = await response.json();
      preset.replaceChildren(...Object.entries(branding.presets).map(([value, label]) => new Option(label, value)));
      preset.value = branding.settings.preset;
      name.value = branding.settings.provider_name;
      const preview = () => {
        const custom = preset.value === 'custom';
        document.getElementById('sso-branding-name-row').hidden = !custom;
        const display = custom ? name.value.trim() || 'Your provider' : branding.presets[preset.value];
        document.getElementById('sso-branding-label').textContent = preset.value === 'generic' ? 'Sign in with SSO' : 'Sign in with ' + display + ' SSO';
        const icon = document.getElementById('sso-branding-icon');
        icon.hidden = !branding.icons[preset.value];
        if (!icon.hidden) icon.src = branding.icons[preset.value];
      };
      preset.onchange = name.oninput = preview;
      preview();
      document.getElementById('sso-branding-save').onclick = async () => {
        const button = document.getElementById('sso-branding-save');
        button.disabled = true;
        try {
          const result = await demoWrite('/login-branding-admin', {preset: preset.value, provider_name: preset.value === 'custom' ? name.value.trim() : ''});
          preset.value = result.preset;
          name.value = result.provider_name;
          preview();
          status.textContent = 'Login appearance saved. Open the login page to view it.';
        } catch (error) { status.textContent = error.message; }
        finally { button.disabled = false; }
      };
    } catch (error) { status.textContent = error.message; }

  }).catch(() => location.assign('/auth/login'));
})();

