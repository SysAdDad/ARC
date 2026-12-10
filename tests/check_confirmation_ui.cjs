// Exercise the real fetch bridge without contacting a provider or making writes.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const base = 'https://arc.example';
const source = fs.readFileSync(require('node:path').join(__dirname, '../auth-ui.js'), 'utf8');
async function scenario(mode) {
  const calls = [], nodes = new Map();
  const node = id => { if (!nodes.has(id)) nodes.set(id, {append() {}}); return nodes.get(id); };
  const info = {identity: {name: 'Admin'}, csrf: mode === 'local' ? '' : 'csrf-fixture', sso_confirmation: mode !== 'local'};
  const popup = {closed: false, close() {this.closed = true;}};
  const fetch = async (input, init) => {
    const request = new Request(input, init);
    const body = request.method === 'POST' ? await request.json() : null;
    calls.push({path: new URL(request.url).pathname, body, csrf: request.headers.get('X-ARC-CSRF')});
    let data = {};
    if (request.url.endsWith('/auth/session')) data = info;
    if (request.url.endsWith('/auth/confirm/start')) data = {confirmation: 'one-use-fixture', url: 'https://idp.example/authorize'};
    if (request.url.endsWith('/auth/confirm/status')) data = {approved: mode === 'success', failed: mode === 'failure'};
    return new Response(JSON.stringify(data), {status: 200});
  };
  const resolvedFetch = (input, init) => fetch(typeof input === 'string' ? new URL(input, base) : input, init);
  class SameOriginRequest extends Request {constructor(input, init) {super(typeof input === 'string' ? new URL(input, base) : input, init);}}
  const window = {fetch: resolvedFetch, open: () => popup};
  const context = vm.createContext({window, Request: SameOriginRequest, Headers, Response, URL, location: {origin: base, assign() {}}, document: {querySelector: node, getElementById: node, createElement: node}, setTimeout});
  vm.runInContext(source, context);
  await window.arcAuthReady;
  if (mode === 'local') {
    assert.equal(window.arcSSOConfirmation, false);
    await window.fetch('/service-commit', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({plan_id: 'reviewed', password: 'local-fixture'})});
    assert.equal(calls.filter(c => c.path.startsWith('/auth/confirm/')).length, 0);
    assert.equal(calls.at(-1).body.password, 'local-fixture');
    return;
  }
  const marker = window.arcOpenConfirmation();
  const response = await window.fetch('/service-commit', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({plan_id: 'reviewed', password: marker})});
  const writes = calls.filter(c => c.path === '/service-commit');
  assert(popup.closed);
  if (mode === 'failure') {assert.equal(response.status, 403); assert.equal(writes.length, 0);}
  else {
    assert.equal(response.status, 200);assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].body, {plan_id: 'reviewed', confirmation: 'one-use-fixture'});
    assert.equal(writes[0].csrf, 'csrf-fixture');
    assert.deepEqual(calls.find(c => c.path === '/auth/confirm/start').body, {path: '/service-commit', change: {plan_id: 'reviewed'}});
  }
}
(async () => {for (const mode of ['success', 'failure', 'local']) await scenario(mode);console.log('PASS: SSO approval gates submission; rejection makes no write; local password skips SSO.');})().catch(e => {console.error(e); process.exitCode = 1;});

