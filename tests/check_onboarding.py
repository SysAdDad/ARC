"""First-run metadata checks: no provider writes."""
import sys,tempfile,os,json,base64,importlib.util
from pathlib import Path
from threading import Thread
from http.server import ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import onboarding as o,providers
with tempfile.TemporaryDirectory() as tmp:
 o.STATE=Path(tmp)/'setup.json';os.environ['ARC_SETUP_WIZARD']='auto'
 assert o.read(False)['active'] and not o.read(True)['active']
 os.environ['ARC_SETUP_WIZARD']='0';assert not o.read(False)['active']
 os.environ['ARC_SETUP_WIZARD']='1';assert o.read(True)['active']
 for value in [True,-1,4,'1']:
  try:o.save({'step':value},providers.catalog());raise AssertionError('bad step accepted')
  except ValueError:pass
 assert o.save({'step':2,'choices':{'local':'adguard','public':'cloudflare'}},providers.catalog())['active']
 assert o.STATE.stat().st_mode&0o777==0o600 and o.read()['step']==2
 try:o.save({'step':2,'choices':{'local':'cloudflare'}},providers.catalog());raise AssertionError('bad role accepted')
 except ValueError:pass
 assert not o.save({'step':3,'complete':True},providers.catalog())['active']
 assert not o.read()['active'] and not o.read(demo=True)['active']
 o.STATE=Path(tmp)/'http.json';os.environ.update(DEMO='0',LIVE_WRITE='0',EDITOR_PASSWORD='isolated-setup-test',PIHOLES='[]',CF_ZONES='{}',ARC_SETUP_WIZARD='1')
 spec=importlib.util.spec_from_file_location('arc_setup',Path(__file__).resolve().parents[1]/'app.py');app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
 server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler);thread=Thread(target=server.serve_forever,daemon=True);thread.start();root='http://127.0.0.1:'+str(server.server_address[1]);headers={'Authorization':'Basic '+base64.b64encode(b'admin:isolated-setup-test').decode(),'Content-Type':'application/json'}
 try:
  for path in ['/setup-status','/setup-wizard.js']:
   try:urlopen(root+path);raise AssertionError('unauthenticated setup accessible')
   except HTTPError as e:assert e.code==401
  status=json.load(urlopen(Request(root+'/setup-status',headers=headers)));assert status['active'] and not status['live_write'];assert 'isolated-setup-test' not in json.dumps(status)
  result=json.load(urlopen(Request(root+'/setup-progress',data=json.dumps({'step':3,'complete':True}).encode(),headers=headers)));assert not result['active']
  assert not json.load(urlopen(Request(root+'/setup-status',headers=headers)))['active']
 finally:server.shutdown();server.server_close();thread.join()
print('PASS: new/resumed/completed setup, development bypass, role validation, private state, auth, read-only completion and secret-free summary.')
