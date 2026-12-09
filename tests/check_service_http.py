"""HTTP authentication and write guardrails for the guided workflow."""
import sys,os,json,base64,tempfile
from pathlib import Path
from threading import Thread
from http.server import ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO='0',LIVE_WRITE='0',EDITOR_PASSWORD='fixture-admin',PIHOLES=json.dumps([{'id':'pi1','name':'Office DNS','url':'http://fixture','password':'fixture'}]),CF_ZONES='{}')
import app,providers,service_workflow as w
rows=[]
with tempfile.TemporaryDirectory() as tmp,patch.object(providers,'STATE',Path(tmp)/'providers.json'),patch.object(app,'pihole',side_effect=lambda target:list(rows)),patch.object(app,'pihole_change',side_effect=lambda target,name,action,address,expected:(rows.append((name,address)) or {'ok':True})),patch.object(app,'npm_configured',return_value=False):
 app.AUDIT_DB=str(Path(tmp)/'audit.sqlite3');app.NPM_SETTINGS=Path(tmp)/'npm.json';app.DDNS_CONNECTION=Path(tmp)/'ddns.json';w.STATE=Path(tmp)/'services.json'
 server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler);thread=Thread(target=server.serve_forever,daemon=True);thread.start();base='http://127.0.0.1:'+str(server.server_address[1])
 def req(path,data=None,auth=True):
  headers={'Content-Type':'application/json'}
  if auth:headers['Authorization']='Basic '+base64.b64encode(b'admin:fixture-admin').decode()
  try:
   with urlopen(Request(base+path,data=None if data is None else json.dumps(data).encode(),headers=headers)) as r:
    raw=r.read();return r.status,json.loads(raw) if r.headers.get_content_type()=='application/json' else raw
  except HTTPError as e:
   raw=e.read();return e.code,json.loads(raw) if raw else {}
 try:
  for path in ['/service-options','/service-workflow.js']:assert req(path,auth=False)[0]==401
  code,opts=req('/service-options');assert code==200 and not opts['writable'] and opts['local'][0]['name']=='Office DNS' and 'fixture' not in json.dumps(opts)
  change=dict(purpose='local',name='media.example.com',backend='192.0.2.10',scheme='http',port=8096,local_targets=['pi:pi1'])
  code,plan=req('/service-preview',change);assert code==200 and not rows and plan['url']=='http://media.example.com:8096'
  assert req('/service-commit',{'plan_id':plan['plan_id'],'password':'fixture-admin'})[0]==404
  app.LIVE_WRITE=True
  assert req('/service-commit',{'plan_id':plan['plan_id'],'password':'wrong'})[0]==403 and not rows
  code,result=req('/service-commit',{'plan_id':plan['plan_id'],'password':'fixture-admin'});assert code==200 and result['ok'] and rows==[('media.example.com','192.0.2.10')]
  assert req('/service-commit',{'plan_id':plan['plan_id'],'password':'fixture-admin'})[0]==400
 finally:server.shutdown();server.server_close();thread.join()
print('PASS: authenticated workflow options/script, secret-free choices, read-only previews, blocked writes, administrator confirmation and one-use commit.')
