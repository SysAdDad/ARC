import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
"""Isolated read-only startup and namespace protection checks; no providers contacted."""
import base64
import importlib.util
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from http.server import ThreadingHTTPServer

os.environ.update(DEMO='0', LIVE_WRITE='0', EDITOR_PASSWORD='isolated-smoke-only',
                  CF_ZONES='{}', PIHOLES='[]', ARC_PROTECTED_DOMAINS='ad.example.test,private.example.org')
spec=importlib.util.spec_from_file_location('arc_public',Path(__file__).resolve().parents[1]/'app.py')
app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
assert app.PIS==() and app.PROTECTED_DOMAINS==('ad.example.test','private.example.org')
for domain in app.PROTECTED_DOMAINS:
 rows=app.preview('destination,name,type,address\npi,host.'+domain+',A,192.0.2.10\n',{'pi':{'rows':[]}},set())
 assert rows[0]['action']=='Conflict',rows
with TemporaryDirectory() as tmp:
 app.AUDIT_DB=str(Path(tmp)/'audit.sqlite3')
 server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler)
 worker=Thread(target=server.serve_forever,daemon=True);worker.start()
 root='http://127.0.0.1:'+str(server.server_address[1])
 headers={'Authorization':'Basic '+base64.b64encode(b'admin:isolated-smoke-only').decode()}
 try:
  assert json.load(urlopen(root+'/healthz'))=={'ok':True}
  for path in ('/','/inventory','/connections'):
   try:urlopen(root+path);raise AssertionError('Unauthenticated request accepted')
   except HTTPError as e:assert e.code==401
  inventory=json.load(urlopen(Request(root+'/inventory',headers=headers)))
  assert not inventory['live_write'] and inventory['sources']=={} and inventory['piholes']=={}
  assert inventory['protected_domains']==list(app.PROTECTED_DOMAINS)
  for path in ('/live-change','/live-sync','/npm-save','/npm-delete','/npm-certificate'):
   try:urlopen(Request(root+path,data=b'{}',headers={**headers,'Content-Type':'application/json'}));raise AssertionError('Write route available')
   except HTTPError as e:assert e.code==404
 finally:server.shutdown();server.server_close();worker.join()
print('PASS: auth, clean startup, protected namespaces, read-only provider write rejection.')
