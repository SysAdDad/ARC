"""Authenticated HTTP guardrails around experimental provider adapters."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import base64
import copy
import json
import os
os.environ.update(DEMO='0',LIVE_WRITE='0',EDITOR_PASSWORD='http-fixture-admin',PIHOLES='[]',CF_ZONES='{}',ARC_PROTECTED_DOMAINS='ad.example.test')
import app
import providers as p
import tempfile
from threading import Thread
from http.server import ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
rows=[]
def fake(url,headers=None,data=None,method='GET'):
    assert headers['Authorization'].startswith('Basic ')
    if method=='GET':return copy.deepcopy(rows),None
    assert url.endswith('/control/rewrite/add') and method=='POST';rows.append(data);return None,None
with tempfile.TemporaryDirectory() as tmp,patch.object(p,'api',fake):
    with patch.dict(os.environ,{'DDNS_STATUS_URL':'http://ddns-fixture'}),patch.object(p,'load',return_value={'test':{'provider':'desec'}}),patch.object(app,'ddns_status',return_value={'error':'unavailable'}):
        try:app.guard_provider_ddns('test','qa.example.test')
        except ValueError:pass
        else:raise AssertionError('Unavailable DDNS status accepted')
    with patch.dict(os.environ,{'DDNS_STATUS_URL':'http://ddns-fixture'}),patch.object(p,'load',return_value={'test':{'provider':'desec'}}),patch.object(app,'ddns_status',return_value={}),patch.object(app,'ddns_tracked_names',return_value={'qa.example.test'}):
        try:app.guard_provider_ddns('test','qa.example.test')
        except ValueError:pass
        else:raise AssertionError('DDNS-managed record edit accepted')
    p.STATE=Path(tmp)/'providers.json';app.AUDIT_DB=str(Path(tmp)/'audit.sqlite3')
    server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
    root='http://127.0.0.1:'+str(server.server_address[1]);auth={'Authorization':'Basic '+base64.b64encode(b'admin:http-fixture-admin').decode()}
    def req(path,data=None,authenticated=True):
        headers={**(auth if authenticated else {}),'Content-Type':'application/json'}
        try:
            with urlopen(Request(root+path,data=None if data is None else json.dumps(data).encode(),headers=headers)) as response:return response.status,json.load(response)
        except HTTPError as e:return e.code,None
    try:
        for path in ['/provider-ui.js','/provider-catalog','/provider-connections','/provider-inventory?id=guess']:assert req(path,authenticated=False)[0]==401
        config=dict(provider='adguard',name='Fixture',url='http://adguard',username='operator',secret='fixture-provider-secret')
        assert req('/provider-save',config)[0]==403
        code,result=req('/provider-save',{**config,'password':'http-fixture-admin'});assert code==200 and result['saved'];ident=result['connection']['id']
        assert 'fixture-provider-secret' not in json.dumps(result)
        assert 'fixture-provider-secret' not in json.dumps(req('/provider-connections')[1])
        assert req('/provider-preview',dict(id=ident,change=dict(action='add',name='dc.ad.example.test',value='192.0.2.1')))[0]==400
        _,result=req('/provider-preview',dict(id=ident,change=dict(action='add',name='qa.example.test',value='192.0.2.10')));token=result['plan_id']
        assert not rows and req('/provider-commit',dict(plan_id=token,password='http-fixture-admin'))[0]==404
        app.LIVE_WRITE=True
        assert req('/provider-commit',dict(plan_id=token,password='wrong'))[0]==403 and not rows
        code,result=req('/provider-commit',dict(plan_id=token,password='http-fixture-admin'));assert code==200 and result['verified']
        assert req('/provider-commit',dict(plan_id=token,password='http-fixture-admin'))[0]==400
    finally:server.shutdown();server.server_close();thread.join()
print('PASS: provider endpoints require auth, save/commit confirmations, read-only rejection, namespace protection, secret redaction and one-use previews.')
