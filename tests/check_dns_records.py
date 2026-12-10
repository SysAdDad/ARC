"""DNS-only contracts, all advertised types, CNAME preservation and real HTTP guards."""
import base64,copy,json,os,sys,tempfile,threading
from pathlib import Path
from urllib.parse import unquote,urlsplit,parse_qs
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO='0',EDITOR_PASSWORD='fixture-admin',LIVE_WRITE='1',CF_ZONES=json.dumps({'example.test':'a'*32}),CF_READ_TOKEN='fixture-token',PIHOLES=json.dumps([{'id':'pi1','name':'Fixture Pi-hole','url':'http://pihole.test','password':'fixture'}]))
import app,dns_records as records,record_types as types,providers,monitoring
from http.server import ThreadingHTTPServer

def rejected(fn):
 try:fn()
 except (ValueError,PermissionError):return
 raise AssertionError('Invalid request was accepted')
values={'A':'198.51.100.10','AAAA':'2001:db8::10','CNAME':'target.example.test.','MX':'10 mail.example.test.','NS':'ns.example.test.','PTR':'host.example.test.','TXT':'"hello"','CAA':'0 issue "letsencrypt.org"','SRV':'10 5 443 target.example.test.','HTTPS':'1 . alpn="h2"','SVCB':'1 target.example.test. alpn="h2"','SSHFP':'4 2 '+'ab'*32,'TLSA':'3 1 1 '+'ab'*32,'SMIMEA':'3 1 1 '+'ab'*32,'URI':'10 1 "https://example.test/"','NAPTR':'10 100 "s" "SIP+D2U" "" target.example.test.'}
values.update(types.EXAMPLES)
for typ in sorted(set(types.CF_TYPES+types.DESEC_TYPES)):
 assert typ in values,typ
 value=types.canonical(typ,values[typ]);assert types.canonical(typ,value)==value,typ
 if typ in types.CF_TYPES:
  row=types.cf_payload('fixture.example.test',typ,value);assert row['type']==typ and types.canonical(typ,types.cf_value(row))==value,(typ,row)
assert set(types.schema())==set(types.CF_TYPES+types.DESEC_TYPES)
assert not set(['SOA','DNSKEY','DS','CDNSKEY','CDS','RRSIG','NSEC3PARAM'])&set(types.DESEC_TYPES)
rejected(lambda:types.canonical('SOA','ns.example.test. admin.example.test. 1 2 3 4 5'))
rejected(lambda:types.from_fields('SRV',{'priority':'0','weight':'0','port':'70000','target':'host.example.test'}))
rejected(lambda:types.from_fields('MX',{'priority':'-1','target':'mail.example.test'}))
rejected(lambda:types.canonical('TXT','"x"\n"injection"'))

with tempfile.TemporaryDirectory() as tmp,patch.object(providers,'STATE',Path(tmp)/'providers.json'),patch.object(monitoring,'ROOT',Path(tmp)):
 hosts=['10.0.0.5 target.example.test','10.0.0.6 independent.example.test # preserve','2001:db8::5 ipv6.example.test'];aliases=['other.example.test,target.example.test,123'];cf=[];writes=[]
 def api(url,headers=None,data=None,method=None,timeout=8):
  if '/api/auth' in url:return {'session':{'sid':'fixture'}}
  if '/api/config/dns/' in url:
   key=unquote(url.split('/api/config/dns/')[1].split('/')[0]);items=hosts if key=='hosts' else aliases
   if method in ('PUT','DELETE'):
    value=unquote(url.split('/api/config/dns/'+key+'/')[1]);writes.append((method,key,value))
    if method=='PUT':items.append(value)
    else:items.remove(value)
   return {'config':{'dns':{key:list(items)}}}
  base='https://api.cloudflare.com/client/v4/zones/'+'a'*32+'/dns_records'
  if url.startswith(base):
   if method=='POST':cf.append(dict(data,id='cf'+str(len(cf)+1)));writes.append(('POST','cf',copy.deepcopy(data)));return {'success':True}
   if method=='PATCH':
    row=next(r for r in cf if r['id']==url.rsplit('/',1)[1]);row.update(data);writes.append(('PATCH','cf',copy.deepcopy(data)));return {'success':True}
   if method=='DELETE':cf[:]=[r for r in cf if r['id']!=url.rsplit('/',1)[1]];writes.append(('DELETE','cf',None));return {'success':True}
   return {'success':True,'result':copy.deepcopy(cf),'result_info':{'total_pages':1}}
  raise AssertionError(url)
 ctx={'pi_records':lambda:[{'id':'pi1','name':'Fixture Pi-hole'}],'pi_settings':lambda ident:{'url':'http://pihole.test','password':'fixture'},'request':api,'LIVE_WRITE':True,'PROTECTED_DOMAINS':('ad.example.test',),'PROTECTED':set(),'service_workflow':SimpleNamespace(configuration_revision=lambda c:'fixture-config'),'guard_provider_ddns':lambda *a:None,'ddns_status':lambda:{'rows':[]},'ddns_tracked_names':lambda d:set(),'ddns_connection_info':lambda:{}}
 def plan(typ,value,**kw):return records.prepare(ctx,dict(destination='pi1',action='add',name='alias.example.test',type=typ,value=value,**kw))
 original_hosts=list(hosts);original_aliases=list(aliases)
 p=plan('CNAME','target.example.test.',ttl=300);assert hosts==original_hosts and aliases==original_aliases
 assert records.commit(ctx,p['plan_id'])['verified'];assert aliases[-1]=='alias.example.test,target.example.test,300';assert hosts==original_hosts
 rejected(lambda:records.commit(ctx,p['plan_id']))
 rejected(lambda:plan('CNAME','target.example.test.'))
 rejected(lambda:plan('CNAME','alias.example.test.'))
 rejected(lambda:records.prepare(ctx,dict(destination='pi1',name='target.example.test',type='CNAME',value='independent.example.test.')))
 rejected(lambda:records.prepare(ctx,dict(destination='pi1',name='arc.example.test',type='CNAME',value='outside.example.test.')))
 p=records.prepare(ctx,dict(destination='pi1',action='edit',name='alias.example.test',type='CNAME',value='independent.example.test.',original_value='target.example.test.',ttl=600));records.commit(ctx,p['plan_id']);assert 'alias.example.test,independent.example.test,600' in aliases
 p=records.prepare(ctx,dict(destination='pi1',action='delete',name='alias.example.test',type='CNAME',value='independent.example.test.',original_value='independent.example.test.'));records.commit(ctx,p['plan_id']);assert aliases==original_aliases and hosts==original_hosts
 p=plan('CNAME','target.example.test.',ttl=30);real_inventory=records.inventory;calls=[0];before_writes=len(writes)
 def delayed_inventory(*args):
  calls[0]+=1
  if calls[0]==2:raise OSError('temporary restart')
  return real_inventory(*args)
 with patch.object(records,'inventory',side_effect=delayed_inventory),patch.object(records.time,'sleep'):
  assert records.commit(ctx,p['plan_id'])['verified']
 assert sum(w[0]=='PUT' for w in writes[before_writes:])==1
 p=records.prepare(ctx,dict(destination='pi1',action='delete',name='alias.example.test',type='CNAME',value='target.example.test.',original_value='target.example.test.'));records.commit(ctx,p['plan_id'])
 p=plan('AAAA','2001:db8::8');aliases.append('changed.example.test,target.example.test');rejected(lambda:records.commit(ctx,p['plan_id']));aliases.pop()
 p=plan('AAAA','2001:db8::8');ctx['LIVE_WRITE']=False;rejected(lambda:records.commit(ctx,p['plan_id']));ctx['LIVE_WRITE']=True
 for typ in types.CF_TYPES:
  value=values[typ]
  if typ=='A':value='8.8.8.8'
  if typ=='AAAA':value='2606:4700:4700::1111'
  p=records.prepare(ctx,dict(destination='cloudflare:example.test',action='add',name=typ.lower()+'.example.test',type=typ,value=value,ttl=1));records.commit(ctx,p['plan_id'])
 assert len(cf)==len(types.CF_TYPES)
 assert all(w[1] in ('hosts','cnameRecords','cf') for w in writes)
 rejected(lambda:records.prepare(ctx,dict(destination='cloudflare:example.test',name='*.example.test',type='A',value='8.8.8.8')))
 rejected(lambda:records.prepare(ctx,dict(destination='cloudflare:example.test',name='x.example.test',type='CNAME',value='dc.ad.example.test.')))
 # Actual HTTP handler: preview is read-only; commit requires password even if general confirmation is off.
 app.AUDIT_DB=str(Path(tmp)/'audit.sqlite3');app.REQUIRE_PASSWORD=False
 server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
 def http(path,data=None,auth=True):
  headers={'Content-Type':'application/json'}
  if auth:headers['Authorization']='Basic '+base64.b64encode(b'admin:fixture-admin').decode()
  try:
   with urlopen(Request('http://127.0.0.1:'+str(server.server_port)+path,data=json.dumps(data).encode() if data is not None else None,headers=headers)) as r:return r.status,json.load(r)
  except HTTPError as e:return e.code,{}
 try:
  assert http('/dns-record-capabilities',auth=False)[0]==401
  assert http('/dns-record-capabilities')[0]==200
  with patch.object(records,'prepare',return_value={'plan_id':'fixture','preview':{},'writable':True}):assert http('/dns-record-preview',{})[0]==200
  with patch.object(records,'commit',return_value={'ok':True}) as commit:
   assert http('/dns-record-commit',{'plan_id':'fixture'})[0]==403 and not commit.called
   assert http('/dns-record-commit',{'plan_id':'fixture','password':'wrong'})[0]==403 and not commit.called
   assert http('/dns-record-commit',{'plan_id':'fixture','password':'fixture-admin'})[0]==200 and commit.called
 finally:server.shutdown();server.server_close();t.join()
print('PASS: all advertised DNS types, field validation, CNAME CRUD and TTL, independent-entry preservation, conflicts, stale/replayed previews, read-only writes, Cloudflare payloads and mandatory HTTP password guards.')
