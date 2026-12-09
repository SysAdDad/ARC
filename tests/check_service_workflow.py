"""Isolated workflow orchestration. No real DNS or proxy services contacted."""
import sys,os,json,tempfile,copy
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import service_workflow as w
import providers
os.environ.update(CF_ZONES=json.dumps({'example.com':'0'*32}),CF_READ_TOKEN='fixture-only')
local=[];public=[];routes=[];writes=[]
connections=[{'id':'pi1','name':'Office DNS','url':'http://fixture','password':'fixture'}]
def request(url,headers=None,data=None,method=None,**kw):
 if '/dns_records' in url:
  if data is not None:
   writes.append('public');public.append({'id':str(len(public)+1),**data});return {'success':True,'result':public[-1]}
  return {'success':True,'result':copy.deepcopy(public),'result_info':{'total_pages':1}}
 if '/proxy-hosts/' in url:return {**routes[0], 'forward_host':routes[0]['host'],'forward_port':routes[0]['port'],'forward_scheme':routes[0]['scheme'],'access_list_id':0,'certificate_id':0}
 raise AssertionError(url)
def pi_change(target,name,action,address,expected):
 assert target=='pi1';writes.append('local');local.append((name,address));return {'ok':True}
def npm_create(data):
 writes.append('proxy');routes.append({'id':1,'names':[data['names']],'host':data['host'],'scheme':data['scheme'],'port':data['port']});return {'ok':True}
ctx={'pi_records':lambda:connections,'npm_configured':lambda:True,'ddns_connection_info':lambda:{'status_url':'','enrollment_host':'','helper_ready':False},'ddns_write_enabled':lambda:False,
 'LIVE_WRITE':True,'PROTECTED_DOMAINS':('ad.example.test',),'PROTECTED':set(),'npm_settings':lambda:{'url':'http://proxy-fixture','password':'fixture'},'npm_options':lambda:{'certificates':[],'access_lists':[{'id':2,'name':'LAN'}]},
 'pihole':lambda target:copy.deepcopy(local),'pihole_change':pi_change,'request':request,'validate_npm_upstream':lambda d:None,'npm_routes':lambda:{'rows':copy.deepcopy(routes)},
 'eligible_certificates':lambda c,n:[],'npm_save_route':npm_create,'guard_provider_ddns':lambda ident,name:None,'npm_api':lambda:'http://fixture/proxy-hosts','npm_headers':lambda:{}}
def data(**kw):return dict(purpose='local',name='media.example.com',backend='192.0.2.10',scheme='http',port=8096,local_targets=['pi:pi1'],**kw)
def expect_error(fn):
 try:fn()
 except ValueError:return
 raise AssertionError('Expected validation to fail')
with tempfile.TemporaryDirectory() as tmp,patch.object(providers,'STATE',Path(tmp)/'providers.json'):
 w.STATE=Path(tmp)/'services.json'
 p=w.make_plan(ctx,data());assert p['url']=='http://media.example.com:8096' and [s['service'] for s in p['steps']]==['Office DNS'] and not writes
 r=w.commit(ctx,p['plan_id']);assert r['ok'] and writes==['local'];expect_error(lambda:w.commit(ctx,p['plan_id']))
 writes.clear();p=w.make_plan(ctx,data());assert p['steps'][0]['action']=='Already configured';assert w.commit(ctx,p['plan_id'])['ok'] and not writes
 local[:]=[('media.example.com','192.0.2.90')];expect_error(lambda:w.make_plan(ctx,data()));local.clear()
 public_data=dict(purpose='public-web',name='public.example.com',backend='192.0.2.10',scheme='http',port=8096,proxy='npm',proxy_address='192.0.2.20',access_list_id=0,certificate_mode='none',local_targets=['pi:pi1'],public_target='cloudflare:example.com',public_value='8.8.8.8',type='A',ddns=False)
 p=w.make_plan(ctx,public_data);assert [s['service'] for s in p['steps']]==['Cloudflare · example.com','Nginx Proxy Manager','Office DNS'] and not writes
 local.append(('public.example.com','192.0.2.99'));expect_error(lambda:w.commit(ctx,p['plan_id']));assert not writes;local.clear()
 p=w.make_plan(ctx,public_data);r=w.commit(ctx,p['plan_id']);assert r['ok'] and writes==['public','proxy','local'] and local==[('public.example.com','192.0.2.20')]
 writes.clear();p=w.make_plan(ctx,public_data);assert all(s['action']=='Already configured' for s in p['steps']);assert w.commit(ctx,p['plan_id'])['ok'] and not writes
 for override in [dict(name='dc.ad.example.test'),dict(public_value='192.168.1.5'),dict(local_targets=['pi:missing']),dict(purpose='proxy',access_list_id=0)]:expect_error(lambda:w.make_plan(ctx,{**public_data,**override}))
 # A connection change invalidates the preview before any provider mutation.
 p=w.make_plan(ctx,data());connections[0]['url']='http://changed';expect_error(lambda:w.commit(ctx,p['plan_id']));assert not writes;connections[0]['url']='http://fixture'
 p=w.make_plan(ctx,data());ctx['LIVE_WRITE']=False;expect_error(lambda:w.commit(ctx,p['plan_id']));ctx['LIVE_WRITE']=True
 # Stop on a later failure and retain honest partial results. Never replay the consumed plan.
 local.clear();public.clear();routes.clear();writes.clear();p=w.make_plan(ctx,public_data)
 with patch.dict(ctx,{'npm_save_route':lambda d:(_ for _ in ()).throw(ValueError('fixture failure'))}):r=w.commit(ctx,p['plan_id'])
 assert not r['ok'] and writes==['public'] and r['results'][0]['ok'] and not r['results'][1]['ok'] and 'Not attempted' in r['results'][2]['detail']
 expect_error(lambda:w.commit(ctx,p['plan_id']))
 assert len(json.loads(w.STATE.read_text()))>=3 and w.STATE.stat().st_mode&0o777==0o600
 # Public DNS-only record types are independent of local DNS and proxy creation.
 public.clear();local.clear();routes.clear();writes.clear()
 for typ,value in [('AAAA','2606:4700:4700::1111'),('CNAME','target.example.net'),('MX','10 mail.example.net'),('TXT','"verification=fixture"')]:
  before=len(writes);p=w.make_plan(ctx,dict(purpose='public-dns',name=typ.lower()+'.example.com',type=typ,public_target='cloudflare:example.com',public_value=value,local_targets=[]))
  assert len(p['steps'])==1 and len(writes)==before;assert w.commit(ctx,p['plan_id'])['ok']
 assert not local and not routes and all(x=='public' for x in writes)
 # Certificate selection is verified before any write, including expiry/removal after preview.
 import app
 public.clear();local.clear();routes.clear();writes.clear()
 cert={'id':7,'nice_name':'Example wildcard','domain_names':['*.example.com'],'expires_on':'2035-01-01T00:00:00Z'}
 with patch.dict(ctx,{'eligible_certificates':app.eligible_certificates,'npm_options':lambda:{'certificates':[cert],'access_lists':[{'id':2,'name':'LAN'}]}}):
  p=w.make_plan(ctx,{**public_data,'certificate_mode':'existing','certificate_id':7})
  with patch.dict(ctx,{'npm_options':lambda:{'certificates':[],'access_lists':[]}}):expect_error(lambda:w.commit(ctx,p['plan_id']))
  assert not writes
  private={**public_data,'purpose':'proxy','access_list_id':2,'certificate_mode':'existing','certificate_id':7}
  p=w.make_plan(ctx,private);assert p['url']=='https://public.example.com' and len(p['steps'])==2 and not writes
  assert w.commit(ctx,p['plan_id'])['ok'] and writes==['proxy','local']
 # Mix deSEC public DNS, AdGuard local DNS and NPM using real adapter prepare/commit logic.
 public.clear();local.clear();routes.clear();writes.clear();ag=[];ds=[]
 conf={'ag':{'id':'ag','name':'AdGuard office','provider':'adguard','url':'http://ag','username':'fixture','secret':'fixture'},'ds':{'id':'ds','name':'deSEC','provider':'desec','url':'https://desec-fixture','secret':'fixture','zones':['example.org']}}
 def api(url,headers=None,data=None,method='GET'):
  if '/control/rewrite/list' in url:return copy.deepcopy(ag),None
  if '/control/rewrite/add' in url:ag.append(data);writes.append('adguard');return {},None
  if '/rrsets/' in url and method=='GET':return copy.deepcopy(ds),None
  if '/rrsets/' in url and method=='POST':ds.append(data);writes.append('desec');return data,None
  raise AssertionError((url,method))
 with patch.object(providers,'load',return_value=conf),patch.object(providers,'api',side_effect=api):
  p=w.make_plan(ctx,{**public_data,'name':'mixed.example.org','public_target':'provider:ds:example.org','local_targets':['provider:ag']})
  assert not writes;r=w.commit(ctx,p['plan_id']);assert r['ok'],r
  assert set(writes)=={'desec','adguard','proxy'} and ag[0]['answer']=='192.0.2.20'
print('PASS: direct local URL/port, coordinated public/proxy/local creation, exact duplicates, protected namespaces, public IP safety, stale plans, one-use commits, read-only rejection, partial failures, mixed AdGuard/deSEC/NPM.')
