"""Safety regressions from the Headscale acceptance test; isolated providers only."""
import os,sys,json,tempfile,copy,subprocess
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import service_workflow as w,providers,app
os.environ.update(CF_ZONES=json.dumps({'example.com':'0'*32}),CF_READ_TOKEN='fixture')
routes=[];writes=[];public=[]
def request(url,headers=None,data=None,**kw):
 if '/proxy-hosts/' in url:return copy.deepcopy(routes[0])
 if 'dns_records' in url:
  if data is not None:public.append(data);writes.append('dns');return {'success':True}
  return {'success':True,'result':copy.deepcopy(public),'result_info':{'total_pages':1}}
 raise AssertionError(url)
def create(data):
 writes.append('proxy');routes.append({'id':1,'names':[data['names']],'domain_names':[data['names']],'forward_host':data['host'],'forward_port':data['port'],'forward_scheme':data['scheme'],'certificate_id':0,'access_list_id':0,'enabled':not data.get('stage_disabled'),'meta':{'nginx_online':True},'advanced_config':'','locations':[]});return {'ok':True}
ctx={'pi_records':lambda:[],'npm_configured':lambda:True,'ddns_connection_info':lambda:{'status_url':'','enrollment_host':''},'ddns_write_enabled':lambda:False,'LIVE_WRITE':True,'PROTECTED_DOMAINS':('ad.example.test',),'PROTECTED':set(),'npm_settings':lambda:{'url':'http://fixture'},'npm_options':lambda:{'certificates':[],'access_lists':[]},'eligible_certificates':lambda a,b:[],'validate_npm_upstream':lambda d:None,'npm_routes':lambda:{'rows':copy.deepcopy(routes)},'npm_save_route':create,'npm_api':lambda:'http://fixture/proxy-hosts','npm_headers':lambda:{},'request':request}
data={'purpose':'public-web','name':'head.example.com','backend':'192.0.2.50','scheme':'http','port':80,'local_targets':[],'proxy':'npm','access_list_id':0,'certificate_mode':'none','public_target':'cloudflare:example.com','public_value':'8.8.8.8','blocked_paths':['/admin']}
def fails(fn):
 try:fn()
 except (ValueError,PermissionError):return
 raise AssertionError('Expected rejection')
with tempfile.TemporaryDirectory() as tmp,patch.object(providers,'STATE',Path(tmp)/'providers.json'),patch.object(w,'STATE',Path(tmp)/'services.json'):
 for paths in [['/'],['/admin;return 200'],['/admin/../'],['https://example.com/admin'],['/admin?x=1'],['/admin#comment']]:fails(lambda:w.blocked_paths(paths))
 assert w.blocked_paths(['/admin/','/admin'])==['/admin']
 fails(lambda:w.make_plan(ctx,data));assert not writes
 r=w.stage_proxy(ctx,data);assert r['ok'] and writes==['proxy'] and not routes[0]['enabled'] and not public
 fails(lambda:w.make_plan(ctx,data));assert not public
 routes[0].update(enabled=True,advanced_config=w.blocking_rules(['/admin']))
 p=w.make_plan(ctx,data);assert not public
 routes[0]['advanced_config']='';fails(lambda:w.commit(ctx,p['plan_id']));assert not public
 routes[0]['advanced_config']=w.blocking_rules(['/admin']);p=w.make_plan(ctx,data);assert w.commit(ctx,p['plan_id'])['ok'] and len(public)==1
 routes[0]['locations']=[{'path':'/admin/escape'}];fails(lambda:w.make_plan(ctx,data));routes[0]['locations']=[]
 # Always demand an administrator confirmation for preparing a proxy, even if the optional general guard is off.
 with patch.object(app,'DEMO',False),patch.object(app,'KEY','fixture'),patch.object(app,'CONFIRMATION_KEY','fixture'),patch.object(app,'password_required',return_value=False),patch.object(w,'stage_proxy',return_value={'ok':True}) as stage:
  fails(lambda:app.dispatch_change('/service-stage-proxy',dict(data)))
  assert not stage.called
  assert app.dispatch_change('/service-stage-proxy',{**data,'password':'fixture'})['ok']
 # Failed key validation must leave all existing connection files intact.
 conn=Path(tmp)/'ddns-connection.json';conn.write_text('{"status_url":"http://old/","enrollment_host":""}')
 with patch.object(app,'DDNS_CONNECTION',conn),patch.object(app.subprocess,'run',side_effect=subprocess.CalledProcessError(1,['ssh-keygen'])):
  fails(lambda:app.ddns_connection_change({'status_url':'http://fixture/','enrollment_host':'restricted@fixture','private_key':'not a private key','save':True}))
 assert json.loads(conn.read_text())['status_url']=='http://old/' and not Path(tmp,'ddns-enroll-key').exists()
# Updater startup delay is retried; a visible authentication failure must never count as success.
record={'name':'head.example.com','type':'A','ttl':1,'proxied':False}
healthy={'rows':[{'name':'head.example.com','provider':'Cloudflare','status':'Up to date'}]}
failed={'rows':[{'name':'head.example.com','provider':'Cloudflare','status':'Failure (401)'}]}
with patch.object(app,'ddns_write_enabled',return_value=True),patch.object(app,'request',return_value={'success':True,'result_info':{'total_pages':1},'result':[record]}),patch.object(app,'run_ddns_command') as enroll,patch.object(app.time,'sleep'):
 with patch.object(app,'ddns_status',side_effect=[{'error':'restarting'}, {'rows':[]}, healthy]):
  assert app.enroll_cloudflare_record('example.com','head.example.com')['verified'] and enroll.call_count==1
 with patch.object(app,'ddns_status',return_value=failed):
  result=app.enroll_cloudflare_record('example.com','head.example.com');assert not result['ok'] and not result['verified']
with tempfile.TemporaryDirectory() as tmp,patch.object(app,'DDNS_DEFAULT',Path(tmp)/'default'),patch.object(app,'ddns_write_enabled',return_value=True):
 assert app.ddns_auto_enroll()
 app.DDNS_DEFAULT.write_text('off');assert not app.ddns_auto_enroll()
 app.DDNS_DEFAULT.write_text('on');assert app.ddns_auto_enroll()
with patch.object(app,'run_ddns_command') as remove,patch.object(app.time,'sleep'),patch.object(app,'ddns_status',side_effect=[healthy,{'error':'restarting'},healthy,{'rows':[]}]):
 assert app.remove_ddns('head.example.com')['verified'] and remove.call_count==1
print('PASS: blocked paths, disabled staging, no DNS before protection, changed rules rejected before writes, custom-location conflicts, mandatory admin confirmation, private-key validation.')
