"""Health classification, alert transitions, asset guards and authenticated settings."""
import base64,json,os,socket,sys,tempfile,threading
from pathlib import Path
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO='0',EDITOR_PASSWORD='fixture-admin',LIVE_WRITE='1',CF_ZONES='{}',PIHOLES='[]')
import app,monitoring as m
with tempfile.TemporaryDirectory() as folder,patch.object(m,'ROOT',Path(folder)):
 name='media.example.test'
 row={'name':name,'dns':[],'backend':'10.0.0.1','port':8096,'scheme':'http','monitoring':True,'alerts':True}
 m.write('monitor-services.json',{name:row})
 with patch.object(m,'local_host',return_value=True),patch.object(m.socket,'create_connection',side_effect=socket.timeout):
  assert m.probe_web('10.0.0.1',8096,'http')[0]['status']=='network'
 with patch.object(m,'local_host',return_value=True),patch.object(m.socket,'create_connection',side_effect=ConnectionRefusedError):
  assert m.probe_web('10.0.0.1',8096,'http')[0]['status']=='fail'
 m.save_service({'name':name,'monitoring':False});assert m.services()[name]['monitoring'] is False
 assert m.check_one({},m.services()[name],{})[0]['status']=='paused'
 assert m.overall([m.result('web','network','x')])=='network'
 assert m.overall([m.result('web','network','x'),m.result('dns','fail','x')])=='fail'
 m.save_smtp(dict(host='smtp.example.test',port=587,security='starttls',sender='arc@example.test',recipients=['admin@example.test'],username='arc',secret='private-fixture-secret',enabled=True))
 assert 'private-fixture-secret' not in json.dumps(m.dashboard())
 try:m.save_smtp(dict(host='new.example.test',port=587,security='starttls',sender='arc@example.test',recipients=['admin@example.test'],username='arc',secret='',enabled=True));raise AssertionError('credential reused')
 except ValueError:pass
 with patch.object(m,'smtp_send') as send:
  rows={name:dict(row,status='fail',failures=2)};m.notify(rows);assert not send.called
  rows[name]['failures']=3;m.notify(rows);assert send.call_count==1
  m.notify(rows);assert send.call_count==1
  rows[name]['status']='network';m.notify(rows);assert send.call_count==1
  rows[name]['status']='pass';m.notify(rows);assert send.call_count==2
  m.notify(rows);assert send.call_count==2
 with patch.object(m.socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]):
  try:m.fetch_image('https://private.example.test/icon.png');raise AssertionError('private image fetched')
  except ValueError:pass
 for value in ['<svg onload="alert(1)"></svg>','<html>hello</html>']:
  try:m.upload({'kind':'service-icons','data':base64.b64encode(value.encode()).decode()});raise AssertionError('active image accepted')
  except ValueError:pass
 png=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jC1kAAAAASUVORK5CYII=')
 image=m.upload({'kind':'service-icons','data':base64.b64encode(png).decode()})['url'];assert m.image_bytes(image)[0]==png
 m.save_service({'name':name,'icon':image});assert m.services()[name]['icon']==image
 try:m.image_bytes('/customer-assets/service-icons/../../connections.json');raise AssertionError('traversal')
 except ValueError:pass
 from types import SimpleNamespace
 fixture=dict(name='edge.example.test',dns=[dict(target='cloudflare:example.test',label='Cloudflare',value='192.0.2.1',type='A',local=False,proxied=True)],public=True,monitoring=True)
 with patch.object(m,'dns_query',return_value=['198.51.100.2']):
  assert m.check_one({'pi_records':lambda:[]},fixture,{})[0]['status']=='pass'
 fixture['dns'][0].update(type='MX',proxied=False,value='mail.example.test',expected='10 mail.example.test')
 with patch.object(m,'dns_query',return_value=['10 mail.example.test']):
  assert m.check_one({'pi_records':lambda:[]},fixture,{})[0]['status']=='pass'
 ctx={'inventory':lambda:{'pi1':{'rows':[(name,'10.0.0.1','A')]}},'npm_routes':lambda:{'rows':[]},'DEMO':False,'npm_configured':lambda:False,'providers':SimpleNamespace(list_configs=lambda:[]),'service_workflow':SimpleNamespace(configs=lambda c:{'local':[{'id':'pi:pi1','name':'Office DNS'}],'public':[]})}
 m.discover(ctx);assert m.services()[name]['monitoring'] is False and m.services()[name]['dns'][0]['label']=='Office DNS'
 ctx['inventory']=lambda:{'pi1':{'error':'timeout'}};m.discover(ctx);assert not m.services()[name]['missing'] and m.services()[name]['dns']
 dns_only={'name':'dns.example.test','category':'dns-only','monitoring':True,'dns':[],'backend':'10.0.0.1','port':80}
 with patch.object(m,'probe_web',side_effect=AssertionError('DNS-only web probe')):
  assert m.check_one({'pi_records':lambda:[]},dns_only,{})==[]
 txt={'name':'_dmarc.example.test','category':'dns-only','monitoring':True,'dns':[{'target':'cloudflare:example.test','label':'Cloudflare','value':'v=DMARC1; p=quarantine; pct=100','type':'TXT','local':False}]}
 with patch.object(m,'dns_query',return_value=['v=DMARC1; p=quarantine; pct=100']):
  assert m.check_one({'pi_records':lambda:[]},txt,{})[0]['status']=='pass'
 ctx['inventory']=lambda:{'pi1':{'rows':[('dns-only.example.test','10.0.0.1','A')]}}
 m.discover(ctx);assert m.services()['dns-only.example.test']['category']=='dns-only'
 m.save_service({'name':'dns-only.example.test','classification':'service'});m.discover(ctx);assert m.services()['dns-only.example.test']['category']=='service'
 app.AUDIT_DB=str(Path(folder)/'audit.db')
 server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
 def req(path,body=None,auth=True):
  headers={'Content-Type':'application/json'}
  if auth:headers['Authorization']='Basic '+base64.b64encode(b'admin:fixture-admin').decode()
  try:
   with urlopen(Request('http://127.0.0.1:'+str(server.server_port)+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)) as r:return r.status,r.read()
  except HTTPError as e:return e.code,e.read()
 try:
  assert req('/dashboard',auth=False)[0]==401
  assert req(image,auth=False)[0]==401
  app.REQUIRE_PASSWORD=False
  assert req('/monitor-service',{'name':name,'monitoring':True})[0]==403
  assert req('/monitor-service',{'name':name,'monitoring':True,'password':'wrong'})[0]==403
  assert req('/monitor-service',{'name':name,'monitoring':True,'password':'fixture-admin'})[0]==200
  assert req('/dashboard')[0]==200 and b'private-fixture-secret' not in req('/dashboard')[1]
  assert req('/monitor-smtp-test',{'password':'fixture-admin'})[0]==400
 finally:server.shutdown();server.server_close();t.join()
print('PASS: private network yellow, refused connection red, pause, alert threshold/dedup/recovery, secret redaction, image SSRF/active content/traversal, authenticated assets and mandatory settings password.')
