import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import os,importlib.util,tempfile,json,pathlib
os.environ.update(DEMO='0',EDITOR_PASSWORD='test-only',CF_ZONES='{}')
for k in ('PIHOLES','PIHOLE01_URL','PIHOLE02_URL'):os.environ.pop(k,None)
p=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('arc',p/'app.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.CONNECTIONS=pathlib.Path(tempfile.mkdtemp())/'connections.json'
assert m.PIS==() and m.inventory()=={}
m.pihole=lambda ident:[('nas.example.test','192.0.2.10')]
def save(rows,**kw):return m.save_connections(dict(password='test-only',piholes=rows,save=True,**kw))
assert save([dict(name='pihole',url='http://192.0.2.1',password='secret')])['saved']
ident=m.PIS[0];assert len(m.PIS)==1
assert 'secret' not in json.dumps(m.connection_info())
assert save([dict(id=ident,name='My DNS',url='http://192.0.2.1',password='')])['saved']
assert m.pi_settings(ident)['password']=='secret' and m.pi_settings(ident)['name']=='My DNS'
rows=[dict(id=ident,name='My DNS',url='http://192.0.2.1',password='')]+[dict(name='pihole '+str(i),url='http://192.0.2.'+str(i),password='secret') for i in (2,3)]
assert save(rows)['saved'] and len(m.PIS)==3
old=m.CONNECTIONS.read_bytes();ids=m.PIS
result=m.save_connections(dict(password='test-only',piholes=[],save=False));assert not result['saved'] and m.PIS==ids and m.CONNECTIONS.read_bytes()==old
try:save([dict(id=ident,name='Same',url='http://192.0.2.1',password=''),dict(name='same',url='http://192.0.2.2',password='secret')]);raise AssertionError('duplicates accepted')
except ValueError:pass
assert m.PIS==ids
m.pihole=lambda target:[('nas.example.test','192.0.2.10')] if target==ident else []
raw='destination,name,type,address\n'+ids[2]+',nas.example.test,A,192.0.2.10\n'
review=m.preview(raw,{ids[2]:{'rows':[]}},set())
mutations=[];m.pihole_change=lambda *args:mutations.append(args)
assert m.live_sync(dict(source=ident,target=ids[2],csv=raw,reviewed=review))['results'][0]['ok']
assert mutations[0][0]==ids[2]
alias=m.preview('destination,name,type,address\nMy DNS,nas.example.test,A,192.0.2.10\n',{ident:{'rows':[]}},set())
assert alias[0]['destination']==ident and alias[0]['action']=='Add'
for target in (ident,'not-configured'):
 try:m.live_sync(dict(source=ident,target=target));raise AssertionError('bad target accepted')
 except ValueError:pass
m.npm_headers=lambda:{}
for portal,name in [('http://192.0.2.20','Office only'),('http://192.0.2.21','VPN only')]:
 m.npm_settings=lambda:dict(url=portal)
 m.request=lambda url,headers:[dict(id=4,name=name)] if url.endswith('access-lists') else []
 result=m.npm_options();assert result['connection_url']==portal and result['access_lists']==[dict(id=4,name=name)]
assert save([])['saved'] and m.PIS==() and m.inventory()=={}
print('PASS: empty, single, multiple, rename/password retention, test rollback, duplicate validation, sync targets, isolated NPM lists, removal.')
html=(p/'index.html').read_text();js=html.split('<script>')[1].split('</script>')[0];pathlib.Path('/tmp/arc-ui.js').write_text('new Function('+json.dumps(js)+');\n')
