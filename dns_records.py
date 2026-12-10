"""Explicit DNS-only plans. No proxy, DDNS or unrelated configuration writes."""
import ipaddress
import json
import secrets
import time
from urllib.error import HTTPError
from urllib.parse import quote,urlencode
import providers
import record_types as types

PLANS={}

def capabilities(ctx):
 rows=[]
 for p in ctx['pi_records']():rows.append({'id':p['id'],'name':p['name'],'provider':'pihole','scope':'local','types':['A','AAAA','CNAME']})
 for zone in json.loads(__import__('os').getenv('CF_ZONES','{}')):rows.append({'id':'cloudflare:'+zone,'name':'Cloudflare · '+zone,'provider':'cloudflare','scope':'public','zone':zone,'types':types.CF_TYPES})
 for c in providers.list_configs():
  if c['provider']=='adguard':rows.append({'id':'provider:'+c['id'],'connection_id':c['id'],'name':c['name'],'provider':'adguard','scope':'local','types':['A','AAAA','CNAME'],'experimental':True})
  elif c['provider']=='desec':
   for zone in c['zones']:rows.append({'id':'provider:'+c['id']+':'+zone,'connection_id':c['id'],'name':c['name']+' · '+zone,'provider':'desec','scope':'public','zone':zone,'types':types.DESEC_TYPES,'experimental':True})
 return {'destinations':rows,'schemas':types.schema(),'writable':ctx['LIVE_WRITE']}

class PiSession:
 def __init__(self,ctx,ident):self.ctx=ctx;self.settings=ctx['pi_settings'](ident);self.base=self.settings['url'];self.headers={}
 def __enter__(self):
  self.headers={'X-FTL-SID':self.ctx['request'](self.base+'/api/auth',data={'password':self.settings['password']})['session']['sid']};return self
 def __exit__(self,*args):
  try:self.ctx['request'](self.base+'/api/auth',self.headers,method='DELETE')
  except Exception:pass
 def get(self,key):return self.ctx['request'](self.base+'/api/config/dns/'+key,self.headers)['config']['dns'][key]
 def change(self,key,item,method):
  try:return self.ctx['request'](self.base+'/api/config/dns/'+key+'/'+quote(item,safe=''),self.headers,method=method)
  except HTTPError as e:
   message='Pi-hole rejected the DNS change.'
   try:
    error=json.loads(e.read(8192)).get('error',{})
    if isinstance(error,dict) and isinstance(error.get('message'),str):message=error['message'][:180]+(' '+error['hint'][:180] if isinstance(error.get('hint'),str) else '')
   except (ValueError,TypeError):pass
   raise ValueError('Pi-hole HTTP '+str(e.code)+': '+message+' Refresh this destination before retrying.') from None


def pi_snapshot(session):
 hosts=session.get('hosts');aliases=session.get('cnameRecords');rows=[]
 for line in hosts:
  parts=line.split('#',1)[0].split()
  if len(parts)<2:continue
  try:ip=ipaddress.ip_address(parts[0])
  except ValueError:continue
  for name in parts[1:]:rows.append({'name':name.lower().rstrip('.'),'type':'A' if ip.version==4 else 'AAAA','value':str(ip),'raw':line,'key':'hosts','editable':len(parts)==2})
 for line in aliases:
  parts=line.split(',')
  if len(parts) not in (2,3):continue
  rows.append({'name':parts[0].strip().lower().rstrip('.'),'type':'CNAME','value':parts[1].strip().lower().rstrip('.')+'.','raw':line,'key':'cnameRecords','ttl':int(parts[2]) if len(parts)==3 and parts[2].isdigit() else None,'editable':True})
 return {'hosts':hosts,'cnameRecords':aliases,'rows':rows}

def pihole_records(ctx,ident):
 with PiSession(ctx,ident) as session:return pi_snapshot(session)['rows']

def cf_base(dest):
 zones=json.loads(__import__('os').getenv('CF_ZONES','{}'))
 return 'https://api.cloudflare.com/client/v4/zones/'+quote(zones[dest['zone']],safe='')+'/dns_records',{'Authorization':'Bearer '+__import__('os').environ['CF_READ_TOKEN']}

def cf_records(ctx,dest,name=None):
 base,headers=cf_base(dest);rows=[];page=1
 while True:
  query={'per_page':100,'page':page}
  if name:query['name']=name
  data=ctx['request'](base+'?'+urlencode(query),headers)
  if not data.get('success'):raise ValueError('Cloudflare inventory could not be verified.')
  rows+=data['result']
  if page>=data.get('result_info',{}).get('total_pages',1):return rows
  page+=1
  if page>100:raise ValueError('Inventory exceeds the safe page limit. Use a hostname filter.')

def inventory(ctx,ident):
 dest=next((d for d in capabilities(ctx)['destinations'] if d['id']==ident),None)
 if not dest:raise ValueError('Choose a connected DNS destination.')
 if dest['provider']=='pihole':rows=pihole_records(ctx,ident)
 elif dest['provider']=='cloudflare':
  rows=[dict(id=r['id'],name=r['name'],type=r['type'],value=types.cf_value(r),ttl=r['ttl'],proxied=r.get('proxied',False),raw=r,editable=r['type'] in dest['types']) for r in cf_records(ctx,dest)]
 else:
  rows=providers.public_inventory(dest['connection_id'])['rows']
  if dest.get('zone'):rows=[r for r in rows if r.get('zone')==dest['zone']]
  rows=[dict(r,editable=r['type'] in dest['types']) for r in rows]
 return {'destination':dest,'rows':rows,'revision':providers.fingerprint(rows)}

def prepare(ctx,data):
 ident=data.get('destination');state=inventory(ctx,ident);dest=state['destination'];action=data.get('action','add');kind=data.get('type','A')
 if action not in ('add','edit','delete'):raise ValueError('Choose add, edit or delete.')
 if kind not in dest['types']:raise ValueError('This DNS provider does not support that record type in ARC.')
 protected=ctx['PROTECTED_DOMAINS']+tuple(ctx['PROTECTED'])
 name=providers.hostname(data.get('name'),protected,record_name=dest['scope']=='public')
 if '.' not in name:raise ValueError('Enter the full DNS hostname.')
 if dest.get('zone') and name!=dest['zone'] and not name.endswith('.'+dest['zone']):raise ValueError('Record name is outside the selected public DNS zone.')
 if type(data.get('proxied',False)) is not bool:raise ValueError('Choose a valid proxy option.')
 if data.get('proxied') and kind not in ('A','AAAA','CNAME'):raise ValueError('Only A, AAAA and CNAME can use the Cloudflare proxy.')
 if kind=='CNAME' and name==dest.get('zone') and dest['provider']=='desec':raise ValueError('deSEC cannot create an apex CNAME. Use explicit hostnames.')
 value=types.from_fields(kind,data['fields']) if 'fields' in data else types.canonical(kind,data.get('value',''))
 if action=='delete':value=types.canonical(kind,data.get('original_value',value))
 if action!='delete' and dest['scope']=='public' and kind in ('A','AAAA'):
  addr=ipaddress.ip_address(value)
  if not addr.is_global or addr.is_multicast:raise ValueError('Public address records need a public IP address.')
 if action!='delete' and dest['scope']=='public':
  parsed=__import__('dns.rdata',fromlist=['from_text']).from_text('IN',kind,value,origin=__import__('dns.name',fromlist=['root']).root,relativize=False)
  for field in ('target','exchange','replacement'):
   target=getattr(parsed,field,None)
   if target is not None:
    target=str(target).lower().rstrip('.')
    if any(target==d or target.endswith('.'+d) for d in protected):raise ValueError('Protected internal hostnames must not be published as public targets.')
 if kind=='CNAME' and value.rstrip('.').lower()==name:raise ValueError('A CNAME cannot point to itself.')
 rows=[r for r in state['rows'] if r['name'].lower().rstrip('.')==name]
 original=None
 if action!='add':
  matches=[r for r in rows if r['type']==kind and types.canonical(kind,r['value'])==types.canonical(kind,data.get('original_value','')) and (not data.get('record_id') or r.get('id')==data['record_id'])]
  if len(matches)!=1 or not matches[0].get('editable',True):raise ValueError('The selected record changed, is shared or is not editable. Refresh before retrying.')
  original=matches[0]
 if action!='delete':
  siblings=[r for r in rows if r is not original]
  if any((r['type']=='CNAME')!=(kind=='CNAME') for r in siblings) and (kind=='CNAME' or any(r['type']=='CNAME' for r in siblings)):raise ValueError('CNAME cannot coexist with other record types at this hostname.')
  if any(r['type']==kind and types.canonical(kind,r['value'])==value for r in siblings):raise ValueError('That record already exists.')
  if kind=='CNAME' and siblings:raise ValueError('A hostname can have only one CNAME target.')
 if dest['provider']=='pihole' and kind=='CNAME' and action!='delete':
  aliases={r['name']:r['value'].rstrip('.') for r in state['rows'] if r['type']=='CNAME' and r is not original};aliases[name]=value.rstrip('.')
  seen={name};target=value.rstrip('.')
  while target in aliases:
   if target in seen:raise ValueError('This alias would create a CNAME loop.')
   seen.add(target);target=aliases[target]
  if not any(r['name']==target and r['type'] in ('A','AAAA') for r in state['rows']):raise ValueError('Pi-hole needs a known local target. Add its A/AAAA record on this Pi-hole first.')
 if dest['provider']=='cloudflare' and kind in ('A','AAAA') and action!='add' and ctx.get('ddns_connection_info',lambda:{})().get('status_url'):
  ddns=ctx['ddns_status']()
  if ddns.get('error'):raise ValueError('DDNS status unavailable. Verify tracking before changing an address record.')
  if name in ctx['ddns_tracked_names'](ddns):raise ValueError('Stop DDNS tracking before changing or deleting this address record. Use the existing DDNS-aware editor for tracked A records.')
 ttl=data.get('ttl',original.get('ttl') if original else (3600 if dest['provider']=='desec' else 1))
 if ttl is None:ttl=0 if dest['provider']=='pihole' and kind=='CNAME' else 1
 if type(ttl) is not int:raise ValueError('Enter a numeric TTL.')
 if dest['provider']=='cloudflare' and ttl!=1 and not 60<=ttl<=86400:raise ValueError('Cloudflare TTL must be Automatic (1) or 60–86400 seconds.')
 if dest['provider']=='pihole' and not 0<=ttl<=2147483647:raise ValueError('Local CNAME TTL must be 0–2147483647 seconds (0 uses the default).')
 provider_plan=None
 if dest['provider'] in ('adguard','desec'):
  ctx['guard_provider_ddns'](dest['connection_id'],name)
  p=providers.prepare(dest['connection_id'],dict(action=action,name=name,type=kind,value=value,original_value=original['value'] if original else '',ttl=ttl),protected);provider_plan=p['plan_id']
 token=secrets.token_urlsafe(24)
 for k,p in list(PLANS.items()):
  if time.time()-p['created']>300:PLANS.pop(k,None)
 if len(PLANS)>=100:raise ValueError('Too many pending previews. Wait for them to expire.')
 # Configuration and whole destination revision are rechecked before a write.
 PLANS[token]=dict(created=time.time(),ident=ident,revision=state['revision'],connection=ctx['service_workflow'].configuration_revision(ctx),dest=dest,action=action,name=name,type=kind,value=value,ttl=ttl,original=original,provider_plan=provider_plan,proxied=data.get('proxied',original.get('proxied',False) if original else False))
 return {'plan_id':token,'writable':ctx['LIVE_WRITE'],'preview':{'destination':dest['name'],'action':action,'name':name,'type':kind,'before':original['value'] if original else None,'after':None if action=='delete' else value,'ttl':ttl},'notice':'DNS only. No proxy route, certificate or DDNS enrollment will be created. Preview expires in five minutes.'}

def commit(ctx,token):
 if not ctx['LIVE_WRITE']:raise ValueError('Provider writes are disabled.')
 plan=PLANS.pop(token,None)
 if not plan or time.time()-plan['created']>300:raise ValueError('Preview expired or already used. Preview again.')
 if ctx['service_workflow'].configuration_revision(ctx)!=plan['connection'] or inventory(ctx,plan['ident'])['revision']!=plan['revision']:raise ValueError('DNS configuration changed. Refresh and preview again.')
 dest=plan['dest'];original=plan['original'];action=plan['action'];name=plan['name'];kind=plan['type'];value=plan['value']
 if plan['provider_plan']:return providers.commit(plan['provider_plan'])
 if dest['provider']=='cloudflare':
  if kind in ('A','AAAA') and action!='add' and ctx.get('ddns_connection_info',lambda:{})().get('status_url'):
   ddns=ctx['ddns_status']()
   if ddns.get('error') or name in ctx['ddns_tracked_names'](ddns):raise ValueError('DDNS tracking changed. Stop tracking or use the DDNS-aware editor.')
  base,headers=cf_base(dest);url=base+('/'+quote(original['id'],safe='') if original else '')
  payload=types.cf_payload(name,kind,value,plan['ttl'],plan['proxied'])
  response=ctx['request'](url,headers,None if action=='delete' else payload,method={'add':'POST','edit':'PATCH','delete':'DELETE'}[action])
  if not response.get('success'):raise ValueError('Cloudflare did not confirm the change.')
 else:
  with PiSession(ctx,plan['ident']) as session:
   before=pi_snapshot(session)
   current=[r for r in before['rows'] if r['name']==name]
   # Never overwrite host lines shared by several names or unrelated entries.
   key='cnameRecords' if kind=='CNAME' else 'hosts'
   new=(name+','+value.rstrip('.')+(','+str(plan['ttl']) if plan['ttl'] else '')) if kind=='CNAME' else value+' '+name
   if action=='add':session.change(key,new,'PUT')
   elif action=='delete':session.change(key,original['raw'],'DELETE')
   elif new!=original['raw']:
    if kind=='CNAME':
     session.change(key,original['raw'],'DELETE')
     try:session.change(key,new,'PUT')
     except Exception:
      try:session.change(key,original['raw'],'PUT')
      except Exception:raise ValueError('Replacement and restoration were not confirmed. Review this alias in Pi-hole.') from None
      raise ValueError('Replacement failed; the original alias was restored.') from None
    else:
     session.change(key,new,'PUT')
     try:session.change(key,original['raw'],'DELETE')
     except Exception:
      session.change(key,new,'DELETE');raise ValueError('Replacement failed; original address was preserved.') from None
 deadline=time.monotonic()+12
 while True:
  try:
   after=inventory(ctx,plan['ident'])['rows'];matches=[r for r in after if r['name']==name and r['type']==kind and types.canonical(kind,r['value'])==value]
   confirmed=(not matches if action=='delete' else len(matches)==1)
   if action=='edit' and original and original['value']!=value and any(r['name']==name and r['type']==kind and r['value']==original['value'] for r in after):confirmed=False
   if confirmed:break
  except (OSError,ValueError):pass
  if time.monotonic()>=deadline:raise ValueError('Write was attempted but read-back did not confirm it. Refresh inventory before retrying; do not assume it failed.')
  time.sleep(0.5)
 return {'ok':True,'verified':True,'message':'DNS record change confirmed. No DDNS or proxy changes were made.'}
