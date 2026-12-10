"""Experimental, independently configured providers. No deployment or background sync."""
import record_types
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
from threading import RLock
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

STATE = Path('/state/providers.json')
LOCK = RLock()
PLANS = {}
IMPLEMENTED = {'adguard','caddy','desec'}
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def fingerprint(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def hostname(value, protected=(), record_name=False):
    if not isinstance(value,str): raise ValueError('Enter a hostname.')
    value=value.strip().lower().rstrip('.')
    if not value or len(value)>253 or not all((re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?',x) if record_name else LABEL.fullmatch(x)) for x in value.split('.')):
        raise ValueError('Use an explicit hostname; wildcard names are not supported.')
    if any(value==d or value.endswith('.'+d) for d in protected):
        raise ValueError('This namespace is protected.')
    return value


def endpoint(value):
    if not isinstance(value,str): raise ValueError('Enter the management URL.')
    p=urlsplit(value)
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ValueError('Use an HTTP(S) URL without embedded credentials, query or fragment.')
    try: p.port
    except ValueError: raise ValueError('Invalid management port.')
    if p.scheme=='http':
        try: private=ipaddress.ip_address(p.hostname).is_private or ipaddress.ip_address(p.hostname).is_loopback
        except ValueError: private=p.hostname=='localhost' or '.' not in p.hostname or p.hostname.endswith(('.local','.internal','.test'))
        if not private: raise ValueError('Use HTTPS for a public management endpoint.')
    return value.rstrip('/')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None


def api(url, headers=None, data=None, method='GET'):
    headers={**(headers or {}),'Accept':'application/json'}
    raw=None
    if data is not None:
        headers['Content-Type']='application/json';raw=json.dumps(data).encode()
    try:
        with build_opener(NoRedirect()).open(Request(url,data=raw,headers=headers,method=method),timeout=12) as response:
            body=response.read(2_097_153)
            if len(body)>2_097_152: raise ValueError('Provider response exceeded the safe size limit.')
            return (json.loads(body) if body else None),response.headers.get('ETag')
    except HTTPError as e:
        if e.code in (401,403): raise ValueError('Provider denied access. Check credentials and permissions.') from None
        if e.code==412: raise ValueError('Provider configuration changed. Preview again.') from None
        raise ValueError('Provider request failed (HTTP '+str(e.code)+'). No automatic retry was performed.') from None
    except (URLError,TimeoutError,OSError,json.JSONDecodeError):
        raise ValueError('Cannot read the provider. Check the URL, certificate and connectivity.') from None


def load():
    if not STATE.exists(): return {}
    data=json.loads(STATE.read_text())
    if not isinstance(data,dict): raise ValueError('Provider configuration is invalid.')
    return data


def save_file(data):
    temp=STATE.with_suffix('.tmp')
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f: json.dump(data,f)
    temp.replace(STATE)


def public_config(c):
    return {k:v for k,v in c.items() if k not in ('secret',)} | {'credential_configured':bool(c.get('secret'))}


def list_configs():
    with LOCK: return [public_config(c) for c in load().values()]


def validate_config(change, old=None):
    old=old or {};kind=change.get('provider')
    if kind not in IMPLEMENTED: raise ValueError('This provider is a roadmap option; its connection adapter is not available.')
    name=change.get('name','').strip()
    if not name or len(name)>80: raise ValueError('Enter a connection name, up to 80 characters.')
    c={'id':old.get('id') or secrets.token_hex(12),'provider':kind,'name':name}
    c['url']='https://desec.io/api/v1' if kind=='desec' else endpoint(change.get('url',''))
    if kind=='adguard':
        c['username']=change.get('username','').strip()
        if not c['username']: raise ValueError('Enter the AdGuard Home username.')
    if kind=='caddy':
        c['username']=change.get('username','').strip()
        c['server']=change.get('server','').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',c['server']): raise ValueError('Enter the existing Caddy HTTP server identifier.')
        if change.get('private_admin_confirmed') is not True: raise ValueError('Confirm that the Caddy admin endpoint is protected on your private management network.')
        c['private_admin_confirmed']=True
        c['managed_routes']=list(old.get('managed_routes',[]))
    if kind=='desec':
        zones=change.get('zones',[])
        if not isinstance(zones,list) or not zones: raise ValueError('Enter at least one existing deSEC domain.')
        c['zones']=list(dict.fromkeys(hostname(z) for z in zones))
    same=(old.get('provider'),old.get('url'),old.get('username'))==(kind,c['url'],c.get('username'))
    c['secret']=change.get('secret') or (old.get('secret','') if same else '')
    if kind!='caddy' or c.get('username'):
        if not isinstance(c['secret'],str) or not c['secret']: raise ValueError('Enter a credential for the new or changed endpoint.')
    if any(x in c['secret'] for x in ('\r','\n','\0')): raise ValueError('Invalid credential.')
    return c


def headers(c):
    if c['provider']=='desec': return {'Authorization':'Token '+c['secret']}
    if c.get('username'):return {'Authorization':'Basic '+base64.b64encode((c['username']+':'+c['secret']).encode()).decode()}
    return {}


def path(c,suffix): return c['url']+suffix


def inventory(c):
    kind=c['provider'];h=headers(c)
    if kind=='adguard':
        data,_=api(path(c,'/control/rewrite/list'),h)
        if not isinstance(data,list): raise ValueError('AdGuard Home returned an unexpected rewrite list.')
        rows=[]
        for x in data:
            try: typ='A' if ipaddress.ip_address(x['answer']).version==4 else 'AAAA'
            except ValueError:typ='CNAME'
            rows.append({'name':x['domain'],'type':typ,'value':x['answer'],'editable':not x['domain'].startswith('*.') and x.get('enabled',True)})
        return {'rows':rows,'revision':fingerprint(data)}
    if kind=='desec':
        rows=[]
        for zone in c['zones']:
            data,_=api(path(c,'/domains/'+quote(zone,safe='')+'/rrsets/'),h)
            if not isinstance(data,list): raise ValueError('deSEC returned an unexpected record-set list.')
            for x in data:
                for value in x['records']:
                    rows.append({'name':(x['subname']+'.' if x['subname'] else '')+zone,'zone':zone,'type':x['type'],'value':value,'ttl':x['ttl'],'editable':x['type'] in record_types.DESEC_TYPES})
        return {'rows':rows,'revision':fingerprint(rows)}
    base='/config/apps/http/servers/'+quote(c['server'],safe='')+'/routes'
    data,etag=api(path(c,base),h)
    if not isinstance(data,list): raise ValueError('Choose an existing Caddy server with a routes array.')
    rows=[]
    for route in data:
        names=[name for m in route.get('match',[]) for name in m.get('host',[])]
        for name in names:
            rows.append({'name':name,'type':'ROUTE','value':json.dumps(route.get('handle',[]),separators=(',',':')),'route_id':route.get('@id',''),'editable':route.get('@id','') in c.get('managed_routes',[]),'details':route})
    return {'rows':rows,'revision':fingerprint(data),'etag':etag,'raw':data}


def configure(change, persist=False):
    with LOCK:
        all=load();ident=change.get('id');old=all.get(ident)
        if ident and old is None: raise ValueError('Connection no longer exists.')
        c=validate_config(change,old);data=inventory(c)
        if persist:
            if any(x['name'].casefold()==c['name'].casefold() and i!=c['id'] for i,x in all.items()):raise ValueError('Choose a unique connection name.')
            all[c['id']]=c;save_file(all)
        return {'verified':True,'saved':persist,'connection':public_config(c),'record_count':len(data['rows'])}


def value_for(kind, value, protected):
    if not isinstance(value,str) or not value.strip():raise ValueError('Enter the record value.')
    value=value.strip()
    if kind in ('A','AAAA'):
        ip=ipaddress.ip_address(value)
        if ip.version!=(4 if kind=='A' else 6):raise ValueError('Address does not match the record type.')
        return str(ip)
    if kind=='CNAME':return hostname(value,protected)+'.'
    if kind=='MX':
        pref,host=value.split(maxsplit=1)
        if not pref.isdigit() or not 0<=int(pref)<=65535:raise ValueError('MX requires a preference between 0 and 65535 followed by a hostname.')
        return str(int(pref))+' '+hostname(host,protected)+'.'
    if kind=='TXT':
        if not re.fullmatch(r'"(?:[^"\\\r\n]|\\.)*"(?:\s+"(?:[^"\\\r\n]|\\.)*")*',value):raise ValueError('Enter TXT data as quoted DNS text, for example "verification=value".')
        return value
    return record_types.canonical(kind,value)


def prepare(ident,change,protected):
    with LOCK:
        c=load().get(ident)
        if not c:raise ValueError('Choose a saved connection.')
        snapshot=inventory(c);kind=c['provider'];action=change.get('action')
        if action not in ('add','edit','delete'):raise ValueError('Choose add, edit or delete.')
        name=hostname(change.get('name'),protected,record_name=kind=='desec')
        typ='ROUTE' if kind=='caddy' else change.get('type','A')
        if kind=='desec' and typ not in record_types.DESEC_TYPES:raise ValueError('This record type is provider-managed or unsupported for deSEC.')
        original=change.get('original_value','')
        if not isinstance(original,str):raise ValueError('Invalid original record value.')
        candidate={'action':action,'name':name,'type':typ,'original_value':original}
        zones=[z for z in c.get('zones',[]) if name==z or name.endswith('.'+z)]
        selected_zone=max(zones,key=len) if zones else None
        matches=[r for r in snapshot['rows'] if r['name'].rstrip('.').lower()==name and r['type']==typ and (kind!='desec' or r['zone']==selected_zone)]
        if kind=='caddy':
            if action=='edit':raise ValueError('Route editing is not enabled yet. ARC-created routes can be added or deleted.')
            if action=='delete':
                rid=change.get('route_id','');selected=[r for r in matches if r['route_id']==rid and r['editable']]
                if len(selected)!=1:raise ValueError('Only an explicit ARC-created route can be deleted here.')
                candidate.update(route_id=rid,before=selected[0]['details'],after=None)
            else:
                if matches or any('*' in r['name'] for r in snapshot['rows']) or any(not route.get('match') or any(not match.get('host') for match in route['match']) for route in snapshot['raw']):raise ValueError('An existing or wildcard route needs manual review before adding this hostname.')
                if change.get('access')!='public':raise ValueError('Private access policies must be configured in Caddy before ARC can offer them. No route was created.')
                host=change.get('upstream_host','').strip()
                try:ipaddress.ip_address(host)
                except ValueError:hostname(host,protected)
                port=change.get('upstream_port')
                if isinstance(port,bool) or not isinstance(port,int) or not 1<=port<=65535:raise ValueError('Enter an upstream port between 1 and 65535.')
                if change.get('upstream_scheme','http')!='http':raise ValueError('This initial Caddy adapter supports HTTP upstreams only; verified HTTPS upstream transport is pending.')
                dial=('['+host+']' if ':' in host else host)+':'+str(port)
                route={'@id':'arc-'+secrets.token_hex(12),'match':[{'host':[name]}],'handle':[{'handler':'reverse_proxy','upstreams':[{'dial':dial}]}],'terminal':True}
                candidate.update(before=None,after=route)
            if not snapshot.get('etag'):raise ValueError('Caddy did not return an ETag; writes are blocked to protect concurrent configuration.')
        else:
            if kind=='adguard' and typ not in ('A','AAAA','CNAME'):raise ValueError('AdGuard Home rewrites support A, AAAA or CNAME in ARC.')
            if action!='add' and any(r['value']==original and not r.get('editable',True) for r in matches):raise ValueError('This record is not editable by ARC.')
            value=value_for(typ,change.get('value',''),protected) if action!='delete' else value_for(typ,original,protected)
            if action!='add' and not any(r['value']==original for r in matches):raise ValueError('The selected record changed. Refresh before previewing.')
            if kind=='adguard' and typ=='CNAME':value=value.rstrip('.')
            if action=='add' and any(r['value']==value for r in matches):raise ValueError('That record already exists.')
            if action=='edit' and value!=original and any(r['value']==value for r in matches):raise ValueError('The replacement value already exists.')
            # AdGuard rewrites use unqualified hostname answers; provider DNS sets use absolute names.
            if kind=='adguard' and typ=='CNAME':value=value.rstrip('.')
            if kind=='adguard' and action!='delete' and any(r['name']==name and (r['type']=='CNAME')!=(typ=='CNAME') for r in snapshot['rows']):raise ValueError('CNAME rewrites cannot overlap address rewrites.')
            candidate.update(value=value,before=[r['value'] for r in matches],after=[r['value'] for r in matches if action=='add' or r['value']!=original])
            if action!='delete':candidate['after'].append(value)
            if kind=='desec':
                zones=[z for z in c['zones'] if name==z or name.endswith('.'+z)]
                if not zones:raise ValueError('Hostname is outside this connection’s configured deSEC domains.')
                zone=max(zones,key=len);ttl=change.get('ttl',matches[0]['ttl'] if matches else 3600)
                if isinstance(ttl,bool) or not isinstance(ttl,int) or not 3600<=ttl<=86400:raise ValueError('Choose a deSEC TTL between 3600 and 86400 seconds.')
                if matches and any(r['ttl']!=ttl for r in matches):raise ValueError('TTL belongs to the entire record set. Existing TTL changes require separate review.')
                # Do not introduce a CNAME next to other records or vice versa.
                other=[r for r in snapshot['rows'] if r['name']==name and r['zone']==zone and r['type']!=typ]
                if action!='delete' and (typ=='CNAME' and (other or len(candidate['after'])!=1) or any(r['type']=='CNAME' for r in other)):
                    raise ValueError('CNAME records cannot coexist with other record data at this hostname.')
                candidate.update(zone=zone,ttl=ttl,subname=name[:-len(zone)-1] if name!=zone else '')
        token=secrets.token_urlsafe(24)
        now=time.time()
        for key,plan in list(PLANS.items()):
            if now-plan['created']>300:del PLANS[key]
        if len(PLANS)>=100:raise ValueError('Too many pending previews. Retry after older previews expire.')
        PLANS[token]={'id':ident,'created':now,'config_revision':fingerprint(c),'revision':snapshot['revision'],'candidate':candidate,'protected':tuple(protected)}
        return {'plan_id':token,'expires_in':300,'preview':candidate,'connection':c['name'],'notice':'Only this service changes. No DDNS enrollment, certificate issuance or other service mutation is implied.'}


def commit(token):
    with LOCK:
        plan=PLANS.get(token)
        if not plan or time.time()-plan['created']>300:raise ValueError('Preview expired or was used. Preview again.')
        c=load().get(plan['id'])
        if not c or fingerprint(c)!=plan['config_revision']:raise ValueError('Connection changed. Preview again.')
        state=inventory(c)
        if state['revision']!=plan['revision']:raise ValueError('Provider data changed. Preview again.')
        d=plan['candidate'];kind=c['provider'];h=headers(c)
        # Consume before sending. A timeout may have applied the operation: never replay blindly.
        del PLANS[token]
        if kind=='adguard':
            old={'domain':d['name'],'answer':d['original_value']};new={'domain':d['name'],'answer':d.get('value','')}
            if d['action']=='edit':api(path(c,'/control/rewrite/update'),h,{'target':old,'update':new},'PUT')
            else:api(path(c,'/control/rewrite/'+('add' if d['action']=='add' else 'delete')),h,new if d['action']=='add' else old,'POST')
        elif kind=='desec':
            base='/domains/'+quote(d['zone'],safe='')+'/rrsets/'
            rr=base+quote(d['subname'] or '@',safe='')+'/'+quote(d['type'],safe='')+'/'
            if not d['after']:api(path(c,rr),h,method='DELETE')
            elif d['before']:api(path(c,rr),h,{'records':d['after']},'PATCH')
            else:api(path(c,base),h,{'subname':d['subname'],'type':d['type'],'ttl':d['ttl'],'records':d['after']},'POST')
        else:
            h['If-Match']=state['etag'];base='/config/apps/http/servers/'+quote(c['server'],safe='')+'/routes'
            if d['action']=='add':api(path(c,base),h,d['after'],'POST')
            else:
                indexes=[i for i,x in enumerate(state['raw']) if x.get('@id')==d['route_id']]
                if len(indexes)!=1:raise ValueError('Route changed. Refresh before retrying.')
                api(path(c,base+'/'+str(indexes[0])),h,method='DELETE')
        if kind=='caddy':
            all=load();managed=c.get('managed_routes',[])
            c['managed_routes']=managed+[d['after']['@id']] if d['action']=='add' else [x for x in managed if x!=d['route_id']]
            all[c['id']]=c;save_file(all)
        result=inventory(c)
        if kind=='caddy':verified=any(r.get('route_id')==d['after']['@id'] for r in result['rows']) if d['action']=='add' else not any(r.get('route_id')==d['route_id'] for r in result['rows'])
        else:
            values=[r['value'] for r in result['rows'] if r['name'].rstrip('.')==d['name'] and r['type']==d['type']]
            verified=sorted(values)==sorted(d['after'])
        return {'ok':verified,'verified':verified,'message':'Change verified.' if verified else 'Result needs review. Refresh the provider before retrying.'}


def disconnect(ident):
    with LOCK:
        all=load()
        if ident not in all:raise ValueError('Connection no longer exists.')
        del all[ident];save_file(all)
        return {'ok':True}


def public_inventory(ident):
    with LOCK:
        c=load().get(ident)
        if not c: raise ValueError('Choose a saved connection.')
        state=inventory(c)
        rows=[]
        for raw in state['rows']:
            row={k:v for k,v in raw.items() if k!='details'}
            if c['provider']=='caddy':
                row['value']=', '.join(u.get('dial','') for h in raw['details'].get('handle',[]) if h.get('handler')=='reverse_proxy' for u in h.get('upstreams',[]))
            rows.append(row)
        return {'connection':public_config(c),'rows':rows,'revision':state['revision']}


def catalog():
    return json.loads(Path(__file__).with_name('provider-catalog.json').read_text())


def compatibility(choices):
    data=catalog();registry={p['id']:p for p in data['providers']};result=[]
    if not isinstance(choices,dict):raise ValueError('Choose providers for each role.')
    for role in data['defaults']:
        choice=choices.get(role,'none')
        if choice!='none' and (choice not in registry or registry[choice]['role']!=role):raise ValueError('Choose a provider in the correct service category.')
        if choice!='none':
            p=registry[choice];result.append({'role':role,'provider':p['name'],'status':p['status'],'required':p['required'],'notes':p['notes']})
    warnings=[]
    if choices.get('ddns') not in ('none',None):
        if choices.get('public') in ('none',None):warnings.append('Choose the authoritative DNS provider and domains before planning DDNS enrollment. The connection itself is optional.')
        elif choices.get('ddns')!='qdm12' or choices.get('public')!='cloudflare':warnings.append('This combination may be supported by the DDNS client, but ARC automatic enrollment is not implemented for it. No automatic updater changes will be made.')
    if choices.get('proxy')=='traefik':warnings.append('Traefik dashboard API is read-only; route changes require a separate configuration workflow.')
    if choices.get('proxy')=='caddy':warnings.append('Caddy certificate and access policy must already be configured. Initial ARC route writes support HTTP upstreams with public access only.')
    if choices.get('local')=='adguard':warnings.append('AdGuard Home internal rewrites do not provide authoritative MX/TXT management.')
    return {'independent_choices':True,'services':result,'warnings':warnings,'automatic_sync':False,'deploy_services':False}
