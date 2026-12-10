"""Reviewed, one-use service creation plans. Never runs a background sync."""
import ipaddress
import json
import os
from pathlib import Path
import secrets
import time
from urllib.parse import quote, urlencode
import providers

PLANS = {}
STATE = Path('/state/services.json')


def blocked_paths(value):
    if value is None: return []
    if not isinstance(value, list) or len(value) > 12:
        raise ValueError('Choose up to 12 administration paths.')
    result = []
    for path in value:
        if (not isinstance(path, str) or len(path) > 160 or
            not __import__('re').fullmatch(r'/[A-Za-z0-9_~.-]+(?:/[A-Za-z0-9_~.-]+)*/?', path) or
            any(part in ('.', '..') for part in path.split('/'))):
            raise ValueError('Use paths such as /admin or /dashboard, without URLs, queries, wildcards or parent-directory segments.')
        path = path.rstrip('/')
        if path not in result: result.append(path)
    return result


def blocking_rules(paths):
    return '\n'.join('location = '+p+' { return 403; }\nlocation ^~ '+p+'/ { return 403; }' for p in blocked_paths(paths))


def verify_protection(route, paths):
    if not route.get('enabled') or route.get('meta', {}).get('nginx_online') is False:
        raise ValueError('The protected proxy route must be enabled and healthy before publishing DNS. Finish the NPM administrator step, then preview again.')
    if route.get('locations'):
        raise ValueError('Custom proxy locations need a separate administrator review before ARC can verify administration-path protection.')
    text = __import__('re').sub(r'#[^\n]*', '', route.get('advanced_config', ''))
    if ''.join(text.split()) != ''.join(blocking_rules(paths).split()):
        raise ValueError('Administration paths are not confirmed blocked. Prepare the disabled route, have an NPM administrator install the supplied rules, then preview again. Existing custom rules are never overwritten by ARC.')


def stage_proxy(ctx, data):
    if not ctx['LIVE_WRITE']: raise ValueError('Writes are disabled on this instance.')
    if data.get('proxy') != 'npm' or not blocked_paths(data.get('blocked_paths')):
        raise ValueError('Choose Nginx Proxy Manager and the administration paths to protect first.')
    prepared = make_plan(ctx, {**data, 'purpose':'public-web', 'local_targets':[]}, stage_only=True)
    plan = PLANS.pop(prepared['plan_id'])
    step = plan['steps'][0]
    if step['action'] == 'Already configured':
        return {'ok':True, 'detail':'A matching route already exists; it was left unchanged. An NPM administrator must apply the blocking rules and enable the route before you preview.'}
    payload = {**step['payload'], 'stage_disabled':True}
    ctx['npm_save_route'](payload)
    state = ctx['npm_routes']()
    matches = [r for r in state.get('rows', []) if plan['name'] in r['names']]
    if len(matches) != 1: raise ValueError('Route preparation was not confirmed. Check NPM before retrying.')
    actual = ctx['request'](ctx['npm_api']()+'/'+str(matches[0]['id']), ctx['npm_headers']())
    if actual.get('enabled'): raise ValueError('NPM did not confirm the route is disabled. Check NPM before proceeding.')
    return {'ok':True, 'detail':'Disabled proxy route prepared. No DNS records were changed. An NPM administrator can now paste the rules in Settings → Custom Nginx Configuration, save, and enable this route.'}


def configs(ctx):
    records = providers.list_configs()
    local = [{'id': 'pi:'+r['id'], 'name':r['name'], 'provider':'pihole', 'types':['A']} for r in ctx['pi_records']()]
    local += [{'id':'provider:'+r['id'], 'name':r['name'], 'provider':'adguard', 'types':['A','AAAA','CNAME'], 'experimental':True} for r in records if r['provider']=='adguard']
    public = [{'id':'cloudflare:'+zone, 'name':'Cloudflare · '+zone, 'zone':zone, 'provider':'cloudflare', 'types':['A','AAAA','CNAME','MX','TXT']} for zone in json.loads(os.getenv('CF_ZONES','{}'))]
    for r in records:
        if r['provider']=='desec':
            public += [{'id':'provider:'+r['id']+':'+zone, 'connection_id':r['id'], 'name':r['name']+' · '+zone, 'zone':zone, 'provider':'desec', 'types':['A','AAAA','CNAME','MX','TXT'], 'experimental':True} for zone in r['zones']]
    proxy=[]
    if ctx['npm_configured']():proxy.append({'id':'npm','name':'Nginx Proxy Manager','provider':'npm'})
    proxy += [{'id':'provider:'+r['id'],'name':r['name'],'provider':'caddy','experimental':True} for r in records if r['provider']=='caddy']
    return {'local':local,'public':public,'proxy':proxy,'ddns':{'configured':bool(ctx['ddns_connection_info']()['status_url']),'enrollment':ctx['ddns_write_enabled'](), 'preselect':ctx.get('ddns_auto_enroll',lambda:False)(), 'connection':ctx['ddns_connection_info']()}, 'writable':ctx['LIVE_WRITE']}


def options(ctx):
    result=configs(ctx)
    if ctx['npm_configured']():
        try:result['npm']=ctx['npm_options']()
        except (ValueError,OSError,KeyError):result['npm']={'certificates':[],'access_lists':[],'error':'Could not load proxy certificates/access lists. Check the connection.'}
    result['services']=json.loads(STATE.read_text()) if STATE.exists() else []
    return result


def cf_read(ctx, target, name):
    zone=target[11:];zones=json.loads(os.getenv('CF_ZONES','{}'))
    if zone not in zones:raise ValueError('The public DNS connection changed. Preview again.')
    base='https://api.cloudflare.com/client/v4/zones/'+quote(zones[zone],safe='')+'/dns_records'
    headers={'Authorization':'Bearer '+os.environ['CF_READ_TOKEN']}
    data=ctx['request'](base+'?'+urlencode({'name':name,'per_page':100}),headers)
    if not data.get('success') or data.get('result_info',{}).get('total_pages',1)>1:raise ValueError('Could not check the existing public DNS records.')
    rows=[r for r in data['result'] if r['name'].lower().rstrip('.')==name]
    return rows,base,headers


def configuration_revision(ctx):
    return providers.fingerprint({'piholes':ctx['pi_records'](), 'cloudflare':os.getenv('CF_READ_TOKEN',''),
        'zones':os.getenv('CF_ZONES','{}'), 'npm':ctx['npm_settings'](),
        'providers':providers.load(), 'ddns':ctx['ddns_connection_info']()})


def make_plan(ctx, data, stage_only=False):
    catalog=configs(ctx);purpose=data.get('purpose')
    if purpose not in ('local','proxy','public-web','public-dns'):raise ValueError('Choose what you want to create.')
    name=providers.hostname(data.get('name'),ctx['PROTECTED_DOMAINS']+tuple(ctx['PROTECTED']),record_name=purpose=='public-dns')
    if '.' not in name:raise ValueError('Enter the full hostname, including its domain.')
    typ=data.get('type','A')
    if purpose!='public-dns':typ='A'
    if typ not in ('A','AAAA','CNAME','MX','TXT'):raise ValueError('Choose a supported DNS record type.')
    proxy=purpose in ('proxy','public-web');public=purpose in ('public-web','public-dns')
    paths=blocked_paths(data.get('blocked_paths')) if proxy else []
    if paths and data.get('proxy')!='npm':raise ValueError('Guided administration-path protection currently supports Nginx Proxy Manager. Configure other proxies separately before publishing.')
    targets=data.get('local_targets',[])
    if not isinstance(targets,list) or len(targets)>32 or len(set(targets))!=len(targets):raise ValueError('Select local DNS connections once each.')
    local_by={r['id']:r for r in catalog['local']}
    if any(t not in local_by for t in targets):raise ValueError('A selected local DNS connection is unavailable.')
    if purpose=='local' and not targets:raise ValueError('Select at least one local DNS connection, or connect one in Settings.')
    steps=[]
    def step(kind,target,label,payload,before,action='Create'):
        steps.append({'kind':kind,'target':target,'service':label,'payload':payload,'before':before,'action':action})
    route=None;backend=data.get('backend','').strip();port=data.get('port');scheme=data.get('scheme','http')
    if purpose!='public-dns':
        providers.hostname(backend)
        if scheme not in ('http','https'):raise ValueError('Choose HTTP or HTTPS for the backend.')
        if port is not None and (type(port) is not int or not 1<=port<=65535):raise ValueError('Enter a port between 1 and 65535.')
        if proxy and port is None:raise ValueError('Enter the actual backend port.')
    local_address=backend
    if proxy:
        chosen=next((r for r in catalog['proxy'] if r['id']==data.get('proxy')),None)
        if not chosen:raise ValueError('Select a connected reverse proxy.')
        local_address=data.get('proxy_address','').strip()
        if targets:
            address=ipaddress.ip_address(local_address)
            if address.version!=4:raise ValueError('Local proxy DNS currently needs an IPv4 address.')
        if chosen['provider']=='npm':
            access=data.get('access_list_id')
            if type(access) is not int or access<0:raise ValueError('Choose a proxy access policy.')
            if purpose=='proxy' and access==0:raise ValueError('Choose an existing private access list; no access list does not restrict public access.')
            mode=data.get('certificate_mode');cert=data.get('certificate_id',0)
            if mode not in ('existing','none'):raise ValueError('Choose an existing certificate or HTTP only. New certificate issuance is available in Proxy routes.')
            opts=ctx['npm_options']()
            if opts.get('error') or opts.get('access_lists_error') or (mode=='existing' and opts.get('certificates_error')):raise ValueError('Could not verify proxy certificate/access-list choices.')
            if access and access not in {r['id'] for r in opts['access_lists']}:raise ValueError('The selected access list is no longer available.')
            if mode=='existing' and cert not in {r['id'] for r in ctx['eligible_certificates'](opts['certificates'],[name])}:raise ValueError('Select a valid certificate covering this hostname.')
            route=dict(action='create',names=name,host=backend,port=port,scheme=scheme,generated=True,access_list_id=access,certificate_mode=mode,certificate_id=cert,websocket=data.get('websocket',True),blocked_paths=paths)
            ctx['validate_npm_upstream'](route)
            state=ctx['npm_routes']()
            if state.get('error'):raise ValueError(state['error'])
            matching=[r for r in state['rows'] if name in r['names']]
            action='Create'
            if matching:
                if len(matching)!=1:raise ValueError('Several proxy routes use this hostname; review them in Proxy routes.')
                actual=ctx['request'](ctx['npm_api']()+'/'+str(matching[0]['id']),ctx['npm_headers']())
                expected={'forward_host':backend,'forward_port':port,'forward_scheme':scheme,'access_list_id':access,'certificate_id':cert if mode=='existing' else 0}
                if any(actual.get(k,0 if k=='certificate_id' else None)!=v for k,v in expected.items()):raise ValueError('An existing proxy route has different backend, access or certificate settings. Review it in Proxy routes.')
                if not stage_only and (actual.get('enabled') is False or actual.get('meta',{}).get('nginx_online') is False):raise ValueError('The existing proxy route is disabled or unhealthy. Enable and verify it in NPM, then preview again.')
                if paths and not stage_only:verify_protection(actual,paths)
                action='Already configured'
            elif paths and not stage_only:
                raise ValueError('Prepare the disabled proxy route and finish the NPM administrator step before publishing DNS. No records have been changed.')
            before=providers.fingerprint({'rows':matching,'protection':actual}) if paths and matching else providers.fingerprint(matching)
            step('npm','npm',chosen['name'],route,before,action)
        else:
            if purpose!='public-web' or data.get('access_list_id')!=0:raise ValueError('The experimental Caddy adapter supports public routes only; configure private policies in Caddy first.')
            if data.get('certificate_mode')!='automatic':raise ValueError('Caddy uses its existing TLS policy; ARC cannot choose or issue Caddy certificates yet.')
            candidate=dict(action='add',name=name,access='public',upstream_host=backend,upstream_port=port,upstream_scheme=scheme)
            prepared=providers.prepare(chosen['id'][9:],candidate,ctx['PROTECTED_DOMAINS']+tuple(ctx['PROTECTED']))
            step('provider',chosen['id'],chosen['name'],{'plan_id':prepared['plan_id']},prepared['preview'])
    if public and not stage_only:
        target=next((r for r in catalog['public'] if r['id']==data.get('public_target')),None)
        if not target or not (name==target['zone'] or name.endswith('.'+target['zone'])):raise ValueError('Choose a public DNS zone matching this hostname.')
        value=providers.value_for(typ,data.get('public_value',''),ctx['PROTECTED_DOMAINS'])
        if typ in ('A','AAAA'):
            addr=ipaddress.ip_address(value)
            if not addr.is_global or addr.is_multicast:raise ValueError('Public address records need a public IP address. Local addresses must stay in local DNS.')
        enroll=data.get('ddns') is True
        if enroll and (target['provider']!='cloudflare' or typ!='A' or not ctx['ddns_write_enabled']()):raise ValueError('DDNS enrollment currently requires Cloudflare A records and a configured restricted helper.')
        if target['provider']=='cloudflare':
            rows,_,_=cf_read(ctx,target['id'],name)
            matching=[r for r in rows if r['type']==typ]
            content=value;priority=None
            if typ=='MX':priority,content=value.split(' ',1);priority=int(priority)
            if typ in ('CNAME','MX'):content=content.rstrip('.')
            if any(r['type']=='CNAME' for r in rows) and typ!='CNAME' or typ=='CNAME' and rows and not (len(rows)==1 and matching):raise ValueError('An existing CNAME or other DNS record conflicts. Review it in Public DNS.')
            exact=[r for r in matching if r['content'].rstrip('.')==content.rstrip('.') and (typ!='MX' or r.get('priority')==priority)]
            if matching and not exact:raise ValueError('This hostname already has a different '+typ+' record. Edit it in Public DNS instead.')
            payload={'type':typ,'name':name,'content':content,'ttl':1}
            if typ in ('A','AAAA','CNAME'):payload['proxied']=False
            if priority is not None:payload['priority']=priority
            step('cloudflare',target['id'],target['name'],payload,providers.fingerprint(rows),'Already configured' if exact else 'Create')
        else:
            if enroll:raise ValueError('DDNS Updater enrollment for deSEC is not implemented.')
            ctx['guard_provider_ddns'](target['connection_id'],name)
            prepared=providers.prepare(target['connection_id'],dict(action='add',name=name,type=typ,value=value,ttl=3600),ctx['PROTECTED_DOMAINS']+tuple(ctx['PROTECTED']))
            step('provider','provider:'+target['connection_id'],target['name'],{'plan_id':prepared['plan_id']},prepared['preview'])
        if enroll:
            status=ctx['ddns_status']()
            if status.get('error'):raise ValueError('DDNS status is unavailable. Reconnect it before enrolling this hostname.')
            tracked=name in ctx['ddns_tracked_names'](status)
            if tracked and any(r.get('name')==name and r.get('status','').startswith('Failure') for r in status.get('rows',[])):raise ValueError('DDNS Updater reports a failure for this hostname. Check its token scope and record status before applying.')
            step('ddns',target['zone'],'DDNS Updater',{'zone':target['zone'],'name':name},tracked,'Already configured' if tracked else 'Enroll')
    for target in targets:
        try:addr=str(ipaddress.IPv4Address(local_address))
        except ValueError:raise ValueError('Local A records need the actual backend IPv4 address (or the proxy IPv4 address for proxy routes).') from None
        conn=local_by[target]
        if conn['provider']=='pihole':
            rows=ctx['pihole'](target[3:]);matching=[(n,v) for n,v in rows if n==name]
            if matching and matching!=[(name,addr)]:raise ValueError(conn['name']+' has a different address for this hostname. Review it in Local DNS.')
            step('pihole',target[3:],conn['name'],{'name':name,'address':addr},providers.fingerprint(matching),'Already configured' if matching else 'Create')
        else:
            prepared=providers.prepare(target[9:],dict(action='add',name=name,type='A',value=addr),ctx['PROTECTED_DOMAINS']+tuple(ctx['PROTECTED']))
            step('provider',target,conn['name'],{'plan_id':prepared['plan_id']},prepared['preview'])
    # Public DNS precedes proxy creation; local DNS is last. Failed plans stop at the first error.
    order={'cloudflare':0,'ddns':1,'npm':2,'pihole':3}
    steps.sort(key=lambda x:order.get(x['kind'],0 if 'zone' in x.get('before',{}) else 2) if isinstance(x.get('before'),dict) else order.get(x['kind'],2))
    if not steps:raise ValueError('Choose at least one destination.')
    now=time.time()
    for token in list(PLANS):
        if now-PLANS[token]['created']>300:del PLANS[token]
    if len(PLANS)>=100:raise ValueError('Too many pending previews; wait for an earlier preview to expire.')
    token=secrets.token_urlsafe(24)
    frontend_scheme=('https' if data.get('certificate_mode') in ('existing','automatic') else 'http') if proxy else scheme
    url='' if purpose=='public-dns' else frontend_scheme+'://'+name+(':'+str(port) if not proxy and port and port!=(443 if scheme=='https' else 80) else '')
    plan={'created':now,'config':configuration_revision(ctx),'name':name,'purpose':purpose,'url':url,'steps':steps,'definition':{k:data.get(k) for k in ('backend','port','scheme','blocked_paths')}}
    PLANS[token]=plan
    return {'plan_id':token,'url':url,'writable':ctx['LIVE_WRITE'],'has_changes':any(s['action']!='Already configured' for s in steps),'steps':[{'service':s['service'],'action':s['action'],'details':s['payload'] if s['kind']!='provider' else s['before']} for s in steps], 'notice':'Review all destinations. Matching records are preserved. Changes are applied once, in order; a failure stops later steps and reports what succeeded.'}


def commit(ctx, token):
    plan=PLANS.get(token)
    if not plan or time.time()-plan['created']>300:raise ValueError('Preview expired or already applied. Preview again.')
    if not ctx['LIVE_WRITE']:raise ValueError('Writes are disabled for this ARC instance. Preview remains available.')
    if configuration_revision(ctx)!=plan['config']:raise ValueError('Connections changed. Preview again.')
    # Recheck every destination before making the first write.
    for s in plan['steps']:
        if s['kind']=='pihole':current=providers.fingerprint([(n,v) for n,v in ctx['pihole'](s['target']) if n==plan['name']])
        elif s['kind']=='cloudflare':current=providers.fingerprint(cf_read(ctx,s['target'],plan['name'])[0])
        elif s['kind']=='npm':
            opts=ctx['npm_options']();payload=s['payload']
            if payload['access_list_id'] and payload['access_list_id'] not in {r['id'] for r in opts.get('access_lists',[])}:raise ValueError('The proxy access list changed. Preview again.')
            if payload['certificate_mode']=='existing' and payload['certificate_id'] not in {r['id'] for r in ctx['eligible_certificates'](opts.get('certificates',[]),[plan['name']])}:raise ValueError('The selected certificate expired or changed. Preview again.')
            state=ctx['npm_routes']()
            if state.get('error'):raise ValueError(state['error'])
            matching=[r for r in state['rows'] if plan['name'] in r['names']]
            if payload.get('blocked_paths'):
                if len(matching)!=1:raise ValueError('The protected route changed. Preview again.')
                actual=ctx['request'](ctx['npm_api']()+'/'+str(matching[0]['id']),ctx['npm_headers']())
                verify_protection(actual,payload['blocked_paths'])
                current=providers.fingerprint({'rows':matching,'protection':actual})
            else:current=providers.fingerprint(matching)
        elif s['kind']=='ddns':
            state=ctx['ddns_status']()
            if state.get('error'):raise ValueError(state['error'])
            current=plan['name'] in ctx['ddns_tracked_names'](state)
        else:
            saved=providers.PLANS.get(s['payload']['plan_id'])
            conn=providers.load().get(saved['id']) if saved else None
            if not conn or providers.fingerprint(conn)!=saved['config_revision'] or providers.inventory(conn)['revision']!=saved['revision']:raise ValueError('Provider data changed. Preview all changes again.')
            continue
        if current!=s['before']:raise ValueError(s['service']+' changed since preview. Preview again.')
    del PLANS[token]
    if all(s['action']=='Already configured' for s in plan['steps']):
        return {'ok':True,'noop':True,'url':plan['url'],'results':[{'service':s['service'],'ok':True,'detail':'Already configured; preserved.'} for s in plan['steps']]}
    results=[]
    for s in plan['steps']:
        result=None
        try:
            if s['action']=='Already configured':result={'ok':True}
            elif s['kind']=='pihole':result=ctx['pihole_change'](s['target'],plan['name'],'add',s['payload']['address'],None)
            elif s['kind']=='cloudflare':
                _,base,headers=cf_read(ctx,s['target'],plan['name']);result=ctx['request'](base,headers,s['payload']);
                if not result.get('success'):raise ValueError('Public DNS provider did not confirm creation.')
                rows=cf_read(ctx,s['target'],plan['name'])[0]
                if not any(all(r.get(k)==v for k,v in s['payload'].items() if k in ('type','content','priority','proxied')) for r in rows):raise ValueError('Public DNS creation could not be verified. Refresh before retrying.')
            elif s['kind']=='npm':result=ctx['npm_save_route'](s['payload'])
            elif s['kind']=='ddns':
                result=ctx['enroll_cloudflare_record'](s['payload']['zone'],plan['name'])
                if not result.get('verified'):raise ValueError('DDNS enrollment was sent but not confirmed; refresh before retrying.')
            else:
                result=providers.commit(s['payload']['plan_id'])
                if not result.get('verified'):raise ValueError('Provider write could not be verified.')
            results.append({'service':s['service'],'ok':True,'detail':s['action']+' confirmed.'})
        except Exception:
            detail='This step was not confirmed. Check its inventory before retrying; earlier successful changes remain.'
            if s['kind']=='ddns' and isinstance(result,dict) and result.get('ok') is False:
                detail='DDNS Updater reports an update failure. Check its Cloudflare token scope and record status. Earlier successful changes remain.'
            results.append({'service':s['service'],'ok':False,'detail':detail})
            results.extend({'service':r['service'],'ok':False,'detail':'Not attempted because an earlier step failed.'} for r in plan['steps'][len(results):])
            break
    entry={'id':token,'name':plan['name'],'purpose':plan['purpose'],'url':plan['url'],'results':results,'created':time.time()}
    rows=json.loads(STATE.read_text()) if STATE.exists() else []
    rows.append(entry);temp=STATE.with_suffix('.tmp')
    with os.fdopen(os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600),'w') as f:json.dump(rows[-500:],f)
    temp.replace(STATE)
    if all(r['ok'] for r in results):
        import monitoring
        with monitoring.LOCK:
            definitions_path=STATE.with_name('service-definitions.json')
            definitions=json.loads(definitions_path.read_text()) if definitions_path.exists() else {}
            definitions[plan['name']]=plan.get('definition',{})
            tmp=definitions_path.with_suffix('.tmp')
            with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600),'w') as f:json.dump(definitions,f)
            tmp.replace(definitions_path)
        monitoring.WAKE.set()
    return {'ok':all(r['ok'] for r in results),'results':results,'url':plan['url']}
