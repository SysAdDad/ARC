"""Installation-local, read-only service health checks and optional SMTP alerts.
No monitoring action writes to a DNS or proxy provider.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import smtplib
import socket
import ssl
import struct
import tempfile
import threading
import time
from urllib.parse import urlsplit

ROOT = Path(os.getenv('ARC_MONITOR_STATE', '/state'))
LOCK = threading.RLock()
RUNNING = threading.Lock()
WAKE = threading.Event()
CTX = None
LAST_RUN = 0
MAX_SERVICES = 1000
NETWORK_NOTE = 'Review this service from its local network or connect ARC through your configured VPN, if available, then check again. Checks run from ARC, not your browser.'


def read(name, fallback):
    p = ROOT / name
    return json.loads(p.read_text()) if p.exists() else fallback


def write(name, value):
    ROOT.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=ROOT, prefix='.monitor-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f)
        os.replace(path, ROOT / name)
    finally:
        if os.path.exists(path): os.unlink(path)


def config():
    return {'interval': 300, 'failure_threshold': 3, **read('monitor-settings.json', {})}


def result(kind, status, detail):
    return dict(kind=kind, status=status, detail=detail)


def valid_name(value):
    value = str(value).strip().lower().rstrip('.')
    if len(value) > 253 or not re.fullmatch(r'[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?', value) or any(not x or len(x)>63 or x.startswith('-') or x.endswith('-') for x in value.split('.')):
        raise ValueError('Enter a valid hostname.')
    return value


def asset_url(value, kind):
    if not value: return ''
    if not re.fullmatch(r'/customer-assets/'+kind+r'/[a-f0-9]{64}\.(png|jpg|gif|webp)', value):
        raise ValueError('Choose an uploaded image.')
    if not (ROOT/'assets'/kind/value.rsplit('/', 1)[1]).is_file(): raise ValueError('Image is no longer available.')
    return value


def services():
    return read('monitor-services.json', {})


def discover(ctx):
    """Group by hostname for display; preserve per-service choices and individual DNS values."""
    inventory = ctx['inventory']()
    if ctx.get('pihole_dns_records'):
        for ident in ctx['PIS']:
            try:inventory[ident]={'rows':ctx['pihole_dns_records'](ident)}
            except Exception:inventory[ident]={'error':'Pi-hole DNS inventory unavailable.'}
    routes = ctx['npm_routes']() if not ctx['DEMO'] else {'rows': []}
    catalog = ctx['service_workflow'].configs(ctx)
    target_names = {r['id'].removeprefix('pi:'):r.get('name',r['id']) for r in catalog['local']+catalog['public']}
    candidates = {}
    errors = []
    def get(name):
        name = valid_name(name)
        return candidates.setdefault(name, dict(name=name, dns=[], proxy=None, public=False))
    def add_rows(target, data, local):
        if data.get('error'):
            errors.append(target); return
        for row in data.get('rows', []):
            name, value, typ = (row['name'],row['value'],row['type']) if isinstance(row,dict) else row[:3]
            if '*' in name: continue
            r=get(name)
            meta={}
            if target.startswith('cloudflare:'):
                zone=json.loads(os.getenv('CF_ZONES','{}')).get(target.split(':',1)[1])
                meta=ctx.get('CF_MONITOR_CACHE',{}).get((zone,name,typ),{})
            r['dns'].append(dict(target=target,label=target_names.get(target,target),value=str(value),type=typ,local=local,**meta))
            r['public'] |= not local
    for target,data in inventory.items(): add_rows(target,data,not target.startswith('cloudflare:'))
    for c in ctx['providers'].list_configs() if not ctx['DEMO'] else []:
        if c.get('provider')=='caddy':
            try:
                for route in ctx['providers'].public_inventory(c['id']).get('rows',[]):
                    if '*' not in route['name']:get(route['name'])['external_proxy']={'id':c['id'],'label':c['name'],'value':route['value']}
            except Exception:errors.append('provider:'+c['id'])
            continue
        if c.get('provider') not in ('adguard','desec'): continue
        try: add_rows('provider:'+c['id'],ctx['providers'].public_inventory(c['id']),c['provider']=='adguard')
        except Exception: errors.append('provider:'+c['id'])
    if routes.get('error') and ctx['npm_configured'](): errors.append('npm')
    for route in routes.get('rows', []):
        for name in route['names']:
            if '*' in name: continue
            get(name)['proxy'] = route
    # Keep the backend/port supplied to the wizard for local services.
    wizard = read('service-definitions.json', {})
    with LOCK:
        old=services(); now=time.time()
        for name,item in candidates.items():
            prior=old.get(name,{})
            before = prior.get('dns',[])
            if 'npm' in errors and prior.get('proxy') and not item.get('proxy'):item['proxy']=prior['proxy']
            # A disconnected provider must not silently disappear from this service.
            item['dns'] += [d for d in before if d['target'] in errors and d not in item['dns']]
            item.update({k:v for k,v in prior.items() if k not in ('dns','proxy','external_proxy','public','missing','discovery_errors','name')})
            if item.get('proxy'):item.setdefault('blocked_paths',item['proxy'].get('blocked_paths',[]))
            item.setdefault('monitoring',True);item.setdefault('alerts',True);item.setdefault('icon','');item.setdefault('failures',0)
            if name in wizard:
                definition=wizard[name]
                item.setdefault('backend',definition.get('backend',''))
                item.setdefault('port',definition.get('port'))
                item.setdefault('scheme',definition.get('scheme','http'))
                item.setdefault('blocked_paths',definition.get('blocked_paths',[]))
            inferred=bool(item.get('proxy') or item.get('external_proxy') or item.get('backend') or wizard.get(name,{}).get('backend'))
            item['category']='service' if item.get('classification')=='service' or item.get('classification','auto')=='auto' and inferred else 'dns-only'
            item['missing']=False;item['discovery_errors']=errors;item['seen']=now
            old[name]=item
        for name,item in old.items():
            if name not in candidates:
                item['missing']=not bool(errors);item['discovery_errors']=errors
        if len(old)>MAX_SERVICES: raise ValueError('Monitoring supports up to 1,000 services in this beta. Remove archived entries before adding more.')
        write('monitor-services.json',old)
        write('monitor-discovery.json',dict(checked=now,errors=errors))
    return len(candidates)


def dns_query(name, resolver, typ):
    import dns.message, dns.query, dns.rdata, dns.name
    import record_types
    try:
        query=dns.message.make_query(name,typ)
        response=dns.query.udp(query,resolver,timeout=3)
        if response.flags & __import__('dns.flags',fromlist=['TC']).TC:response=dns.query.tcp(query,resolver,timeout=3)
        if response.rcode() not in (0,3):raise ValueError('Resolver returned a DNS error.')
        values=[r.to_text() for rrset in response.answer if rrset.rdtype==__import__('dns.rdatatype',fromlist=['from_text']).from_text(typ) for r in rrset]
        if typ in ('CNAME','NS','PTR'):return [v.lower().rstrip('.') for v in values]
        if typ=='MX':return [v.lower().rstrip('.') for v in values]
        if typ=='TXT':return [''.join(x.decode('utf-8','replace') for x in dns.rdata.from_text('IN','TXT',v).strings) for v in values]
        return values
    except __import__('dns.exception',fromlist=['DNSException']).DNSException as e:
        if isinstance(e,__import__('dns.exception',fromlist=['Timeout']).Timeout):raise socket.timeout('DNS request timed out') from None
        raise ValueError('DNS request failed.') from None


def local_host(host):
    try:return not ipaddress.ip_address(host).is_global
    except ValueError:return any(not ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(host,None))


def probe_web(host,port,scheme,name=None,path='/',expected=None,local_hint=False):
    """Connect to the configured destination, validate TLS for the service hostname."""
    local=local_hint
    try:
        local=local_host(host)
        sock=socket.create_connection((host,port),timeout=3)
        cert=None
        if scheme=='https':
            sock=ssl.create_default_context().wrap_socket(sock,server_hostname=name or host)
            cert=sock.getpeercert()
        conn=http.client.HTTPConnection(host,port,timeout=3);conn.sock=sock
        conn.request('GET',path,headers={'Host':name or host,'User-Agent':'ARC-health/1.19','Connection':'close'})
        response=conn.getresponse();status=response.status;conn.close()
        good=status in expected if expected else 200<=status<400 or status in (401,403)
        checks=[result('proxy' if name else 'backend','pass' if good else 'fail','HTTP '+str(status)+' from '+('proxy' if name else 'backend')+'.')]
        if cert:
            days=int((ssl.cert_time_to_seconds(cert['notAfter'])-time.time())/86400)
            checks.append(result('certificate','pass' if days>14 else 'fail','Certificate matches; expires in '+str(days)+' days.'))
        return checks
    except ssl.SSLCertVerificationError:
        return [result('certificate','fail','Certificate validation failed: review its hostname, expiry and trust chain.')]
    except ConnectionRefusedError:
        return [result('backend','fail','Connection refused on the configured port.')]
    except (TimeoutError,socket.timeout,socket.gaierror,OSError):
        return [result('proxy' if name else 'backend','network' if local else 'unknown',NETWORK_NOTE if local else 'Could not reach this destination from ARC. Review DNS, routing and firewall settings; public access is not independently verified.')]


def probe_backend(host,port,scheme,local_hint=False):
    if scheme!='https':return probe_web(host,port,scheme,local_hint=local_hint)
    local=local_hint
    try:
        local=local_host(host)
        with socket.create_connection((host,port),timeout=3):pass
        return [result('backend','pass','Backend TCP port responds. Its internal TLS certificate is not evaluated; the proxy-facing certificate is checked separately.')]
    except ConnectionRefusedError:return [result('backend','fail','Connection refused on the configured backend port.')]
    except (OSError,TimeoutError,socket.gaierror):return [result('backend','network' if local else 'unknown',NETWORK_NOTE if local else 'Backend could not be reached from ARC.')]


def check_one(ctx,item,ddns):
    checks=[]
    if not item.get('monitoring',True):return [result('monitoring','paused','Monitoring paused for this service.')]
    if item.get('missing'):
        return [result('configuration','fail','Previously discovered entries are no longer present. Review or archive this dashboard service.')]
    for target in item.get('discovery_errors',[]):
        if target in {d['target'] for d in item['dns']} or target=='npm' and item.get('proxy'):
            checks.append(result('configuration','unknown','Could not read '+target+'. Review its connection and credentials.'))
    pi={r['id']:r for r in ctx['pi_records']()}
    for d in item.get('dns',[]):
        resolver=urlsplit(pi[d['target']]['url']).hostname if d['target'] in pi else '1.1.1.1' if not d['local'] else None
        if not resolver:
            checks.append(result('dns','unknown',d['label']+': direct resolver check is not available for this provider.'));continue
        try:
            actual=dns_query(item['name'],resolver,d['type'])
            if actual is None:
                checks.append(result('dns','unknown',d['type']+' checks are not supported yet.'));continue
            expected=d.get('expected',d['value']).strip()
            if d['type']=='TXT':
                if expected.startswith(chr(34)):
                    try:expected=''.join(v.decode('utf-8','replace') for v in __import__('dns.rdata',fromlist=['from_text']).from_text('IN','TXT',expected).strings)
                    except Exception:expected=expected.strip(chr(34))
            elif d['type'] not in ('A','AAAA','CNAME','MX'):
                try:expected=__import__('record_types').canonical(d['type'],expected)
                except ValueError:pass
            if d['type'] in ('A','AAAA'):expected=str(ipaddress.ip_address(expected))
            if d['type'] in ('CNAME','MX'):expected=expected.rstrip('.').lower()
            matches=bool(actual) if d.get('proxied') else expected in actual
            if d.get('proxied'):
                checks.append(result('public-dns','pass' if matches else 'fail','Cloudflare proxy '+('returns edge addresses; origin-IP equality is not expected.' if matches else 'returned no answer.')));continue
            checks.append(result('local-dns' if d['local'] else 'public-dns','pass' if matches else 'fail',d['label']+': '+('resolves as configured.' if expected in actual else 'expected '+expected+'; received '+(', '.join(actual) or 'no matching answer')+'.')))
        except (OSError,ValueError,struct.error,UnicodeError):
            checks.append(result('local-dns' if d['local'] else 'public-dns','network' if d['local'] else 'unknown',NETWORK_NOTE if d['local'] else 'Public DNS check could not complete from ARC.'))
    if item.get('category')=='dns-only':return checks+ddns_checks(item['name'],ddns)
    if item.get('external_proxy'):checks.append(result('proxy','unknown','Experimental Caddy route discovered. Direct route and certificate health validation is not yet supported.'))
    proxy=item.get('proxy')
    if proxy:
        if not proxy.get('enabled',True) or not proxy.get('online',True):checks.append(result('proxy','fail','Proxy route is disabled or its proxy configuration failed.'))
        checks+=probe_backend(proxy['host'],proxy['port'],proxy['scheme'],local_hint=True)
        addresses=[d['value'] for d in item['dns'] if not d['local'] and d['type']=='A'] or [d['value'] for d in item['dns'] if d['local'] and d['type']=='A']
        if addresses:
            front=addresses[0];scheme='https' if proxy['tls'] else 'http';port=443 if proxy['tls'] else 80
            checks+=probe_web(front,port,scheme,item['name'])
            for path in item.get('blocked_paths',[]):
                for suffix in ('','/'):
                    rows=probe_web(front,port,scheme,item['name'],path+suffix,[403,404])
                    checks+=[dict(r,kind='protected-path',detail=path+suffix+': '+r['detail']) for r in rows if r['kind']!='certificate']
        else:checks.append(result('proxy','unknown','No address record is available to check this proxy hostname.'))
    elif item.get('backend') and item.get('port'):
        checks+=probe_web(item['backend'],item['port'],item.get('scheme','http'),local_hint=not item.get('public'))
    else:checks.append(result('backend','unused','No web address/port configured. DNS-only monitoring is active.'))
    return checks+ddns_checks(item['name'],ddns)


def ddns_checks(name,ddns):
    checks=[]
    for row in ddns.get('rows',[]):
        if row.get('name')==name:
            status=row.get('status','')
            checks.append(result('ddns','fail' if status.startswith('Failure') else 'pass' if status.startswith(('Success','Up to date')) else 'unknown','DDNS update failed; review updater authentication and status.' if status.startswith('Failure') else status[:180]))
    if ddns.get('error'):checks.append(result('ddns','unknown','DDNS status is unavailable; no update success is assumed.'))
    return checks


def overall(checks):
    for state in ('fail','network','unknown','pass','paused','unused'):
        if any(c['status']==state for c in checks):return state
    return 'unknown'


def smtp_public():
    s=read('monitor-smtp.json',{})
    return {**{k:v for k,v in s.items() if k!='secret'},'secret_saved':bool(s.get('secret'))}


def smtp_send(settings,subject,body):
    if not settings.get('host') or not settings.get('recipients'):raise ValueError('Configure SMTP and recipients first.')
    msg=EmailMessage();msg['From']=settings['sender'];msg['To']=', '.join(settings['recipients']);msg['Subject']=subject;msg.set_content(body)
    factory=smtplib.SMTP_SSL if settings['security']=='tls' else smtplib.SMTP
    with factory(settings['host'],settings['port'],timeout=10,**({'context':ssl.create_default_context()} if settings['security']=='tls' else {})) as server:
        if settings['security']=='starttls':server.ehlo();server.starttls(context=ssl.create_default_context());server.ehlo()
        if settings.get('username'):server.login(settings['username'],settings['secret'])
        server.send_message(msg)


def notify(rows):
    smtp=read('monitor-smtp.json',{})
    if not smtp.get('enabled'):return
    threshold=config()['failure_threshold'];events=[]
    for name,r in rows.items():
        if not r.get('monitoring',True) or not r.get('alerts',True):continue
        state=r.get('status')
        if state=='fail' and r.get('failures',0)>=threshold and r.get('alert_state')!='fail':events.append((name,'fail'))
        elif state=='pass' and r.get('alert_state')=='fail':events.append((name,'recovered'))
    if not events:return
    lines=['ARC health update — checks run from ARC.', '']
    for name,state in events:
        lines.append(name+': '+('Recovery confirmed' if state=='recovered' else 'Repeated failure'))
        lines += [c['detail'] for c in rows[name].get('checks',[]) if c['status']=='fail']
    try:
        smtp_send(smtp,'ARC: '+str(len(events))+' service health update(s)','\n'.join(lines))
        for name,state in events:rows[name]['alert_state']='pass' if state=='recovered' else 'fail'
        write('monitor-mail-status.json',dict(ok=True,checked=time.time(),detail='Health notification accepted by SMTP server.'))
    except Exception:
        write('monitor-mail-status.json',dict(ok=False,checked=time.time(),detail='Email delivery failed. Review SMTP credentials, TLS, sender and recipients.'))


def run(ctx,discover_first=True):
    global LAST_RUN
    if not RUNNING.acquire(blocking=False):return False
    started=time.monotonic();usage=resource.getrusage(resource.RUSAGE_SELF);cpu_started=usage.ru_utime+usage.ru_stime
    try:
        if discover_first:discover(ctx)
        with LOCK:snapshot=services()
        ddns=ctx['ddns_status']() if not ctx['DEMO'] else {'rows':[]}
        def one(pair):
            name,row=pair
            try:return name,check_one(ctx,row,ddns)
            except Exception:return name,[result('monitoring','unknown','Check could not complete. Review this service configuration.')]
        with ThreadPoolExecutor(max_workers=4) as workers:
            results=dict(workers.map(one,list(snapshot.items())))
        with LOCK:
            latest=services()
            for name,checks in results.items():
                if name not in latest:continue
                r=latest[name]
                if not r.get('monitoring',True):continue
                r.update(checks=checks,status=overall(checks),checked=time.time())
                r['failures']=(r.get('failures',0)+1) if r['status']=='fail' else 0
            notify(latest);write('monitor-services.json',latest)
        usage=resource.getrusage(resource.RUSAGE_SELF)
        write('monitor-resources.json',{'cycle_seconds':round(time.monotonic()-started,3),'cycle_cpu_seconds':round(usage.ru_utime+usage.ru_stime-cpu_started,3),'peak_rss_kib':usage.ru_maxrss if __import__('sys').platform!='darwin' else usage.ru_maxrss/1024,'services':len(snapshot),'workers':4,'checked':time.time()})
        LAST_RUN=time.time();write('monitor-last-run.json',{'checked':LAST_RUN});write('monitor-error.json',{})
        return True
    finally:RUNNING.release()


def start(ctx):
    global CTX
    CTX=ctx
    def loop():
        while True:
            try:run(ctx)
            except Exception:write('monitor-error.json',{'checked':time.time(),'detail':'Refresh could not complete. Check provider connections.'})
            WAKE.wait(config()['interval']);WAKE.clear()
    threading.Thread(target=loop,daemon=True,name='ARC-health').start()


def dashboard():
    with LOCK:
        rows=list(services().values())
        return dict(services=rows,settings=config(),smtp=smtp_public(),branding=read('monitor-branding.json',{}),mail=read('monitor-mail-status.json',{}),discovery=read('monitor-discovery.json',{}),error=read('monitor-error.json',{}),running=RUNNING.locked(),checker='ARC server',last_run=read('monitor-last-run.json',{}).get('checked'),resources=read('monitor-resources.json',{}))


def save_service(data):
    name=valid_name(data.get('name',''))
    with LOCK:
        rows=services()
        if name not in rows:raise ValueError('Refresh the dashboard before editing this service.')
        row=rows[name]
        if data.get('action')=='archive':
            if not row.get('missing'):raise ValueError('Only missing services can be archived. Pause monitoring to hide active checks.')
            del rows[name]
        else:
            if 'classification' in data:
                if data['classification'] not in ('auto','service','dns-only'):raise ValueError('Choose Service, DNS-only or Automatic.')
                row['classification']=data['classification']
                row['category']=('service' if row.get('proxy') or row.get('external_proxy') or row.get('backend') else 'dns-only') if data['classification']=='auto' else data['classification']
            for k in ('monitoring','alerts'):
                if k in data:
                    if type(data[k]) is not bool:raise ValueError('Choose a valid monitoring option.')
                    row[k]=data[k]
            if 'icon' in data:row['icon']=asset_url(data['icon'],'service-icons')
            if 'blocked_paths' in data:
                import service_workflow
                row['blocked_paths']=service_workflow.blocked_paths(data['blocked_paths'])
            if 'backend' in data:
                backend=data['backend'].strip()
                if backend:
                    try:ipaddress.ip_address(backend)
                    except ValueError:valid_name(backend)
                port=data.get('port')
                if backend and (type(port) is not int or not 1<=port<=65535):raise ValueError('Enter a backend port between 1 and 65535.')
                if data.get('scheme') not in ('http','https'):raise ValueError('Choose HTTP or HTTPS.')
                row.update(backend=backend,port=port,scheme=data['scheme'])
            row.update(status='unknown' if row.get('monitoring',True) else 'paused',checks=[],failures=0)
        write('monitor-services.json',rows)
    return {'ok':True}


def save_settings(data):
    if type(data.get('interval')) is not int or not 60<=data['interval']<=86400:raise ValueError('Choose an interval from 60 to 86,400 seconds.')
    if type(data.get('failure_threshold')) is not int or not 1<=data['failure_threshold']<=10:raise ValueError('Choose 1–10 consecutive failures.')
    with LOCK:write('monitor-settings.json',{k:data[k] for k in ('interval','failure_threshold')})
    WAKE.set();return {'ok':True}


def save_smtp(data,test=False):
    with LOCK:
        old=read('monitor-smtp.json',{})
        host=str(data.get('host','')).strip()
        if not host or len(host)>253 or any(c in host for c in '\r\n\0 /:@'):raise ValueError('Enter the SMTP server hostname or IP address.')
        try:port=int(data.get('port',587))
        except (ValueError,TypeError):raise ValueError('Enter a valid SMTP port.')
        if not 1<=port<=65535 or data.get('security') not in ('tls','starttls'):raise ValueError('Choose a valid port and encrypted SMTP mode.')
        sender=str(data.get('sender','')).strip();recipients=data.get('recipients',[])
        if not isinstance(recipients,list) or not 1<=len(recipients)<=20:raise ValueError('Enter 1–20 recipient email addresses.')
        if not all(isinstance(v,str) and re.fullmatch(r'[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+',v) for v in [sender]+recipients):raise ValueError('Enter valid sender and recipient email addresses.')
        username=str(data.get('username',''));secret=data.get('secret','')
        if not isinstance(secret,str) or len(secret)>4096 or any(c in username+secret for c in '\r\n\0'):raise ValueError('Invalid SMTP credential format.')
        if not secret and old.get('host')==host and old.get('username')==username:secret=old.get('secret','')
        if username and not secret:raise ValueError('Enter the SMTP password for this server/account.')
        if type(data.get('enabled',False)) is not bool:raise ValueError('Choose whether email alerts are enabled.')
        settings=dict(host=host,port=port,security=data['security'],sender=sender,recipients=recipients,username=username,secret=secret,enabled=data.get('enabled',False))
        if test:
            try:smtp_send(settings,'ARC SMTP test','This is the test email you requested from ARC. No DNS or proxy records were changed.')
            except Exception:raise ValueError('SMTP test failed. Review connection, TLS, credentials, sender and recipients.')
            return {'ok':True,'detail':'Test email accepted by SMTP server. Check the recipient inbox.'}
        write('monitor-smtp.json',settings)
        return {'ok':True,'detail':'SMTP settings saved. Alerts are '+('enabled.' if settings['enabled'] else 'disabled.')}


def fetch_image(url):
    parsed=urlsplit(url)
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.port not in (None,443):raise ValueError('Use a public HTTPS image URL without credentials.')
    addresses=socket.getaddrinfo(parsed.hostname,443,type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):raise ValueError('Image URLs must resolve to public addresses. Upload the file for local/private images.')
    # Pin the connection to the validated IP; still validate TLS against the original host.
    sock=socket.create_connection((addresses[0][4][0],443),timeout=6)
    conn=http.client.HTTPConnection(parsed.hostname,443,timeout=6)
    try:
        conn.sock=ssl.create_default_context().wrap_socket(sock,server_hostname=parsed.hostname)
        conn.request('GET',parsed.path+('?' + parsed.query if parsed.query else '') or '/',headers={'Host':parsed.hostname,'Connection':'close','User-Agent':'ARC-brand-image/1.19'})
        res=conn.getresponse()
        if res.status!=200:raise ValueError('The image URL must return the image directly (no redirects).')
        payload=res.read(2*1024*1024+1)
        return payload
    finally:conn.close();sock.close()


def upload(data):
    kind=data.get('kind')
    if kind not in ('customer-branding','service-icons'):raise ValueError('Choose branding or service icons.')
    if data.get('url'):
        try:payload=fetch_image(str(data['url']))
        except (OSError,http.client.HTTPException):raise ValueError('Image download failed. Check the HTTPS URL or upload the file.')
    else:
        try:payload=base64.b64decode(data.get('data',''),validate=True)
        except (ValueError,TypeError):raise ValueError('Choose a valid image file.')
    if not 16<=len(payload)<=2*1024*1024:raise ValueError('Choose an image up to 2 MiB.')
    ext=None
    if payload.startswith(b'\x89PNG\r\n\x1a\n') and len(payload)>=24:
        w,h=struct.unpack('!II',payload[16:24]);ext='png'
        if not 0<w<=8192 or not 0<h<=8192:raise ValueError('Use an image no larger than 8192 × 8192 pixels.')
    elif payload.startswith(b'\xff\xd8\xff') and payload.endswith(b'\xff\xd9'):ext='jpg'
    elif payload[:6] in (b'GIF87a',b'GIF89a'):ext='gif'
    elif payload.startswith(b'RIFF') and payload[8:12]==b'WEBP':ext='webp'
    if not ext:raise ValueError('Upload PNG, JPEG, GIF or WebP. SVG/HTML images are not accepted.')
    folder=ROOT/'assets'/kind;folder.mkdir(parents=True,exist_ok=True)
    if sum(p.stat().st_size for p in (ROOT/'assets').rglob('*') if p.is_file())+len(payload)>100*1024*1024:raise ValueError('Image storage limit reached (100 MiB). Remove unused images first.')
    name=hashlib.sha256(payload).hexdigest()+'.'+ext;target=folder/name
    with os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600),'wb') as f:f.write(payload)
    return {'ok':True,'url':'/customer-assets/'+kind+'/'+name}


def image_bytes(path):
    if not re.fullmatch(r'/customer-assets/(customer-branding|service-icons)/[a-f0-9]{64}\.(png|jpg|gif|webp)',path):raise ValueError('Image not found.')
    _,_,kind,name=path.split('/')
    p=ROOT/'assets'/kind/name
    return p.read_bytes(),{'png':'image/png','jpg':'image/jpeg','gif':'image/gif','webp':'image/webp'}[p.suffix[1:]]


def save_branding(data):
    label=str(data.get('label','')).strip()
    if len(label)>80 or any(ord(c)<32 for c in label):raise ValueError('Use a customer name of up to 80 characters.')
    settings=dict(label=label,image=asset_url(data.get('image',''),'customer-branding'))
    with LOCK:write('monitor-branding.json',settings)
    return {'ok':True}


def public_brand_image():
    brand=read('monitor-branding.json',{})
    if not brand.get('image'):raise ValueError('No customer logo configured.')
    return image_bytes(brand['image'])


def login_brand_html():
    from html import escape
    brand=read('monitor-branding.json',{})
    if not brand.get('image') and not brand.get('label'):return ''
    return '<div style="display:flex;gap:16px;align-items:center;justify-content:center;margin:20px" aria-label="Customer organization">'+('<img src="/customer-brand-logo" alt="" style="max-width:200px;max-height:80px;object-fit:contain">' if brand.get('image') else '')+'<span>'+escape(brand.get('label',''))+'</span></div>'
