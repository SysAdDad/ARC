"""Contract fixtures: no real service credentials, DNS servers or provider writes."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import copy
import json
import tempfile
from unittest.mock import patch
import providers as p

state={'adguard':[{'domain':'nas.example.test','answer':'192.0.2.1'}],
       'desec':[{'subname':'www','type':'A','ttl':3600,'records':['192.0.2.10','192.0.2.11']}],
       'caddy':[{'@id':'external-route','match':[{'host':['existing.example.test']}],'handle':[{'handler':'static_response','body':'hello'}]}]}
calls=[]
def fake(url,headers=None,data=None,method='GET'):
    calls.append((url,copy.deepcopy(headers),copy.deepcopy(data),method))
    if 'adguard' in url:
        if method=='GET':return copy.deepcopy(state['adguard']),None
        if url.endswith('/update'):
            state['adguard']=[data['update'] if x==data['target'] else x for x in state['adguard']]
        elif url.endswith('/add'):state['adguard'].append(data)
        else:state['adguard'].remove(data)
    elif 'desec.io' in url:
        assert headers['Authorization']=='Token fixture-token'
        if method=='GET':return copy.deepcopy(state['desec']),None
        if method=='POST':state['desec'].append(data)
        else:
            sub,kind=url.rstrip('/').split('/')[-2:];sub='' if sub=='%40' or sub=='@' else sub
            match=next(x for x in state['desec'] if x['subname']==sub and x['type']==kind)
            if method=='DELETE':state['desec'].remove(match)
            else:match['records']=data['records']
    else:
        if method=='GET':return copy.deepcopy(state['caddy']),'"scope revision"'
        assert headers.get('If-Match')=='"scope revision"'
        if method=='POST':state['caddy'].append(data)
        else:state['caddy'].pop(int(url.rsplit('/',1)[1]))
    return None,None

def rejected(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('Unsafe request was accepted')

with tempfile.TemporaryDirectory() as tmp, patch.object(p,'api',fake):
    p.STATE=Path(tmp)/'providers.json'
    configs={}
    for change in [dict(provider='adguard',name='AdGuard',url='http://adguard',username='operator',secret='fixture-token'),
                   dict(provider='desec',name='deSEC',zones=['example.test'],secret='fixture-token'),
                   dict(provider='caddy',name='Caddy',url='http://caddy',server='srv0',private_admin_confirmed=True)]:
        result=p.configure(change,True);configs[change['provider']]=result['connection']['id']
        assert 'secret' not in result['connection']
    assert p.STATE.stat().st_mode & 0o777==0o600
    assert all('secret' not in c for c in p.list_configs())
    ag=configs['adguard'];ds=configs['desec'];cd=configs['caddy']
    plan=p.prepare(ag,dict(action='add',name='qa.example.test',type='A',value='192.0.2.8'),('ad.example.test',))
    assert p.commit(plan['plan_id'])['verified'];rejected(lambda:p.commit(plan['plan_id']))
    plan=p.prepare(ag,dict(action='edit',name='qa.example.test',type='A',value='192.0.2.9',original_value='192.0.2.8'),())
    assert p.commit(plan['plan_id'])['verified']
    plan=p.prepare(ag,dict(action='delete',name='qa.example.test',type='A',original_value='192.0.2.9'),())
    assert p.commit(plan['plan_id'])['verified'];assert len(state['adguard'])==1
    rejected(lambda:p.prepare(ag,dict(action='add',name='bad.ad.example.test',value='192.0.2.1'),('ad.example.test',)))
    rejected(lambda:p.prepare(ag,dict(action='add',name='*.example.test',value='192.0.2.1'),()))
    rejected(lambda:p.prepare(ag,dict(action='add',name='qa.example.test',type='MX',value='10 mail.example.test'),()))
    cname=p.prepare(ag,dict(action='add',name='alias.example.test',type='CNAME',value='nas.example.test.'),());assert p.commit(cname['plan_id'])['verified']
    rejected(lambda:p.prepare(ag,dict(action='add',name='alias.example.test',type='CNAME',value='nas.example.test.'),()))
    # deSEC modifies one value and preserves its sibling.
    plan=p.prepare(ds,dict(action='edit',name='www.example.test',type='A',original_value='192.0.2.10',value='192.0.2.12'),())
    assert p.commit(plan['plan_id'])['verified'];assert state['desec'][0]['records']==['192.0.2.11','192.0.2.12']
    assert any('/rrsets/www/A/' in c[0] and c[3]=='PATCH' for c in calls)
    for typ,name,value in [('TXT','_dmarc.example.test','"v=DMARC1; p=none"'),('MX','example.test','10 mail.example.test.'),('AAAA','v6.example.test','2001:db8::10')]:
        plan=p.prepare(ds,dict(action='add',name=name,type=typ,value=value),());assert p.commit(plan['plan_id'])['verified']
    rejected(lambda:p.prepare(ds,dict(action='add',name='www.example.test',type='CNAME',value='other.example.test.'),()))
    plan=p.prepare(ds,dict(action='add',name='stale.example.test',type='A',value='192.0.2.1'),())
    state['desec'][0]['records'].append('192.0.2.20');rejected(lambda:p.commit(plan['plan_id']))
    # A Caddy route cannot mutate unmanaged data or lose concurrent-change guards.
    plan=p.prepare(cd,dict(action='add',name='qa.example.test',upstream_host='192.0.2.8',upstream_port=8080,access='public'),())
    assert p.commit(plan['plan_id'])['verified'];assert len(state['caddy'])==2
    rid=state['caddy'][1]['@id'];assert state['caddy'][0]['@id']=='external-route'
    public=p.public_inventory(cd);assert all('details' not in r for r in public['rows']) and 'raw' not in public
    rejected(lambda:p.prepare(cd,dict(action='delete',name='existing.example.test',route_id='external-route'),()))
    rejected(lambda:p.prepare(cd,dict(action='add',name='private.example.test',upstream_host='192.0.2.8',upstream_port=80,access='private'),()))
    plan=p.prepare(cd,dict(action='delete',name='qa.example.test',route_id=rid),());assert p.commit(plan['plan_id'])['verified']
    assert len(state['caddy'])==1
    state['caddy'].append({'handle':[{'handler':'static_response'}]})
    rejected(lambda:p.prepare(cd,dict(action='add',name='hidden.example.test',upstream_host='192.0.2.8',upstream_port=80,access='public'),()))
    # Roles are independent, including mixed defaults and alternatives.
    for choices in [dict(local='adguard',public='cloudflare',proxy='caddy',ddns='qdm12'),dict(local='pihole',public='desec',proxy='npm',ddns='qdm12'),dict(local='adguard',public='none',proxy='none',ddns='none')]:
        assert p.compatibility(choices)['independent_choices']
    import itertools
    catalog=p.catalog()
    options={role:['none']+[x['id'] for x in catalog['providers'] if x['role']==role] for role in catalog['defaults']}
    for combination in itertools.product(*options.values()):
        assert p.compatibility(dict(zip(options,combination)))['independent_choices']
    rejected(lambda:p.compatibility(dict(local='cloudflare')))
    rejected(lambda:p.validate_config(dict(provider='zoraxy',name='Not implemented')))
    rejected(lambda:p.endpoint('http://public.example.com'))
    rejected(lambda:p.endpoint('https://user:secret@example.com'))
print('PASS: three provider fixtures, CRUD, sibling preservation, Caddy ownership/ETag, stale previews, protected names, mix-and-match roles, credential redaction.')
