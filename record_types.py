"""Provider capabilities and validated DNS presentation data, independent of credentials."""
import ipaddress
import json
import re
import dns.rdata
import dns.rdataclass
import dns.name
import dns.exception

CF_TYPES='A AAAA CNAME MX NS OPENPGPKEY PTR TXT CAA CERT DNSKEY DS HTTPS LOC NAPTR SMIMEA SRV SSHFP SVCB TLSA URI'.split()
# deSEC's documented automatically managed DNSSEC types are deliberately excluded.
DESEC_TYPES='A AAAA AFSDB APL CAA CERT CNAME DHCID DNAME DLV EUI48 EUI64 HINFO HTTPS KX L32 L64 LOC LP MX NAPTR NID NS OPENPGPKEY PTR RP SMIMEA SPF SRV SSHFP SVCB TLSA TXT URI'.split()
FIELDS={
 'A':[('address','IPv4 address','192.0.2.10')], 'AAAA':[('address','IPv6 address','2001:db8::10')],
 'CNAME':[('target','Target hostname','server.example.com')], 'NS':[('target','Nameserver','ns.example.com')], 'PTR':[('target','Target hostname','server.example.com')],
 'MX':[('priority','Priority','10'),('target','Mail server','mail.example.com')],
 'CAA':[('flags','Flags','0'),('tag','Tag','issue'),('value','CA value','letsencrypt.org')],
 'SRV':[('priority','Priority','10'),('weight','Weight','5'),('port','Port','443'),('target','Target hostname','service.example.com')],
 'HTTPS':[('priority','Priority','1'),('target','Target (. for this hostname)','.'),('parameters','Service parameters (optional)','alpn="h2,h3"')],
 'SVCB':[('priority','Priority','1'),('target','Target hostname','service.example.com'),('parameters','Service parameters (optional)','alpn="h2" port=443')],
 'SSHFP':[('algorithm','Algorithm','4'),('fp_type','Fingerprint type','2'),('fingerprint','Fingerprint (hex)','')],
 'TLSA':[('usage','Certificate usage','3'),('selector','Selector','1'),('matching_type','Matching type','1'),('certificate','Certificate association (hex)','')],
 'SMIMEA':[('usage','Certificate usage','3'),('selector','Selector','1'),('matching_type','Matching type','1'),('certificate','Certificate association (hex)','')],
 'URI':[('priority','Priority','10'),('weight','Weight','1'),('target','URI','https://example.com/')],
 'NAPTR':[('order','Order','10'),('preference','Preference','100'),('flags','Flags','s'),('service','Service','SIP+D2U'),('regex','Regular expression (optional)',''),('replacement','Replacement hostname','.')]}
EXAMPLES={'TXT':'"verification=value"','SPF':'"v=spf1 -all"','LOC':'52 22 23 N 4 53 32 E 10m','CERT':'1 0 8 AQID','DNSKEY':'256 3 8 AQID','DS':'12345 8 2 '+'AB'*32,'OPENPGPKEY':'AQID','AFSDB':'1 host.example.com.','APL':'1:192.0.2.0/24','DHCID':'AQID','DNAME':'target.example.com.','DLV':'12345 8 2 '+'AB'*32,'EUI48':'00-11-22-33-44-55','EUI64':'00-11-22-33-44-55-66-77','HINFO':'"CPU" "OS"','KX':'10 kx.example.com.','L32':'10 192.0.2.1','L64':'10 0011:2233:4455:6677','LP':'10 lp.example.com.','NID':'10 0011:2233:4455:6677','RP':'admin.example.com. info.example.com.'}

def schema():
 return {t:{'fields':[dict(key=k,label=l,placeholder=v,optional=k in ('parameters','regex')) for k,l,v in FIELDS.get(t,[('value','DNS record value (DNS presentation format)',EXAMPLES.get(t,''))])], 'example':EXAMPLES.get(t,''),'hint':'Use an explicit hostname; wildcard publication is disabled.'} for t in sorted(set(CF_TYPES+DESEC_TYPES))}

def canonical(kind,value):
 if kind not in set(CF_TYPES+DESEC_TYPES):raise ValueError('This DNS record type is not supported by ARC.')
 if not isinstance(value,str) or not value.strip() or len(value)>65500 or any(c in value for c in '\r\n\0'):raise ValueError('Enter valid single-line DNS record data (up to 65,500 characters).')
 if kind in ('TXT','SPF') and not re.fullmatch(r'"(?:[^"\\\r\n]|\\.)*"(?:\s+"(?:[^"\\\r\n]|\\.)*")*',value.strip()):raise ValueError('Enter TXT/SPF as quoted DNS text, for example "verification=value".')
 try:
  parsed=dns.rdata.from_text(dns.rdataclass.IN,kind,value.strip(),origin=dns.name.root,relativize=False)
  wire=parsed.to_wire(origin=dns.name.root,canonicalize=True)
  return dns.rdata.from_wire(dns.rdataclass.IN,kind,wire,0,len(wire)).to_text()
 except (dns.exception.DNSException,ValueError,TypeError):raise ValueError('Invalid '+kind+' data. Check the field format and the DNS presentation example.') from None

def from_fields(kind,fields):
 if not isinstance(fields,dict):raise ValueError('Enter the record fields.')
 def v(k):
  value=fields.get(k,'')
  if not isinstance(value,str) or any(c in value for c in '\r\n\0'):raise ValueError('Invalid record field.')
  return value.strip()
 def q(k):return json.dumps(v(k),ensure_ascii=False)
 for k in ('target','replacement'):
  if k in fields and kind!='URI' and not re.fullmatch(r'[A-Za-z0-9_.-]+',v(k)):raise ValueError('Enter an explicit hostname without spaces, wildcards, URLs or comments.')
 if kind in ('A','AAAA'):value=v('address')
 elif kind in ('CNAME','NS','PTR'):value=v('target')
 elif kind=='MX':value=v('priority')+' '+v('target')
 elif kind=='CAA':value=v('flags')+' '+v('tag')+' '+q('value')
 elif kind=='SRV':value=' '.join(v(k) for k in ('priority','weight','port','target'))
 elif kind in ('HTTPS','SVCB'):value=v('priority')+' '+v('target')+' '+v('parameters')
 elif kind=='SSHFP':value=' '.join(v(k) for k in ('algorithm','fp_type','fingerprint'))
 elif kind in ('TLSA','SMIMEA'):value=' '.join(v(k) for k in ('usage','selector','matching_type','certificate'))
 elif kind=='URI':value=v('priority')+' '+v('weight')+' '+q('target')
 elif kind=='NAPTR':value=' '.join([v('order'),v('preference'),q('flags'),q('service'),q('regex'),v('replacement')])
 else:value=v('value')
 return canonical(kind,value)

def cf_payload(name,kind,value,ttl=1,proxied=False):
 value=canonical(kind,value);r=dns.rdata.from_text('IN',kind,value,origin=dns.name.root,relativize=False)
 result={'name':name,'type':kind,'ttl':ttl}
 if kind=='MX':result.update(content=str(r.exchange).rstrip('.'),priority=r.preference)
 elif kind=='URI':result.update(priority=r.priority,data={'weight':r.weight,'target':r.target.decode('utf-8')})
 elif kind=='TXT':result['content']=''.join(v.decode('utf-8') for v in r.strings)
 elif kind=='SRV':result['data']={'priority':r.priority,'weight':r.weight,'port':r.port,'target':str(r.target).rstrip('.') or '.'}
 elif kind=='CAA':result['data']={'flags':r.flags,'tag':r.tag.decode(),'value':r.value.decode()}
 elif kind in ('HTTPS','SVCB'):
  parts=value.split(' ',2);result['data']={'priority':r.priority,'target':str(r.target),'value':parts[2] if len(parts)>2 else ''}
 else:result['content']=value.rstrip('.') if kind in ('CNAME','NS','PTR') else value
 if kind in ('A','AAAA','CNAME'):result['proxied']=bool(proxied)
 return result

def cf_value(row):
 kind=row['type'];value=row.get('content','')
 if kind=='MX':value=str(row.get('priority',0))+' '+value
 if kind=='TXT' and not value.startswith(chr(34)):
  chunks=[];part=''
  for c in value:
   if len((part+c).encode())>255:chunks.append(json.dumps(part,ensure_ascii=False));part=''
   part+=c
  chunks.append(json.dumps(part,ensure_ascii=False));value=' '.join(chunks)
 if not value and row.get('data'):
  d=row['data']
  if kind=='URI':value=str(row.get('priority',0))+' '+str(d['weight'])+' '+json.dumps(d['target'],ensure_ascii=False)
  elif kind=='SRV':value=' '.join(str(d[k]) for k in ('priority','weight','port','target'))
  elif kind=='CAA':value=str(d['flags'])+' '+d['tag']+' '+json.dumps(d['value'])
  elif kind in ('HTTPS','SVCB'):value=str(d['priority'])+' '+d['target']+' '+d.get('value','')
 try:return canonical(kind,value)
 except ValueError:return value
