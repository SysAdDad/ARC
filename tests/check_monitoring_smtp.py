"""Real TLS SMTP exchange against a disposable local relay; no external mail sent."""
import os,ssl,socket,subprocess,sys,tempfile,threading
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import monitoring as m
with tempfile.TemporaryDirectory() as folder:
 p=Path(folder);cert=p/'cert.pem';key=p/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
 client_context=ssl.create_default_context(cafile=str(cert))
 context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
 for mode in ['tls','starttls']:
  messages=[];errors=[];server=socket.socket();server.bind(('127.0.0.1',0));server.listen(1);port=server.getsockname()[1]
  def relay():
   try:
    conn,_=server.accept();conn.settimeout(8)
    if mode=='tls':conn=context.wrap_socket(conn,server_side=True)
    stream=conn.makefile('rwb',buffering=0);stream.write(b'220 localhost test relay\r\n')
    while True:
     line=stream.readline()
     if not line:break
     if line.upper().startswith(b'EHLO'):
      stream.write(b'250-localhost\r\n250 STARTTLS\r\n' if mode=='starttls' else b'250 localhost\r\n')
     elif line.upper().startswith(b'STARTTLS'):
      stream.write(b'220 Begin TLS\r\n');stream.close();conn=context.wrap_socket(conn,server_side=True);stream=conn.makefile('rwb',buffering=0)
     elif line.upper().startswith((b'MAIL',b'RCPT')):stream.write(b'250 OK\r\n')
     elif line.upper().startswith(b'DATA'):
      stream.write(b'354 End with dot\r\n');body=[]
      while True:
       chunk=stream.readline()
       if chunk==b'.\r\n':break
       body.append(chunk)
      messages.append(b''.join(body));stream.write(b'250 queued\r\n')
     elif line.upper().startswith(b'QUIT'):stream.write(b'221 bye\r\n');break
     else:stream.write(b'250 OK\r\n')
    stream.close();conn.close()
   except Exception as e:errors.append(type(e).__name__)
  t=threading.Thread(target=relay,daemon=True);t.start()
  with patch.object(m.ssl,'create_default_context',return_value=client_context):
   m.smtp_send(dict(host='localhost',port=port,security=mode,sender='arc@example.test',recipients=['admin@example.test'],username='',secret=''), 'ARC fixture alert','Health test body')
  t.join(timeout=10);server.close();assert not t.is_alive() and not errors and len(messages)==1
  assert b'Subject: ARC fixture alert' in messages[0] and b'Health test body' in messages[0]
print('PASS: real validated TLS and STARTTLS SMTP delivery to a local test relay; no external recipients.')
