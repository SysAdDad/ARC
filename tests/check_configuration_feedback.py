"""Connection result and DDNS setup regression checks; fixture services only."""
import base64, importlib.util, json, os, tempfile
from pathlib import Path
from threading import Thread
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.update(DEMO="0", LIVE_WRITE="0", EDITOR_PASSWORD="fixture-admin", PIHOLES="[]", CF_ZONES="{}")
import app
class Fixture(BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path=="/denied":self.send_response(401);self.end_headers();return
  self.send_response(200);self.end_headers()
  self.wfile.write(b'<table><tr><td data-label="Domain">qa.example.test</td><td data-label="Provider">Cloudflare</td><td data-label="IP Version">ipv4</td><td data-label="Current IP">192.0.2.10</td><td data-label="Update Status">Up to date</td></tr></table>' if self.path=="/" else b'not an updater')
 def log_message(self,*args):pass
with tempfile.TemporaryDirectory() as tmp:
 app.AUDIT_DB=str(Path(tmp)/"audit.sqlite3")
 app.DDNS_CONNECTION=Path(tmp)/"ddns-connection.json";app.CONNECTIONS=Path(tmp)/"connections.json"
 fixture=ThreadingHTTPServer(("127.0.0.1",0),Fixture);t=Thread(target=fixture.serve_forever,daemon=True);t.start()
 server=ThreadingHTTPServer(("127.0.0.1",0),app.Handler);w=Thread(target=server.serve_forever,daemon=True);w.start()
 base="http://127.0.0.1:"+str(server.server_address[1]);url="http://127.0.0.1:"+str(fixture.server_address[1])+"/"
 def req(data,auth=True):
  headers={"Content-Type":"application/json"}
  if auth:headers["Authorization"]="Basic "+base64.b64encode(b"admin:fixture-admin").decode()
  try:
   with urlopen(Request(base+"/ddns-connection",data=json.dumps(data).encode(),headers=headers)) as r:return r.status,json.load(r)
  except HTTPError as e:
   raw=e.read();return e.code,json.loads(raw) if raw else {}
 try:
  data=dict(status_url=url,enrollment_host="",save=False,password="fixture-admin")
  assert req(data,False)[0]==401 and req({**data,"password":"wrong"})[0]==403
  code,result=req(data);assert code==200 and result["ok"] and not result["saved"] and result["count"]==1
  assert not app.DDNS_CONNECTION.exists()
  code,result=req({**data,"save":True});assert result["saved"] and not result["helper_ready"]
  assert app.DDNS_CONNECTION.stat().st_mode & 0o777==0o600
  before=app.DDNS_CONNECTION.read_bytes()
  assert app.ddns_connection_info()["status_url"]==url and len(app.ddns_status()["rows"])==1
  for path in ["denied","invalid"]:
   code,result=req({**data,"status_url":url+path,"save":True});assert code==200 and not result["ok"] and not result["saved"]
   assert app.DDNS_CONNECTION.read_bytes()==before
  assert "HTTP 401" in req({**data,"status_url":url+"denied"})[1]["error"]
  for fields in [dict(status_url="file:///etc/passwd"),dict(status_url="http://user:secret@localhost/"),dict(enrollment_host="-oProxyCommand=bad"),dict(enrollment_host="user@host;bad")]:
   assert req({**data,**fields})[0]==400
   assert app.DDNS_CONNECTION.read_bytes()==before
  # Successful/failed tests label the user's display name and preserve saved credentials.
  rows=[dict(name="Office DNS",url="http://192.0.2.1",password="fixture-secret")]
  with patch.object(app,"pihole",return_value=[]):
   result=app.save_connections(dict(password="fixture-admin",piholes=rows,save=True))
   assert result["saved"] and result["checks"][0]["name"]=="Office DNS" and result["checks"][0]["ok"]
  old=app.CONNECTIONS.read_bytes()
  with patch.object(app,"pihole",side_effect=HTTPError("http://fixture",403,"Forbidden",{},None)):
   result=app.save_connections(dict(password="fixture-admin",save=True))
   assert not result["saved"] and not result["checks"][0]["ok"] and "403" in result["checks"][0]["detail"]
   assert app.CONNECTIONS.read_bytes()==old and "fixture-secret" not in json.dumps(result)
 finally:server.shutdown();server.server_close();w.join();fixture.shutdown();fixture.server_close();t.join()
print("PASS: DDNS auth, test-only rollback, private persistence, status reads, failed-save preservation, validation, readable pass/fail diagnostics.")
