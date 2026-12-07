import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
"""Exercise sample CRUD and stale edit protection without contacting DNS providers."""
import importlib.util
import os
from pathlib import Path
os.environ.update(DEMO='1',LIVE_WRITE='0',EDITOR_PASSWORD='demo')
spec=importlib.util.spec_from_file_location('arc_demo',Path(__file__).resolve().parents[1]/'app.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
target='cloudflare:example.test'
def change(action,name,address='192.0.2.90',**kw):
    a.demo_change(dict(destination=target,action=action,name=name,address=address,**kw))
change('add','qa.example.test',expected='',enroll=True)
change('edit','renamed.example.test','192.0.2.91',original_name='qa.example.test',expected='192.0.2.90')
assert ('renamed.example.test','192.0.2.91','A') in a.DEMO_ROWS[target]
assert 'renamed.example.test' in a.DEMO_DDNS and 'qa.example.test' not in a.DEMO_DDNS
for name,expected in [('renamed.example.test','192.0.2.90'),('www.example.test','192.0.2.91')]:
    try: change('edit',name,original_name='renamed.example.test',expected=expected)
    except ValueError: pass
    else: raise AssertionError('Stale edit or rename collision accepted')
a.demo_settings({'action':'unenroll','zone':'example.test','name':'renamed.example.test'})
change('delete','renamed.example.test',expected='192.0.2.91')
assert not any(n=='renamed.example.test' for n,_,_ in a.DEMO_ROWS[target])
assert 'renamed.example.test' not in a.DEMO_DDNS
print('PASS: demo create, rename, DDNS tracking migration, stale edit rejection, collision rejection, delete.')
