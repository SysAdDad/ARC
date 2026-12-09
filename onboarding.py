"""Installation-local setup progress. This module never changes provider data."""
import json
import os
from pathlib import Path
import tempfile

STATE = Path('/state/setup-progress.json')

def read(configured=False, demo=False):
    if demo or os.getenv('ARC_SETUP_WIZARD','auto')=='0':
        return {'active':False,'step':0,'complete':False,'choices':{}}
    if STATE.exists():
        data=json.loads(STATE.read_text())
        return {**data,'active':not data.get('complete',False)}
    return {'active':os.getenv('ARC_SETUP_WIZARD')=='1' or not configured,
            'step':0,'complete':False,'choices':{}}

def save(change, registry):
    step=change.get('step')
    if type(step) is not int or not 0<=step<=3:raise ValueError('Choose a valid setup step.')
    complete=change.get('complete',False)
    if type(complete) is not bool or complete and step!=3:raise ValueError('Review setup before finishing.')
    choices=change.get('choices',{})
    if not isinstance(choices,dict) or set(choices)-set(registry['defaults']):raise ValueError('Choose a valid service category.')
    by_id={p['id']:p for p in registry['providers']}
    for role,value in choices.items():
        if value!='none' and (value not in by_id or by_id[value]['role']!=role):raise ValueError('Choose a service in the correct category.')
    data={'step':step,'complete':complete,'choices':choices}
    STATE.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(dir=STATE.parent,prefix='.setup-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(data,f)
        os.replace(name,STATE)
    finally:
        if os.path.exists(name):os.unlink(name)
    return {**data,'active':not complete}
