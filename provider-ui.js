

// Provider connections have independent identities; choices never imply migration.
let providerSample=true, providerCatalog=null, providerConnections=[], providerRows=[], providerActive=null, providerSelectedRow=null, providerPlan=null;
const providerImplemented=new Set(['adguard','caddy','desec']);
const providerNode=id=>document.getElementById(id);
async function providerRequest(path,data){
  const response=await fetch(path,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  const result=await response.json();if(!response.ok)throw Error(result.error||'Provider request failed.');return result;
}
function providerDefinition(id){return providerCatalog?.providers.find(p=>p.id===id);}
function providerMessage(id,error){if(id==='provider-connection-status')connectionResult(id,error instanceof Error?'fail':'pass',(error instanceof Error?'Failed: ':'✓ ')+(error?.message||error));else providerNode(id).textContent=error?.message||error;}
function providerInvalidate(){providerPlan=null;providerNode('provider-commit').disabled=true;providerNode('provider-preview').textContent='';}
function providerRenderFields(){
  const kind=providerNode('provider-kind').value,definition=providerDefinition(kind),ready=providerImplemented.has(kind);
  providerNode('provider-notes').textContent=definition?definition.notes+' Status: '+definition.status+'.'+(definition.status==='experimental'?' Not yet tested against live installations; beta feedback is encouraged.':'')+(definition.status==='existing'?' Use Settings for this existing connection.':''):'';
  providerNode('provider-docs').href=definition?.docs||'#';
  providerNode('provider-required').textContent='Have ready: '+(definition?.required.join(' · ')||'');
  providerNode('provider-connection-fields').hidden=!ready;
  providerNode('provider-name').required=ready;
  providerNode('provider-url-field').hidden=kind==='desec';providerNode('provider-url').required=ready&&kind!=='desec';
  providerNode('provider-user-field').hidden=kind==='desec';providerNode('provider-user').required=kind==='adguard';providerNode('provider-user').placeholder=kind==='caddy'?'Optional gateway username':'AdGuard Home username';
  providerNode('provider-secret-field').hidden=!ready;
  for(const name of ['zones','server','private'])providerNode('provider-'+name+'-field').hidden=kind===(name==='zones'?'desec':'caddy')?false:true;
  providerNode('provider-server').required=kind==='caddy';providerNode('provider-private').required=kind==='caddy';
  providerNode('provider-test').disabled=providerNode('provider-save').disabled=!ready||providerSample;
  providerNode('provider-disconnect').disabled=!providerNode('provider-saved').value;
}
function providerConnectionData(){return {id:providerNode('provider-saved').value||undefined,provider:providerNode('provider-kind').value,name:providerNode('provider-name').value,url:providerNode('provider-url').value,username:providerNode('provider-user').value,secret:providerNode('provider-secret').value,zones:providerNode('provider-zones').value.split(/[\s,]+/).filter(Boolean),server:providerNode('provider-server').value,private_admin_confirmed:providerNode('provider-private').checked};}
async function providerLoadConnections(){
  const result=await providerRequest('/provider-connections');providerConnections=result.connections;providerSample=result.demo;providerRenderFields();
  const saved=providerNode('provider-saved'),prev=saved.value;saved.replaceChildren(new Option('New connection',''),...providerConnections.map(c=>new Option(c.name+' — '+c.provider,c.id)));saved.value=prev;
  const inv=providerNode('provider-inventory-connection'),old=inv.value;inv.replaceChildren(new Option('Choose connection',''),...providerConnections.map(c=>new Option(c.name+' — '+c.provider,c.id)));inv.value=old;
  providerNode('provider-connection-status').textContent=result.demo?'Sample environment: real provider credentials and connections are disabled. Choose combinations above to review onboarding requirements.':'';
  if(result.demo){providerNode('provider-test').disabled=providerNode('provider-save').disabled=true;}
}
function providerResetForm(){for(const id of ['name','url','user','secret','zones','server'])providerNode('provider-'+id).value='';providerNode('provider-private').checked=false;}
providerNode('provider-kind').onchange=()=>{providerNode('provider-saved').value='';providerResetForm();providerRenderFields();};
providerNode('provider-saved').onchange=()=>{
  providerInvalidate();providerResetForm();const c=providerConnections.find(c=>c.id===providerNode('provider-saved').value);
  if(c){providerNode('provider-kind').value=c.provider;for(const [key,id] of [['name','name'],['url','url'],['username','user'],['server','server']])providerNode('provider-'+id).value=c[key]||'';providerNode('provider-zones').value=(c.zones||[]).join('\n');providerNode('provider-private').checked=c.private_admin_confirmed===true;}
  providerRenderFields();
};
providerNode('provider-test').onclick=async()=>{const button=providerNode('provider-test');button.disabled=true;try{const r=await providerRequest('/provider-test',providerConnectionData());providerMessage('provider-connection-status','Read access verified: '+r.record_count+' record/route entries. No provider writes were tested.');}catch(e){providerMessage('provider-connection-status',e);}finally{button.disabled=providerSample;}};
providerNode('provider-connection-form').onsubmit=async event=>{event.preventDefault();const button=providerNode('provider-save');if(button.disabled)return;button.disabled=true;try{const password=await confirmPassword();if(password===null)return;const r=await providerRequest('/provider-save',{...providerConnectionData(),password});await providerLoadConnections();providerMessage('provider-connection-status',r.connection.name+' connected; read access verified. Provider writes were not tested.');providerNode('provider-saved').value=r.connection.id;}catch(e){providerMessage('provider-connection-status',e);}finally{providerNode('provider-secret').value='';button.disabled=providerSample;}};
providerNode('provider-disconnect').onclick=async()=>{const id=providerNode('provider-saved').value;if(!id||!confirm('Disconnect this ARC connection? Records and routes on the service remain unchanged.'))return;try{const password=await confirmPassword();if(password===null)return;await providerRequest('/provider-disconnect',{id,password});providerNode('provider-saved').value='';providerResetForm();await providerLoadConnections();providerInvalidate();providerRows=[];providerActive=null;providerNode('provider-inventory').replaceChildren();providerMessage('provider-connection-status','Disconnected. Provider data was preserved.');}catch(e){providerMessage('provider-connection-status',e);}};
function providerRenderRows(){
  const target=providerNode('provider-inventory');target.replaceChildren();const filter=providerNode('provider-filter').value.toLowerCase();
  const rows=providerRows.filter(r=>(r.name+' '+r.type+' '+r.value).toLowerCase().includes(filter));
  if(!rows.length){target.textContent='No matching records or routes.';return;}
  const table=document.createElement('table'),thead=document.createElement('thead'),tr=document.createElement('tr');
  for(const label of ['Hostname','Type','Value / upstream','Actions']){const th=document.createElement('th');th.textContent=label;tr.append(th);}thead.append(tr);table.append(thead);
  const body=document.createElement('tbody');for(const r of rows){const row=document.createElement('tr');for(const value of [r.name,r.type,r.value]){const td=document.createElement('td');td.textContent=value;row.append(td);}const td=document.createElement('td');
    if(r.editable){for(const action of (providerActive.provider==='caddy'?['delete']:['edit','delete'])){const b=document.createElement('button');b.type='button';b.textContent=action==='edit'?'Edit value':'Delete';b.onclick=()=>{providerSelectedRow=r;providerNode('provider-action').value=action;providerNode('provider-change-name').value=r.name;providerNode('provider-record-type').value=r.type;providerNode('provider-change-value').value=r.value;providerNode('provider-ttl').value=r.ttl||3600;providerInvalidate();providerMutationFields();providerNode('provider-mutation').open=true;};td.append(b);}}
    else td.textContent='Read-only / unmanaged';row.append(td);body.append(row);
  }table.append(body);target.append(table);
}
function providerMutationFields(){
  const c=providerActive,action=providerNode('provider-action').value,isCaddy=c?.provider==='caddy';
  providerNode('provider-type-field').hidden=isCaddy;providerNode('provider-value-field').hidden=isCaddy||action==='delete';providerNode('provider-upstream-fields').hidden=!isCaddy||action==='delete';providerNode('provider-ttl-field').hidden=c?.provider!=='desec'||action!=='add';
  providerNode('provider-change-name').readOnly=action!=='add';providerNode('provider-record-type').disabled=action!=='add';
}
providerNode('provider-filter').oninput=providerRenderRows;
providerNode('provider-action').onchange=()=>{providerSelectedRow=null;providerInvalidate();providerMutationFields();};
providerNode('provider-change-form').addEventListener('input',providerInvalidate);
providerNode('provider-inventory-connection').onchange=()=>{providerActive=null;providerRows=[];providerSelectedRow=null;providerInvalidate();providerNode('provider-inventory').replaceChildren();};
providerNode('provider-refresh').onclick=async()=>{try{const id=providerNode('provider-inventory-connection').value;if(!id)throw Error('Choose a saved connection.');const result=await providerRequest('/provider-inventory?id='+encodeURIComponent(id));providerActive=result.connection;providerRows=result.rows;providerSelectedRow=null;providerInvalidate();const types=providerActive.provider==='desec'?(window.arcPublicRecordTypes||['A','AAAA','CNAME','MX','TXT']):['A','AAAA','CNAME'];providerNode('provider-record-type').replaceChildren(...types.map(t=>new Option(t,t)));providerNode('provider-action').replaceChildren(...(providerActive.provider==='caddy'?['add','delete']:['add','edit','delete']).map(a=>new Option(a==='edit'?'Edit value':a[0].toUpperCase()+a.slice(1),a)));providerMutationFields();providerRenderRows();providerMessage('provider-inventory-status',providerActive.name+' · '+providerRows.length+' entries read.');}catch(e){providerMessage('provider-inventory-status',e);}};
providerNode('provider-change-form').onsubmit=async event=>{event.preventDefault();try{if(!providerActive)throw Error('Read the selected connection inventory first.');const action=providerNode('provider-action').value;if(action!=='add'&&!providerSelectedRow)throw Error('Choose Edit or Delete on an inventory row.');const change={action,name:providerNode('provider-change-name').value,type:providerNode('provider-record-type').value,value:providerNode('provider-change-value').value,original_value:providerSelectedRow?.value||'',route_id:providerSelectedRow?.route_id,ttl:providerSelectedRow?.ttl||Number(providerNode('provider-ttl').value),upstream_host:providerNode('provider-upstream-host').value,upstream_port:Number(providerNode('provider-upstream-port').value),upstream_scheme:'http',access:'public'};const result=await providerRequest('/provider-preview',{id:providerActive.id,change});providerPlan=result.plan_id;providerNode('provider-preview').textContent=JSON.stringify(result.preview,null,2)+'\n'+result.notice;providerNode('provider-commit').disabled=!inventory?.live_write;providerMessage('provider-change-status',inventory?.live_write?'Review the exact change, then commit within five minutes.':'Preview only: provider writes are disabled for this installation.');}catch(e){providerInvalidate();providerMessage('provider-change-status',e);}};
providerNode('provider-commit').onclick=async()=>{if(!providerPlan||!inventory?.live_write)return;const button=providerNode('provider-commit');button.disabled=true;try{const password=inventory.require_password?await confirmPassword():'';if(password===null)return;const result=await providerRequest('/provider-commit',{plan_id:providerPlan,password});providerInvalidate();await providerNode('provider-refresh').onclick();providerMessage('provider-change-status',result.message);}catch(e){providerInvalidate();providerMessage('provider-change-status',e);}};
providerNode('provider-review').onclick=async()=>{try{const choices={};for(const select of providerNode('provider-role-choices').querySelectorAll('select'))choices[select.dataset.role]=select.value;const result=await providerRequest('/provider-compatibility',{choices});const box=providerNode('provider-compatibility');box.replaceChildren();const ul=document.createElement('ul');for(const row of result.services){const li=document.createElement('li');li.textContent=row.provider+' — '+row.status+(row.status==='experimental'?' (live-service testing pending; feedback welcome)':'')+'. Required: '+row.required.join('; ')+'. '+row.notes;const definition=providerCatalog.providers.find(p=>p.name===row.provider);const open=document.createElement('button');open.type='button';open.textContent=definition.status==='experimental'?'Connection setup':'Setup requirements';open.onclick=()=>{providerNode('provider-kind').value=definition.id;providerNode('provider-saved').value='';providerResetForm();providerRenderFields();providerNode('provider-kind').focus();};li.append(' ',open);ul.append(li);}box.append(ul);for(const warning of result.warnings){const p=document.createElement('p');p.className='note';p.textContent=warning;box.append(p);}const p=document.createElement('p');p.textContent='Choices are independent. This review did not save credentials or change any service. Automatic synchronization is disabled.';box.append(p);}catch(e){providerMessage('provider-compatibility',e);}};
(async()=>{try{providerCatalog=await providerRequest('/provider-catalog');providerDeploymentSetup();const choices=providerNode('provider-role-choices');for(const [role,label] of Object.entries({local:'Internal DNS',public:'Public DNS',proxy:'Reverse proxy',ddns:'Dynamic DNS'})){const field=document.createElement('label');field.append(label+' ');const select=document.createElement('select');select.dataset.role=role;select.onchange=()=>providerNode('provider-compatibility').replaceChildren();select.append(new Option('None / skip','none'),...providerCatalog.providers.filter(p=>p.role===role).map(p=>new Option(p.name+(p.status==='planned'?' (planned)':p.status==='experimental'?' (experimental)':''),p.id)));select.value=providerCatalog.defaults[role];field.append(select);choices.append(field);}providerNode('provider-kind').replaceChildren(...providerCatalog.providers.map(p=>new Option(p.name+' — '+p.status,p.id)));providerNode('provider-kind').value='adguard';providerRenderFields();await providerLoadConnections();dispatchEvent(new Event('arc-provider-ready'));}catch(e){providerMessage('provider-connection-status',e);}})();


// Hosting choice is independent of DNS/proxy providers; it never grants host access.
function providerDeploymentSetup(){
  const data=providerCatalog.deployment;if(!data)return;
  const section=document.createElement('div');section.className='provider-onboarding';
  const heading=document.createElement('h3');heading.textContent='Run ARC your way';section.append(heading);
  const note=document.createElement('p');note.textContent='Choose how you run ARC. Any hosting choice can be used with your DNS, proxy and DDNS services. ARC connects services you already run.';section.append(note);
  const label=document.createElement('label');label.textContent='Container manager ';
  const select=document.createElement('select');select.id='deployment-choice';select.setAttribute('aria-label','Container manager');
  for(const item of data.options)select.append(new Option(item.name,item.id));select.value=data.default;
  try{const saved=localStorage.getItem('arc-deployment-choice');if(data.options.some(x=>x.id===saved))select.value=saved;}catch(_){}
  label.append(select);section.append(label);
  const detail=document.createElement('p'),required=document.createElement('ul'),links=document.createElement('p');
  const docs=document.createElement('a');docs.textContent='Manager documentation';docs.target='_blank';docs.rel='noopener noreferrer';
  const guide=document.createElement('a');guide.textContent='ARC installation guide';guide.href='https://github.com/SysAdDad/ARC/blob/main/DEPLOYMENT-OPTIONS.md';guide.target='_blank';guide.rel='noopener noreferrer';
  links.append(docs,' · ',guide);section.append(detail,required,links);
  const disclosure=document.createElement('p');disclosure.className='note';disclosure.textContent=data.validation;section.append(disclosure);
  const status=document.createElement('p');status.className='note';status.textContent='This choice is saved only in this browser. It does not deploy, reconnect or migrate ARC.';section.append(status);
  function render(){const option=data.options.find(x=>x.id===select.value);detail.textContent=option.notes;required.replaceChildren();for(const value of option.required){const li=document.createElement('li');li.textContent=value;required.append(li);}docs.href=option.docs;}
  select.onchange=()=>{render();try{localStorage.setItem('arc-deployment-choice',select.value);}catch(_){status.textContent='Browser storage is unavailable; this choice will reset when you reload.';}};
  render();const choices=providerNode('provider-role-choices');const anchor=choices.closest('details')||choices.parentElement;anchor.before(section);
}

fetch("/dns-record-capabilities").then(r=>r.json()).then(d=>{window.arcPublicRecordTypes=d.destinations.find(x=>x.provider==="desec")?.types;}).catch(()=>{});
