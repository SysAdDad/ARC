// First-run guidance reuses the real connection forms and their existing validation.
(async()=>{
  let state,step=0,choices={},busy=false,reviewReady=false;
  const steps=[['Welcome to ARC','Set up the services you already run. You can use any compatible combination, connect one service at a time, or leave connections for later.'],['Choose your services','Choose each role independently below, then use Review my choices to see requirements and beta limits. These choices do not deploy services or save credentials.'],['Connect your services','Use Configuration to import your completed connection CSVs or Cloudflare zone JSON. Enter credentials in Connections and use Test and save. For AdGuard Home, Caddy or deSEC, use the Alternative services button. Unsaved fields are not saved by Next.'],['Review your setup','Review saved connections below. A saved connection is not proof that DNS, public access, certificates or write permissions work. Finishing setup does not enable writes or synchronize records.']];
  const root=document.createElement('section');root.className='panel';root.id='setup-wizard';root.hidden=true;root.setAttribute('aria-label','ARC setup wizard');
  const progress=document.createElement('p'),title=document.createElement('h2'),intro=document.createElement('p'),body=document.createElement('div'),actions=document.createElement('div'),message=document.createElement('p');actions.className='toolbar';message.setAttribute('role','status');
  const back=document.createElement('button'),next=document.createElement('button'),alternatives=document.createElement('button');back.type=next.type=alternatives.type='button';back.textContent='Back';alternatives.textContent='Alternative services';
  actions.append(back,next,alternatives);root.append(progress,title,intro,body,actions,message);document.querySelector('main').prepend(root);
  async function request(path,data){const r=await fetch(path,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{});const value=await r.json();if(!r.ok)throw Error(value.error||'Setup could not be saved.');return value;}
  function capture(){for(const el of document.querySelectorAll('#provider-role-choices select'))choices[el.dataset.role]=el.value;}
  function applyChoices(){for(const el of document.querySelectorAll('#provider-role-choices select'))if(choices[el.dataset.role])el.value=choices[el.dataset.role];}
  function route(hash){if(location.hash!==hash)location.hash=hash;else showSection();}
  function chrome(){
    document.querySelector('nav').hidden=!!state?.active;
    document.querySelector('.workspace-intro').hidden=!!state?.active;
    if(state?.active&&(step===0||step===3))for(const link of sectionLinks)document.getElementById(link.hash.slice(1)).hidden=true;
  }
  addEventListener('hashchange',chrome);
  async function render(){
    root.hidden=!state.active;chrome();if(!state.active)return;
    progress.textContent='Setup · Step '+(step+1)+' of 4';title.textContent=steps[step][0];intro.textContent=steps[step][1];body.replaceChildren();message.textContent='';back.disabled=step===0;next.textContent=step===3?'Finish setup':step===0?'Start setup':'Next';alternatives.hidden=step!==2;
    route(step===1?'#provider-setup':'#admin-settings');
    if(step===0){const p=document.createElement('p');p.textContent='Your administrator login is configured in the container environment. No service connections are required to finish. Writes remain controlled by your deployment settings. Automatic synchronization stays off.';body.append(p);}
    if(step===1)applyChoices();
    if(step===3){
      next.disabled=true;reviewReady=false;
      try{const r=await request('/setup-status');const ul=document.createElement('ul');for(const line of r.summary){const li=document.createElement('li');li.textContent=line;ul.append(li);}body.append(ul);const p=document.createElement('p');p.textContent=r.live_write?'Provider writes are enabled in this deployment. Existing preview and administrator-confirmation controls still apply.':'Provider writes are disabled. You can inspect saved inventories after setup.';body.append(p);reviewReady=true;next.disabled=false;}
      catch(e){message.textContent=e.message;}
    }
    chrome();root.scrollIntoView({block:'start'});
  }
  async function move(target,complete=false){if(busy||(complete&&!reviewReady))return;busy=true;back.disabled=next.disabled=true;capture();try{state=await request('/setup-progress',{step:target,complete,choices});step=state.step;if(complete){root.hidden=true;chrome();route('#create-service');}else await render();}catch(e){message.textContent=e.message;}finally{busy=false;back.disabled=step===0;next.disabled=step===3&&!reviewReady;}}
  back.onclick=()=>move(step-1);next.onclick=()=>move(Math.min(step+1,3),step===3);alternatives.onclick=()=>route('#provider-setup');
  addEventListener('arc-provider-ready',applyChoices);
  try{const r=await request('/setup-status');state=r;step=r.step;choices=r.choices||{};await render();}catch(e){root.hidden=false;title.textContent='Setup is unavailable';intro.textContent='Your saved data has not been changed. Refresh to retry, or use Settings to connect services.';message.textContent=e.message;actions.hidden=true;}
})();
