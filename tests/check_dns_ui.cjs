// Execute the real form handlers with a small offline DOM; no browser or provider is contacted.
const fs=require('fs'),vm=require('vm'),assert=require('assert'),path=require('path');
(async()=>{
 const nodes=new Map(),events={};
 class Node{
  constructor(tag='div'){this.tagName=tag.toUpperCase();this.children=[];this.dataset={};this.value='';this.options=[];this.hidden=false;this.disabled=false;this.files=[];}
  append(...items){this.children.push(...items);if(this.tagName==='SELECT'){this.options=this.children;this.value=this.options[0]?.value||'';}}
  replaceChildren(...items){this.children=[];this.append(...items);}
  set innerHTML(text){this.html=text;for(const m of text.matchAll(/<([a-z]+)[^>]*\bid="([^"]+)"[^>]*>/g)){const n=new Node(m[1]);n.id=m[2];const val=m[0].match(/\bvalue="([^"]*)"/);if(val)n.value=val[1];nodes.set(n.id,n);}nodes.get('record-action').value='add';}
  get innerHTML(){return this.html;}
  addEventListener(){} after(){} scrollIntoView(){}
  querySelectorAll(selector){const all=this.children.flatMap(c=>c instanceof Node?[c,...c.querySelectorAll('*')]:[]);if(selector==='*')return all;if(selector==='[data-key]')return all.filter(n=>n.dataset.key);if(selector==='[data-raw]')return all.filter(n=>n.dataset.raw);return [];}
  querySelector(selector){return this.querySelectorAll(selector)[0]||null;}
 }
 nodes.set('dns-records',new Node());const intro=new Node(),head=new Node();
 const schemas={A:{fields:[{key:'address',label:'IPv4 address'}]},AAAA:{fields:[{key:'address',label:'IPv6 address'}]},CNAME:{fields:[{key:'target',label:'Target hostname'}]}};
 let writes=0,confirmed=false,previewBody;const capabilities={destinations:[{id:'pi1',name:'Pi-hole',provider:'pihole',scope:'local',types:['A','AAAA','CNAME']}],schemas,writable:true};
 const context={console,document:{getElementById:id=>nodes.get(id)||null,createElement:t=>new Node(t),querySelector:()=>intro,head},Option:class extends Node{constructor(text,value){super('option');this.textContent=text;this.value=value;}},location:{hash:''},window:{},addEventListener:(name,fn)=>events[name]=fn,confirmPassword:async forced=>{assert.strictEqual(forced,true);confirmed=true;return 'fixture-password';},fetch:async(url,opts)=>{let data;if(url==='/dns-record-capabilities')data=capabilities;else if(url.startsWith('/dns-record-inventory'))data={destination:capabilities.destinations[0],rows:[]};else if(url==='/dns-record-preview'){previewBody=JSON.parse(opts.body);data={plan_id:'fixture-plan',writable:true,preview:previewBody,notice:'DNS only'};}else if(url==='/dns-record-commit'){const body=JSON.parse(opts.body);assert(confirmed);assert.strictEqual(body.password,'fixture-password');assert.strictEqual(body.plan_id,'fixture-plan');writes++;data={ok:true,message:'Confirmed'};}else throw Error(url);return {ok:true,json:async()=>data};}};
 vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../dns-records.js'),'utf8'),context);await new Promise(setImmediate);await new Promise(setImmediate);
 nodes.get('record-type').value='CNAME';nodes.get('record-type').onchange();nodes.get('record-name').value='alias.example.test';const target=nodes.get('record-value-fields').querySelector('[data-key]');assert(target);target.value='target.example.test';await nodes.get('record-form').onsubmit({preventDefault(){}});
 assert(previewBody);assert.strictEqual(previewBody.type,'CNAME');assert.strictEqual(previewBody.fields.target,'target.example.test');assert.strictEqual(writes,0);assert.strictEqual(nodes.get('record-commit').disabled,false);
 await nodes.get('record-commit').onclick();assert.strictEqual(writes,1);await nodes.get('record-commit').onclick();assert.strictEqual(writes,1);
 console.log('PASS: real CNAME form serializes dynamic fields, preview makes no write, password is forced, and applied plans cannot repeat.');
})().catch(e=>{console.error(e);process.exit(1);});
