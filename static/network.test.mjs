import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// NET-01, NET-04, NET-06, POR-03: exercise the shipped network handlers.
function page(fetch) {
 const elements=new Map();
 const element=()=>({value:'',checked:false,disabled:false,children:[],dataset:{},textContent:'',style:{},
  appendChild(child){this.children.push(child);},setAttribute(k,v){this[k]=v;},addEventListener(k,fn){this[k]=fn;},querySelectorAll(){return [];},focus(){}});
 const document={createElement:element,querySelectorAll:()=>[],getElementById(id){if(!elements.has(id))elements.set(id,element());return elements.get(id);}};
 let ready,gateOptions;
 const messages=[];
 const U={authHeaders:()=>({}),authGate(fn,options){ready=fn;gateOptions=options;},show(el){el.hidden=false;},hide(el){el.hidden=true;},ruleEffect:()=> 'Block matching requests.',
  clearMsg(el){el.textContent='';},showMsg(el,text,type){el.textContent=text;messages.push({text,type});}};
 runInNewContext(readFileSync(new URL('./network.js',import.meta.url),'utf8'),{document,window:{ublproxy:U},fetch,setTimeout(){},URLSearchParams,location:{search:''}});
 return {elements,messages,ready,gateOptions};
}
const state={revision:3,appliedRevision:3,rules:[],subscriptions:[],exclusions:[],sources:[],offerSubscriptions:false};
for(const failure of ['http','connection']) {
 test(`network ${failure} save failure preserves draft and requires reload`,async()=>{
  const requests=[];
  const p=page(async(path,options)=>{
   if(options?.method==='POST') { requests.push(JSON.parse(options.body)); if(failure==='connection')throw Error('offline');return {ok:false,status:409,json:async()=>({error:'settings changed'})}; }
   return {ok:true,json:async()=>path.includes('/history')?[]:state};
  });
  await p.ready();
  p.elements.get('network-rule').value='||ads.example^';
  await p.elements.get('network-save-rule').click();
  assert.equal(requests[0].revision,3);
  assert.equal(p.elements.get('network-rule').value,'||ads.example^');
  assert.ok(p.messages.some(m=>m.type==='error' && /reload/i.test(m.text)));
 });
}
test('new installation offers unchecked suggestions and never subscribes on load',async()=>{
 const methods=[];
 const p=page(async(path,options)=>{methods.push(options?.method||'GET');return {ok:true,json:async()=>path.includes('/history')?[]:{...state,offerSubscriptions:true}};});
 await p.ready();
 assert.equal(p.gateOptions.requireAdmin,true);
 assert.ok(methods.every(m=>m==='GET'));
 assert.equal(p.elements.get('network-first-run').hidden,false);
 const html=readFileSync(new URL('./network.gohtml',import.meta.url),'utf8');
 assert.doesNotMatch(html,/<input[^>]*\bchecked\b/);
 assert.match(html,/Choose none/);
 assert.match(html,/Decide later/);
});
test('network load failures stay distinct from empty lists',async()=>{
 const p=page(async()=>({ok:false,status:503,json:async()=>({error:'offline'})}));
 await p.ready();
 assert.ok(p.messages.some(m=>m.type==='error' && /load/i.test(m.text)));
});

test('first-run selections and completion use one atomic request',async()=>{
 const writes=[];const p=page(async(path,options)=>{if(options?.method)writes.push({path,body:JSON.parse(options.body),method:options.method});return {ok:true,json:async()=>path.includes('/history')?[]:{...state,offerSubscriptions:true}};});
 await p.ready();p.elements.get('network-suggestions').querySelectorAll=()=>[{checked:true,disabled:false,dataset:{url:'https://one.example/list',name:'One'}},{checked:true,disabled:false,dataset:{url:'https://two.example/list',name:'Two'}}];
 await p.elements.get('network-enable-selected').click();
 assert.equal(writes.length,1);assert.equal(writes[0].path,'/api/network/onboarding');assert.equal(writes[0].body.onboarding,'complete');assert.equal(writes[0].body.subscriptions.length,2);
});
