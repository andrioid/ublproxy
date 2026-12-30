import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// NET-08, SEC-04: no scope is selected implicitly and a draft is never saved by preparing it.
function editor(fetch) {
 const elements=new Map();const messages=[];
 const element=()=>({value:'',children:[],textContent:'',disabled:false,appendChild(c){this.children.push(c);},addEventListener(k,fn){this[k]=fn;},setAttribute(){},focus(){},scrollIntoView(){}});
 const document={createElement:element,getElementById(id){if(!elements.has(id))elements.set(id,element());return elements.get(id);}};
 const window={ublproxy:{authHeaders:()=>({}),show(e){e.hidden=false;},hide(e){e.hidden=true;},clearMsg(e){e.textContent='';},showMsg(e,text,type){e.textContent=text;messages.push({text,type});}}};
 runInNewContext(readFileSync(new URL('./activity-editor.js',import.meta.url),'utf8'),{window,document,fetch});
 return {elements,messages,open:window.ublproxyActivityEditor.open};
}
test('activity requires explicit scope and preparation makes no mutation',async()=>{
 const calls=[];
 const p=editor(async(path,options)=>{calls.push({path,body:JSON.parse(options.body)});return {ok:true,json:async()=>({scope:'network',action:'block',rule:'||example.test^',effect:'All paths',revision:4})};});
 p.open({id:1,host:'example.test',type:'allowed',sources:[]});
 await p.elements.get('activity-editor-preview').click();
 assert.equal(calls.length,0);
 p.elements.get('activity-editor-scope').value='network';
 await p.elements.get('activity-editor-preview').click();
 assert.equal(calls.length,1);assert.equal(calls[0].path,'/api/network/draft');
 assert.equal(p.elements.get('activity-editor-rule').value,'||example.test^');
 assert.ok(p.messages.every(m=>!/applied/i.test(m.text)));
});
test('failed activity save preserves the reviewed draft and reports uncertainty',async()=>{
 const p=editor(async(path)=>path.endsWith('/draft')?{ok:true,json:async()=>({scope:'network',action:'block',rule:'||example.test^',effect:'All paths',revision:4})}:{ok:false,status:409,json:async()=>({error:'settings changed'})});
 p.open({id:1,host:'example.test',type:'allowed',sources:[]});p.elements.get('activity-editor-scope').value='network';
 await p.elements.get('activity-editor-preview').click();
 await p.elements.get('activity-editor-apply').click();
 assert.equal(p.elements.get('activity-editor-rule').value,'||example.test^');
 assert.ok(p.messages.some(m=>m.type==='error' && /not.*confirmed|could not.*confirm/i.test(m.text)));
});

test('matching source is hidden for Allow and shown only for Disable',()=>{
 const p=editor(async()=>({}));p.open({id:1,host:'example.test',type:'blocked',sources:[{source:'list',text:'||example.test^'}]});
 assert.equal(p.elements.get('activity-editor-source-group').hidden,true);
 p.elements.get('activity-editor-action').value='disable';p.elements.get('activity-editor-action').change();
 assert.equal(p.elements.get('activity-editor-source-group').hidden,false);
});
