import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
function client(fetch){const window={};runInNewContext(readFileSync(new URL('./shared.js',import.meta.url),'utf8'),{window,fetch,location:{pathname:'/network'},document:{getElementById(){return null;},querySelectorAll(){return[];}}});return window.ublproxy;}
for(const confirmed of [false,true])test(`broad save requires explicit informed consent (${confirmed})`,async()=>{
 const calls=[];const U=client(async(path,options)=>{const body=JSON.parse(options.body);calls.push(body);return body.confirmBroad?{ok:true,json:async()=>({revision:1})}:{ok:false,status:422,json:async()=>({requiresBroadConfirmation:true,effect:'Matches every site',error:'confirmation required'})};});
 U.authHeaders=()=>({});let prompted=false;U.confirmBroadRule=async(effect)=>{assert.match(effect,/every site/);prompted=true;return confirmed;};
 const action=U.networkRequest('/api/network/rules','POST',{revision:0,rule:'*'});
 if(confirmed){assert.equal((await action).revision,1);assert.equal(calls[1].confirmBroad,true);}else{await assert.rejects(action,/cancel/i);assert.equal(calls.length,1);}
 assert.equal(prompted,true);
});
test('invalid entries cannot be approved through the confirmation UI',async()=>{
 const U=client(async()=>({ok:false,status:400,json:async()=>({error:'unsupported filter'})}));U.authHeaders=()=>({});U.confirmBroadRule=()=>assert.fail('invalid entry prompted');
 await assert.rejects(U.networkRequest('/api/network/rules','POST',{rule:'*',confirmBroad:true}),/unsupported/);
});
