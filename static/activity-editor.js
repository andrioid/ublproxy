(function(){
 'use strict';
 var U=window.ublproxy,entry=null,draft=null,sequence=0;
 function el(id){return document.getElementById('activity-editor'+(id?'-'+id:''));}
 function sourceVisibility(){(entry&&el('action').value==='disable'&&(entry.sources||[]).length?U.show:U.hide)(el('source-group'));}
 function invalidate(){draft=null;sequence++;U.hide(el('draft'));sourceVisibility();}
 function feedback(text,type){U.showMsg(el('msg'),text,type||'info');}
 async function request(path,body,method){
  if(path.indexOf('/api/network/rules')===0&&U.networkRequest)return U.networkRequest(path,method||'POST',body);
  var response=await fetch(path,{method:method||'POST',headers:U.authHeaders(),body:JSON.stringify(body)}),data;
  try{data=await response.json();}catch(_){data={};}
  if(!response.ok)throw Error(data.error||'HTTP '+response.status);
  return data;
 }
 function open(item){
  invalidate();entry=item;
  // The target label deliberately omits query values as well as the draft.
  el('target').textContent=(item.host||'Request')+' · '+item.type+'. Choose scope before preparing a change.';
  el('scope').value='';el('action').value=(item.type==='blocked'||item.type==='dns-blocked')?'allow':'block';
  var sources=el('source');sources.innerHTML='';
  (item.sources||[]).forEach(function(source,index){var option=document.createElement('option');option.value=String(index);option.textContent=source.source+' · '+source.text;sources.appendChild(option);});
  if(el('action').options)Array.from(el('action').options).forEach(function(option){option.disabled=item.feed==='allowed-hosts'&&option.value!=='block';});sourceVisibility();
  U.clearMsg(el('msg'));U.show(el(''));el('').scrollIntoView({block:'center',behavior:'smooth'});el('scope').focus();
 }
 ['scope','action','source'].forEach(function(id){el(id).addEventListener('change',invalidate);});
 el('close').addEventListener('click',function(){invalidate();U.hide(el(''));});
 el('preview').addEventListener('click',async function(){
  if(!entry||!el('scope').value){feedback('Choose personal or network scope explicitly.','error');return;}
  var body={entryId:entry.id,scope:el('scope').value,action:el('action').value,feed:entry.feed||''},source=(entry.sources||[])[Number(el('source').value)];
  if(body.action==='disable'&&source){body.source=source.source;body.text=source.text;}
  invalidate();var version=sequence;el('preview').disabled=true;feedback('Preparing draft…');
  try{
   var prepared=await request('/api/network/draft',body);
   if(version!==sequence)return;
   draft=prepared;el('rule').value=prepared.rule;el('rule').readOnly=prepared.action==='disable';
   el('effect').textContent=prepared.effect;U.show(el('draft'));feedback('Draft ready. Review scope, exact text and effects before applying.');
  }catch(err){feedback('Could not prepare draft. Reload Activity and retry. '+err.message,'error');}
  finally{el('preview').disabled=false;}
 });
 el('rule').addEventListener('input',function(){if(draft)el('effect').textContent=draft.effect+' You edited the exact text. The generated explanation may no longer cover its effects; inspect the full rule before applying.';});
 el('apply').addEventListener('click',async function(){
  if(!draft||draft.scope!==el('scope').value||draft.action!==el('action').value){feedback('Prepare and review a draft first.','error');return;}
  var reviewed=draft;el('apply').disabled=true;feedback('Applying reviewed '+reviewed.scope+' change…');
  try{
   if(reviewed.action==='disable'){
    if(reviewed.customRuleId)await request('/api/network/rules/'+reviewed.customRuleId,{revision:reviewed.revision,enabled:false},'PATCH');
    else await request('/api/network/exclusions',{revision:reviewed.revision,source:reviewed.source,rule:reviewed.rule});
   }else{
    var body={rule:el('rule').value};if(reviewed.scope==='network')body.revision=reviewed.revision;
    await request(reviewed.scope==='network'?'/api/network/rules':'/api/rules',body);
   }
   invalidate();feedback('Applied to '+reviewed.scope+' settings. Network changes may still be rebuilding. Reload the page or open network settings to check the applied revision.','success');
  }catch(err){if(err.cancelled||err.status===400||err.status===422){feedback(err.message+' Your draft is preserved; no change was saved.','error');return;}feedback('Change could not be confirmed. Your reviewed draft is preserved. Reload settings and prepare it again before retrying. '+err.message,'error');draft=null;}
  finally{el('apply').disabled=false;}
 });
 window.ublproxyActivityEditor={open:open};
})();
