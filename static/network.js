(function() {
 'use strict';
 var U=window.ublproxy, state=null, revision=null, busy=false, editing=null, entryCursor='', historyCursor=0;
 function el(id){return document.getElementById(id);}
 function node(tag,text,className){var n=document.createElement(tag); if(text!==undefined){if(U.setTechnicalText&&(tag==='code'||className==='item-text'||className==='item-url'))U.setTechnicalText(n,text);else n.textContent=text;} if(className)n.className=className;return n;}
 function button(text,action,label){var b=node('button',text,'btn btn-secondary');b.setAttribute('aria-label',label||text);b.addEventListener('click',async function(){b.disabled=true;try{var result=action();if(result&&typeof result.then==='function'){var row=b.closest('.item'),feedback=row&&row.querySelector('.network-row-msg');if(row&&!feedback){feedback=node('div',undefined,'msg network-row-msg');feedback.setAttribute('role','status');row.appendChild(feedback);}if(feedback)U.showMsg(feedback,'Saving…','info');var saved=await result;if(feedback)U.showMsg(feedback,saved===false?'Change could not be confirmed. Reload settings before retrying.':'Saved.',saved===false?'error':'success');}}finally{b.disabled=false;}});return b;}
 function empty(list,text){list.innerHTML='';list.appendChild(node('li',text,'help-text'));}
 function message(text,type){U.showMsg(el('network-msg'),text,type||'info');}
 async function api(path,method,body){
  if(method&&U.networkRequest)return U.networkRequest(path,method,body);
  var options={headers:U.authHeaders()};
  if(method){options.method=method;options.body=JSON.stringify(body);}
  var response=await fetch(path,options),data;
  try{data=await response.json();}catch(_){data={};}
  if(!response.ok)throw Error(data.error||'HTTP '+response.status);
  return data;
 }
 async function write(path,method,body){
  if(revision===null)throw Error('Reload settings before saving.');
  body.revision=revision;
  var saved=await api('/api/network'+path,method,body);revision=saved.revision;return saved;
 }
 async function mutation(action){
  if(busy)return false;
  busy=true;message('Saving shared settings…');
  try{await action();if(!await load())throw Error('Saved response received, but refreshed settings are unavailable.');message('Saved. Check the applied revision below; pending changes are still rebuilding.','success');return true;}
  catch(err){if(err.cancelled||err.status===400||err.status===422){message(err.message+' Your input is preserved; no change was saved.','error');return false;}revision=null;message('Change could not be confirmed. Your input and last displayed settings are preserved. Reload settings before retrying. '+err.message,'error');return false;}
  finally{busy=false;}
 }
 async function load(){
  try{
   state=await api('/api/network');revision=state.revision;render();
   U.clearMsg(el('network-msg'));
   if(state.appliedRevision!==state.revision){el('network-applied').textContent='Saved revision '+state.revision+' · Applied revision '+state.appliedRevision+'. Pending: '+(state.applyError||'building filtering snapshot');}
   else el('network-applied').textContent='Saved and applied revision '+state.revision+'. Changes to passthrough require a new connection; DNS answers may remain cached.';
   await history(false);
   return true;
  }catch(err){revision=null;message('Could not load network settings. Displayed settings may be stale. Reload to retry. '+err.message,'error');return false;}
 }
 function render(){
  ['network-first-run','network-choose-none','network-defer'].forEach(function(id){(state.offerSubscriptions?U.show:U.hide)(el(id));});
  var seen={};
  (state.sources||[]).forEach(function(s){seen[s.source]=true;});
  (state.subscriptions||[]).forEach(function(s){seen[s.url]=true;});
  el('network-suggestions').querySelectorAll('input').forEach(function(input){input.disabled=!!seen[input.dataset.url];if(input.disabled)input.checked=false;input.setAttribute('aria-label',input.dataset.name+(input.disabled?' · already added':' · select for network'));input.closest('.suggestion').querySelector('.network-list-state').textContent=input.disabled?'✓ Added':'Available';});
  var sources=el('network-sources');sources.innerHTML='';
  if(!(state.sources||[]).length)empty(sources,'No network sources. Add a subscription or configure a deployment source.');
  (state.sources||[]).forEach(function(source){
   var li=node('li',undefined,'item'),info=node('div',undefined,'item-info');
   var sub=(state.subscriptions||[]).find(function(s){return s.id===source.subscriptionId;});
   info.appendChild(node('strong',sub&&sub.name?sub.name:source.source,'item-text'));
   if(sub&&sub.name)info.appendChild(node('div',source.source,'item-url'));
   info.appendChild(node('div',(source.origin==='deployment'?'Deployment · operator controlled':'Portal · network-wide')+' · '+(source.enabled?'Enabled':'Paused')+' · '+(source.status||'Pending'),'item-meta'));
   if(source.error)info.appendChild(node('div',source.error,'msg error'));
   if(source.reference)info.appendChild(node('div','Operator reference: '+source.reference,'item-meta'));
   if(source.fetchedAt)info.appendChild(node('div','Last good download: '+source.fetchedAt,'item-meta'));
   if(source.lastRefresh)info.appendChild(node('div','Last manual refresh: '+source.lastRefresh.status+' · '+source.lastRefresh.attemptedAt+(source.lastRefresh.error?' · '+source.lastRefresh.error:''),'item-meta'));
   li.appendChild(info);
   if(sub){
    var actions=node('div',undefined,'network-actions');
    actions.appendChild(button(sub.enabled?'Pause':'Enable',function(){return mutation(function(){return write('/subscriptions/'+sub.id,'PATCH',{enabled:!sub.enabled});});},(sub.enabled?'Pause ':'Enable ')+(sub.name||sub.url)));
    actions.appendChild(button('Remove',function(){return mutation(function(){return write('/subscriptions/'+sub.id,'DELETE',{});});},'Remove network subscription '+(sub.name||sub.url)));
    li.appendChild(actions);
   }
   sources.appendChild(li);
  });
  var rules=el('network-rules');rules.innerHTML='';
  if(!(state.rules||[]).length)empty(rules,'No custom network rules.');
  (state.rules||[]).forEach(function(rule){
   var li=node('li',undefined,'item'),info=node('div',undefined,'item-info');
   info.appendChild(node('code',rule.rule,'item-text'));info.appendChild(node('div',(rule.enabled?'Enabled':'Paused')+' · '+U.ruleEffect(rule),'item-meta'));li.appendChild(info);
   var actions=node('div',undefined,'network-actions');
   actions.appendChild(button('Edit',function(){editing=rule.id;el('network-rule').value=rule.rule;el('network-domain').value=rule.domain||'';el('network-save-rule').textContent='Save network rule';U.show(el('network-cancel-edit'));preview();el('network-rule').focus();},'Edit network rule '+rule.rule));
   actions.appendChild(button(rule.enabled?'Pause':'Enable',function(){return mutation(function(){return write('/rules/'+rule.id,'PATCH',{enabled:!rule.enabled});});},(rule.enabled?'Pause ':'Enable ')+'network rule '+rule.rule));
   actions.appendChild(button('Remove',function(){return mutation(function(){return write('/rules/'+rule.id,'DELETE',{});});},'Remove network rule '+rule.rule));li.appendChild(actions);rules.appendChild(li);
  });
  var selector=el('network-entry-source'),selected=selector.value;selector.innerHTML='';var unique={};
  (state.sources||[]).forEach(function(source){if(unique[source.source])return;unique[source.source]=true;var option=node('option',source.source);option.value=source.source;selector.appendChild(option);});
  if(unique[selected])selector.value=selected;
  var disabled=el('network-exclusions');disabled.innerHTML='';
  if(!(state.exclusions||[]).length)empty(disabled,'No list entries disabled.');
  (state.exclusions||[]).forEach(function(entry){
   var source=(state.sources||[]).find(function(s){return s.source===entry.source;}),status='Saved exclusion';
   if(source&&source.missing&&source.missing.indexOf(entry.rule)>=0)status='Missing from the current source · retained if it returns';
   if(source&&!source.enabled)status='Source paused · entry remains disabled';
   var li=node('li',undefined,'item'),info=node('div',undefined,'item-info');info.appendChild(node('code',entry.rule,'item-text'));info.appendChild(node('div',entry.source+' · '+status,'item-meta'));li.appendChild(info);
   li.appendChild(button('Restore entry',function(){return mutation(function(){return write('/exclusions','DELETE',{source:entry.source,rule:entry.rule});});},'Restore '+entry.rule+' from '+entry.source));disabled.appendChild(li);
  });
 }
 function preview(){el('network-rule-effect').textContent='NETWORK · '+U.ruleEffect({rule:el('network-rule').value,domain:el('network-domain').value})+' Applies to all devices, subject to personal precedence.';}
 function cancel(){editing=null;el('network-save-rule').textContent='Add network rule';U.hide(el('network-cancel-edit'));}
 el('network-rule').addEventListener('input',preview);el('network-domain').addEventListener('input',preview);
 el('network-cancel-edit').addEventListener('click',cancel);
 el('network-save-rule').addEventListener('click',async function(){
  var saved=await mutation(function(){return write(editing?'/rules/'+editing:'/rules',editing?'PATCH':'POST',{rule:el('network-rule').value,domain:el('network-domain').value});});
  if(saved){el('network-rule').value='';el('network-domain').value='';cancel();preview();}
 });
 el('network-add-sub').addEventListener('click',async function(){var saved=await mutation(function(){return write('/subscriptions','POST',{url:el('network-sub-url').value,name:el('network-sub-name').value});});if(saved){el('network-sub-url').value='';el('network-sub-name').value='';}});
 el('network-enable-selected').addEventListener('click',function(){return mutation(async function(){
  var selected=Array.from(el('network-suggestions').querySelectorAll('input')).filter(function(i){return i.checked&&!i.disabled;});
  if(!selected.length)throw Error('Select at least one list, or choose none in the first-run offer.');
  var choices=selected.map(function(input){return {url:input.dataset.url,name:input.dataset.name};});
  if(state.offerSubscriptions)await write('/onboarding','PATCH',{onboarding:'complete',subscriptions:choices});
  else await write('/subscriptions/batch','POST',{subscriptions:choices});
 });});
 el('network-choose-none').addEventListener('click',function(){return mutation(function(){return write('/onboarding','PATCH',{onboarding:'skipped'});});});
 el('network-defer').addEventListener('click',function(){return mutation(function(){return write('/onboarding','PATCH',{onboarding:'deferred'});});});
 el('network-refresh').addEventListener('click',async function(){
  if(busy||revision===null)return;busy=true;message('Refreshing remote sources…');
  try{
   var response=await fetch('/api/network/subscriptions/refresh',{method:'POST',headers:U.authHeaders(),body:JSON.stringify({revision:revision})});
   var result=await response.json();
   if(!result.results)throw Error(result.error||'HTTP '+response.status);
   await load();
   message('Refresh '+result.status+': '+result.refreshed+' refreshed, '+result.failed+' failed, '+result.superseded+' superseded.\n'+result.results.map(function(r){return r.url+': '+r.status+(r.cachedFallback?' · last-good cached fallback':'')+(r.error?' · '+r.error:'');}).join('\n'),result.failed?'error':'success');
  }catch(err){revision=null;message('Refresh could not be confirmed. Reload settings before retrying. '+err.message,'error');}finally{busy=false;}
 });
 async function findEntries(more){
  try{
   if(!more)entryCursor='';
   var params=new URLSearchParams({source:el('network-entry-source').value,query:el('network-entry-search').value,after:entryCursor});
   var result=await api('/api/network/entries?'+params.toString());
   var list=el('network-entries');if(!more)list.innerHTML='';
   if(!result.entries.length&&!more)empty(list,'No matching entries in the applied snapshot. Paused or failed sources may be unavailable.');
   result.entries.forEach(function(entry){
    var li=node('li',undefined,'item'),info=node('div',undefined,'item-info');info.appendChild(node('code',entry.text,'item-text'));info.appendChild(node('div',entry.disabled?'Disabled in this source':'Active entry in this source','item-meta'));li.appendChild(info);
    li.appendChild(button(entry.disabled?'Restore':'Disable entry',function(){return mutation(function(){return write('/exclusions',entry.disabled?'DELETE':'POST',{source:entry.source,rule:entry.text});});},(entry.disabled?'Restore ':'Disable ')+entry.text));list.appendChild(li);
   });
   entryCursor=result.next||'';(entryCursor?U.show:U.hide)(el('network-more-entries'));
  }catch(err){message('Could not load source entries. Reload and retry. '+err.message,'error');}
 }
 el('network-find-entries').addEventListener('click',function(){return findEntries(false);});el('network-more-entries').addEventListener('click',function(){return findEntries(true);});
 async function history(more){
  try{
   if(!more)historyCursor=0;
   var changes=await api('/api/network/history?before='+historyCursor),list=el('network-changes');if(!more)list.innerHTML='';
   if(!changes.length&&!more)empty(list,'No administrative changes yet.');
   changes.forEach(function(change){
    var li=node('li',undefined,'network-change');li.appendChild(node('strong',change.action));li.appendChild(node('p',change.time+' · '+(change.action==='sources.reconcile'?'Deployment configuration':'Administrator credential: '+change.actor),'item-meta'));
    var details=node('details'),summary=node('summary','Previous and new values');details.appendChild(summary);
    details.appendChild(node('h3','Previous'));details.appendChild(node('pre',format(change.before)));details.appendChild(node('h3','New'));details.appendChild(node('pre',format(change.after)));li.appendChild(details);list.appendChild(li);
   });
   historyCursor=changes.length?changes[changes.length-1].id:0;(changes.length===100?U.show:U.hide)(el('network-more-history'));
  }catch(err){message('Could not load history. Reload to retry. '+err.message,'error');}
 }
 function format(text){try{return JSON.stringify(JSON.parse(text),null,2);}catch(_){return text;}}
 el('network-more-history').addEventListener('click',function(){return history(true);});
 el('network-reload').addEventListener('click',load);
 U.authGate(load,{requireAdmin:true});
})();
