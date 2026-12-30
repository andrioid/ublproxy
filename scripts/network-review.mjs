// NET-01–NET-08, POR-06, POR-07: local fixture review, never real users or lists.
// Evidence and screenshots stay under tmp/network-review/.
import {createServer} from 'node:http';
import {readFile,mkdir,writeFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';
// A relative scratch path also keeps Chromium's Unix socket names below
// sockaddr_un's path limit in deeply nested worktrees. Data still stays in tmp/.
const scratch='tmp/.network-browser';await mkdir(scratch,{recursive:true});process.env.TMPDIR=scratch;
const {chromium}=await import(process.env.PLAYWRIGHT_MODULE||'playwright');
const out='tmp/network-review';await mkdir(out,{recursive:true});
await mkdir('tmp/.go-tmp',{recursive:true});process.env.GOTMPDIR=resolve('tmp/.go-tmp');
execFileSync(process.env.GO_BINARY||'go',['test','.','-run','^TestNetworkReviewFixtures$','-count=1'],{stdio:'inherit',env:{...process.env,NETWORK_REVIEW_FIXTURES:out+'/backend.json'}});
const fixture=JSON.parse(await readFile(out+'/backend.json','utf8'));
const initialStateJSON=JSON.stringify(fixture.state);
const fragments=await readFile('static/nav.gohtml','utf8');
const nav=fragments.match(/{{ define "nav" }}([\s\S]*?){{ end }}/)[1];
const sessionError=fragments.match(/{{ define "session-error" }}([\s\S]*?){{ end }}/)[1];
const pages={'/network':'network','/activity':'activity','/':'portal','/rules':'rules','/subscriptions':'subscriptions','/users':'users'};
const server=createServer(async(req,res)=>{
 try{
  const path=new URL(req.url,'http://fixture').pathname;
  const file=pages[path]?`static/${pages[path]}.gohtml`:['/static/shared.css','/static/shared.js','/static/network.js','/static/activity-editor.js'].includes(path)?path.slice(1):null;
  if(!file){res.writeHead(404).end();return;}
  res.setHeader('Content-Type',file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':'text/html');
  res.end((await readFile(file,'utf8')).replace('{{ template "nav" }}',nav).replace('{{ template "session-error" }}',sessionError));
 }catch(err){res.writeHead(500).end(String(err));}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const origin=`http://127.0.0.1:${server.address().port}`;
let browser;
const rows=[];
try{
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_EXECUTABLE});
 const page=await browser.newPage();
 const errors=[];page.on('pageerror',err=>errors.push(String(err)));
 let role='admin',firstRun=false,failSave=false,saveRequests=0;
 let state=structuredClone(fixture.state);
 const entries=fixture.entries,history=fixture.history;
 await page.route('**/api/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname,body=req.postDataJSON();
  const reply=(data,status=200)=>route.fulfill({status,json:data});
  if(path==='/api/whoami')return reply({is_admin:role==='admin',credential_id:'synthetic-admin-credential'});
  if(path==='/api/network/draft'){
   assert.ok(body.scope==='personal'||body.scope==='network');
   const key=body.feed==='allowed-hosts'?'allowedHostBlock':body.action==='disable'?'networkDisable':body.scope+'Allow';
   return reply({...fixture.drafts[key],revision:state.revision,scope:body.scope});
  }
  if(path==='/api/activity/allowed-hosts')return reply(fixture.allowedHosts);
  if(req.method()!=='GET'){
   saveRequests++;
   if(failSave)return reply({error:'Fixture stale revision; reload before retrying'},409);
   if(path==='/api/network/subscriptions/refresh')return reply({status:'partial',refreshed:1,failed:1,superseded:0,results:[{url:'https://easylist.to/easylist/easyprivacy.txt',status:'failed',cachedFallback:true,error:'Fixture offline'},{url:'https://lists.example.test/list',status:'refreshed'}]});
   if(path==='/api/network/rules'&&body.rule==='*'&&!body.confirmBroad)return reply(fixture.broad,422);
   if(path==='/api/network/rules'&&body.rule==='##body'&&!body.confirmBroad)return reply(fixture.cosmeticBroad,422);
   if(path.startsWith('/api/network')){
    assert.equal(body.revision,state.revision);
    if(path==='/api/network/rules')state.rules.push({id:'new',rule:body.rule,domain:body.domain||'',enabled:true});
    if(path==='/api/network/rules/'+state.rules[0].id)Object.assign(state.rules[0],body);
    if(path==='/api/network/onboarding')state.onboarding=body.onboarding;
    if(path==='/api/network/subscriptions')state.subscriptions.push({id:'chosen-'+saveRequests,url:body.url,name:body.name,enabled:true});
    state.revision++;state.appliedRevision=state.revision;
    return reply(state,path.endsWith('/rules')?201:200);
   }
   return reply({status:'ok'},201);
  }
  if(path==='/api/network')return reply(firstRun?fixture.firstRunState:state);
  if(path==='/api/network/history')return reply(history);
  if(path==='/api/network/entries')return reply({entries:[{source:fixture.source,text:'0.0.0.0 ads.example.test # synthetic fixture',disabled:false}],next:''});
  if(path==='/api/activity')return reply(entries);
  if(path==='/api/activity/stats')return reply(fixture.stats);
  return reply([]);
 });
 await page.goto(origin);await page.evaluate(()=>localStorage.setItem('ublproxy_token','synthetic-fixture-token'));
 async function visit(path){await page.goto(origin+path);await page.locator('#auth-view').waitFor({state:'visible'});}
 async function capture(name,locator){
  await page.evaluate(()=>document.fonts.ready);await page.waitForTimeout(200);
  const dimensions=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
  assert.ok(dimensions.scroll<=dimensions.width,`${name} overflow: ${JSON.stringify(dimensions)}`);
  if(locator)await locator.screenshot({path:`${out}/${name}.png`});else await page.screenshot({path:`${out}/${name}.png`,fullPage:true});
  const cdp=await page.context().newCDPSession(page);await writeFile(`${out}/${name}-a11y.json`,JSON.stringify(await cdp.send('Accessibility.getFullAXTree'),null,2));await cdp.detach();
  rows.push({name,...dimensions});
 }
 for(const width of [1280,390,320]){
  await page.setViewportSize({width,height:960});
  await visit('/network');await page.locator('#network-sources .item').first().waitFor();
  assert.match(await page.locator('#network-suggestions .suggestion').filter({has:page.locator('input:disabled')}).first().textContent(),/✓ Added/);
  if(width<=390){assert.equal(await page.locator('#nav-current').textContent(),'Network');await page.locator('#nav-menu').click();await page.getByRole('link',{name:'Network',exact:true}).waitFor({state:'visible'});await page.keyboard.press('Escape');assert.equal(await page.locator('#nav-menu').getAttribute('aria-expanded'),'false');}
  await capture(`${width}-admin-network`);
  if(width===1280){
   await page.locator('#network-rule').fill('*');await page.locator('#network-save-rule').click();
   var dialog=page.getByRole('dialog',{name:'Confirm broad network rule'});await dialog.waitFor();assert.equal(await dialog.getByRole('button',{name:'Confirm broad rule',exact:true}).isEnabled(),false);
   await capture('1280-admin-broad-confirmation',dialog);
   await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
   await page.locator('#network-save-rule').click();await dialog.waitFor();await dialog.getByRole('checkbox').check();await dialog.getByRole('button',{name:'Confirm broad rule',exact:true}).click();await dialog.waitFor({state:'hidden'});
   await page.locator('#network-msg').filter({hasText:'Saved.'}).waitFor();
   assert.equal(JSON.stringify(fixture.state),initialStateJSON,'interaction test changed backend screenshot fixture');
   state=structuredClone(fixture.state);
   await visit('/network');await page.locator('#network-sources .item').first().waitFor();
  }

  if(width!==320){
   await page.locator('#network-rule').fill('##body');await page.locator('#network-save-rule').click();
   var cosmeticDialog=page.getByRole('dialog',{name:'Confirm broad network rule'});await cosmeticDialog.waitFor();
   assert.match(await cosmeticDialog.textContent(),/hide entire pages/);assert.doesNotMatch(await cosmeticDialog.textContent(),/HTTPS inspection/);
   assert.equal(await cosmeticDialog.getByRole('button',{name:'Confirm broad rule',exact:true}).isEnabled(),false);
   await capture(`${width}-admin-cosmetic-confirmation`,cosmeticDialog);await cosmeticDialog.getByRole('button',{name:'Cancel',exact:true}).click();
  }
  await page.locator('#network-find-entries').click();await page.locator('#network-entries code').waitFor();
  assert.match(await page.locator('#network-entries').textContent(),/0.0.0.0 ads.example.test/);
  if(width===390)await capture('390-admin-source-entries',page.locator('section').filter({has:page.locator('#network-entries')}));
  await page.locator('#network-history summary').first().click();
  if(width===1280)await capture('1280-admin-history',page.locator('#network-history'));
  await page.getByRole('button',{name:'Edit network rule ||ads.example.test^',exact:true}).click();
  assert.equal(await page.locator('#network-rule').inputValue(),'||ads.example.test^');
  failSave=true;await page.locator('#network-save-rule').click();
  await page.locator('#network-msg').filter({hasText:'could not be confirmed'}).waitFor();
  assert.equal(await page.locator('#network-rule').inputValue(),'||ads.example.test^');
  await capture(`${width}-admin-failed-save`,page.locator('section').filter({has:page.locator('#network-rule')}));failSave=false;
  await visit('/activity');await page.getByRole('button',{name:'Review host-wide block for news.example.test'}).waitFor();
  assert.equal(await page.locator('#allowed-hosts-list .item').count(),2);
  assert.deepEqual(await page.locator('#allowed-hosts-list code').allTextContents(),['news.example.test','docs.example.test']);
  if(width!==320)await capture(`${width}-admin-allowed-hostnames`,page.locator('section').filter({has:page.locator('#allowed-hosts-list')}));
  await page.getByRole('button',{name:'Review filtering change for ads.example.test',exact:true}).click();
  assert.equal(await page.locator('#activity-editor-scope').inputValue(),'');assert.equal(await page.locator('#activity-editor-source-group').isVisible(),false);
  const before=saveRequests;await page.locator('#activity-editor-preview').click();assert.equal(saveRequests,before);
  await page.locator('#activity-editor-scope').selectOption('network');await page.locator('#activity-editor-preview').click();await page.locator('#activity-editor-draft').waitFor({state:'visible'});
  assert.doesNotMatch(await page.locator('#activity-editor-rule').inputValue(),/synthetic|campaign=/);
  assert.match(await page.locator('#activity-editor-rule').inputValue(),/\$match-case$/);
  await capture(`${width}-admin-activity-network`,page.locator('#activity-editor'));
  if(width===390){
   await page.locator('#activity-editor-rule').fill('*');await page.locator('#activity-editor-apply').click();
   var activityConfirmation=page.getByRole('dialog',{name:'Confirm broad network rule'});await activityConfirmation.waitFor();
   assert.equal(await activityConfirmation.getByRole('button',{name:'Confirm broad rule',exact:true}).isEnabled(),false);
   await capture('390-admin-activity-broad-confirmation',activityConfirmation);await activityConfirmation.getByRole('button',{name:'Cancel',exact:true}).click();
  }

  await page.locator('#activity-editor-scope').selectOption('personal');assert.equal(await page.locator('#activity-editor-draft').isVisible(),false);
  await page.locator('#activity-editor-preview').click();await page.locator('#activity-editor-draft').waitFor({state:'visible'});
  if(width===390)await capture('390-admin-activity-personal',page.locator('#activity-editor'));
  await page.locator('#activity-editor-scope').selectOption('network');await page.locator('#activity-editor-action').selectOption('disable');await page.locator('#activity-editor-preview').click();await page.locator('#activity-editor-draft').waitFor({state:'visible'});
  assert.equal(await page.locator('#activity-editor-rule').getAttribute('readonly'),'');
  if(width===1280)await capture('1280-admin-disable-source',page.locator('#activity-editor'));
  await page.getByRole('button',{name:'Review host-wide block for news.example.test'}).click();await page.locator('#activity-editor-scope').selectOption('network');await page.locator('#activity-editor-preview').click();await page.locator('#activity-editor-draft').waitFor({state:'visible'});
  assert.equal(await page.locator('#activity-editor-rule').inputValue(),'||news.example.test^');assert.match(await page.locator('#activity-editor-effect').textContent(),/Host-wide block/);
  if(width===390)await capture('390-admin-allowed-host-block',page.locator('#activity-editor'));

 }
 await page.setViewportSize({width:1280,height:960});firstRun=true;await visit('/network');await page.locator('#network-first-run').waitFor({state:'visible'});
 assert.equal(await page.locator('#network-suggestions input:checked').count(),0);
 await capture('1280-first-admin-offer',page.locator('section').filter({has:page.locator('#network-suggestions')}));
 await page.setViewportSize({width:390,height:960});await capture('390-first-admin-offer',page.locator('section').filter({has:page.locator('#network-suggestions')}));
 role='user';await page.goto(origin+'/network');await page.locator('#forbidden-view').waitFor({state:'visible'});assert.equal(await page.locator('#auth-view').isVisible(),false);assert.equal(await page.locator('a[href="/network"]:visible').count(),0);
 assert.deepEqual(errors,[]);
 await writeFile(`${out}/summary.json`,JSON.stringify({views:rows.length,browser:browser.version(),rows,synthetic:true},null,2));
 console.log(`Verified ${rows.length} network views with desktop/mobile screenshots and accessibility trees.`);
}finally{await browser?.close();await new Promise(resolve=>server.close(resolve));}
