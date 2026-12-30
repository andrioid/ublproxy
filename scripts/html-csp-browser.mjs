// SEC-07, FLT-02, #46: offline browser regression for injected code under CSP
// and <template>. Fixtures come from TestHTMLBrowserFixtures (the production
// filter); every request is intercepted, so nothing reaches the network.
// Evidence stays under tmp/html-csp-browser/.
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';
// A relative scratch path keeps Chromium's socket names short (see network-review.mjs).
const scratch='tmp/.html-csp-browser';await mkdir(scratch,{recursive:true});process.env.TMPDIR=scratch;
const {chromium}=await import(process.env.PLAYWRIGHT_MODULE||'playwright');
const out='tmp/html-csp-browser';await mkdir(out,{recursive:true});
await mkdir('tmp/.go-tmp',{recursive:true});process.env.GOTMPDIR=resolve('tmp/.go-tmp');
execFileSync(process.env.GO_BINARY||'go',['test','.','-run','^TestHTMLBrowserFixtures$','-count=1'],{stdio:'inherit',env:{...process.env,HTML_BROWSER_FIXTURES:out+'/fixtures.json'}});
const fixtures=JSON.parse(await readFile(out+'/fixtures.json','utf8'));
const browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_EXECUTABLE});
const results=[],failures=[];
const check=(fn,label)=>{try{fn()}catch(err){failures.push(label+': '+err.message)}};
try{
 for(const fx of fixtures){
  fx.hidden??=[];fx.visible??=[];
  const page=await browser.newPage();
  // Init scripts are not subject to the page's policy.
  await page.addInitScript(()=>{window.__violations=[];document.addEventListener('securitypolicyviolation',e=>window.__violations.push(e.violatedDirective+' '+e.blockedURI));});
  await page.route('**/*',route=>{
   if(route.request().url()!=='https://example.com/')return route.abort();
   const headers={'content-type':'text/html; charset=utf-8'};
   if(fx.csp)headers['content-security-policy']=fx.csp;
   return route.fulfill({status:200,headers,body:fx.body});
  });
  await page.goto('https://example.com/');
  const got=await page.evaluate(({hidden,visible})=>({
   adsLoaded:window.adsLoaded===true,
   hidden:hidden.map(s=>getComputedStyle(document.querySelector(s)).display),
   visible:visible.map(s=>getComputedStyle(document.querySelector(s)).display),
   siteStyleApplied:document.querySelector('.site')&&getComputedStyle(document.querySelector('.site')).visibility==='hidden',
   templateStyles:[...document.querySelectorAll('template')].reduce((n,t)=>n+t.content.querySelectorAll('style').length,0),
   violations:window.__violations,
  }),{hidden:fx.hidden,visible:fx.visible});
  results.push({name:fx.name,csp:fx.csp,...got});
  await page.close();
  check(()=>assert.equal(got.adsLoaded,fx.adsLoaded),fx.name+': scriptlet ran');
  got.hidden.forEach((d,i)=>check(()=>assert.equal(d,'none'),fx.name+': '+fx.hidden[i]+' hidden'));
  got.visible.forEach((d,i)=>check(()=>assert.notEqual(d,'none'),fx.name+': '+fx.visible[i]+' visible'));
  check(()=>assert.equal(got.templateStyles,0),fx.name+': no CSS inside templates');
  if(fx.siteStyleBlocked)check(()=>assert.equal(got.siteStyleApplied,false),fx.name+": the site's own inline style stays blocked");
  // The only violation allowed is the site's own blocked inline style.
  const inline=got.violations.filter(v=>v.endsWith(' inline'));
  check(()=>assert.ok(inline.length<=(fx.siteStyleBlocked?1:0)),fx.name+': unexpected violations '+JSON.stringify(got.violations));
 }
}finally{
 await writeFile(out+'/results.json',JSON.stringify(results,null,1));
 await browser.close();
}
if(failures.length){console.error(failures.join('\n'));process.exit(1);}
console.log(`html-csp-browser: ${results.length} fixtures passed`);
