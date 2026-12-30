import assert from 'node:assert/strict';

// ONB-01, POR-06, POR-07: concrete second-review regressions. Output goes to
// the caller's separate evidence directory so ongoing review data stays intact.
export async function reviewFollowup({page,visit,capture,setState}) {
  const failures=[];
  async function check(name,run) {
    try {await run();console.log('PASS '+name);}
    catch(err){failures.push({name,error:err.message});console.log('FAIL '+name+': '+err.message);}
  }
  const origin=new URL(page.url()).origin;
  await page.setViewportSize({width:320,height:900});
  await page.evaluate(()=>sessionStorage.clear());
  await page.goto(origin+'/setup?mode=unavailable');
  await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
  await check('unavailable verification has a neutral info surface and subordinate guidance',async()=>{
    const notice=await page.locator('#verify-unavailable').evaluate(el=>{
      const s=getComputedStyle(el),guidance=el.nextElementSibling,g=getComputedStyle(guidance);
      return {bg:s.backgroundColor,border:s.borderTopWidth,font:parseFloat(s.fontSize),help:parseFloat(g.fontSize),helpColor:g.color,fg:s.color};
    });
    assert.notEqual(notice.bg,'rgba(0, 0, 0, 0)');
    assert.equal(notice.border,'1px');
    assert.ok(notice.help<notice.font);
    assert.notEqual(notice.helpColor,notice.fg);
    assert.equal(await page.locator('#verify-unavailable strong').count(),1);
  });
  await capture('followup-320-setup-unavailable');
  setState({role:'admin',empty:false,dense:false,sessionFailure:0});
  await visit('/rules');
  await page.locator('.item-text').first().waitFor();
  await check('soft breaks apply to technical rules, not explanatory prose',async()=>{
    assert.equal(await page.locator('.item-meta wbr').count(),0);
    assert.ok(await page.locator('.item-text wbr').count()>0);
    await page.locator('#rule-input').fill('@@||news.example.test^');
    assert.equal(await page.locator('#rule-preview wbr').count(),0);
  });
  await check('sans titles have appropriate tracking and wrapped line height',async()=>{
    const metrics=await page.locator('.page-title:visible').evaluate(el=>{const s=getComputedStyle(el);return {tracking:parseFloat(s.letterSpacing)/parseFloat(s.fontSize),line:parseFloat(s.lineHeight)/parseFloat(s.fontSize)};});
    assert.ok(metrics.tracking>=-.025);
    assert.ok(metrics.line<=1.3);
  });
  await capture('followup-320-rules-prose');
  setState({dense:true});await page.setViewportSize({width:1280,height:900});await visit('/users');
  await page.locator('.user-item button').first().waitFor();
  await check('desktop role action labels and centers align across user roles',async()=>{
    const metrics=await page.locator('.user-item').evaluateAll(rows=>rows.filter(r=>r.querySelector('button')).map(row=>{
      const button=row.querySelector('button'),b=button.getBoundingClientRect(),r=row.getBoundingClientRect();
      const range=document.createRange();range.selectNodeContents(button);const text=range.getBoundingClientRect();
      return {x:text.x,width:b.width,dy:Math.abs((b.y+b.height/2)-(r.y+r.height/2))};
    }));
    assert.ok(Math.max(...metrics.map(m=>m.x))-Math.min(...metrics.map(m=>m.x))<2);
    assert.ok(metrics.every(m=>m.dy<2));
  });
  await capture('followup-1280-users-role-alignment');
  await page.getByRole('button',{name:/Make admin/}).first().click();
  await capture('followup-1280-role-dialog');
  await page.getByRole('dialog').getByRole('button',{name:'Cancel',exact:true}).click();
  await page.setViewportSize({width:768,height:900});await visit('/rules');
  await check('tablet rules get the full information column',async()=>{
    const ratio=await page.locator('.item').first().evaluate(row=>row.querySelector('.item-info').getBoundingClientRect().width/row.getBoundingClientRect().width);
    assert.ok(ratio>.9,`information width ratio ${ratio}`);
  });
  await capture('followup-768-rules-dense');
  setState({dense:false});await visit('/subscriptions');
  await page.locator('#load-msg').filter({hasText:'Loading'}).waitFor({state:'hidden'});
  await check('tablet suggestion labels fit on one line',async()=>{
    const metrics=await page.locator('.suggest-link').evaluateAll(buttons=>buttons.map(el=>{
      const s=getComputedStyle(el),range=document.createRange();range.selectNodeContents(el);return {height:range.getBoundingClientRect().height,line:parseFloat(s.lineHeight)};
    }));
    assert.ok(metrics.every(m=>m.height<=m.line+2));
  });
  await capture('followup-768-subscriptions');
  // Intermediate phone widths and the exact disclosure breakpoint.
  for(const width of [600,760,761]) {
    await page.setViewportSize({width,height:900});
    for(const role of ['guest','user','admin']) {
      setState({role});await visit(role==='guest'?'/':'/rules');
      const menu=page.getByRole('button',{name:'Menu',exact:true});
      assert.equal(await menu.isVisible(),width<=760);
      if(width<=760) {await menu.focus();await page.keyboard.press('Enter');assert.equal(await menu.getAttribute('aria-expanded'),'true');}
      assert.equal(await page.locator('.nav-link[href="/rules"]').isVisible(),role!=='guest');
      assert.equal(await page.locator('.nav-link[href="/users"]').isVisible(),role==='admin');
      assert.equal(await page.locator('#nav-logout').isVisible(),role!=='guest');
      await capture(`followup-${width}-${role}-menu`);
      if(width<=760) {await page.keyboard.press('Escape');assert.equal(await menu.getAttribute('aria-expanded'),'false');assert.equal(await menu.evaluate(el=>el===document.activeElement),true);}
    }
  }
  setState({role:'admin'});
  await page.setViewportSize({width:768,height:900});
  await page.evaluate(()=>sessionStorage.clear());
  await page.goto(origin+'/setup?mode=transparent');
  await check('tablet setup keeps a centered readable measure',async()=>{
    const layout=await page.locator('.setup-main').evaluate(el=>({width:el.getBoundingClientRect().width,left:el.getBoundingClientRect().x,viewport:innerWidth}));
    assert.ok(layout.width<=720);assert.ok(layout.left>=24);
    assert.ok(Math.abs(layout.left-(layout.viewport-layout.width)/2)<1);
  });
  await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
  await page.locator('#step-verify').getByRole('button',{name:'Next',exact:true}).focus();await page.keyboard.press('Enter');
  await check('programmatic setup focus stays visible and fits the heading text',async()=>{
    const heading=page.locator('#step-done h2');
    const metrics=await heading.evaluate(el=>{const s=getComputedStyle(el),range=document.createRange();range.selectNodeContents(el);return {focused:el===document.activeElement,outline:s.outlineWidth,width:el.getBoundingClientRect().width,text:range.getBoundingClientRect().width};});
    assert.equal(metrics.focused,true);assert.equal(metrics.outline,'3px');assert.ok(metrics.width<metrics.text+8);
  });
  await capture('followup-768-setup-complete-focus');
  let verification='error',pending;
  await page.route('https://proxy.example.test:8443/api/setup/verify',async route=>{
    if(verification==='pending') {pending=route;return;}
    if(verification==='error') return route.abort('failed');
    return route.fulfill({json:{ok:true}});
  });
  for(const mode of ['explicit','transparent']) {
    await page.setViewportSize({width:320,height:900});
    async function failVerification() {
      verification='error';await page.evaluate(()=>sessionStorage.clear());
      await page.goto(origin+'/setup?mode='+mode);
      await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
      if(mode==='explicit') await page.locator('#step-proxy').getByRole('button',{name:'Next',exact:true}).click();
      await page.locator('#verify-status.error').waitFor();
    }
    await failVerification();
    const retry=page.getByRole('button',{name:'Check again',exact:true}),next=page.locator('#step-verify').getByRole('button',{name:'Next',exact:true});
    await check(mode+' failed verification promotes retry while keeping Next available',async()=>{
      assert.equal(await retry.evaluate(el=>el.classList.contains('btn-primary')),true);
      assert.equal(await next.evaluate(el=>el.classList.contains('btn-secondary')),true);
      assert.equal(await next.isEnabled(),true);
    });
    await capture(`followup-${mode}-320-verification-failed`);
    await next.focus();await page.keyboard.press('Enter');
    await page.locator('#step-done.active').waitFor();
    await failVerification();
    verification='pending';pending=null;
    await retry.focus();await page.keyboard.press('Enter');
    await page.locator('#verify-status.pending').waitFor();
    await check(mode+' pending verification prevents duplicate retry but keeps progression available',async()=>{
      assert.equal(await retry.isEnabled(),false);assert.equal(await next.isEnabled(),true);
    });
    await capture(`followup-${mode}-320-verification-retry-pending`);
    assert.ok(pending);await pending.fulfill({json:{ok:true}});
    await page.locator('#verify-status.success').waitFor();
    await check(mode+' successful verification restores primary Next and keyboard retry access',async()=>{
      assert.equal(await next.evaluate(el=>el.classList.contains('btn-primary')),true);
      assert.equal(await retry.evaluate(el=>el.classList.contains('btn-secondary')),true);
      assert.equal(await retry.isEnabled(),true);
      await retry.focus();assert.equal(await retry.evaluate(el=>el===document.activeElement),true);
    });
    await capture(`followup-${mode}-320-verification-retry-success`);
  }
  assert.equal(failures.length,0,JSON.stringify(failures,null,2));
}
