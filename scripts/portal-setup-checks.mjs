import assert from 'node:assert/strict';

// ONB-01, ONB-02, POR-06, POR-07: real Go-rendered templates, synthetic
// verification responses, both modes and every supported platform.
export async function reviewSetup({page,capture}) {
  const origin=new URL(page.url()).origin;
  let verification='success',pendingRoute;
  await page.route('https://proxy.example.test:8443/api/setup/verify',async route=>{
    if(verification==='pending') {pendingRoute=route;return;}
    if(verification==='error') return route.abort('failed');
    return route.fulfill({json:{ok:true}});
  });
  async function start(mode,width) {
    await page.setViewportSize({width,height:900});
    await page.goto(origin);
    await page.evaluate(()=>sessionStorage.clear());
    await page.goto(origin+'/setup?mode='+mode);
    await page.locator('#step-cert.active').waitFor();
  }
  const platforms=['apple','android','windows','linux','firefox'];
  for(const mode of ['explicit','transparent']) {
    for(const width of [320,390,768,1280]) {
      for(const platform of platforms) {
        await start(mode,width);
        const button=page.locator('.platform-btn[data-platform="'+platform+'"]');
        await button.click();
        assert.equal(await button.getAttribute('aria-pressed'),'true');
        assert.equal(await page.locator('.platform-btn[aria-pressed="true"]').count(),1);
        assert.equal(await page.locator('#step-cert .platform-instructions.active').getAttribute('data-platform'),platform);
        assert.ok((await page.locator('#step-cert .platform-instructions.active').textContent()).trim().length>80);
        if(platform==='apple') assert.match(await page.locator('#step-cert .platform-instructions.active').textContent(),mode==='transparent'?/No proxy configuration is needed/:/proxy settings in one step/);
        if(width===320||width===1280||platform==='apple') await capture(`setup-${mode}-${width}-${platform}-certificate`);
        await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
        if(mode==='explicit') {
          await page.locator('#step-proxy.active').waitFor();
          assert.equal(await page.locator('#pac-url').textContent(),'https://proxy.example.test:8443/proxy.pac');
          assert.equal(await page.locator('#mobile-pac-url').textContent(),'http://proxy.example.test:8080/mobile.pac');
          assert.equal(await page.locator('#proxy-mobile-section').isVisible(),platform==='apple'||platform==='android');
          assert.equal(await page.locator('#proxy-desktop-section').isVisible(),platform!=='android');
          if(width===320||width===1280) await capture(`setup-${mode}-${width}-${platform}-proxy`);
        } else {
          await page.locator('#step-verify.active').waitFor();
          assert.equal(await page.locator('#step-proxy').isVisible(),false);
        }
      }
      // Pending, failed, retried and completed verification at every width.
      await start(mode,width);
      await page.getByRole('button',{name:'Android',exact:true}).click();
      await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
      if(mode==='transparent') await page.locator('#step-verify .verify-status.success').waitFor();
      verification='pending';pendingRoute=null;
      if(mode==='explicit') await page.locator('#step-proxy').getByRole('button',{name:'Next',exact:true}).click();
      else {
        await page.getByRole('button',{name:'Check again',exact:true}).click();
      }
      await page.locator('#verify-status.pending').waitFor();
      await capture(`setup-${mode}-${width}-verification-pending`);
      assert.ok(pendingRoute);
      await pendingRoute.fulfill({json:{ok:true}});
      await page.locator('#verify-status.success').waitFor();
      verification='error';
      await page.getByRole('button',{name:'Check again',exact:true}).click();
      await page.locator('#verify-status.error').waitFor();
      await capture(`setup-${mode}-${width}-verification-error`);
      verification='success';
      await page.getByRole('button',{name:'Check again',exact:true}).focus();
      await page.keyboard.press('Enter');
      await page.locator('#verify-status.success').waitFor();
      await capture(`setup-${mode}-${width}-verification-success`);
      await page.locator('#step-verify').getByRole('button',{name:'Next',exact:true}).focus();
      await page.keyboard.press('Enter');
      await page.locator('#step-done.active').waitFor();
      assert.equal(await page.locator('#step-done h2').evaluate(el=>el===document.activeElement),true);
      await capture(`setup-${mode}-${width}-complete`);
      assert.equal(await page.locator('#portal-link').getAttribute('href'),'https://proxy.example.test:8443');
      await page.getByRole('button',{name:'Start over',exact:true}).click();
      await page.locator('#step-cert.active').waitFor();
      // Selection and the current step survive a reload.
      await page.reload();
      assert.equal(await page.locator('.platform-btn[data-platform="android"]').getAttribute('aria-pressed'),'true');
      await page.locator('#step-cert.active').waitFor();
    }
  }
  for(const width of [320,1280]) {
    await start('unavailable',width);
    await page.locator('#step-cert').getByRole('button',{name:'Next',exact:true}).click();
    await page.locator('#verify-unavailable').waitFor();
    assert.equal(await page.getByRole('button',{name:'Check again',exact:true}).count(),0);
    assert.match(await page.locator('#step-verify').textContent(),/--hostname/);
    await capture(`setup-unavailable-${width}-verification`);
    await page.locator('#step-verify').getByRole('button',{name:'Next',exact:true}).click();
    assert.equal(await page.locator('#portal-link').count(),0);
    await capture(`setup-unavailable-${width}-complete`);
  }
}
