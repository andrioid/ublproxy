import assert from 'node:assert/strict';

// POR-03, POR-05, POR-06, POR-07: verify the rendered review findings rather
// than matching CSS declarations. Each check records a separate red failure.
export async function reviewPortalPolish({page, visit, capture, setState}) {
  const failures=[];
  async function check(name, run) {
    try { await run(); console.log('PASS '+name); }
    catch (err) { failures.push({name,error:err.message}); console.log('FAIL '+name+': '+err.message); }
  }
  const box=locator=>locator.boundingBox();
  setState({role:'guest',empty:false,dense:false,sessionFailure:0});
  await page.setViewportSize({width:1280,height:900});
  await visit('/');
  await check('setup callout has uniform neutral borders',async()=>{
    const borders=await page.locator('.setup-callout').evaluate(el=>{
      const s=getComputedStyle(el);return [s.borderLeftWidth,s.borderRightWidth,s.borderLeftColor,s.borderRightColor];
    });
    assert.equal(borders[0],borders[1]);assert.equal(borders[2],borders[3]);
  });
  setState({role:'admin'});await visit('/');
  await check('personal and network scopes share the same container treatment',async()=>{
    for (const id of ['settings-title','network-title']) assert.equal(await page.locator('#'+id).evaluate(el=>el.parentElement.classList.contains('card')),true);
  });
  await check('stat cards have uniform neutral borders',async()=>{
    const borders=await page.locator('.stat-card').first().evaluate(el=>{const s=getComputedStyle(el);return [s.borderTopWidth,s.borderBottomWidth,s.borderTopColor,s.borderBottomColor];});
    assert.equal(borders[0],borders[1]);assert.equal(borders[2],borders[3]);
  });
  await visit('/subscriptions');
  await check('suggestions use equal action hierarchy and aligned buttons',async()=>{
    await page.locator('#load-msg').filter({hasText:'Loading'}).waitFor({state:'hidden'});
    assert.equal(await page.locator('.suggest-link.btn-primary').count(),0);
    const first=await box(page.locator('.suggest-link').nth(0)),second=await box(page.locator('.suggest-link').nth(1));
    assert.ok(Math.abs(first.y-second.y)<2);
  });
  await visit('/activity');
  await page.getByRole('status').filter({hasText:'Updated'}).waitFor();
  await check('Activity badges size to their text',async()=>{
    const width=await page.locator('.activity-item .badge').first().evaluate(el=>el.getBoundingClientRect().width);
    assert.ok(width<110,`badge width ${width}`);
  });
  await check('routine Activity refresh is a muted line',async()=>{
    const style=await page.locator('#load-msg').evaluate(el=>{const s=getComputedStyle(el);return {background:s.backgroundColor,border:s.borderTopWidth};});
    assert.equal(style.background,'rgba(0, 0, 0, 0)');assert.equal(style.border,'0px');
  });
  await page.setViewportSize({width:320,height:900});
  await visit('/users');
  await page.locator('#users-list .item').first().waitFor();
  await check('current admin has one unified label',async()=>{
    const labels=await page.locator('#users-list .item').first().locator('.badge').allTextContents();
    assert.deepEqual(labels,['Admin · you']);
  });
  await check('phone Users action has no phantom toggle indent',async()=>{
    const row=page.locator('#users-list .item').nth(1);
    const info=await box(row.locator('.item-info')),button=await box(row.getByRole('button'));
    assert.ok(Math.abs(info.x-button.x)<2,`info x ${info.x}, action x ${button.x}`);
  });
  await check('role confirmation is readable and names its target before committing',async()=>{
    await page.getByRole('button',{name:/Make admin/}).first().click();
    const dialog=page.getByRole('dialog');
    assert.equal(await dialog.count(),1);
    assert.match(await dialog.textContent(),/another-local-fixture-credential-which-is-long/);
    await capture('polish-320-role-confirmation');
    await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
  });
  await check('role confirmation supports keyboard cancellation and requires explicit commit',async()=>{
    let patches=0;
    const handler=async route=>{patches++;await route.fulfill({json:{}});};
    await page.route('**/api/users/*',handler);
    const button=page.getByRole('button',{name:/Make admin/}).first();
    await button.focus();await page.keyboard.press('Enter');
    const dialog=page.getByRole('dialog');
    await dialog.waitFor();
    assert.equal(await dialog.getByRole('button',{name:'Cancel',exact:true}).evaluate(el=>el===document.activeElement),true);
    await page.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    assert.equal(patches,0);
    assert.equal(await button.evaluate(el=>el===document.activeElement),true);
    await button.click();
    await dialog.getByRole('button',{name:'Grant admin access',exact:true}).focus();
    await page.keyboard.press('Enter');
    await page.locator('#users-msg').filter({hasText:'Role change saved'}).waitFor();
    assert.equal(patches,1);
    await page.unroute('**/api/users/*',handler);
  });
  await capture('polish-320-users');
  const expected=await box(page.locator('#users-list').locator('..'));
  setState({sessionFailure:503});await page.reload();await page.locator('#session-error').waitFor({state:'visible'});
  await check('session error uses normal content width and top spacing',async()=>{
    const card=await box(page.locator('#session-error')),nav=await box(page.locator('.nav'));
    assert.ok(Math.abs(card.x-expected.x)<2,`session x ${card.x}, content x ${expected.x}`);
    assert.ok(Math.abs(card.width-expected.width)<2);
    assert.ok(card.y-nav.height>=20);
    const retry=await box(page.locator('#session-retry'));
    assert.ok(retry.x>=card.x+16 && retry.y>card.y+55);
  });
  await capture('polish-320-session-503');
  setState({sessionFailure:401});await page.reload();await page.locator('#unauth-view').waitFor({state:'visible'});
  await check('401 sign-in link uses the standard cyan',async()=>{
    assert.equal(await page.locator('#unauth-view a').evaluate(el=>getComputedStyle(el).color),'rgb(119, 237, 255)');
  });
  await capture('polish-320-session-401');
  setState({sessionFailure:0});
  for(const path of ['/rules','/subscriptions']) {
    await visit(path);await page.getByRole('checkbox').first().waitFor();
    setState({patchFailure:'connection'});await page.getByRole('checkbox').first().click();
    await page.getByRole('status').filter({hasText:'could not be confirmed'}).waitFor();
    await check(path+' error follows controls without raw transport errors',async()=>{
      const row=page.locator('.item').first();
      const error=await box(row.getByRole('status')),button=await box(row.getByRole('button'));
      assert.ok(error.y>=button.y+button.height,`error y ${error.y}, control bottom ${button.y+button.height}`);
      assert.doesNotMatch(await row.getByRole('status').textContent(),/Failed to fetch|net::|Server rejected/);
    });
    await capture('polish-320-'+path.slice(1)+'-inline-error');
    setState({patchFailure:''});
  }
  await visit('/rules');
  await check('technical wrapping preserves the exact rule and adds logical break opportunities',async()=>{
    const rule=page.locator('.item-text').nth(1);
    assert.equal(await rule.textContent(),'||a-very-long-advertising-hostname.example.test/a/very/long/path/with/a-filter-that-must-remain-readable$script,third-party');
    assert.ok(await rule.locator('wbr').count()>5);
    const copied=await rule.evaluate(el=>{
      const selection=getSelection(),range=document.createRange();range.selectNodeContents(el);selection.removeAllRanges();selection.addRange(range);
      const text=selection.toString();selection.removeAllRanges();return text;
    });
    assert.equal(copied,await rule.textContent());
  });
  await check('Delete is visually secondary before hover',async()=>{
    const color=await page.getByRole('button',{name:/Delete/}).first().evaluate(el=>getComputedStyle(el).color);
    assert.equal(color,'rgb(176, 176, 192)');
  });
  await check('mixed typography uses sans prose and monospace technical strings',async()=>{
    const families=await page.evaluate(()=>({body:getComputedStyle(document.body).fontFamily,rule:getComputedStyle(document.querySelector('.item-text')).fontFamily}));
    assert.doesNotMatch(families.body,/ui-monospace/);
    assert.match(families.rule,/Mono|monospace|Consolas/);
  });
  await check('phone menu is a labeled disclosure with role-aware destinations',async()=>{
    const menu=page.getByRole('button',{name:'Menu',exact:true});
    assert.equal(await menu.count(),1);
    assert.equal(await menu.getAttribute('aria-expanded'),'false');
    await menu.click();
    assert.equal(await menu.getAttribute('aria-expanded'),'true');
    assert.equal(await page.locator('.nav-link[href="/users"]').isVisible(),true);
    await page.keyboard.press('Escape');
    assert.equal(await menu.getAttribute('aria-expanded'),'false');
    assert.equal(await menu.evaluate(el=>el===document.activeElement),true);
  });
  for(const width of [320,390,768,1280]) {
    await page.setViewportSize({width,height:900});
    for(const role of ['guest','user','admin']) {
      setState({role});await visit('/');
      const menu=page.getByRole('button',{name:'Menu',exact:true});
      if(width<=390) {
        assert.equal(await menu.isVisible(),true);
        assert.equal(await menu.getAttribute('aria-expanded'),'false');
        assert.equal(await page.locator('.nav-link[href="/rules"]').isVisible(),false);
        const header=await box(page.locator('.nav'));
        assert.ok(header.height<90);
        await menu.focus();await page.keyboard.press('Enter');
        assert.equal(await menu.getAttribute('aria-expanded'),'true');
      } else assert.equal(await menu.isVisible(),false);
      assert.equal(await page.locator('.nav-link[href="/rules"]').isVisible(),role!=='guest');
      assert.equal(await page.locator('.nav-link[href="/users"]').isVisible(),role==='admin');
      assert.equal(await page.locator('#nav-logout').isVisible(),role!=='guest');
      if(width<=390) {
        await capture(`polish-${width}-${role}-menu-open`);
        await page.keyboard.press('Escape');
        assert.equal(await menu.getAttribute('aria-expanded'),'false');
        assert.equal(await menu.evaluate(el=>el===document.activeElement),true);
      }
    }
  }
  setState({role:'admin'});
  await page.goto(new URL('/setup?mode=explicit',page.url()).href);
  await check('setup wizard matches dark portal theme',async()=>{
    assert.equal(await page.locator('body').evaluate(el=>getComputedStyle(el).backgroundColor),'rgb(8, 8, 12)');
  });
  await check('setup platform selection exposes selected state',async()=>{
    const android=page.getByRole('button',{name:'Android',exact:true});
    await android.click();assert.equal(await android.getAttribute('aria-pressed'),'true');
  });
  // Return to authenticated portal for density checks.
  // Review real density, including breakpoints immediately either side of tablet.
  setState({dense:true});
  for(const width of [320,768,1024,1280]) {
    await page.setViewportSize({width,height:900});
    for(const path of ['/rules','/subscriptions','/activity','/users']) {
      await visit(path);
      await page.locator('.item, .activity-item').first().waitFor();
      assert.ok(await page.locator('.item, .activity-item').count()>=20);
      await capture(`polish-${width}-${path.slice(1)}-dense`);
    }
  }
  setState({dense:false});
  // Capture focus and hover after all transitions settle, on actual controls.
  await page.setViewportSize({width:390,height:900});await visit('/rules');
  for(const [name,locator] of [
    ['link',page.locator('.nav-link[href="/rules"]')],
    ['input',page.locator('#rule-input')],
    ['button',page.locator('#btn-add-rule')]
  ]) {
    await locator.focus();
    await check(name+' exposes visible keyboard focus',async()=>{
      assert.equal(await locator.evaluate(el=>getComputedStyle(el).outlineWidth),'3px');
    });
    await capture('polish-390-focus-'+name);
  }
  await page.getByRole('button',{name:/Delete/}).first().hover();
  await capture('polish-390-delete-hover');
  assert.equal(failures.length,0,JSON.stringify(failures,null,2));
}
