import { readFileSync, existsSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';

// POR-07: the small brand contract must be discoverable and link to its sources.
test('brand design is concise, discoverable and references identity and implementation',()=>{
  const portal=readFileSync(new URL('../PORTAL.md',import.meta.url),'utf8');
  const contributing=readFileSync(new URL('../CONTRIBUTING.md',import.meta.url),'utf8');
  const brand=portal.split('\n## Brand design\n')[1]?.split('\n## ')[0];
  assert.ok(brand,'missing Brand design section');
  assert.ok(brand.trim().split(/\s+/).length<=180,'keep the brand contract short');
  assert.match(contributing,/\]\(PORTAL\.md#brand-design\)/);
  for(const path of ['_brand.yml','static/shared.css']) {
    assert.ok(brand.includes(']('+path+')'));
    assert.ok(existsSync(new URL('../'+path,import.meta.url)));
  }
  for(const cue of [/sans-serif/i,/monospace/i,/contrast/i,/green/i,/cyan/i,/hierarchy/i,/neutral/i,/uniform/i,/no colo[u]?red.*stripes/i,/focus/i,/text|non-colo[u]?r/i]) assert.match(brand,cue);
  assert.doesNotMatch(brand,/architect|approval|issue #|\|\s*Token\s*\|/i);
});
