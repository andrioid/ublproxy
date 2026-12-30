import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';

// POR-06: unsupported syntax must not disable every portal interaction.
test('shared script parses without requiring regexp lookbehind',()=>{
  const source=readFileSync(new URL('./shared.js',import.meta.url),'utf8');
  assert.doesNotMatch(source,/\(\?<([=!])/);
});
test('portal layout and role visibility do not require CSS has support',()=>{
  const css=readFileSync(new URL('./shared.css',import.meta.url),'utf8');
  assert.doesNotMatch(css,/:has\(/);
});
