#!/usr/bin/env node
// Node test runner (used by CI). The browser runner lives in tests/index.html.
import { runTestSuite } from './test-suite.js';

const results = await runTestSuite();
let failed = 0;
for (const { name, fn } of results) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (e) {
    failed += 1;
    console.error(`not ok - ${name}`);
    console.error(`  ${e && e.stack ? e.stack.split('\n').slice(0, 4).join('\n  ') : e}`);
  }
}
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
