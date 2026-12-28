import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';

const client = readFileSync('src/client/shield.js', 'utf8');
const code = client.slice(client.indexOf('function runAltcha('), client.indexOf('// ---- Main init'));

function demo() {
  let now = 0;
  let submissions = 0;
  const errors: string[] = [];
  const page = new EventTarget();
  const widget = Object.assign(new EventTarget(), { setAttribute() {} });
  const form = Object.assign(new EventTarget(), { appendChild() {}, remove() {} });
  const overlay = { querySelector: () => form };
  const doc = Object.assign(new EventTarget(), {
    documentElement: { getAttribute: () => 'en' },
    createElement: (tag: string) => tag === 'form' ? form : widget
  });
  vm.runInNewContext(code + "\nrunAltcha('fixture');", {
    document: doc, window: page, Date: { now: () => now },
    root: { getAttribute: () => '300' }, TEXTS: { en: {} },
    createShieldPage: () => overlay, sameOriginPath: () => '/test',
    setTimeout() {}, clearTimeout() {}, showErrorState: (_: unknown, reason: string) => errors.push(reason),
    VERIFY_ENDPOINT: '/test', VERIFY_TIMEOUT: 1000,
    fetchWithTimeout: async () => { submissions++; return { status: 429 }; }
  });
  return { errors, page, doc, widget, advance: () => { now = 301000; }, count: () => submissions };
}

test('returning to an expired check prompts once and never submits', () => {
  const d = demo();
  d.advance();
  d.doc.dispatchEvent(new Event('visibilitychange'));
  d.page.dispatchEvent(new Event('pageshow'));
  d.widget.dispatchEvent(new CustomEvent('verified', { detail: { payload: 'fixture' } }));
  assert.deepEqual(d.errors, ['expired']);
  assert.equal(d.count(), 0);
});

test('widget expiry requests a retry', () => {
  const d = demo();
  d.widget.dispatchEvent(new CustomEvent('statechange', { detail: { state: 'expired' } }));
  assert.deepEqual(d.errors, ['expired']);
});

test('rate limit shows a wait message even when the widget emits twice', async () => {
  const d = demo();
  for (let i=0; i<2; i++) d.widget.dispatchEvent(new CustomEvent('verified', {detail:{payload:'fixture'}}));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(d.count(), 1);
  assert.deepEqual(d.errors, ['rate-limited']);
});
