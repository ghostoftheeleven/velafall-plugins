import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';
import { mount as sirena } from '../plugins/sirena/client.mjs';
import { mount as midnight } from '../plugins/midnight-protocol/client.mjs';

function element() {
  return {
    children: [], events: {}, attrs: {}, innerHTML: '',
    appendChild(child) { this.children.push(child); },
    addEventListener(name, callback) { (this.events[name] ??= []).push(callback); },
    removeEventListener() {},
    setAttribute(name, value) { this.attrs[name] = value; },
    querySelector() { return null; },
    contains() { return true; },
  };
}

function mockDocument() {
  const previous = globalThis.document;
  globalThis.document = { ...element(), createElement: element };
  return () => {
    if (previous === undefined) delete globalThis.document;
    else globalThis.document = previous;
  };
}

test('Сирена открывает очередь инцидентов из сводки и отделяет реагирование от расследования', async t => {
  const restore = mockDocument();
  const root = element();
  const visited = [];
  const dispose = sirena(root, {
    onNavigateSection: section => visited.push(section),
    async apiFetch(path) {
      if (path.endsWith('/overview')) return { summary: { installed_nodes: 1, open_alerts: 1 } };
      if (path.includes('/alerts?')) return { alerts: [
        { id: 55, status: 'open', title: 'Вход', src_ip: '192.0.2.1', server_id: 1, severity: 'high' },
      ] };
      return { nodes: [] };
    },
  });
  t.after(() => { dispose(); restore(); });
  await flush();
  const destinations = Array.from(root.innerHTML.matchAll(/data-nav="(\w+)"/g), match => match[1]);
  assert.deepEqual(destinations.slice(0,5), ['security','alerts','nodes','events','response']);
  const target = { closest: () => ({ dataset: { nav: 'alerts' }, hasAttribute: () => false }) };
  root.events.click[0]({ target, stopPropagation() {} });
  await flush();
  assert.deepEqual(visited, ['alerts']);
  assert.match(root.innerHTML, /data-open-new-case[\s\S]*?<\/header>/);
  assert.match(root.innerHTML, /data-open-case="55"[\s\S]*?<details data-panel="response-55"\s+class=[\s\S]*?data-block-ip="192.0.2.1"/);
  assert.match(root.innerHTML, /data-af="status"[^>]*><option value="open" selected>/);
});

test('Midnight проверяет только выбранную ноду, сохраняет форму и скрывает токен при переходе', async t => {
  const restore = mockDocument();
  const root = element();
  const checks = [];
  const dispose = midnight(root, {
    servers: [{ id: 1, name: '<main>', host: 'a.test' }, { id: 2, name: 'b', host: 'b.test' },
      { id: 3, name: 'remote', remote_panel_id: 7 }],
    async apiFetch(path) {
      if (path.endsWith('/credentials')) return { token: 'test-secret' };
      if (path.endsWith('/status')) {
        checks.push(path);
        return { status: 'running', web_port: 8091, require_token: true };
      }
      return { servers: [] };
    },
  });
  t.after(() => { dispose(); restore(); });
  await flush();
  const [picker, slots] = root.children[0].children;
  assert.equal(picker.attrs['data-guest-ok'], '');
  assert.match(picker.innerHTML, /&lt;main&gt;/);
  assert.doesNotMatch(picker.innerHTML, /remote/);
  assert.equal(checks.length, 1);
  const first = slots.children[0];
  const target = { closest: s => s === '[data-action]' ? { dataset: { action: 'token-toggle' } } : null };
  first.events.click[0]({ target });
  await flush();
  assert.match(first.innerHTML, /test-secret/);
  picker.value = '2';
  picker.events.change[0]();
  await flush();
  assert.doesNotMatch(first.innerHTML, /test-secret/);
  assert.equal(first.hidden, true);
  assert.equal(slots.children[1].hidden, false);
  assert.equal(checks.length, 2);
  picker.value = '1';
  picker.events.change[0]();
  await flush();
  assert.equal(first.hidden, false);
  assert.equal(slots.children[0], first);
  assert.equal(checks.length, 2);
});
