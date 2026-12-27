import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { readText } from './lib/artifacts.mjs';
import { createAlertList, renderCloseAlertsModal, renderMassModal } from '../plugins/sirena/ui/alerts.mjs';
import { createAnalyticsView } from '../plugins/sirena/ui/analytics.mjs';
import { createResponseView } from '../plugins/sirena/ui/response.mjs';
import { createRuleEditor, buildRule } from '../plugins/sirena/ui/rules.mjs';
import { createSourceView, importSize } from '../plugins/sirena/ui/sources.mjs';

const view = {
  container: { querySelector: () => null },
  isBusy: () => false,
  render() {},
};

test('Клиент собирается с нуля без панели и загружается как один ESM', async t => {
  const cwd = mkdtempSync(join(tmpdir(), 'sirena-client-'));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  const script = 'scripts/build-sirena-client.mjs';
  for (const path of ['scripts/lib', script, 'plugins/sirena/ui']) {
    cpSync(new URL('../' + path, import.meta.url), join(cwd, path), { recursive:true });
  }
  const build = (...args) => execFileSync(process.execPath, [script, ...args], { cwd, stdio: 'pipe' });
  const output = join(cwd, 'plugins/sirena/client.mjs');
  build();
  build('--check');
  const source = readText('plugins/sirena/client.mjs');
  assert.equal(readFileSync(output, 'utf8'), source);
  appendFileSync(join(cwd, 'plugins/sirena/ui/studio.css'), '\n/* updated */\n');
  assert.throws(() => build('--check'), /Rebuild/);
  assert.equal(readFileSync(output, 'utf8'), source);
  const module = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
  assert.deepEqual(Object.keys(module), ['mount']);
  assert.equal(typeof module.mount, 'function');
  assert.ok(source.includes('// BEGIN GENERATED MAP'));
});

test('Уход с экрана отменяет отложенный поиск блокировок, закрытие отклоняет поздний ответ', async t => {
  t.mock.timers.enable({ apis:['setTimeout'] });
  const calls = [];
  let finish;
  const ctx = { apiFetch(url) {
    calls.push(url);
    return new Promise(resolve => { finish = resolve; });
  } };
  const response = createResponseView({ ...view, ctx, modals:{} });
  const search = value => response.onResponseInput({ value, hasAttribute:key => key === 'data-block-search' });
  search('192');
  t.mock.timers.tick(249);
  response.leaveResponse();
  t.mock.timers.tick(500);
  assert.deepEqual(calls, []);
  search('203.0');
  const pending = response.loadBlocks();
  assert.equal(calls.length, 1);
  assert.match(calls[0], /search=203\.0/);
  response.dispose();
  finish({ blocks:[], countries:[], page:0, total:0 });
  assert.equal(await pending, false);
  t.mock.timers.tick(500);
  assert.equal(calls.length, 1);
});

test('Редактор хранит черновик в своём экземпляре и пересобирает числовые условия', () => {
  const first = createRuleEditor(view);
  const second = createRuleEditor(view);
  first.startRuleEditor({ name:'Проверка', steps:[{dst_port: [80, 443]}] });
  const { editor } = first.detection;
  assert.deepEqual(buildRule(editor).steps, [{dst_port:[80,443]}]);
  editor.test = { matches: [] };
  first.updateRuleField({ dataset:{svField:'rule-step-0-0-value'}, value:'8080' }, false);
  assert.equal(editor.test, null);
  assert.equal(editor.dirty, true);
  assert.deepEqual(buildRule(editor).steps, [{dst_port:8080}]);
  assert.match(first.renderDetection([], false), /8080/);
  assert.equal(second.detection.editor, null);
});

test('Представления импорта и хранения принимают обновления без подключения к API', () => {
  const { sources, renderSources, updateSourceField } = createSourceView(view);
  sources.data = { imports: [], storage: {} };
  sources.policy = { max_gb:1, archive_gb:1, archive_days:7 };
  sources.view = 'import';
  const text = '<тест>\n\n123';
  updateSourceField({ dataset:{svField:'source-text'}, value:text }, true);
  assert.match(renderSources(false), /&lt;тест&gt;/);
  assert.match(importSize(text), /строк 2/);
  sources.view = 'storage';
  updateSourceField({ dataset:{svField:'source-days-ssh'}, value:'5' }, true);
  assert.deepEqual(sources.policy.category_days, { ssh:5 });
  assert.match(renderSources(false), /data-storage-reserve/);
  assert.equal(createSourceView(view).sources.importer.text, '');
});

test('Аналитика сбрасывает предыдущую матрицу и обновляет только выбранный период', () => {
  const analytics = createAnalyticsView({ ...view, points:{}, land:'' });
  const { analyticsState: state } = analytics;
  const actions = new Map();
  const requests = [];
  analytics.registerAnalyticsActions({
    onValue: (key, fn) => actions.set(key, fn),
    refresh: () => requests.push(state.days),
  });
  state.mitreMatrix = [{ technique:'T001' }];
  for (const days of ['7','99','30','30']) actions.get('analyticsDays')({analyticsDays:days});
  assert.deepEqual(requests, [30]);
  assert.deepEqual(state.mitreMatrix, []);
  assert.match(analytics.renderAnalytics(true), /Загрузка аналитики/);
});

test('Массовое закрытие использует параметры загруженной страницы, выбор изолирован', () => {
  const options = { ...view, isAdmin: () => false, nodeName: String };
  const alerts = createAlertList(options);
  const actions = new Map();
  const modals = {};
  const bind = (keys, fn) => { for (const key of [keys].flat()) actions.set(key, fn); };
  alerts.registerAlertActions({ onButton:bind, onValue:bind, modals });
  alerts.alertsState.loadedFilter = { status:'open', max_id:17 };
  alerts.alertsState.filter.q = 'новое значение';
  alerts.alertsState.alerts = [{id:15, status:'open'}, {id:16, status:'resolved'}];
  actions.get('alertsSelectPage')({alertsSelectPage:'1'});
  assert.deepEqual([...alerts.selectedAlerts], [15]);
  assert.equal(createAlertList(options).selectedAlerts.size, 0);
  actions.get('alertsCloseFound')();
  assert.deepEqual(modals.closeAlerts.filter, {status:'open', max_id:17});
  assert.match(renderCloseAlertsModal(modals.closeAlerts, view.isBusy), /data-ca-submit/);
  assert.match(renderMassModal({phase:'loading'}), /Подготовка предпросмотра/);
  const html = alerts.renderAlerts({ nodes:[], loadError:'', readOnly:true });
  assert.doesNotMatch(html, /data-alert-ack|data-alert-resolve/);
});
