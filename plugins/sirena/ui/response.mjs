import {
  BTN, BTN_BAD, BTN_PRIMARY, catLabel, disclosure, esc, fmtNum, fmtTime, fmtTimeShort, icon, INPUT_CLS,
  modalHeader, modalShell, num, sevBadge, TG_LEVEL_LABEL,
} from './components.mjs';
import { apiFetch, apiPost, errText } from './io.mjs';

// The block list owns pagination, selection and debounce. Its outstanding
// requests are invalidated independently of the other views.
export function createResponseView({
  container, ctx, modals, render, closeAllModals, nodeName, isBusy, withBusy, toast,
}) {
  let disposed = false;
  let blockData = { blocks: [], active: 0, page: 0, total: 0, countries: [] };
  const blockFilters = { node: '', country: '', term: '', group: '1' };
  const blockSelection = new Map();
  let blockPage = 0;
  let blockSearch = '';
  let blockRequest = 0;
  let blockTimer;
  let blockPending = false;
  let automationRequest = 0;
  let automation = { rules: [], decisions: [] };

  async function loadBlocks() {
    const id = ++blockRequest;
    const params = new URLSearchParams({ ...blockFilters, page: String(blockPage), search: blockSearch });
    let data;
    try {
      data = await apiFetch(ctx, '/blocks/page?' + params);
    } catch (e) {
      if (disposed || id !== blockRequest) return false;
      throw e;
    }
    if (disposed || id !== blockRequest) return false;
    blockPending = false;
    blockData = data;
    blockPage = data.page;
    return true;
  }

  function blockOptions(key, label, options) {
    return `<select data-block-filter="${key}" aria-label="${label}" class="${INPUT_CLS}">
      ${options.map(([value, name]) => `<option value="${esc(value)}" ${String(value) === blockFilters[key] ? 'selected' : ''}>${esc(name)}</option>`).join('')}
    </select>`;
  }

  const blockNode = b => b.server_name || nodeName(b.server_id);
  const blockTerm = b => b.expires_at ? fmtTime(b.expires_at) : 'Бессрочно';
  const blockButton = (key, text, disabled = false) =>
    `<button type="button" class="${BTN}" data-block-tool="${esc(key)}" ${disabled ? 'disabled' : ''}>${esc(text)}</button>`;

  function renderBlockResults() {
    if (blockPending) return '<div role="status" class="text-xs text-muted">Загрузка…</div>';
    const { total, page, blocks } = blockData;
    const groups = new Map();
    for (const b of blocks) {
      const key = blockFilters.group === '1' ? b.ip : b.id;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(b);
    }
    const start = page * 5;
    const row = b => `<div class="flex items-center justify-between flex-wrap gap-2 py-2 border-t border-line">
      <div class="min-w-0 text-xs text-muted">
        <label class="text-sm text-ink">${ctx.readOnly ? '' : `<input type="checkbox" data-block-select="${b.id}"
          aria-label="Выбрать ${esc(b.ip)} · ${esc(blockNode(b))}" ${blockSelection.has(b.id) ? 'checked' : ''} />`}
          ${esc(blockNode(b))}</label> · ${esc(b.backend)} · ${esc(b.country || 'Страна неизвестна')}
        <div class="mt-1 break-all">${esc(b.reason)} · С ${esc(fmtTimeShort(b.created_at))} · ${b.expires_at ? 'До ' : ''}${esc(blockTerm(b))}</div>
      </div>
      ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">${blockButton('term:' + b.id, 'Срок')}${blockButton('release:' + b.id, 'Разблокировать')}</div>`}
    </div>`;
    return `
      <div class="flex items-center flex-wrap gap-2">
        ${blockButton('history', 'История IP')}
        ${ctx.readOnly ? '' : blockButton('check', 'Сверить с firewall', !blockFilters.node)}
        ${ctx.readOnly || blockFilters.node ? '' : '<span class="text-xs text-muted">Для сверки выберите ноду</span>'}
      </div>
      ${ctx.readOnly ? '' : `<div class="flex items-center flex-wrap gap-2">
        ${blockButton('select', 'Выбрать страницу', !blocks.length)}
        ${blockButton('release', 'Снять выбранные · ' + blockSelection.size, !blockSelection.size)}
        ${blockSelection.size ? blockButton('clear', 'Сбросить выбор') : ''}
      </div>`}
      <div class="flex items-center gap-2 flex-wrap">
        <span role="status" class="text-xs text-muted tabular-nums">${total ? `${start + 1}–${start + groups.size} из ${total}` : (blockData.active ? 'Ничего не найдено' : 'Активных блокировок нет')}</span>
        ${total > 5 ? blockButton('prev', 'Назад', !page) + blockButton('next', 'Далее', start + 5 >= total) : ''}
      </div>
      ${[...groups.values()].map(items => {
        const ip = items[0].ip;
        const body = items.map(row).join('');
        return `<div class="rounded-xl border border-line p-3 space-y-2">
          <div class="flex items-center justify-between flex-wrap gap-2">
            <span class="font-mono text-sm text-ink break-all">${esc(ip)}</span>
            ${blockButton('history:' + ip, 'История')}
          </div>
          ${items.length > 1 ? disclosure(container, 'ip-' + items[0].id, 'Ноды · ' + items.length, body) : body}
        </div>`;
      }).join('')}`;
  }

  function updateBlockResults() {
    const results = container.querySelector('[data-block-results]');
    if (results) results.innerHTML = renderBlockResults();
  }

  async function refreshBlockPage(page = 0, focus = '') {
    clearTimeout(blockTimer);
    blockPage = page;
    blockPending = true;
    updateBlockResults();
    try {
      if (!await loadBlocks()) return;
      updateBlockResults();
      if (focus) container.querySelector(`[data-block-tool="${focus}"]:not(:disabled)`)?.focus({ preventScroll: true });
    } catch (e) {
      const results = container.querySelector('[data-block-results]');
      if (results) results.innerHTML = `<span class="text-bad">Ошибка загрузки</span> ${blockButton('retry', 'Повторить')}`;
      toast(errText(e, 'Ошибка загрузки блокировок'), 'error');
    }
  }

  function renderBlockDialog() {
    const m = modals.blocks;
    if (!m) return '';
    const wrap = (title, body) => modalShell(`${modalHeader(title)}
      <div class="p-5 space-y-3 text-sm text-ink" style="overflow-y:auto">${body}</div>`);
    if (m.kind === 'history') {
      return wrap('История блокировок IP', `
        <div class="flex gap-2"><input data-history-ip class="${INPUT_CLS}" placeholder="IPv4 или IPv6" aria-label="IP для истории" value="${esc(m.ip)}" />
        ${blockButton('lookup', 'Найти')}</div>
        <div class="text-xs text-muted">Последние 100 записей в пределах срока хранения. До 1.5 сохранена только последняя блокировка на ноде.</div>
        ${m.error ? esc(m.error) : m.loading ? 'Загрузка…' : m.rows?.map(b =>
          `<div class="border-t border-line py-2">${esc(b.action)} · ${esc(blockNode(b))} · ${esc(fmtTime(b.ts))}
           <div class="text-xs text-muted">${esc(b.actor)} · ${esc(b.reason)} · ${esc(blockTerm(b))}</div></div>`).join('') || (m.ip ? 'Нет записей' : '')}`);
    }
    if (m.kind === 'check') {
      const d = m.report;
      return wrap('Сверка · ' + nodeName(m.node), m.error ? esc(m.error) : !d ? 'Читаем правила Сирены…' : `
        <div>Проверены цепочки Сирены · ${esc(d.available.join(', '))}. Совпадений · ${d.matched}</div>
        <div class="text-xs text-muted">Правила не изменены. ${d.geo ? 'Страны обновлены по локальной базе.' : 'Локальная GeoIP недоступна.'} До 100 примеров в каждой группе.</div>
        ${[['missing', 'Нет в цепочке'], ['extra', 'Нет в панели'], ['unknown', 'Цепочка недоступна']].map(([key, title]) =>
          `<div>${title} · ${d[key].count}<pre class="text-xs overflow-auto">${esc(d[key].items.join('\n'))}</pre></div>`).join('')}`);
    }
    if (m.done) return wrap('Результаты', `<div role="status">Успешно · ${m.ok} из ${m.rows.length}</div>
      ${m.errors.map(e => `<div class="text-bad">${esc(e)}</div>`).join('')}${blockButton('close', 'Готово')}`);
    if (m.running) return wrap('Выполняется операция', `Обработано · ${m.ok + m.errors.length} из ${m.rows.length}. Не закрывайте вкладку.`);
    const term = m.kind === 'term';
    return wrap(term ? 'Изменить срок блокировки' : 'Снять блокировки · ' + m.rows.length, `
      <div class="text-xs text-muted">${term ? 'Проверьте адрес и выберите новый срок.' : 'Проверьте все адреса и ноды перед снятием правил.'}</div>
      ${m.rows.map(b => `<div class="border-t border-line py-2 break-all">${esc(b.ip)} · ${esc(blockNode(b))} · ${esc(blockTerm(b))}<div class="text-xs text-muted">${esc(b.reason)}</div></div>`).join('')}
      ${term ? `<select data-term-action class="${INPUT_CLS}" aria-label="Новый срок">
        ${m.rows[0].expires_at ? '<option value="extend:1440">Продлить на сутки</option><option value="extend:10080">Продлить на неделю</option>' : ''}
        <option value="set:60">1 час с текущего момента</option><option value="set:1440">Сутки с текущего момента</option>
        <option value="set:10080">7 дней с текущего момента</option><option value="set:0">Бессрочно</option>
      </select>` : ''}
      <div class="flex flex-wrap gap-2">${blockButton('close', 'Отмена')}
        <button type="button" data-block-tool="apply" class="${BTN_BAD}">${term ? 'Изменить срок' : 'Подтвердить снятие'}</button>
      </div>`);
  }

  async function blockTool(tool) {
    const [key, ...rest] = tool.split(':');
    const value = rest.join(':');
    const m = modals.blocks;
    if (m?.running) return;
    if (key === 'retry') return refreshBlockPage(blockPage);
    if (key === 'prev' || key === 'next') return refreshBlockPage(Math.max(0, blockData.page + (key === 'prev' ? -1 : 1)), key);
    if (key === 'close') { closeAllModals(); render(); return; }
    if (key === 'history' || key === 'lookup') {
      const ip = key === 'lookup' ? container.querySelector('[data-history-ip]').value.trim() : value;
      const dialog = modals.blocks = { kind: 'history', ip, loading: !!ip, rows: [], error: '' };
      render();
      if (!ip) return;
      try { dialog.rows = (await apiFetch(ctx, '/blocks/history?ip=' + encodeURIComponent(ip))).history; }
      catch (e) { dialog.error = errText(e, 'Ошибка загрузки истории'); }
      dialog.loading = false;
      if (modals.blocks === dialog) render();
      return;
    }
    if (ctx.readOnly) return;
    if (key === 'check' && blockFilters.node) {
      const dialog = modals.blocks = { kind: 'check', node: Number(blockFilters.node), report: null, error: '' };
      render();
      try {
        dialog.report = await apiPost(ctx, '/blocks/check', { server_id: dialog.node });
        await loadBlocks();
      } catch (e) { dialog.error = errText(e, 'Ошибка сверки'); }
      if (modals.blocks === dialog) render();
      return;
    }
    if (key === 'select' || key === 'clear') {
      if (key === 'clear') blockSelection.clear();
      else for (const b of blockData.blocks) blockSelection.set(b.id, b);
      updateBlockResults();
      return;
    }
    if (key === 'release' || key === 'term') {
      const rows = value ? blockData.blocks.filter(b => b.id === Number(value)) : [...blockSelection.values()];
      if (rows.length) { modals.blocks = { kind: key, rows, ok: 0, errors: [] }; render(); }
      return;
    }
    if (key !== 'apply' || !m || m.done || !['release', 'term'].includes(m.kind)) return;
    const [action, duration] = (m.kind === 'term' ? container.querySelector('[data-term-action]')?.value || '' : 'release').split(':');
    if (m.kind === 'term' && !['extend', 'set'].includes(action)) return;
    m.running = true;
    render();
    for (const b of m.rows) {
      if (disposed) return;
      try {
        const { id, server_id, ip, created_at, expires_at } = b;
        const result = await apiPost(ctx, '/blocks/change', { action, minutes: duration ? Number(duration) : undefined, id, server_id, ip, created_at, expires_at });
        if (!result?.ok) throw new Error('Нет подтверждения');
        blockSelection.delete(id);
        m.ok++;
      } catch (e) { m.errors.push(`${b.ip} · ${blockNode(b)} · ${errText(e, 'Ошибка')}`); }
      render();
    }
    try { await Promise.all([loadBlocks(), loadAutomation()]); } catch { m.errors.push('Обновите список блокировок'); }
    m.running = false;
    m.done = true;
    render();
  }

  const autoModes = { simulate: 'Симуляция', live: 'Блокировки включены', off: 'Отключено' };
  const autoResults = { simulated: 'Симуляция', blocked: 'Заблокирован', skipped: 'Пропуск', failed: 'Ошибка', pending: 'Нет подтверждения' };
  const autoTerm = min => min % 1440 === 0 ? min / 1440 + ' дн.' : min % 60 === 0 ? min / 60 + ' ч' : min + ' мин';
  const autoBtn = (key, text, cls = BTN) => `<button type="button" class="${cls}" data-auto-tool="${key}" ${isBusy('automation') ? 'disabled' : ''}>${text}</button>`;
  const autoSummary = r => `${nodeName(r.server_id)} · от ${r.threshold} ошибок за ${r.window_min} мин · минимум нод ${r.min_nodes} · ${autoTerm(r.duration_min)}, повторно ${autoTerm(r.repeat_min)} · лимит ${r.limit_hour}/ч`;

  async function loadAutomation() {
    const request = ++automationRequest;
    const data = await apiFetch(ctx, '/automation');
    if (!disposed && request === automationRequest) {
      automation = { rules: Array.isArray(data?.rules) ? data.rules : [], decisions: Array.isArray(data?.decisions) ? data.decisions : [] };
    }
  }

  function renderAutomation() {
    const { rules, decisions } = automation;
    const history = decisions.map(d => `<div class="border-t border-line py-2 space-y-1">
      <div class="flex flex-wrap gap-2 items-center text-xs">
        <span class="font-semibold ${d.outcome === 'failed' ? 'text-bad' : 'text-ink'}">${esc(autoResults[d.outcome] || d.outcome)}</span>
        <span class="font-mono break-all">${esc(d.ip)}</span><span>${esc(nodeName(d.server_id))}</span>
        <span class="text-faint">${esc(fmtTime(d.ts))}</span>
      </div>
      <div class="text-xs text-muted">${esc(d.name)} · инцидент #${d.alert_id} · ошибок ${d.hits} · срок ${autoTerm(d.minutes)} ${esc(d.detail)}</div>
      ${d.block_id && !ctx.readOnly ? autoBtn('undo:' + d.id, 'Снять блокировку') : ''}
    </div>`).join('');
    return disclosure(container, 'automation', `Автоматизация SSH · включено ${rules.filter(r => r.mode === 'live').length} из ${rules.length}`, `
      <div class="bg-card rounded-xl border border-line p-4 space-y-3">
        <p class="text-xs text-muted">По одному правилу на ноду. Новые правила только записывают решения. Блокировки включаются отдельно.</p>
        ${ctx.readOnly ? '' : autoBtn('new', '+ Новое правило', BTN_PRIMARY)}
        ${rules.map(r => `<div class="border-t border-line pt-3 space-y-2">
          <div class="flex items-center gap-2 flex-wrap"><b class="text-ink break-all">${esc(r.name)}</b>
          <span class="text-xs ${r.mode === 'live' ? 'text-warn' : 'text-muted'}">${autoModes[r.mode]}</span></div>
          <div class="text-xs text-muted">${esc(autoSummary(r))}</div>
          ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
            ${r.mode === 'simulate' ? autoBtn('live:' + r.id, 'Включить блокировки', BTN_BAD) : autoBtn('simulate:' + r.id, 'Симуляция')}
            ${r.mode !== 'off' ? autoBtn('off:' + r.id, 'Отключить') : ''}
            ${autoBtn('edit:' + r.id, 'Изменить')}
            ${autoBtn('delete:' + r.id, 'Удалить')}
          </div>`}
        </div>`).join('')}
        ${disclosure(container, 'auto-log', 'Последние решения · ' + decisions.length,
          history ? `<div style="max-height:22rem;overflow:auto">${history}</div>` : '<p class="text-xs text-muted">Решений пока нет</p>')}
      </div>`);
  }

  function renderAutomationModal(nodes) {
    const m = modals.automation;
    if (!m) return '';
    const r = m.rule;
    const field = (key, label, options, constraints = '') => `<label class="block space-y-1"><span class="text-xs text-muted">${label}</span>
      ${options ? `<select class="${INPUT_CLS}" data-auto-field="${key}">${options.map(([id, title]) =>
        `<option value="${id}" ${id === r[key] ? 'selected' : ''}>${esc(title)}</option>`).join('')}</select>`
      : `<input class="${INPUT_CLS}" data-auto-field="${key}" value="${esc(r[key])}" ${constraints} />`}</label>`;
    const times = [15, 60, 360, 1440, 4320, 10080].map(n => [n, autoTerm(n)]);
    const preview = m.preview;
    return modalShell(`${modalHeader('Автоматизация SSH', 'Только открытые инциденты перебора SSH')}
      <div class="p-5 space-y-3 text-sm text-ink" style="overflow-y:auto">
        ${field('name', 'Название', null, 'maxlength="80"')}
        ${field('server_id', 'Блокировать только на этой ноде', nodes.filter(n => n.installed &&
          (m.edit ? n.server_id === r.server_id : !automation.rules.some(a => a.server_id === n.server_id))).map(n => [n.server_id, nodeName(n.server_id)]))}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${field('threshold', 'Минимум ошибок на ноду', null, 'type="number" min="5" max="1000"')}
          ${field('window_min', 'Окно наблюдения', [[1, '1 мин'], [5, '5 мин'], [10, '10 мин']])}
          ${field('min_nodes', 'Минимум нод с тем же IP', [[1, '1'], [2, '2'], [3, '3']])}
          ${field('limit_hour', 'Лимит попыток за час', null, 'type="number" min="1" max="5"')}
          ${field('duration_min', 'Первый срок', times.slice(0, 4))}
          ${field('repeat_min', 'Повтор за 7 дней', times)}
        </div>
        <p class="text-xs text-muted">Нужен открытый инцидент перебора SSH. Учитываются новые ошибки после включения. Успешный SSH-вход или ручное снятие за сутки защищают адрес. При применении проверяются адрес панели, белый список и активные блокировки. Инцидент остаётся открытым.</p>
        ${preview ? `<div data-auto-preview class="bg-soft p-3 rounded-xl space-y-1 text-xs" style="max-height:12rem;overflow:auto">
          <b>По текущим инцидентам · ${preview.decisions.length}</b>
          <p>Оценка без подключения к ноде. Адрес панели и сетевые настройки проверяются перед применением. ${preview.truncated ? 'Проверены 100 последних инцидентов.' : ''}</p>
          ${preview.decisions.map(d => `<div class="break-all">${esc(d.ip)} · ${d.hits} ошибок · ${esc(d.detail || autoTerm(d.minutes))}</div>`).join('')}
        </div>` : ''}
        <div class="flex flex-wrap gap-2">${autoBtn('preview', 'Проверить условия')}${autoBtn('save', 'Сохранить в симуляции', BTN_PRIMARY)}</div>
      </div>`);
  }

  async function automationTool(tool, nodes) {
    if (ctx.readOnly || isBusy('automation')) return;
    const [action, raw] = tool.split(':');
    const id = Number(raw);
    const rule = automation.rules.find(r => r.id === id);
    if (action === 'edit' && rule) {
      modals.automation = { rule, edit: { id, revision: rule.revision } };
      render();
      return;
    }
    if (action === 'new') {
      const available = nodes.find(n => n.installed && !automation.rules.some(r => r.server_id === n.server_id));
      if (!available) { toast('Нет свободных нод с установленной Сиреной', 'error'); return; }
      modals.automation = { rule: { name: 'Перебор SSH', threshold: 10, window_min: 5, min_nodes: 1,
        duration_min: 60, repeat_min: 1440, limit_hour: 3, server_id: available.server_id } };
      render();
      return;
    }
    if (action === 'undo') {
      const d = automation.decisions.find(row => row.id === id && row.block_id);
      if (!d) return;
      modals.blocks = { kind: 'release', rows: [{ ...d, id: d.block_id, reason: d.name }], ok: 0, errors: [] };
      render();
      return;
    }
    if (action === 'save' || action === 'preview') {
      const m = modals.automation;
      if (!m) return;
      const payload = {};
      for (const input of container.querySelectorAll('[data-auto-field]')) {
        const key = input.dataset.autoField;
        payload[key] = key === 'name' ? input.value.trim() : Number(input.value);
      }
      m.rule = payload;
      await withBusy('automation', async () => {
        if (action === 'preview') {
          m.preview = await apiPost(ctx, '/automation/preview', payload);
          return;
        }
        await apiPost(ctx, '/automation', { ...payload, ...m.edit });
        modals.automation = null;
        await loadAutomation();
        toast('Правило сохранено в режиме симуляции', 'success');
      });
      return;
    }
    if (!rule) return;
    if (action === 'live' || action === 'delete') {
      const ok = await ctx.confirm?.({
        title: action === 'live' ? 'Разрешить автоматическую блокировку IP?' : 'Удалить правило?',
        message: `${rule.name} · ${autoSummary(rule)}. Отключение правила не снимает уже установленные блокировки.`,
        confirmLabel: action === 'live' ? 'Включить блокировки' : 'Удалить', danger: true,
      });
      if (!ok) return;
    }
    await withBusy('automation', async () => {
      await apiPost(ctx, '/automation/mode', { id, revision: rule.revision, mode: action, confirm: action === 'live' });
      await loadAutomation();
    });
  }

  function renderResponse({ nodes, exclusions, customRules, settings, loadError }) {
    const nodeOptions = ['<option value="">Все ноды с Сиреной</option>']
      .concat(nodes.filter((n) => n.installed).map((n) => `<option value="${Number(n.server_id)}">${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');

    const quickBlock = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Быстрая блокировка IP</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input data-qb="ip" placeholder="IP-адрес" class="${INPUT_CLS} font-mono" />
        <select data-qb="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-qb="duration" class="${INPUT_CLS}">
          <option value="60">1 час</option>
          <option value="1440" selected>24 часа</option>
          <option value="10080">7 дней</option>
          <option value="0">Навсегда</option>
        </select>
        <input data-qb="reason" placeholder="Причина (необязательно)" class="${INPUT_CLS}" />
      </div>
      ${ctx.readOnly ? '' : `<button type="button" data-quick-block class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать IP</button>`}
    </div>`;

    const blocksHtml = disclosure(container, 'blocks', `Активные блокировки IP · ${blockData.active}`, `
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        ${blockOptions('group', 'Группировка', [['1', 'По IP'], ['0', 'По блокировкам']])}
        ${blockOptions('node', 'Нода', [['', 'Все ноды'], ...nodes.map(n => [n.server_id, nodeName(n.server_id)])])}
        ${blockOptions('term', 'Срок', [['', 'Все сроки'], ['soon', 'Истекают за сутки'], ['temporary', 'Временные'], ['permanent', 'Бессрочные']])}
        ${blockOptions('country', 'Страна IP', [['', 'Все страны'], ['?', 'Неизвестна'], ...blockData.countries.map(c => [c,c])])}
      </div>
      <input type="search" maxlength="200" data-block-search value="${esc(blockSearch)}" class="${INPUT_CLS}"
        aria-label="Поиск по IP, ноде или причине" placeholder="Поиск по IP, ноде или причине" />
      <div data-block-results class="space-y-2">${renderBlockResults()}</div>
    `);

    const exRow = (ex) => {
      const conds = [
        ex.server_id ? `нода: ${ex.server_name || nodeName(ex.server_id)}` : 'все ноды',
        ex.rule_id ? `правило: ${ex.rule_id}` : '',
        ex.category ? `категория: ${catLabel(ex.category)}` : '',
        ex.event_type ? `тип: ${ex.event_type}` : '',
        ex.src_ip ? `IP: ${ex.src_ip}` : '',
        ex.username ? `пользователь: ${ex.username}` : '',
        ex.process_name ? `процесс: ${ex.process_name}` : '',
        ex.cmdline_contains ? `команда содержит: «${ex.cmdline_contains}»` : '',
        ex.file_path_contains ? `путь содержит: «${ex.file_path_contains}»` : '',
        ex.title_contains ? `заголовок содержит: «${ex.title_contains}»` : '',
      ].filter(Boolean);
      const actLabel = ex.action === 'drop_event' ? 'Отбрасывать событие' : 'Подавлять инциденты';
      return `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl p-3">
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="text-sm font-medium text-ink">${esc(ex.name)}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${ex.enabled ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}">${ex.enabled ? 'Активно' : 'Выкл'}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">${esc(actLabel)}</span>
            ${ex.expires_at ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${Date.parse(ex.expires_at) <= Date.now() ? 'bg-bad-soft text-bad' : 'bg-soft text-muted'}">${Date.parse(ex.expires_at) <= Date.now() ? 'Истекло' : 'до ' + fmtTimeShort(ex.expires_at)}</span>` : ''}
            <span class="text-xs text-faint font-mono tabular-nums">срабатываний: ${fmtNum(ex.hit_count)}</span>
          </div>
          <div class="mt-1 text-xs text-muted break-all">${esc(conds.join(' · '))}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex items-center gap-2">
          <button type="button" data-ex-edit="${Number(ex.id)}" class="${BTN}">Изменить</button>
          <button type="button" data-ex-toggle="${Number(ex.id)}" data-ex-enabled="${ex.enabled ? 1 : 0}" class="${BTN}">${ex.enabled ? 'Выкл' : 'Вкл'}</button>
          <button type="button" data-ex-delete="${Number(ex.id)}" class="${BTN_BAD}">${icon('trash', 'h-4 w-4')}</button>
        </div>`}
      </div>`;
    };

    const exclusionsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Исключения (ложные срабатывания) <span class="font-mono tabular-nums text-muted">(${exclusions.length})</span></div>
          <div class="text-xs text-faint mt-0.5">Подавляют легитимные действия — можно добавлять прямо из карточки инцидента или события</div>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-ex-new class="${BTN}">+ Новое правило</button>`}
      </div>
      <div class="mt-3 space-y-2">
        ${exclusions.length === 0 ? '<div class="text-xs text-faint">Правил исключений пока нет</div>' : exclusions.map(exRow).join('')}
      </div>
    </div>`;

    const st = settings || {};
    const wlArr = Array.isArray(st.allowlist_ips) ? st.allowlist_ips : (Array.isArray(st.ip_whitelist) ? st.ip_whitelist : []);
    const wl = wlArr.join('\n');
    const tg = st.telegram_min_severity || st.telegram_notify || 'high';
    const settingsForm = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Настройки SIEM и правила детекции</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Интервал опроса нод (сек, 10–300)</span>
          <input data-st="poll_interval_sec" type="number" min="10" max="300" value="${num(st.poll_interval_sec, 30)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Хранение событий (дней, 1–90)</span>
          <input data-st="retention_days" type="number" min="1" max="90" value="${num(st.retention_days, 14)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Лимит записей событий</span>
          <input data-st="max_events" type="number" min="5000" step="5000" value="${num(st.max_events ?? st.retention_max_events, 100000)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Уведомления в Telegram</span>
          <select data-st="telegram_min_severity" class="${INPUT_CLS}">
            ${Object.entries(TG_LEVEL_LABEL).map(([k, v]) => `<option value="${k}" ${tg === k ? 'selected' : ''}>${esc(v)}</option>`).join('')}
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог SSH brute-force (попыток за 10 мин)</span>
          <input data-st="ssh_bruteforce_threshold" type="number" min="3" max="200" value="${num(st.ssh_bruteforce_threshold, 6)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог сканирования портов (портов/дропов)</span>
          <input data-st="port_scan_threshold" type="number" min="5" max="500" value="${num(st.port_scan_threshold ?? st.portscan_threshold, 15)}" class="${INPUT_CLS}" />
        </label>
      </div>
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input data-st="ignore_panel_ssh" type="checkbox" ${st.ignore_panel_ssh !== false && st.ignore_panel_ssh !== 0 ? 'checked' : ''} class="w-4 h-4" />
        Игнорировать служебный SSH-трафик самой панели
      </label>
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input data-st="fail2ban_autoclose" type="checkbox" ${st.fail2ban_autoclose !== false && st.fail2ban_autoclose !== 0 ? 'checked' : ''} class="w-4 h-4" />
        Автоматически закрывать инциденты перебора SSH после блокировки Fail2ban
      </label>
      <label class="space-y-1 block">
        <span class="text-xs text-muted">Белый список IP (по одному на строку)</span>
        <textarea data-st="allowlist_ips" rows="4" class="${INPUT_CLS} font-mono" placeholder="203.0.113.10&#10;198.51.100.20">${esc(wl)}</textarea>
      </label>
      ${ctx.readOnly ? '' : `<button type="button" data-settings-save class="${BTN_PRIMARY}" ${isBusy('settings-save') ? 'disabled' : ''}>Сохранить настройки</button>`}
    </div>`;

    const rulesHtml = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Пользовательские правила корреляции (${fmtNum(customRules.length)})</div>
          <button type="button" class="sv-link" data-nav="rules">Последовательности, версии и проверка на истории →</button>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-open-rule-modal class="${BTN}">+ Добавить правило</button>`}
      </div>
      ${customRules.length === 0 ? '<div class="text-sm text-muted">Пользовательских правил пока нет</div>' : `<div class="space-y-2">${customRules.map((r) => `<div class="bg-paper border border-line rounded-xl p-3 flex items-center justify-between gap-3 flex-wrap">
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            ${sevBadge(r.severity)}
            <span class="text-sm font-medium text-ink">${esc(r.name)}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs ${r.enabled ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}">${r.enabled ? 'Активно' : 'Выкл'}</span>
            ${r.notify_tg ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-info-soft text-info">Telegram</span>' : ''}
          </div>
          <div class="text-xs text-faint mt-1 flex items-center gap-3 flex-wrap">
            ${r.category ? `<span>Категория: ${esc(catLabel(r.category))}</span>` : ''}
            ${r.event_type ? `<span>Тип: <span class="font-mono">${esc(r.event_type)}</span></span>` : ''}
            ${r.match_text ? `<span>Текст: <span class="font-mono">${esc(r.match_text)}</span></span>` : ''}
            <span>Порог: ≥${num(r.threshold, 1)} за ${num(r.window_sec, 300)}с</span>
            <span>Срабатываний: ${fmtNum(r.hit_count)}</span>
          </div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex items-center gap-2 shrink-0">
          <button type="button" data-rule-toggle="${Number(r.id)}" data-rule-enabled="${r.enabled ? '1' : '0'}" class="${BTN}">${r.enabled ? 'Выключить' : 'Включить'}</button>
          <button type="button" data-rule-delete="${Number(r.id)}" class="${BTN_BAD}">Удалить</button>
        </div>`}
      </div>`).join('')}</div>`}
    </div>`;

    return `<div class="space-y-4">
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${quickBlock}
      ${blocksHtml}
      ${renderAutomation()}
      ${disclosure(container, 'rules', `Правила корреляции · ${customRules.length}`, rulesHtml)}
      ${disclosure(container, 'exclusions', 'Исключения', exclusionsHtml)}
      ${disclosure(container, 'settings', 'Настройки SIEM и уведомления', settingsForm)}
    </div>`;
  }

  function onBlockChange(el) {
    if (el.dataset.blockFilter && Object.hasOwn(blockFilters, el.dataset.blockFilter)) {
      blockFilters[el.dataset.blockFilter] = el.value;
      blockSelection.clear();
      void refreshBlockPage();
      return true;
    }
    if (el.dataset.blockSelect && !ctx.readOnly) {
      const row = blockData.blocks.find(b => b.id === Number(el.dataset.blockSelect));
      if (!row) return true;
      if (el.checked) blockSelection.set(row.id, row);
      else blockSelection.delete(row.id);
      updateBlockResults();
      container.querySelector(`[data-block-select="${row.id}"]`)?.focus({ preventScroll: true });
      return true;
    }
    return false;
  }

  function onResponseInput(el) {
    if (el.dataset?.autoField && modals.automation) {
      modals.automation.preview = null;
      container.querySelector('[data-auto-preview]')?.remove();
      return true;
    }
    if (el.hasAttribute?.('data-block-search')) {
      blockSearch = el.value;
      blockSelection.clear();
      blockPage = 0;
      blockRequest++;
      blockPending = true;
      updateBlockResults();
      clearTimeout(blockTimer);
      blockTimer = setTimeout(() => { void refreshBlockPage(); }, 250);
      return true;
    }
    return false;
  }

  function leaveResponse() {
    blockSelection.clear();
    clearTimeout(blockTimer);
  }

  function dispose() {
    disposed = true;
    clearTimeout(blockTimer);
  }

  return {
    loadBlocks, loadAutomation, automationTool, blockTool,
    renderResponse, renderAutomationModal, renderBlockDialog,
    onBlockChange, onResponseInput, leaveResponse, dispose,
    hasSelection: () => blockSelection.size > 0,
    isPending: () => blockPending,
  };
}
