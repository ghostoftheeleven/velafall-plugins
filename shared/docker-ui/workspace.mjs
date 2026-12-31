const statusLabels = {running:'Работает', stopped:'Остановлен', missing:'Контейнер не найден', error:'Ошибка', not_installed:'Не установлен'};
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const button = 'min-h-10 inline-flex items-center justify-center gap-2 rounded-lg px-3 text-sm font-medium btn-press disabled:opacity-50';
const primary = button + ' bg-brand text-on-accent';
const secondary = button + ' bg-soft border border-line text-ink hover:bg-soft-2';
const muted = button + ' text-muted hover:text-ink hover:bg-soft';

function status(item) {
  const tone = item?.status === 'running' ? 'text-ok' : item?.status === 'error' ? 'text-bad' : 'text-muted';
  return `<span class="text-xs font-medium ${tone}">${statusLabels[item?.status] || 'Нет данных'}</span>`;
}

function address(server, item) {
  if (!item || item.status === 'not_installed') return '';
  const host = String(server.host);
  const domain = host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host;
  const port = Number(item.published_port);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || /[\s/@?#\\]/.test(domain)) return '';
  try {
    const url = new URL('http://' + domain + ':' + port);
    return url.origin;
  } catch { return ''; }
}

function endpoint(server, item, label) {
  const url = address(server, item);
  if (!url) return '';
  return `<div class="flex flex-wrap gap-2 items-center">
    <code class="min-w-0 break-all text-sm text-ink font-mono">${esc(url)}</code>
    <button type="button" class="${muted} text-xs" data-guest-ok data-op="copy" data-id="${server.id}">Скопировать адрес</button>
    ${item.status === 'running' ? `<a data-guest-ok class="${primary}" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${label}
    <svg aria-hidden="true" class="size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 18 18 6M6 6h12v12"/></svg></a>` : ''}
  </div>`;
}

function operations(server, item, draft, busy, logs) {
  if (!item) return '';
  const installed = item.status !== 'not_installed';
  const port = draft ?? item.published_port ?? defaultPort;
  const action = (op, label, cls = secondary) => `<button type="button" class="${cls}" data-op="${op}" data-id="${server.id}" ${busy ? 'disabled' : ''}>${label}</button>`;
  return `<section class="space-y-4 border-t border-line pt-4" aria-label="Управление сервисом">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="text-base font-semibold text-ink">${installed ? 'Настройки сервера' : 'Установка ' + name}</h3>
      <button type="button" class="${muted}" data-id="${server.id}" data-op="server">Открыть сервер</button>
    </div>
    <form data-port-form="${server.id}" class="flex flex-wrap items-end gap-3">
      <label class="text-sm text-muted">Порт на сервере
        <input required type="number" min="1024" max="65535" class="control-field mt-1 block w-32" data-port="${server.id}" value="${esc(port)}" ${busy ? 'disabled' : ''}>
      </label>
      <button class="${installed ? secondary : primary}" type="submit" ${busy || (installed && Number(port) === item.published_port) ? 'disabled' : ''}>${installed ? 'Применить порт' : 'Установить ' + name}</button>
    </form>
    ${installed ? `<div class="flex flex-wrap gap-2">
      ${action('check','Проверить статус')}${action('logs','Журнал')}${action('restart','Перезапустить')}${action('update','Обновить образ')}
    </div>
    ${logs !== undefined ? `<div class="min-w-0"><div class="flex flex-wrap justify-between items-center"><span class="text-sm font-medium">Журнал контейнера</span>
      <div>${action('logs','Обновить',muted)}${action('close','Закрыть',muted)}</div></div>
      <pre class="max-h-80 overflow-auto whitespace-pre-wrap break-all text-xs">${esc(logs || 'Нет записей')}</pre></div>` : ''}
    <details class="border-t border-line pt-2"><summary class="min-h-10 cursor-pointer text-sm text-muted">Удаление сервиса</summary>
      ${action('remove','Удалить с сервера',button + ' text-bad bg-bad-soft')}</details>` : ''}
  </section>`;
}

export function mount(root, ctx) {
  const servers = () => (ctx.getServers?.() ?? ctx.servers ?? []).filter(s => !s.remote_panel_id && Number.isSafeInteger(s.id));
  const path = id => '/api/servers/' + id + '/plugins';
  const items = new Map(), errors = new Map(), drafts = new Map(), logs = new Map();
  let selected = ctx.focusServerId, busy, disposed = false, loading = true, generation = 0;
  let managing = null;
  let previousServers;
  const fingerprint = () => JSON.stringify(servers().map(s => [s.id,s.name,s.host]));
  const readOnly = Boolean(ctx.readOnly);
  function render() {
    if (disposed) return;
    const list = servers();
    if (!list.length) {
      root.innerHTML = '<p class="text-sm text-muted py-6">Добавьте локальный сервер в разделе «Серверы».</p>';
      return;
    }
    if (loading) {
      root.innerHTML = '<p role="status" class="text-sm text-muted py-6">Загрузка серверов…</p>';
      return;
    }
    if (readOnly && !items.size) {
      root.innerHTML = '<p class="text-sm text-muted py-6">Сведения о контейнерах доступны администратору.</p>';
      return;
    }
    const server = list.find(s => s.id === selected) || list.find(s => items.get(s.id)?.status === 'running') || list[0];
    selected = server.id;
    const item = items.get(selected);
    const manage = !readOnly && (managing ?? item?.status === 'not_installed');
    const operationsHtml = manage ? operations(server, item, drafts.get(selected), busy, logs.get(selected)) : '';
    root.innerHTML = `<div class="min-w-0 space-y-4">
      ${view({list, server, items, item, readOnly, manage, operationsHtml, errors})}
      ${busy ? `<p role="status" class="text-sm text-muted">${esc(busy)}</p>` : ''}
      ${errors.has(selected) || item?.last_error ? `<p role="alert" class="text-sm text-bad break-all">${esc(errors.get(selected) || item.last_error)}</p>` : ''}
      ${!item ? `<button type="button" data-op="reload" data-guest-ok class="${secondary}">Повторить загрузку</button>` : ''}
    </div>`;
  }

  async function load() {
    const seq = ++generation;
    previousServers = fingerprint();
    loading = true;
    render();
    const results = await Promise.all(servers().map(async s => {
      try {
        const list = await ctx.apiFetch(path(s.id));
        const item = list.find(row => row.plugin_id === pluginId);
        if (!item) throw new Error('Сервис недоступен на этом сервере');
        return {id:s.id, item};
      } catch (e) { return {id:s.id, error:e.message || 'Ошибка загрузки'}; }
    }));
    if (disposed || generation !== seq) return;
    items.clear();
    errors.clear();
    for (const row of results) {
      if (row.item) items.set(row.id, row.item);
      else errors.set(row.id, row.error);
    }
    loading = false;
    render();
  }

  async function run(op, id) {
    if (disposed || busy || loading) return;
    if (op === 'reload') return load();
    const s = servers().find(row => row.id === id);
    if (!s) return;
    const item = items.get(id);
    if (op === 'select' || op === 'manage' || op === 'pick') {
      selected = id;
      managing = op === 'pick' ? null : op === 'manage';
      render();
      return;
    }
    if (op === 'server') return ctx.onOpenServer?.(id);
    if (op === 'copy') {
      const url = address(s,item);
      if (!url) return;
      try { await navigator.clipboard.writeText(url); ctx.toast?.('Адрес скопирован','success'); }
      catch { ctx.toast?.('Не удалось скопировать адрес','error'); }
      return;
    }
    if (readOnly || !item || id !== selected) return;
    if (op === 'close') { logs.delete(id); render(); return; }
    const actions = {install:'Применение настроек', check:'Проверка статуса', logs:'Загрузка журнала', restart:'Перезапуск', update:'Обновление образа', remove:'Удаление'};
    if (!Object.hasOwn(actions,op)) return;
    const port = String(drafts.get(id) ?? item.published_port ?? defaultPort);
    if (op === 'install' && (!/^\d+$/.test(port) || +port < 1024 || +port > 65535)) {
      errors.set(id,'Укажите порт от 1024 до 65535');
      render();
      return;
    }
    const prompt = {remove:'Удалить контейнер', restart:'Перезапустить сервис', update:'Обновить образ и пересоздать контейнер',
      install:item.status !== 'not_installed' ? 'Изменить порт на ' + port : ''}[op];
    if (prompt && !await ctx.confirm?.({title:prompt + '?',message:name + ' на сервере «' + s.name + '». ' +
      (op === 'remove' ? 'Сервис станет недоступен.' : 'Текущие подключения могут прерваться.'),danger:op === 'remove',
      confirmLabel:op === 'remove' ? 'Удалить' : 'Продолжить'})) return;
    if (disposed || busy || id !== selected) return;
    busy = actions[op] + '…';
    errors.delete(id);
    render();
    const base = path(id) + '/' + pluginId;
    try {
      if (op === 'logs') {
        const result = await ctx.apiFetch(base + '/logs?tail=200');
        logs.set(id, result.logs);
      } else if (op === 'remove') {
        await ctx.apiFetch(base, {method:'DELETE'});
        logs.delete(id);
        managing = null;
        drafts.delete(id);
        items.set(id,{...item,status:'not_installed',last_error:null,outputs:[]});
      } else {
        const next = op === 'install'
          ? await ctx.apiFetch(base,{method:'POST',body:JSON.stringify({inputs:{HOST_PORT:port}})})
          : await ctx.apiFetch(base + '/' + op,{method:'POST'});
        items.set(id,next);
        if (op === 'install') { drafts.delete(id); managing = next.status !== 'running'; }
      }
      if (!disposed && !['check','logs'].includes(op)) ctx.onChanged?.();
    } catch (e) { errors.set(id,e.message || 'Не удалось выполнить операцию'); }
    finally { busy = null; render(); }
  }

  const click = event => {
    const el = event.target.closest('[data-op]');
    if (el) void run(el.dataset.op, Number(el.dataset.id));
  };
  const submit = event => { event.preventDefault(); void run('install',Number(event.target.dataset.portForm)); };
  const change = event => { if (event.target.matches('[data-picker]')) void run('pick',Number(event.target.value)); };
  const input = event => {
    const el = event.target;
    if (!el.matches('[data-port]')) return;
    const id = Number(el.dataset.port);
    drafts.set(id, el.value);
    const item = items.get(id);
    el.form.querySelector('button').disabled = !!busy || !el.validity.valid ||
      (item.status !== 'not_installed' && Number(el.value) === item.published_port);
  };
  const handlers = {click,submit,change,input};
  for (const [type,fn] of Object.entries(handlers)) root.addEventListener(type,fn);
  void load();
  const timer = setInterval(() => {
    if (!busy && !loading && previousServers !== fingerprint()) void load();
  }, 2000);
  return () => {
    clearInterval(timer);
    disposed = true;
    for (const [type,fn] of Object.entries(handlers)) root.removeEventListener(type,fn);
  };
}
