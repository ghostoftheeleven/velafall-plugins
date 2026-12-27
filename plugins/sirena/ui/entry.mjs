import { createAlertList, renderCloseAlertsModal, renderMassModal } from './alerts.mjs';
import { createAnalyticsView } from './analytics.mjs';
import { createCaseView, traceRows } from './cases.mjs';
import {
  ALL_KEYS, BTN, BTN_PRIMARY, checkPeriod, ENTITY_FIELDS, ENTITY_LABELS, errorNotice, fmtNum, GROUP_KEYS,
  help, HUNT_FIELDS, icon, isEvidence, isLinux, list, num, NUMERIC_KEYS, PAGE_SIZE, svBtn, utcInput,
  utcStamp,
} from './components.mjs';
import {
  renderBaselineModal, renderBlockIpModal, renderExclusionModal, renderFail2banModal, renderHygieneModal,
  renderInstallModal, renderLogsModal, renderPivotModal, renderRuleModal,
} from './dialogs.mjs';
import { COUNTRY_POINTS, WORLD_LAND } from './geography.mjs';
import {
  apiFetch, apiPatch, apiPost, bytesAsBase64, downloadBinary, downloadBlob, errText, toCsv,
} from './io.mjs';
import {
  COLLECTOR_PROFILES, createNodeViews, moduleChecks, MODULES, STARTER, winActions,
} from './nodes.mjs';
import { createResponseView } from './response.mjs';
import { buildRule, createRuleEditor } from './rules.mjs';
import { createSearchView } from './search.mjs';
import { createSecurityView } from './security.mjs';
import { ARCHIVE_BATCH, createSourceView, importSize } from './sources.mjs';

/**
 * Сирена — клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Локальная SIEM с переносимыми расследованиями.
 * Все запросы выполняются только в API плагина /api/p/sirena.
 */

const POLL_MS = 15000;

const SECTIONS = [
  { id: 'overview', label: 'Обзор' },
  { id: 'alerts', label: 'Инциденты' },
  { id: 'events', label: 'События' },
  { id: 'entities', label: 'Объекты' },
  { id: 'rules', label: 'Правила' },
  { id: 'analytics', label: 'Аналитика' },
  { id: 'security', label: 'Центр безопасности' },
  { id: 'sources', label: 'Источники' },
  { id: 'nodes', label: 'Ноды' },
  { id: 'ports', label: 'Порты' },
  { id: 'fail2ban', label: 'Fail2ban' },
  { id: 'response', label: 'Реагирование' },
  { id: 'manage', label: 'Управление' },
];

const OPERATOR_SECTIONS = new Set(['overview','alerts','events','entities']);
/** @type {[string, string[][]][]} */
const MANAGEMENT = [
  ['Серверы и данные', [
    ['nodes', 'server', 'Серверы и агенты', 'Подключение, сбор событий и аудит защиты'],
    ['ports', 'activity', 'Открытые порты', 'Сетевые службы и изменения на серверах'],
    ['sources', 'logs', 'Источники и хранение', 'Состояние сбора, импорт журналов и архивы'],
  ]],
  ['Защита', [
    ['rules', 'search', 'Правила обнаружения', 'Условия срабатывания, шаблоны и проверка на истории'],
    ['response', 'ban', 'Блокировки и исключения', 'IP-адреса, автоматизация SSH и уведомления'],
    ['fail2ban', 'shield', 'Fail2ban', 'Состояние службы и заблокированные адреса'],
  ]],
];

const EMPTY_EVENTS_FILTER = {
  server_id: '',
  category: '',
  severity: '',
  src_ip: '',
  username: '',
  q: '',
  alert_id: '',
  alert_label: '',
  from: '',
  to: '',
  linked: '',
  offset: 0,
};

const EMPTY_EXCLUSION_FILTER = {
  server_id: '', rule_id: '', category: '', event_type: '', src_ip: '', username: '',
  process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '',
};

function exclusionFilter(form) {
  const filter = { action: form.action || 'suppress_alerts' };
  for (const key of Object.keys(EMPTY_EXCLUSION_FILTER)) filter[key] = form[key] || null;
  if (filter.server_id) filter.server_id = Number(filter.server_id);
  return filter;
}

// Панель перемонтирует клиентский модуль при смене ctx.section (PluginWorkspaceView),
// поэтому фильтр перехода в «События» и список нод передаём через состояние уровня модуля.
let pendingEventsFilter = null;
// При реальном переходе панель пересоздаёт представление. Передаём только параметры, без выгрузок и результатов.
let pendingStudio = null;
let nextMountId = 0;

/** @typedef {HTMLElement & Partial<Pick<HTMLInputElement, 'checked'|'value'|'type'|'selectionStart'|'selectionEnd'>>} Field */

export function mountSirena(container, ctx, studioCss) {
  const mountId = ++nextMountId;
  let disposed = false;
  let filterTimer;
  let fail2banTimer;
  let section = SECTIONS.some((s) => s.id === ctx.section) ? ctx.section : 'overview';
  let autoRefresh = true;
  let loading = false;
  let loadError = '';
  let modalOpener = null;

  let sessionRole = ctx.readOnly ? 'guest' : ctx.role || null;
  let sectionRequest = 0;
  let nodesRequest;
  const isAdmin = () => sessionRole === 'admin';
  const canRead = () => isAdmin() || (sessionRole === 'operator' && OPERATOR_SECTIONS.has(section));
  const shouldPoll = () => canRead() && !['rules','sources','entities','manage'].includes(section)
    && !(section === 'events' && eventView === 'hunt');

  let overview = null;
  let windows = [];
  let nodes = [];
  let exclusions = [];
  let settings = null;

  const hasPendingFilter = section === 'events' && pendingEventsFilter && pendingEventsFilter.role===ctx.role &&
    (Date.now() - pendingEventsFilter.ts) < 10000;
  const initialEventsFilter = hasPendingFilter
    ? { ...EMPTY_EVENTS_FILTER, ...pendingEventsFilter.filter, offset: 0 }
    : { ...EMPTY_EVENTS_FILTER };
  if (section !== 'events') pendingEventsFilter = null;

  let eventView = 'feed';
  const {
    eventsState, hunt, entity, eventsQueryString, queryHints, renderQueryHints,
    renderSearchModes, renderEventWorkspace, renderEntities, eventButtons, entityButton, svCaseRows,
  } = createSearchView({ container, isAdmin, isBusy, nodeName, initialEventsFilter });
  const { caseMarkdown, renderCaseDetailModal, renderNewCaseModal, renderEventModal } =
    createCaseView({ container, isAdmin, isBusy, nodeName, eventButtons, entityButton, svCaseRows });
  const { detection, startRuleEditor, updateRuleField, invalidateReplay, renderDetection } =
    createRuleEditor({ container, render, isBusy });
  const { sources, updateSourceField, renderSources } = createSourceView({ container, render, isBusy });

  const transition = pendingStudio?.section === section && pendingStudio.role===ctx.role && Date.now() - pendingStudio.ts < 10000
    ? pendingStudio.options : null;
  pendingStudio = null;

  function applyStudioTransition(options) {
    if (!options) return;
    if (options.hunt) {
      eventView = 'hunt';
      Object.assign(hunt, {from:'',to:'',origin:'live',import_id:null,offset:0,result:null,committed:null,error:''},options.hunt);
    }
    if (options.entity) Object.assign(entity,{offset:0,history:[],detail:null,q:''},options.entity);
    if (options.rule) startRuleEditor(options.rule,null,options.replay);
    if (options.sources) sources.view = options.sources;
    if (options.caseId) hunt.caseId = options.caseId;
  }
  applyStudioTransition(transition);

  const { alertsState, selectedAlerts, renderAlerts, registerAlertActions } =
    createAlertList({ container, isAdmin, nodeName, render });
  const {
    windowsDraft, portsState, fail2banView,
    renderOverview, renderNodes, renderPorts, renderFail2banSection,
  } = createNodeViews({ container, isAdmin, isBusy, nodeName, isReadOnly: () => ctx.readOnly });
  let fail2banNodes = [];
  let fail2banTotals = null;
  let hygieneNodes = [];
  let customRules = [];
  const { analyticsState, renderAnalytics, selectThreatCountry, registerAnalyticsActions } =
    createAnalyticsView({ container, render, land: WORLD_LAND, points: COUNTRY_POINTS });

  const busy = new Set();
  const modals = {
    automation: null, blocks: null, event: null, blockIp: null, logs: null, install: null, exclusion: null, mass: null,
    caseDetail: null, newCase: null, linkToCase: null, fail2ban: null, hygiene: null, pivot: null, rule: null, baseline: null,
    closeAlerts: null,
  };
  let logsData = { loading: false, text: '', nodeId: null };

  const { security, renderAuditHistory, renderSecurity, registerSecurityActions } =
    createSecurityView({ container, ctx, isBusy, nodeName, toast, withBusy, loadSection, render });
  const response = createResponseView({
    container, ctx, modals, render, closeAllModals, nodeName, isBusy, withBusy, toast,
  });

  function closeAllModals() {
    if (modals.blocks?.running || (modals.automation && isBusy('automation'))) return;
    for (const key of Object.keys(modals)) modals[key] = null;
  }

  function hasOpenModal() {
    return Object.values(modals).some(Boolean);
  }

  function isBusy(key) {
    return busy.has(key);
  }

  function setBusy(key, on) {
    if (on) busy.add(key); else busy.delete(key);
  }

  function nodeName(serverId) {
    const node = nodes.find((n) => Number(n.server_id) === Number(serverId));
    const servers = ctx.getServers?.() ?? ctx.servers;
    const fallback = list(servers).find(row=>!row.remote_panel_id && Number(row.id)===Number(serverId));
    return node?.name || fallback?.name || `#${serverId}`;
  }

  function toast(msg, type) {
    ctx.toast?.(msg, type);
  }

  function switchStudio(next, options) {
    closeAllModals();
    applyStudioTransition(options);
    if (section !== next && ctx.onNavigateSection) pendingStudio = {section:next,ts:Date.now(),role:ctx.role,options};
    navigate(next);
  }

  function cancelFilterTimers() {
    clearTimeout(filterTimer);
    clearTimeout(fail2banTimer);
  }

  function navigate(next) {
    if (!SECTIONS.some((s) => s.id === next)) return;
    if (next !== 'events') pendingEventsFilter = null;
    if (next !== section) { loadError = ''; cancelFilterTimers(); }
    if (next !== 'response') response.leaveResponse();
    const remount = next !== section && ctx.version && ctx.onNavigateSection;
    section = next;
    try { ctx.onNavigateSection?.(next); } catch { /* локальная навигация */ }
    // Панель меняет раздел перемонтированием. Не запускаем с прежнего экрана
    // второй поиск или чтение архива. При автономном встраивании грузим здесь.
    if (remount) {
      setTimeout(()=>{ if (!disposed && section===next) void loadSection(); },0);
    } else void loadSection();
  }

  function openEventsWithFilter(patch,fromAnalytics=false) {
    const nextFilter = { ...EMPTY_EVENTS_FILTER, ...patch, offset: 0 };
    if ((section === 'analytics' || fromAnalytics) && !patch.alert_id) {
      const now = new Date();
      nextFilter.from = new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate()-analyticsState.days+1)).toISOString();
      nextFilter.to = now.toISOString();
    } else if (section === 'overview' && !patch.alert_id) {
      nextFilter.from = new Date(Date.now()-86400000).toISOString();
      nextFilter.to = new Date().toISOString();
    }
    if (!isAdmin() && !nextFilter.alert_id) {
      openHunt(nextFilter.src_ip ? 'source.ip = ' + JSON.stringify(nextFilter.src_ip) :
        nextFilter.category ? 'category = ' + JSON.stringify(nextFilter.category) : '', {from:nextFilter.from,to:nextFilter.to});
      return;
    }
    eventView = 'feed';
    eventsState.filter = nextFilter;
    eventsState.events = [];
    eventsState.total = 0;
    eventsState.loaded = false;
    if (section !== 'events') {
      if (ctx.onNavigateSection) pendingEventsFilter = { filter: { ...nextFilter }, ts: Date.now(), role:ctx.role, fromMountId: mountId };
      navigate('events');
    } else {
      pendingEventsFilter = null;
      render();
      void loadSection();
    }
  }

  // ---------- Загрузка данных ----------

  async function loadSection(silent = false) {
    if (disposed) return;
    const request = ++sectionRequest;
    const stale = () => disposed || request !== sectionRequest;
    if (!silent) { loading = true; render(); }
    try {
      if (!sessionRole) {
        const session = await apiFetch(ctx,'/session');
        if (stale()) return;
        // Старые автономные встраивания без version знали только readOnly.
        sessionRole = session?.role || (ctx.version ? 'guest' : 'admin');
      }
      if (!canRead()) return;
      if (sessionRole === 'operator' && section === 'events' && !eventsState.filter.alert_id) eventView = 'hunt';
      if (section === 'overview') {
        const data = await apiFetch(ctx, '/overview');
        if (stale()) return;
        overview = data;
        if (Array.isArray(data?.nodes)) nodes = mergeNodes(data.nodes);
      } else if (section === 'security') {
        const params = new URLSearchParams({ kind: security.kind, node: security.node });
        const data = await apiFetch(ctx, '/security?' + params);
        if (stale()) return;
        security.data = data;
        nodes = mergeNodes(data.nodes);
        if (security.node && !data.nodes.some(n => String(n.server_id) === security.node)) {
          security.node = '';
          return loadSection(true);
        }
      } else if (section === 'events') {
        if (eventView === 'hunt') {
          if (!hunt.saved) void loadSavedSearches();
          await runHunt(hunt.offset);
        } else await loadEvents();
      } else if (section === 'analytics') {
        await loadAnalytics(silent);
      } else if (section === 'alerts') {
        await loadAlerts();
      } else if (section === 'entities') {
        await loadEntities();
      } else if (section === 'rules') {
        const data = await apiFetch(ctx,'/detection');
        if (stale()) return;
        detection.data = data;
        if (!detection.behavior) detection.behavior = {...data.behavior};
      } else if (section === 'sources') {
        const data = await apiFetch(ctx,'/sources');
        if (stale()) return;
        sources.data = data;
        if (!sources.policy && data.storage?.policy) sources.policy = structuredClone(data.storage.policy);
        if (sources.view === 'archives') await loadArchives();
      } else if (section === 'ports') {
        await loadPorts();
      } else if (section === 'fail2ban') {
        const f2b = await apiFetch(ctx, '/fail2ban');
        if (stale()) return;
        fail2banNodes = Array.isArray(f2b?.nodes) ? f2b.nodes : [];
        fail2banTotals = f2b?.totals || null;
      } else if (section === 'nodes') {
        const [data, f2b, hyg] = await Promise.all([
          apiFetch(ctx, '/nodes'),
          apiFetch(ctx, '/fail2ban').catch(() => ({ nodes: [] })),
          apiFetch(ctx, '/hygiene').catch(() => ({ nodes: [] })),
        ]);
        if (stale()) return;
        nodes = Array.isArray(data?.nodes) ? data.nodes : [];
        windows = data?.windows || [];
        fail2banNodes = Array.isArray(f2b?.nodes) ? f2b.nodes : [];
        fail2banTotals = f2b?.totals || null;
        hygieneNodes = Array.isArray(hyg?.nodes) ? hyg.nodes : [];
      } else if (section === 'response') {
        await Promise.all([response.loadBlocks(), loadExclusions(), loadSettings(), loadRules(), response.loadAutomation()]);
      }
      if (stale()) return;
      if (!nodes.length && ['response','ports','alerts','events','rules'].includes(section)) void loadNodesQuiet();
      loadError = '';
    } catch (err) {
      if (!stale()) loadError = errText(err, 'Не удалось загрузить данные');
    } finally {
      if (!stale()) {
        loading = false;
        render();
      }
    }
  }

  function mergeNodes(list) {
    const byId = new Map(nodes.map((n) => [Number(n.server_id), n]));
    for (const n of list) byId.set(Number(n.server_id), { ...byId.get(Number(n.server_id)), ...n });
    return [...byId.values()];
  }

  async function loadEvents() {
    const request = ++eventsState.request;
    checkPeriod(eventsState.filter.from,eventsState.filter.to);
    const data = await apiFetch(ctx, `/events?${eventsQueryString()}`);
    if (disposed || request !== eventsState.request) return;
    if (pendingEventsFilter && pendingEventsFilter.fromMountId !== mountId) {
      pendingEventsFilter = null;
    }
    eventsState.events = Array.isArray(data?.events) ? data.events : [];
    eventsState.total = num(data?.total, eventsState.events.length);
    if (eventsState.filter.alert_id && data?.alert?.title && !eventsState.filter.alert_label) {
      eventsState.filter.alert_label = String(data.alert.title);
    }
    eventsState.loaded = true;
  }

  async function loadNodesQuiet() {
    if (nodesRequest || sessionRole === 'guest') return;
    nodesRequest = apiFetch(ctx, isAdmin() ? '/nodes' : '/overview');
    try {
      const data = await nodesRequest;
      if (disposed) return;
      nodes = mergeNodes(list(data?.nodes));
      if (nodes.length && !hasOpenModal()) render();
    } catch { nodesRequest = null; }
  }

  async function loadAnalytics(silent = false) {
    const days = analyticsState.days;
    const requestId = ++analyticsState.requestId;
    if (!silent) analyticsState.error = '';
    try {
      const data = await apiFetch(ctx, `/analytics?days=${days}`);
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.data = data && typeof data === 'object' ? data : {};
      if (!data?.threats?.countries?.some(c => c.code === analyticsState.country)) analyticsState.country = '';
      analyticsState.loaded = true;
      analyticsState.error = '';
      void apiFetch(ctx, `/analytics/mitre?days=${days}`).then((m) => {
        if (disposed || requestId !== analyticsState.requestId) return;
        analyticsState.mitreMatrix = Array.isArray(m?.matrix) ? m.matrix : [];
        render();
      }).catch(() => {});
    } catch (err) {
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.loaded = true;
      analyticsState.error = errText(err, 'Не удалось загрузить аналитику');
    }
  }

  async function overviewAnalysis() {
    if (!isAdmin() || analyticsState.fetching || section!=='overview') return;
    analyticsState.inline = analyticsState.fetching = true;
    render();
    try { await loadAnalytics(); }
    finally {
      analyticsState.fetching = false;
      if (!disposed && section==='overview') render();
    }
  }

  async function loadAlerts() {
    const request = ++alertsState.request;
    const f = alertsState.filter;
    const params = new URLSearchParams();
    if (f.status && f.status !== 'all') params.set('status', f.status);
    if (f.severity) params.set('severity', f.severity);
    if (f.server_id) params.set('server_id', f.server_id);
    if (f.rule_id) params.set('rule_id', f.rule_id);
    if (f.q) params.set('q', f.q);
    if (f.idle_hours) params.set('idle_hours', f.idle_hours);
    params.set('groups', '1');
    params.set('limit', String(PAGE_SIZE));
    params.set('offset', String(f.offset));
    const data = await apiFetch(ctx, `/alerts?${params.toString()}`);
    if (disposed || request !== alertsState.request) return;
    alertsState.alerts = Array.isArray(data?.alerts) ? data.alerts : [];
    alertsState.total = num(data?.total, alertsState.alerts.length);
    if (data?.counts) {
      alertsState.counts = {
        open: num(data.counts.open),
        ack: num(data.counts.ack),
        investigating: num(data.counts.investigating),
        contained: num(data.counts.contained),
        resolved: num(data.counts.resolved),
        false_positive: num(data.counts.false_positive),
      };
    }
    alertsState.sshSummary = data?.ssh_summary && num(data.ssh_summary.alerts) > 0 ? data.ssh_summary : null;
    alertsState.groups = Array.isArray(data?.groups) ? data.groups : [];
    alertsState.maxId = num(data?.max_id);
    alertsState.closable = num(data?.closable);
    // Запоминаем фильтр загруженной выборки: массовое закрытие не должно
    // захватывать инциденты, попавшие под позднее изменённые поля фильтра.
    alertsState.loadedFilter = { max_id: num(data?.max_id) || 1 };
    if (f.status && f.status !== 'all') alertsState.loadedFilter.status = f.status;
    if (f.severity) alertsState.loadedFilter.severity = f.severity;
    if (f.server_id) alertsState.loadedFilter.server_id = Number(f.server_id);
    if (f.rule_id) alertsState.loadedFilter.rule_id = f.rule_id;
    if (f.q) alertsState.loadedFilter.q = f.q;
    if (f.idle_hours) alertsState.loadedFilter.idle_hours = Number(f.idle_hours);
    alertsState.f2bSummary = data?.fail2ban_summary || null;
    alertsState.loaded = true;
  }

  async function loadExclusions() {
    try {
      const data = await apiFetch(ctx, '/exclusions');
      if (disposed) return;
      exclusions = Array.isArray(data?.exclusions) ? data.exclusions : [];
    } catch { /* noop */ }
  }

  async function loadSettings() {
    if (settings) return;
    try {
      const data = await apiFetch(ctx, '/settings');
      if (disposed) return;
      settings = data?.settings && typeof data.settings === 'object' ? data.settings : (data || {});
    } catch { settings = settings || {}; }
  }

  async function loadPorts() {
    const p = new URLSearchParams();
    const f = portsState.filter;
    if (f.server_id) p.set('server_id', f.server_id);
    if (f.protocol) p.set('protocol', f.protocol);
    if (f.classification) p.set('classification', f.classification);
    if (f.q) p.set('q', f.q);
    const data = await apiFetch(ctx, `/ports?${p.toString()}`);
    if (disposed) return;
    portsState.ports = Array.isArray(data?.ports) ? data.ports : [];
    portsState.summary = data?.summary || { total: 0, external: 0, unexpected: 0, panel: 0, baseline: 0 };
    portsState.loaded = true;
  }

  async function loadRules() {
    try {
      const data = await apiFetch(ctx, '/rules');
      if (disposed) return;
      customRules = Array.isArray(data?.rules) ? data.rules : [];
    } catch { /* noop */ }
  }

  async function openCaseDetail(alertId) {
    closeAllModals();
    modals.caseDetail = {
      id: alertId,
      loading: true,
      data: null,
      tab: 'timeline', order:'fact', traceId:null, tracePage:null, draft:{},
      searchQ: '',
      searchCategory: '',
      searchDone: false,
      searchResults: [],
      selectedEventIds: new Set(),
    };
    const pending = modals.caseDetail;
    render();
    try {
      const data = await apiFetch(ctx, `/alerts/${alertId}`);
      if (disposed || modals.caseDetail!==pending) return;
      modals.caseDetail.data = data;
      modals.caseDetail.loading = false;
      render();
    } catch (err) {
      if (disposed || modals.caseDetail!==pending) return;
      toast(errText(err, 'Не удалось загрузить карточку инцидента'), 'error');
      modals.caseDetail = null;
      render();
    }
  }

  async function openIpPivot(ip) {
    if (!ip) return;
    closeAllModals();
    modals.pivot = { ip, loading: true, data: null };
    render();
    try {
      const data = await apiFetch(ctx, `/pivot/ip/${encodeURIComponent(ip)}`);
      if (disposed || modals.pivot?.ip !== ip) return;
      modals.pivot.data = data;
      modals.pivot.loading = false;
      render();
    } catch (err) {
      if (disposed) return;
      toast(errText(err, 'Не удалось загрузить сводку по IP'), 'error');
      modals.pivot = null;
      render();
    }
  }

  // ---------- Шапка и навигация ----------

  function renderManagement() {
    return `<nav aria-label="Управление Сиреной" class="sv-pair">${MANAGEMENT.map(([title,items])=>`
      <section class="sv-stack sv-tight">
        <h3 class="sv-title">${title}</h3>
        <div class="sv-tools">${items.map(([id,glyph,label,description])=>`
          <button type="button" class="sv-tool btn-press" data-nav="${id}">
            <span class="sv-tool-icon">${icon(glyph,'')}</span>
            <span><strong>${label}</strong><span class="sv-caption">${description}</span></span>
          </button>`).join('')}</div>
      </section>`).join('')}</nav>`;
  }

  function renderTopbar() {
    if (section === 'manage') return '';
    const titles = {
      overview: 'Состояние защиты', security: 'Отчёты и аудит', analytics: 'Аналитика',
      alerts: 'Инциденты безопасности', ports: 'Порты нод',
      nodes: 'Серверы и агенты', response: 'Блокировки и исключения',
      rules:'Правила обнаружения', sources:'Источники и хранение', fail2ban:'Fail2ban на нодах',
    };
    let primary = '';
    if (section === 'overview' && isAdmin()) primary = `<button type="button" data-nav="security" class="${BTN}">${icon('logs', 'h-4 w-4')}Отчёты и аудит</button>`;
    if (!ctx.readOnly) {
      if (section === 'alerts') primary = `<button type="button" data-open-new-case class="${BTN_PRIMARY}">Новое дело</button>`;
      if (section === 'rules' && !detection.editor) primary = svBtn('rule-new','Создать правило','',BTN_PRIMARY);
      if (section === 'ports') primary = `<button type="button" data-ports-scan-all class="${BTN_PRIMARY}" ${isBusy('ports-scan') ? 'disabled' : ''}>${isBusy('ports-scan') ? 'Сканирование…' : 'Сканировать все ноды'}</button>`;
      if (section === 'nodes' && nodes.length) primary = `<button type="button" data-hygiene-scan-all class="${BTN_PRIMARY}" ${isBusy('hygiene-all') ? 'disabled' : ''}>${isBusy('hygiene-all') ? 'Проверка…' : 'Аудит Linux'}</button>`;
    }
    const infrastructure = [['sources','Источники'],['nodes','Ноды'],['ports','Порты'],['fail2ban','Fail2ban']];
    const subnav = ctx.sectionParent === 'manage'
      ? '<div><button class="sv-link" type="button" data-nav="manage">← Управление</button></div>'
      : infrastructure.some(([id])=>id===section)
      ? `<nav class="sv-wrap" aria-label="Инфраструктура">${infrastructure.map(([id,name])=>
        `<button class="${section===id?BTN_PRIMARY:BTN}" type="button" data-nav="${id}" ${section===id?'aria-current="page"':''}>${name}</button>`).join('')}</nav>`
      : ['analytics','security'].includes(section)?`<div><button class="sv-link" type="button" data-nav="overview">← К сводке</button></div>`:'';
    return `${subnav}<header class="flex flex-wrap items-center justify-between gap-3">
      ${section === 'events' || section === 'entities' ? renderSearchModes(section, eventView) :
        `<h2 class="text-xl font-semibold text-ink">${titles[section]}</h2>`}
      <div class="sv-actions">
        ${shouldPoll() ? `
        <button type="button" data-toggle-autorefresh class="sv-refresh btn-press" aria-pressed="${autoRefresh}" aria-label="Автообновление каждые 15 секунд" title="Автообновление каждые 15 секунд">
          Авто ${autoRefresh ? '15 с' : 'выкл'}
        </button>` : ''}
        ${section === 'events' && eventView === 'hunt' || section === 'entities' && !entity.selected || section === 'rules' && detection.editor ? '' :
          `<button type="button" data-refresh class="sv-refresh btn-press" aria-label="Обновить" title="Обновить" ${loading ? 'disabled' : ''}>${icon('refresh', 'h-4 w-4')}</button>`}
        ${primary}
      </div>
    </header>`;
  }

  // ---------- Поиск по событиям ----------
  function openHunt(q, options={}, caseId=null) {
    switchStudio('events', {hunt:{q, ...options, caseId}});
  }

  async function loadSavedSearches() {
    if (hunt.loadingSaved) return;
    hunt.loadingSaved = true;
    try {
      const data = await apiFetch(ctx,'/hunt/saved');
      hunt.saved = list(data?.items);
      hunt.savedError = '';
    } catch (error) {
      hunt.savedError = errText(error,'Не удалось получить сохранённые запросы');
    } finally {
      hunt.loadingSaved = false;
      if (!disposed && section==='events' && eventView==='hunt') render();
    }
  }

  // Новая правка не отправляет запрос и не может стать правилом на основе старой выдачи.
  function invalidateHunt() {
    hunt.result = null;
    hunt.committed = null;
    hunt.error = '';
    hunt.offset = 0;
    hunt.request++;
    hunt.pending = false;
    const target = container.querySelector('[data-hunt-result]');
    if (target) target.innerHTML = help('Запрос изменён. Нажмите «Найти» для обновления результатов.');
    const submit = container.querySelector('[data-sv="hunt-run"]');
    if (submit) { submit.disabled = false; submit.textContent = 'Найти'; }
  }

  async function runHunt(offset=0) {
    const request = ++hunt.request;
    hunt.pending = true;
    hunt.error = '';
    if (!offset) hunt.result = null;
    const current = {q:hunt.q.trim(),origin:hunt.origin,limit:PAGE_SIZE,offset};
    try {
      checkPeriod(hunt.from,hunt.to);
      if ((hunt.from || hunt.to) && /\bLAST\s+\d+[mhd]\s*$/i.test(current.q)) {
        throw new Error('Для точного периода уберите LAST или очистите поля времени.');
      }
      if (hunt.from) current.from = hunt.from;
      if (hunt.to) current.to = hunt.to;
      if (hunt.import_id && hunt.origin === 'import') current.import_id = num(hunt.import_id);
      // Фиксируем границы первого ответа при переходе между страницами.
      if (offset && hunt.committed && hunt.result?.from && hunt.result?.to) {
        current.q = current.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim();
        current.from = hunt.result.from;
        current.to = hunt.result.to;
      }
      render();
      const data = await apiPost(ctx,'/hunt',current);
      if (disposed || request !== hunt.request) return;
      // Для архива и импорта область поиска главнее полей исходной записи.
      if (['import','archive'].includes(current.origin) && Array.isArray(data?.events)) {
        data.events = data.events.map(ev=>({...ev,origin:current.origin}));
      }
      hunt.result = data || {};
      hunt.offset = offset;
      hunt.committed = current;
    } catch (error) {
      if (disposed || request !== hunt.request) return;
      hunt.error = errText(error,'Поиск не выполнен');
      hunt.result = null;
    } finally {
      if (!disposed && request === hunt.request) { hunt.pending = false; render(); }
    }
  }

  function editQuery(q) {
    if (q.length>2048) return toast('В запросе может быть не более 2 048 символов.','error');
    invalidateHunt();
    hunt.q = q;
    render();
    const editor = container.querySelector('[data-sv-field="query"]');
    editor?.focus?.({preventScroll:true});
    editor?.setSelectionRange?.(q.length,q.length);
  }

  async function huntAction(action,value) {
    if (action === 'hunt-run' || action === 'hunt-page') { await runHunt(num(value)); return; }
    if (action === 'hunt-hint') {
      const hint = queryHints()[num(value)];
      if (hint) editQuery(hint.q);
      return;
    }
    if (action === 'hunt-event') {
      const item = hunt.result?.events?.[num(value)];
      if (item) {
        const fallback = ['archive','import'].includes(hunt.origin) ? hunt.origin : hunt.origin === 'all' ? 'unknown' : 'live';
        modals.event = {...item,origin:item.origin || fallback};
        render();
      }
      return;
    }
    if (action === 'hunt-clear' || action === 'hunt-example') {
      const samples = new Map([
        ['files','category = fim AND file ^= "/etc/" LAST 7d'],
        ['first','FIRST process LAST 24h'],
        ['across','event.type = ssh_failed ACROSS 2 HOSTS LAST 7d'],
      ]);
      const keepImport = action === 'hunt-example' && hunt.origin === 'import';
      Object.assign(hunt,{from:'',to:'',...(!keepImport ? {origin:'live',import_id:null} : {})});
      editQuery(action === 'hunt-example' ? samples.get(value) || 'event.type = ssh_login AND user = root AND source.country != RU LAST 7d' : '');
      return;
    }
    if (action === 'hunt-period' || action === 'hunt-reset-time') {
      hunt.from = ''; hunt.to = '';
      editQuery((hunt.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim() + (value ? ' LAST '+value : '')).trim());
      return;
    }
    if (action === 'hunt-clear-import') {
      hunt.import_id = null; invalidateHunt(); render(); return;
    }
    if (action === 'hunt-join') { hunt.condition.join = value; render(); return; }
    if (action === 'hunt-add') {
      const {field,op,join,value:input} = hunt.condition;
      const val = input.trim();
      if (!val || NUMERIC_KEYS.includes(field) && !/^-?\d+$/.test(val)) return toast('Проверьте значение условия.','error');
      const condition = [HUNT_FIELDS[field] || field,op,NUMERIC_KEYS.includes(field)?val:JSON.stringify(val)].join(' ');
      const last = hunt.q.match(/(?:^|\s)(?:(?:FIRST\s+process|ACROSS\s+\d+\s+HOSTS)(?:\s+LAST\s+\d+[mhd])?|LAST\s+\d+[mhd])\s*$/i)?.[0] || '';
      const q = hunt.q.slice(0,hunt.q.length-last.length).trim();
      hunt.condition.value = '';
      editQuery([q,q && join,condition,last.trim()].filter(Boolean).join(' '));
      return;
    }
    if (action === 'hunt-save') {
      const name = hunt.name.trim();
      if (!name) return toast('Укажите название запроса.','error');
      const payload = {name,q:hunt.q.trim(),origin:hunt.origin};
      await withBusy('hunt-save',async()=>{
        await apiPost(ctx,'/hunt/saved',payload);
        hunt.name = '';
        await loadSavedSearches();
        toast('Запрос сохранён','success');
      });
      return;
    }
    if (action === 'hunt-saved-reload') { await loadSavedSearches(); return; }
    if (action === 'hunt-saved-open' || action === 'hunt-saved-delete') {
      const item = list(hunt.saved)[num(value)];
      if (!item) return;
      if (action === 'hunt-saved-open') {
        Object.assign(hunt,{from:'',to:'',origin:item.origin,import_id:null});
        editQuery(item.q || '');
      } else if (await ctx.confirm?.({title:'Удалить запрос?',message:item.name,confirmLabel:'Удалить',danger:true})) {
        await withBusy('hunt-delete',async()=>{
          await apiFetch(ctx,'/hunt/saved/'+num(item.id),{method:'DELETE'});
          await loadSavedSearches();
        });
      }
      return;
    }
    if (action === 'hunt-rule' && isAdmin() && hunt.result?.rule) {
      switchStudio('rules',{rule:{...hunt.result.rule,enabled:false,notify_tg:false},replay:{
        import_id:hunt.origin==='import' ? hunt.import_id : null,
        origin:hunt.origin==='all'?'live':hunt.origin,from:hunt.result.from,to:hunt.result.to,
      }});
    }
  }

  // ---------- Объекты и контекст ----------
  async function loadEntities() {
    const request = ++entity.request;
    const {kind,days,selected,q,offset} = entity;
    const params = new URLSearchParams({kind,days:String(days)});
    if (selected) params.set('value',selected);
    else {
      params.set('q',q.trim());
      params.set('offset',String(offset));
      params.set('limit',String(PAGE_SIZE));
    }
    const data = await apiFetch(ctx,(selected ? '/entities/detail?' : '/entities?')+params);
    if (disposed || request !== entity.request) return;
    if (selected) entity.detail = data;
    else entity.data = data;
  }

  function openEntity(kind,value,caseId=null) {
    if (!value || !Object.hasOwn(ENTITY_LABELS,kind)) return;
    closeAllModals();
    if (section !== 'entities') {
      switchStudio('entities',{entity:{kind,selected:String(value),caseId}});
      return;
    }
    entity.history.push({kind:entity.kind,selected:entity.selected,offset:entity.offset,q:entity.q,days:entity.days,caseId:entity.caseId});
    if (entity.history.length>20) entity.history.shift();
    Object.assign(entity,{kind,selected:String(value),offset:0,detail:null,caseId:caseId || entity.caseId});
    void loadSection();
  }

  async function entityAction(action,value,d) {
    if (action === 'entity-open') { openEntity(d.kind,value,num(d.case) || null); return; }
    if (action === 'entity-row') {
      const row = entity.data?.items?.[num(value)];
      if (row) openEntity(entity.kind,row.value);
      return;
    }
    if (action === 'entity-hunt') {
      const field = ENTITY_FIELDS[entity.kind];
      const value = field==='host' ? String(num(entity.selected)) : JSON.stringify(entity.selected);
      // Карточка IP учитывает оба направления. Идентификаторы контейнеров
      // ограничены событиями Docker, как при подсчёте статистики объекта.
      const q = entity.kind==='ip' ? `(source.ip = ${value} OR destination.ip = ${value})`
        : field+' = '+value+(entity.kind==='container'?' AND category = docker':'');
      openHunt(q, {from:new Date(Date.now()-entity.days*86400000).toISOString(),to:new Date().toISOString()},entity.caseId);
      return;
    }
    if (action === 'entity-event') {
      const row = entity.detail?.events?.[num(value)];
      if (row) { modals.event = row; render(); }
      return;
    }
    if (action === 'entity-back') {
      const previous = entity.history.pop();
      Object.assign(entity,previous || {selected:'',offset:0,q:''});
    } else {
      entity.offset = action==='entity-page' ? num(value) : 0;
      if (action==='entity-kind') Object.assign(entity,{q:'',kind:value,selected:'',history:[]});
      if (action==='entity-days') entity.days = num(value);
    }
    entity.detail = null;
    entity.data = null;
    await loadSection();
  }

  // ---------- Правила и проверка на истории ----------
  async function studioWrite(key,area,task) {
    if (isBusy(key)) return;
    area.error = '';
    setBusy(key,true);
    render();
    try { await task(); }
    catch (error) {
      if (!disposed) area.error = errText(error,'Операция не выполнена');
    } finally {
      setBusy(key,false);
      if (!disposed) render();
    }
  }

  async function ruleAction(action,value) {
    const editor = detection.editor;
    const rule = list(detection.data?.rules).find(item=>num(item.id)===num(value));
    detection.error = '';
    if (action==='rule-new') startRuleEditor();
    else if (action==='rule-close') {
      if (editor?.dirty && !await ctx.confirm?.({title:'Закрыть редактор?',message:'Несохранённые изменения пропадут.',confirmLabel:'Закрыть',danger:true})) return;
      detection.editor = null;
    } else if (action==='rule-view') {
      detection.view = value; detection.query = ''; detection.versions = null;
    } else if (action==='rule-template') {
      const item = detection.data.templates[num(value)];
      if (item) startRuleEditor(item);
    } else if (action==='rule-edit' && rule) {
      startRuleEditor(rule,rule);
    } else if (action==='rule-versions' && rule) {
      await studioWrite('rule-versions',detection,async()=>{
        const data = await apiFetch(ctx,`/detection/${num(rule.id)}/versions`);
        if (!detection.editor && detection.view==='rules') detection.versions = {rule,items:list(data?.versions)};
      });
    } else if (action==='rule-versions-close') {
      detection.versions = null;
    } else if (action==='rule-restore') {
      const old = detection.versions?.items?.[num(value)];
      if (old) {
        startRuleEditor(old.rule,detection.versions.rule);
        detection.editor.restored = old.version;
        detection.editor.dirty = true;
      }
    } else if (action==='rule-delete' && rule) {
      if (!await ctx.confirm?.({title:'Удалить правило?',message:rule.name,confirmLabel:'Удалить',danger:true})) return;
      await studioWrite('rule-change',detection,async()=>{
        await apiFetch(ctx,`/rules/${num(rule.id)}`,{method:'DELETE'});
        toast('Правило удалено','success');
        await loadSection(true);
      });
    } else if (action==='rule-toggle' && rule) {
      const toggle = rule.enabled ? 'Выключить' : 'Включить';
      if (!await ctx.confirm?.({title:toggle+' обнаружение?',message:rule.name+' · версия '+num(rule.version),confirmLabel:toggle})) return;
      await studioWrite('rule-change',detection,async()=>{
        await apiPost(ctx,'/detection',{rule:{...rule,enabled:!rule.enabled},id:rule.id,version:rule.version});
        toast(rule.enabled?'Правило выключено':'Правило включено','success');
        await loadSection(true);
      });
    } else if (action==='rule-sigma-example') {
      detection.sigma = 'title: Вход по SSH\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  selection:\n    event_type: ssh_login\n    User: demo\n  condition: selection\nlevel: medium';
    } else if (action==='rule-sigma-open') {
      if (!detection.sigma.trim()) throw new Error('Вставьте правило Sigma.');
      await studioWrite('rule-sigma',detection,async()=>{
        const data = await apiPost(ctx,'/detection/sigma',{text:detection.sigma});
        if (!data.rule) throw new Error('Преобразование не вернуло правило.');
        if (detection.view==='sigma' && !detection.editor) startRuleEditor(data.rule);
      });
    } else if (action==='rule-behavior-save') {
      const {enabled,days,threshold} = detection.behavior;
      if (!Number.isInteger(Number(threshold)) || Number(threshold)<10 || Number(threshold)>100) throw new Error('Порог риска должен быть от 10 до 100.');
      await studioWrite('behavior',detection,async()=>{
        const data = await apiFetch(ctx,'/behavior',{method:'PUT',body:JSON.stringify({enabled:!!enabled,days:num(days),threshold:num(threshold)})});
        detection.behavior = {...data};
        toast('Настройки поведения сохранены','success');
      });
    } else if (editor) {
      const steps = editor.conditions;
      const [i,j] = value.split('/').map(Number);
      if (action==='rule-export') {
        const rule = buildRule(editor);
        downloadBlob('rule.json',JSON.stringify(rule,null,2)+'\n','application/json;charset=utf-8');
      } else if (action==='rule-all-imports') {
        delete editor.replay.import_id;
        invalidateReplay(editor,false);
      } else if (action==='rule-save') {
        const payload = {rule:buildRule(editor)};
        if (editor.id) { payload.id = num(editor.id); payload.version = num(editor.version); }
        if (payload.rule.enabled && !await ctx.confirm?.({
          title:'Применить правило к рабочим событиям?',
          message:payload.rule.name + (payload.rule.notify_tg?' · с уведомлениями Telegram':' · без уведомлений Telegram'),
          confirmLabel:'Применить',
        })) return;
        await studioWrite('rule-save',detection,async()=>{
          const res = await apiPost(ctx,'/detection',payload);
          if (!res?.rule) throw new Error('Сохранение не подтверждено.');
          toast('Правило сохранено · версия '+num(res.rule.version,1),'success');
          detection.editor = null; detection.view = 'rules'; detection.query = '';
          await loadSection(true);
        });
      } else if (action==='rule-replay') {
        checkPeriod(editor.replay.from,editor.replay.to);
        const payload = {rule:buildRule(editor),...editor.replay,limit:5000};
        const revision = editor.revision;
        editor.test = null;
        await studioWrite('rule-replay',detection,async()=>{
          const data = await apiPost(ctx,'/detection/replay',payload);
          if (editor===detection.editor && revision===editor.revision) editor.test = data;
        });
      } else {
        if (action==='rule-step-add' && steps.length<5) steps.push([{field:'event_type',op:'=',value:''}]);
        else if (action==='rule-step-delete' && steps.length>1) steps.splice(i,1);
        else if (action==='rule-cond-add' && steps[i]?.length<12) {
          const field = ALL_KEYS.find(key=>!steps[i].some(row=>row.field===key)) || 'event_type';
          steps[i].push({field,op:'=',value:''});
        } else if (action==='rule-cond-delete' && steps[i]?.length>1) steps[i].splice(j,1);
        else if (action==='rule-group-add' && editor.form.group_by.length<4) {
          editor.form.group_by.push(GROUP_KEYS.find(key=>!editor.form.group_by.includes(key) && editor.form.distinct!==key));
        } else if (action==='rule-group-remove' && editor.form.group_by.length>1) editor.form.group_by.pop();
        else if (action==='rule-day') {
          editor.replay.from = new Date(Date.now()-num(value)*86400000).toISOString();
          editor.replay.to = new Date().toISOString();
        }
        invalidateReplay(editor,action!=='rule-day');
      }
    }
    render();
  }

  // ---------- Источники и хранение ----------
  async function loadArchives(page=sources.archivePage,refresh=true) {
    const request = ++sources.archiveRequest;
    const offset = Math.floor(page/ARCHIVE_BATCH)*ARCHIVE_BATCH;
    if (refresh || !sources.archives || sources.archiveOffset!==offset) {
      const data = await apiFetch(ctx,'/sources/archives?offset='+offset);
      if (disposed || request!==sources.archiveRequest) return;
      const rows = list(data?.items);
      const total = num(data?.total,rows.length);
      if (page && page>=total) return loadArchives(Math.max(0,Math.floor((total-1)/PAGE_SIZE)*PAGE_SIZE));
      Object.assign(sources,{archives:rows,archiveOffset:offset,archiveTotal:total});
    }
    sources.archivePage = page;
  }

  async function readStudioFile(input) {
    if (!isAdmin() || disposed || section!=='sources') return;
    const file = input.files?.[0];
    if (!file) return;
    const ticket = (sources.readTicket || 0)+1;
    sources.readTicket = ticket;
    sources.error = '';
    try {
      if (input.dataset.svFile==='package') {
        sources.packageFile = null;
        sources.inspection = null;
        if (!/\.sirena$/i.test(file.name)) throw new Error('Выберите файл .sirena.');
        if (file.size>1024*1024) throw new Error('Архив больше 1 МиБ. Откройте его локально командой node standalone.mjs open case.sirena.');
        if (!file.size) throw new Error('Архив пуст.');
        sources.packageFile = file;
      } else {
        if (file.size>256*1024) throw new Error('Журнал больше 256 КиБ. Разделите его на несколько частей.');
        const bytes = await file.arrayBuffer();
        if (ticket!==sources.readTicket || disposed) return;
        const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
        if (!text.trim()) throw new Error('Файл журнала пуст.');
        sources.importer.text = text;
        sources.importer.name ||= file.name.slice(0,100);
        sources.fileName = file.name;
        sources.result = null;
      }
    } catch (error) {
      if (ticket===sources.readTicket) sources.error = errText(error,'Не удалось прочитать файл');
    }
    render();
  }

  function archivePeriod(row) {
    const first = Date.parse(row?.first_ts);
    const last = Date.parse(row?.last_ts);
    return Number.isFinite(first) && Number.isFinite(last)
      ? {from:new Date(Math.floor(first/60000)*60000).toISOString(),to:new Date(Math.ceil(last/60000)*60000).toISOString()} : {};
  }

  function storagePolicy() {
    const {max_gb,archive_gb,archive_days,category_days} = sources.policy;
    const valid = (value,min,max,integer=false) => value!=='' && Number.isFinite(Number(value)) && Number(value)>=min && Number(value)<=max
      && (!integer || Number.isInteger(Number(value)));
    if (!valid(max_gb,.05,64)) throw new Error('Объём рабочей истории должен быть от 0,05 до 64 ГиБ.');
    if (!valid(archive_gb,0,64)) throw new Error('Объём архива должен быть от 0 до 64 ГиБ.');
    if (!valid(archive_days,1,365,true)) throw new Error('Срок хранения архива должен быть от 1 до 365 дней.');
    if (Object.values(category_days || {}).some(value=>!valid(value,1,90,true))) throw new Error('Срок хранения категории должен быть от 1 до 90 дней.');
    return {max_gb:num(max_gb),archive_gb:num(archive_gb),archive_days:num(archive_days),category_days:{...category_days}};
  }

  async function importJournal() {
    const {format,name,text,mapping} = sources.importer;
    if (!name.trim() || !text.trim()) throw new Error('Укажите название и содержимое журнала.');
    if (new TextEncoder().encode(text).length>256*1024 || text.trimEnd().split(/\r?\n/).length>1000) throw new Error('Одна загрузка ограничена 256 КиБ и 1 000 строками.');
    const payload = {format,name:name.trim(),text};
    if (['jsonl','vpn'].includes(format) && mapping.trim()) {
      try { payload.mapping = JSON.parse(mapping); } catch { throw new Error('Проверьте синтаксис JSON для сопоставления полей.'); }
      const map = payload.mapping;
      if (!map || Array.isArray(map) || typeof map!=='object' || Object.values(map).some(v=>typeof v!=='string')) {
        throw new Error('Сопоставление полей должно быть объектом JSON со строковыми значениями.');
      }
    }
    if (!await ctx.confirm?.({title:'Импортировать журнал?',message:payload.name+' · '+importSize(text)+'. Журнал будет доступен для анализа в панели.',confirmLabel:'Импортировать'})) return;
    await studioWrite('source-import',sources,async()=>{
      const data = await apiPost(ctx,'/sources/import',payload);
      sources.result = data;
      if (num(data.inserted)>0) {
        sources.importer.text = ''; sources.importer.name = ''; sources.fileName = '';
      }
      await loadSection(true);
    });
  }

  async function sourceAction(action,value) {
    sources.error = '';
    if (action==='source-view') {
      sources.view = value;
      render();
      if (value==='archives' && !sources.archives) await loadArchives();
    } else if (action==='source-events') {
      openHunt('host = '+num(value)+' LAST 24h');
      return;
    } else if (action==='source-reset') {
      sources.policy = structuredClone(sources.data.storage.policy);
    } else if (action==='source-save') {
      const policy = storagePolicy();
      if (!await ctx.confirm?.({title:'Изменить политику хранения?',message:'Сокращение сроков и лимитов может привести к удалению старых записей при очистке.',confirmLabel:'Применить',danger:true})) return;
      await studioWrite('source-save',sources,async()=>{
        const res = await apiFetch(ctx,'/sources/policy',{method:'PUT',body:JSON.stringify(policy)});
        sources.policy = structuredClone(res.policy);
        toast('Политика хранения сохранена','success');
        await loadSection(true);
      });
    } else if (action==='source-retry') {
      if (!await ctx.confirm?.({title:'Повторить отправку?',message:'Панель повторно поставит в очередь уведомления с ошибками. Если подтверждение потеряно, возможны дубли.',confirmLabel:'Повторить'})) return;
      await studioWrite('source-retry',sources,async()=>{
        const res = await apiPost(ctx,'/sources/retry',{});
        toast('В очереди на повторную отправку · '+fmtNum(res.queued),'success');
        await loadSection(true);
      });
    } else if (action==='source-map') {
      sources.importer.mapping = JSON.stringify({event_type:'type',src_ip:'client.ip',ts:'time'},null,2);
    } else if (action==='source-clear') {
      sources.importer = {name:'',format:'jsonl',text:'',mapping:''};
      sources.result = null;
      sources.fileName = '';
      sources.readTicket = (sources.readTicket || 0)+1;
    } else if (action==='source-import') {
      await importJournal();
    } else if (action==='source-import-remove') {
      const item = list(sources.data.imports).find(row=>num(row.id)===num(value));
      if (!item || !await ctx.confirm?.({title:'Удалить загрузку?',message:item.name+' · событий '+fmtNum(item.count)+'. Записи этой загрузки больше не будут доступны в поиске.',confirmLabel:'Удалить',danger:true})) return;
      await studioWrite('source-import-remove',sources,async()=>{
        await apiFetch(ctx,'/sources/import/'+num(value),{method:'DELETE'});
        if (num(sources.result?.id)===num(value)) sources.result = null;
        await loadSection(true);
      });
    } else if (action==='source-import-open') {
      const item = list(sources.data.imports).find(row=>num(row.id)===num(value));
      openHunt('',{origin:'import',import_id:num(value),...archivePeriod(item)});
      return;
    } else if (action==='source-archive-page') {
      await loadArchives(num(value),false);
    } else if (action==='source-archive-hunt') {
      const item = list(sources.archives).find(row=>num(row.id)===num(value));
      const range = item ? archivePeriod(item) : archivePeriod({
        first_ts:list(sources.archives).map(row=>row.first_ts).filter(Boolean).sort()[0],
        last_ts:list(sources.archives).map(row=>row.last_ts).filter(Boolean).sort().at(-1),
      });
      openHunt('',{origin:'archive',...range}); return;
    } else if (action==='source-archive-get') {
      await studioWrite('source-download',sources,async()=>{
        const data = await apiPost(ctx,'/sources/archives/'+num(value),{});
        if (!disposed) downloadBinary(data.data,`sirena-events-${num(value)}.jsonl.gz`,'application/gzip');
      });
    } else if (action==='source-inspect') {
      const file = sources.packageFile;
      if (!file || file.size>1024*1024) return;
      await studioWrite('source-inspect',sources,async()=>{
        const encoded = bytesAsBase64(await file.arrayBuffer());
        if (disposed || file!==sources.packageFile) return;
        const data = await apiPost(ctx,'/packages/inspect',{data:encoded});
        if (file===sources.packageFile) sources.inspection = data;
      });
    } else if (action==='source-tool') {
      await studioWrite('source-tool',sources,async()=>{
        const data = await apiFetch(ctx,'/packages/tool');
        if (!disposed) downloadBinary(data.data,'standalone.mjs','text/javascript;charset=utf-8');
      });
    } else if (action==='source-package-close') {
      sources.packageFile = null;
      sources.inspection = null;
    }
    render();
  }

  // Все действия новой рабочей области проходят через один делегированный обработчик.
  function updateStudioField(el,changed) {
    const key = el.dataset.svField;
    const value = el.type==='checkbox' ? Boolean(el.checked) : el.value;
    if (key === 'entity-q') { entity.q = value; return; }
    if (key === 'entity-kind' && changed && Object.hasOwn(ENTITY_LABELS,value)) {
      void onStudioAction({sv:'entity-kind',value},el);
      return;
    }
    if (key === 'query' || key.startsWith('hunt-')) {
      if (key === 'hunt-name') { hunt.name = value; return; }
      if (key === 'hunt-field') {
        hunt.condition.field = value;
        if (NUMERIC_KEYS.includes(value) && !['=','!='].includes(hunt.condition.op)) hunt.condition.op = '=';
        if (changed) render();
        return;
      }
      if (key === 'hunt-op') { hunt.condition.op = value; return; }
      if (key === 'hunt-value') { hunt.condition.value = value; return; }
      if (key === 'query') {
        if (value === hunt.q) return;
        hunt.q = value;
      }
      else if (key === 'hunt-origin') { hunt.origin = value; hunt.import_id = null; }
      else if (key === 'hunt-from' || key === 'hunt-to') {
        hunt[key.slice(5)] = utcInput(value);
        if (value) hunt.q = hunt.q.replace(/\bLAST\s+\d+[mhd]\s*$/i,'').trim();
      }
      invalidateHunt();
      if (key === 'query') {
        const panel = container.querySelector('[data-query-hints]');
        if (panel) panel.innerHTML = el.selectionStart==null || el.selectionStart===value.length ? renderQueryHints() : '';
      } else if (changed) render();
      return;
    }
    if (key.startsWith('case-')) {
      if (modals.caseDetail) modals.caseDetail[key.slice(5)] = value;
      return;
    }
    if (key.startsWith('rule-') && isAdmin()) { updateRuleField(el,changed); return; }
    if (key.startsWith('source-') && isAdmin()) { updateSourceField(el,changed); return; }
  }

  async function onStudioAction(d,el) {
    const action = d.sv;
    const value = d.value || '';
    if (disposed || !canRead() || el?.disabled) return;
    try {
      if (action === 'event-view') {
        if (value === 'entities') {
          if (section !== 'entities') navigate('entities');
          return;
        }
        if (value !== 'hunt' && (value !== 'feed' || (!isAdmin() && !eventsState.filter.alert_id))) return;
        if (section === 'entities') {
          if (value === 'hunt') openHunt('');
          else openEventsWithFilter({});
          return;
        }
        if (eventView === value) return;
        eventView = value;
        if (value==='hunt' && !hunt.committed && !hunt.q) {
          const f = eventsState.filter;
          const q = [['server_id','host'],['category','category'],['severity','severity'],['src_ip','source.ip'],['username','user']]
            .filter(([key])=>f[key]).map(([key,name])=>name+' = '+(name==='host'?num(f[key]):JSON.stringify(f[key]))).join(' AND ');
          Object.assign(hunt,{q,from:f.from,to:f.to,caseId:f.alert_id || null});
        }
        await loadSection();
        return;
      }
      if (action === 'signal') {
        const signal = overview?.sirena?.signals?.[num(value)];
        if (!signal) return;
        if (signal.alert_id) await openCaseDetail(num(signal.alert_id));
        else if (Object.hasOwn(ENTITY_LABELS,signal.kind) && signal.value) openEntity(signal.kind,signal.value);
        else if (signal.server_id) openEntity('host',String(signal.server_id));
        else openHunt('');
        return;
      }
      if (action==='overview-analysis') return await overviewAnalysis();
      if (action==='overview-collapse') { analyticsState.inline=false; render(); return; }
      if (action.startsWith('hunt-')) await huntAction(action,value);
      else if (action.startsWith('entity-')) await entityAction(action,value,d);
      else if (action.startsWith('case-')) await caseAction(action,value);
      else if (action.startsWith('rule-') && isAdmin()) await ruleAction(action,value);
      else if (action === 'sources' && isAdmin()) switchStudio('sources',{sources:value || 'quality'});
      else if (action.startsWith('source-') && isAdmin()) await sourceAction(action,value);
    } catch (error) {
      if (disposed) return;
      if (action.startsWith('rule-')) { detection.error = errText(error,'Проверьте правило'); render(); }
      else if (action.startsWith('source-')) { sources.error = errText(error,'Операция не выполнена'); render(); }
      else toast(errText(error,'Операция не выполнена'),'error');
    }
  }

  // ---------- Исключения ----------

  function exclusionSubnet(ip) {
    if (!ip) return '';
    if (ip.includes('/')) return ip;
    // Сервер нормализует адрес к границе сети.
    return ip + (ip.includes(':') ? '/64' : '/24');
  }

  function readExclusionForm() {
    const read = (k) => String(container.querySelector(`[data-exm="${k}"]`)?.value || '').trim();
    const form = { name: read('name'), action: read('action') || 'suppress_alerts', expires_days: read('expires_days') };
    for (const key of Object.keys(EMPTY_EXCLUSION_FILTER)) form[key] = read(key);
    return form;
  }

  function openExclusion(values = {}) {
    modals.exclusion = { name: '', action: 'suppress_alerts', expires_days: '', ...EMPTY_EXCLUSION_FILTER, ...values };
    if (!customRules.length) void loadRules().then(() => { if (!disposed && modals.exclusion) render(); });
    render();
  }

  // ---------- Хронология расследования ----------

  async function caseAction(action,value) {
    if (action === 'case-choose') {
      const ev = modals.event;
      if (!ev || !isEvidence(ev) || !ev.id) return;
      modals.linkToCase = {loading:true,items:[]};
      render();
      try {
        const res = await apiFetch(ctx,'/alerts?limit=50');
        if (modals.event===ev && modals.linkToCase) modals.linkToCase.items = list(res.alerts);
      } finally {
        if (modals.event===ev && modals.linkToCase) {modals.linkToCase.loading = false; render();}
      }
      return;
    }
    if (action === 'case-attach') {
      const ev = modals.event;
      if (!ev || !isEvidence(ev) || !ev.id || !modals.linkToCase) return;
      const id = num(value || container.querySelector('[data-case-number]')?.value);
      if (!Number.isInteger(id) || id<1) return toast('Укажите номер дела.','error');
      await withBusy('case-attach',async()=>{
        const res = await apiPost(ctx,'/alerts/'+id+'/events',{event_ids:[ev.id]});
        toast(res.linked ? 'Событие привязано' : 'Связь уже существует',res.linked?'success':'info');
        if (!disposed && modals.event===ev) await openCaseDetail(id);
      });
      return;
    }
    const m = modals.caseDetail;
    if (!m?.data) return;
    if (action === 'case-order' || action === 'case-trace' || action === 'case-trace-page') {
      if (action==='case-order') {
        m.traceId ||= traceRows(m).find(row=>row.isReason)?.id || traceRows(m)[0]?.id;
        m.order = value;
        m.tracePage = null;
      } else if (action==='case-trace') m.traceId = value;
      else {
        m.tracePage = num(value);
        m.traceId = traceRows(m)[m.tracePage]?.id;
      }
      render();
      const trace = container.querySelector('[data-sv-scroll="trace"]');
      const current = trace?.querySelector('[aria-pressed=true]');
      if (current && action !== 'case-trace') {
        trace.scrollTop = current.offsetTop - trace.offsetTop - trace.clientHeight/2;
      }
      return;
    }
    if (action === 'case-hunt') {
      const ev = list(m.data.events).find(row=>num(row.id)===num(value));
      const time = Date.parse(ev?.ts || m.data.alert.last_seen_at);
      if (!ev || !Number.isFinite(time)) return toast('Время события недоступно.','error');
      openHunt(ev.server_id ? 'host = '+num(ev.server_id) : '',
        {from:new Date(time-3600000).toISOString(),to:new Date(time+3600000).toISOString()},m.id);
      return;
    }
    if (action === 'case-related-load') {
      await withBusy('case-recent',async()=>{
        const res = await apiFetch(ctx,'/alerts?limit=50');
        if (modals.caseDetail === m) m.recent = list(res.alerts);
      });
      return;
    }
    if (action === 'case-link-related' || action === 'case-unlink-related') {
      const id = num(value || m.relatedId);
      const unlink = action === 'case-unlink-related';
      if (!Number.isInteger(id) || id < 1 || id===m.id) return toast('Укажите номер другого инцидента.','error');
      if (unlink && !await ctx.confirm?.({title:'Отвязать инцидент?',message:'Дела #'+m.id+' и #'+id+' останутся в списке.',confirmLabel:'Отвязать'})) return;
      await withBusy('case-related',async()=>{
        const data = await apiPost(ctx,`/alerts/${m.id}/related`,{alert_id:id,...(unlink?{unlink:true}:{})});
        if (modals.caseDetail===m) { m.data=data; m.relatedId=''; }
        toast(unlink?'Связь снята':'Инциденты связаны','success');
      });
      return;
    }
    if (action === 'case-package') {
      await withBusy('package',async()=>{
        const data = await apiPost(ctx,`/alerts/${m.id}/package`,{redact:true});
        if (disposed) return;
        downloadBinary(data.data,`sirena-case-${m.id}.sirena`);
        toast('Выгружено событий · '+fmtNum(data.events),'success');
      });
    }
  }

  function renderModals() {
    const caseId = hunt.caseId || eventsState.filter.alert_id || entity.caseId;
    return response.renderAutomationModal(nodes)
      + response.renderBlockDialog()
      + renderEventModal(modals.event, modals.linkToCase, caseId)
      + renderBlockIpModal(modals.blockIp, nodes, isBusy)
      + renderLogsModal(modals.logs, logsData)
      + renderInstallModal(modals.install, container, isBusy)
      + renderExclusionModal(modals.exclusion, nodes, customRules, isBusy)
      + renderMassModal(modals.mass)
      + renderCaseDetailModal(modals.caseDetail, ctx.readOnly)
      + renderNewCaseModal(modals.newCase, nodes)
      + renderFail2banModal(modals.fail2ban, isBusy)
      + renderHygieneModal(modals.hygiene, isBusy, m => renderAuditHistory(m, section))
      + renderPivotModal(modals.pivot, isBusy, ctx.readOnly)
      + renderRuleModal(modals.rule, nodes, isBusy)
      + renderBaselineModal(modals.baseline, nodeName)
      + renderCloseAlertsModal(modals.closeAlerts, isBusy);
  }

  // ---------- Рендер ----------

  function captureFocusedFilterInput() {
    const active = /** @type {Field | null} */ (document.activeElement);
    if (!active || !container.contains(active)) return null;
    const key = active.dataset?.f;
    if (active.dataset?.svField && /^[a-z0-9_-]+$/i.test(active.dataset.svField)) {
      return {selector:`[data-sv-field="${active.dataset.svField}"]`, selectionStart:active.selectionStart ?? null, selectionEnd:active.selectionEnd ?? null};
    }
    const blockFilter = active.dataset?.blockSearch !== undefined;
    const alertSearch = active.dataset?.afq !== undefined;
    if (!blockFilter && !alertSearch && !['server_id', 'category', 'severity', 'src_ip', 'username', 'q', 'from', 'to'].includes(key)) return null;
    return {
      selector: blockFilter ? '[data-block-search]' : alertSearch ? '[data-afq]' : `[data-f="${key}"]`,
      value: active.value,
      selectionStart: typeof active.selectionStart === 'number' ? active.selectionStart : null,
      selectionEnd: typeof active.selectionEnd === 'number' ? active.selectionEnd : null,
    };
  }

  function restoreFocusedFilterInput(snapshot) {
    if (!snapshot) return;
    const input = container.querySelector(snapshot.selector);
    if (!input) return;
    if (snapshot.value !== undefined) input.value = snapshot.value;
    input.focus?.({ preventScroll: true });
    if (snapshot.selectionStart !== null && typeof input.setSelectionRange === 'function') {
      try {
        input.setSelectionRange(snapshot.selectionStart, snapshot.selectionEnd ?? snapshot.selectionStart);
      } catch { /* noop */ }
    }
  }

  function render() {
    if (disposed) return;
    const focusedFilter = captureFocusedFilterInput();
    const timeline = section === 'security' ? container.querySelector('[data-timeline] ol') : null;
    const timelineOffset = timeline?.scrollTop || 0;
    const body = !canRead() ? '' : section === 'overview' ? renderOverview({ overview, loadError, loading, analyticsState, renderAnalytics })
      : section === 'manage' ? renderManagement()
      : section === 'security' ? renderSecurity(loadError)
      : section === 'events' ? renderEventWorkspace({ eventView, sessionRole, nodes, loadError })
      : section === 'entities' ? renderEntities(loading)
      : section === 'rules' ? renderDetection(nodes, loading)
      : section === 'sources' ? renderSources(loading)
      : section === 'alerts' ? renderAlerts({ nodes, loadError, readOnly: ctx.readOnly })
      : section === 'ports' ? renderPorts(nodes, loadError)
      : section === 'fail2ban' ? renderFail2banSection(fail2banNodes, fail2banTotals, loadError)
      : section === 'analytics' ? renderAnalytics(loading)
      : section === 'nodes' ? renderNodes({ nodes, windows, fail2banNodes, hygieneNodes, loading, loadError })
      : response.renderResponse({ nodes, exclusions, customRules, settings, loadError });
    const previousDialog = container.querySelector('[role="dialog"]');
    const scroll = [...(container.querySelectorAll?.('[data-sv-scroll]') || [])].map(el=>[el.dataset.svScroll,el.scrollTop]);
    const dialogTop = previousDialog?.lastElementChild?.scrollTop || 0;
    const active = /** @type {HTMLElement | null} */ (document.activeElement);
    const focused = container.contains(active) && active?.matches?.('button,[role=button]')
      ? Object.entries(active.dataset) : null;
    const sidebar = !sessionRole ? (loadError ? errorNotice(loadError) + `<button type="button" class="${BTN}" data-refresh>Повторить</button>` : help('Загрузка…'))
      : `<div class="sv-panel sv-stack"><h2 class="sv-title">Раздел доступен администратору</h2>
          ${sessionRole === 'operator' ? '<div><button type="button" class="'+BTN_PRIMARY+'" data-nav="alerts">К инцидентам</button></div>' : ''}</div>`;
    container.innerHTML = `<div class="sirena-v2"><style>${studioCss}</style>
      <div class="sv-area sv-stack" data-sv-section="${section}"${hasOpenModal()?' inert':''}>${canRead() ? `
        ${renderTopbar()}
        ${['entities','rules','sources'].includes(section) || (section==='events' && eventView==='hunt') || (overview && section==='overview') ? errorNotice(loadError) : ''}
        ${body}` : sidebar}
      </div>${canRead() ? renderModals() : ''}
    </div>`;
    const dialog = container.querySelector('[role="dialog"]');
    if (dialog && previousDialog && dialogTop && dialog.lastElementChild) dialog.lastElementChild.scrollTop = dialogTop;
    for (const [key,top] of scroll) {
      const current = container.querySelector(`[data-sv-scroll="${key}"]`);
      if (current && top) current.scrollTop = top;
    }
    const control = (scope,keys) => keys?.length && [...(scope.querySelectorAll?.('button,[role=button]') || [])]
      .find(el=>!el.disabled && keys.every(([key,value])=>el.dataset[key]===value));
    const close = dialog?.querySelector('[data-modal-close]');
    if (dialog && !previousDialog) {
      modalOpener = focused;
      close?.focus?.({preventScroll:true});
    } else if (previousDialog && !dialog) {
      control(container,modalOpener)?.focus?.({preventScroll:true});
      modalOpener = null;
    } else if (focused && !focusedFilter) {
      (control(dialog || container,focused) || close)?.focus?.({preventScroll:true});
    }
    if (timelineOffset) {
      const current = container.querySelector('[data-timeline] ol');
      if (current && current.dataset.range === timeline.dataset.range) current.scrollTop = timelineOffset;
    }
    if (!!dialog===!!previousDialog) restoreFocusedFilterInput(focusedFilter);
  }

  // ---------- Действия ----------

  function readFilterInputs() {
    const f = eventsState.filter;
    for (const key of ['server_id', 'category', 'severity', 'src_ip', 'username', 'q', 'from', 'to']) {
      const el = container.querySelector(`[data-f="${key}"]`);
      if (!el) continue;
      if (key === 'from' || key === 'to') {
        if (el.value || el.type==='datetime-local') {
          if (!f[key] || utcStamp(f[key],'field')!==el.value) f[key] = utcInput(el.value);
        }
      } else f[key] = String(el.value || '').trim();
    }
  }

  async function withBusy(key, fn) {
    if (isBusy(key)) return;
    setBusy(key, true);
    render();
    try {
      await fn();
    } catch (err) {
      if (!disposed) toast(errText(err, 'Операция не удалась'), 'error');
    } finally {
      if (!disposed) {
        setBusy(key, false);
        render();
      }
    }
  }

  async function doBlockIp(ip, serverId, allNodes, reason, durationMin) {
    const body = { ip, reason: reason || undefined, duration_min: durationMin || null };
    if (allNodes) body.all_nodes = true;
    else if (serverId) body.server_id = Number(serverId);
    const res = await apiPost(ctx, '/response/block-ip', body);
    toast(res?.message || `IP ${ip} заблокирован`, 'success');
  }

  // ---------- Массовое реагирование ----------

  async function openMassRespond(scope) {
    const prevForm = modals.mass?.form;
    modals.mass = {
      phase: 'loading', scope,
      form: prevForm || { allNodes: false, duration: 1440, resolve: true, resolveExisting: true },
      preview: null, progress: null, result: null, error: '',
    };
    render();
    try {
      const preview = await apiPost(ctx, '/response/ssh-preview', scope);
      if (!modals.mass) return;
      modals.mass.preview = preview;
      modals.mass.phase = 'form';
    } catch (err) {
      if (modals.mass) {
        modals.mass.phase = 'error';
        modals.mass.error = errText(err, 'Не удалось подготовить реагирование');
      } else {
        toast(errText(err, 'Не удалось подготовить реагирование'), 'error');
      }
    }
    if (!disposed) render();
  }

  async function runMassSteps(retry = false) {
    const m = modals.mass;
    if (!m?.preview || m.running) return;
    m.running = true;
    m.phase = 'running';
    try {
      let first = !retry;
      for (;;) {
        const body = { token: m.preview.token };
        if (first) {
          body.duration_min = m.form.duration;
          body.resolve = m.form.resolve;
          body.resolve_existing = m.form.resolveExisting;
        }
        if (retry) body.retry = true;
        first = false; retry = false;
        const step = await apiPost(ctx, '/response/ssh-step', body);
        if (!modals.mass || modals.mass !== m) return;
        m.progress = step;
        render();
        if (!step.remaining) {
          m.result = { ...step, blocked: num(step.blocked), existing: num(step.existing), resolved: num(step.resolved) };
          m.phase = 'done';
          selectedAlerts.clear();
          void loadAlerts().then(() => { if (!disposed && !hasOpenModal()) render(); });
          break;
        }
      }
    } catch (err) {
      if (modals.mass === m) {
        m.phase = 'error';
        m.error = errText(err, 'Операция прервана');
      }
    } finally {
      if (modals.mass === m) m.running = false;
      if (!disposed) render();
    }
  }

  async function doUnblockIp(ip, serverId) {
    await apiPost(ctx, '/response/unblock-ip', { ip, server_id: Number(serverId) });
    toast(`IP ${ip} разблокирован`, 'success');
  }

  async function exportEvents(format) {
    await withBusy('export', async () => {
      const data = await apiFetch(ctx, `/events?${eventsQueryString(2000)}`);
      const rows = Array.isArray(data?.events) ? data.events : [];
      if (rows.length === 0) {
        toast('Нет событий для экспорта', 'info');
        return;
      }
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      if (format === 'csv') {
        downloadBlob(`sirena-events-${stamp}.csv`, toCsv(rows), 'text/csv;charset=utf-8');
      } else {
        downloadBlob(`sirena-events-${stamp}.json`, JSON.stringify(rows, null, 2), 'application/json');
      }
      const limited = num(data.total)>rows.length;
      toast(`Экспортировано событий: ${rows.length}${limited?' из '+fmtNum(data.total)+'. Уточните период для полной выборки.':''}`, limited?'warning':'success');
    });
  }

  // ---------- Обработчики событий ----------

  // Атрибуты data-* определяются самими обработчиками. Для кнопок важен
  // факт наличия атрибута, для действий с параметром нужно непустое значение.
  const clickActions = new Map();
  function onButton(names, handle, requiresValue = false) {
    for (const key of [names].flat()) {
      if (clickActions.has(key)) throw new Error('Повторная регистрация действия ' + key);
      clickActions.set(key, { handle, requiresValue });
    }
  }
  function onValue(names, handle) {
    onButton(names, handle, true);
  }
  function clickSelector() {
    return [...clickActions.keys()].map(key =>
      '[data-' + key.replace(/[A-Z]/g, c => '-' + c.toLowerCase()) + ']'
    ).join(',');
  }

  // Действия сводки безопасности имеют приоритет во вложенных карточках.
  registerSecurityActions({ onButton, onValue, getHygiene: () => modals.hygiene });
  const securitySelector = clickSelector();

  // Студия, Windows и инструменты
  onValue('sv', async (d, event, el) => {
    event.stopPropagation?.();
    await onStudioAction(d,el);
  });
  onValue(['winAction', 'nodeProtect'], async d => {
    if (ctx.readOnly) return;
    const id = Number(d.nodeProtect || d.hostId);
    const target = d.nodeProtect ? nodes.find(n => n.server_id === id) : windows.find(h => h.id === id);
    const action = d.nodeProtect ? 'protect' : d.winAction;
    if (!target || (!d.nodeProtect && !Object.hasOwn(winActions,action))) return;
    const text = {
      protect:'Права каталога и скрипта Сирены станут 700, файла настроек, метаданных и журнала событий — 600. Доступ останется только у root.',
      audit:'Агент повторно проверит параметры защиты.',
      signatures:'Defender загрузит обновления сигнатур.',
      quick:'Defender проверит основные области системы. Обработка угроз зависит от политик Windows.',
      full:'Полное сканирование может занять несколько часов и увеличить нагрузку на диски и процессор. Обработка угроз зависит от политик Windows.',
    };
    if (!await ctx.confirm?.({title:d.nodeProtect ? 'Ограничить доступ к файлам Сирены?' : winActions[action]+'?',
      message:target.name+' · '+text[action],confirmLabel:'Подтвердить',danger:action==='full'})) return;
    await withBusy((d.nodeProtect ? 'node-' : 'windows-')+id,async()=>{
      await apiPost(ctx,d.nodeProtect ? '/nodes/'+id+'/protect' : '/windows/'+id+'/response',{action,confirm:true});
      toast(d.nodeProtect ? 'Права проверены. Повторите аудит для обновления оценки.' : 'Задание передано в очередь агента','success');
      await loadSection(true);
    });
  });
  onValue(['winSave', 'winOff'], async d => {
    const id = Number(d.winSave || d.winOff);
    const host = windows.find(h => h.id === id);
    if (!host || ctx.readOnly) return;
    const draft = d.winOff ? host : windowsDraft.get(id) || host;
    const threshold = Number(draft.threshold);
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 1000) return toast('Порог от 1 до 1000','error');
    await withBusy('windows-'+id,async () => {
      await apiFetch(ctx,'/windows/'+id,{method:'PUT',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({enabled:!!d.winSave,threshold,expectedRdp:draft.expectedRdp})});
      windowsDraft.delete(id);
      toast('Настройки Windows сохранены','success');
      await loadSection(true);
    });
  });
  onValue('autoTool', d => response.automationTool(d.autoTool, nodes));
  onValue('blockTool', d => response.blockTool(d.blockTool));
  onButton(['modalClose', 'closeModal'], () => {
    closeAllModals();
    render();
  });

  // Навигация и аналитика
  onValue('nav', d => {
    if (d.nav === 'events' && section === 'overview') openEventsWithFilter({});
    else navigate(d.nav);
  });
  onButton('refresh', () => { void loadSection(); });
  onButton('toggleAutorefresh', () => {
    autoRefresh = !autoRefresh;
    render();
  });
  registerAnalyticsActions({
    onValue, openEventsWithFilter,
    refresh: () => section === 'overview' ? overviewAnalysis() : loadSection(),
  });

  // События: фильтры и постраничность
  onButton(['eventsPrev', 'eventsNext'], d => {
    readFilterInputs();
    const delta = d.eventsPrev !== undefined ? -PAGE_SIZE : PAGE_SIZE;
    eventsState.filter.offset = Math.max(0, eventsState.filter.offset + delta);
    void loadSection();
  });
  onButton(['eventsReset', 'eventsClearAlert'], () => {
    pendingEventsFilter = null;
    eventsState.filter = { ...EMPTY_EVENTS_FILTER };
    render();
    void loadSection();
  });
  onValue('export', d => { void exportEvents(d.export); });
  onValue('eventOpen', d => {
    const ev = eventsState.events.find((item) => Number(item.id) === Number(d.eventOpen));
    if (ev) {
      modals.event = ev;
      render();
    }
  });
  onValue('filterIp', (d, event) => {
    event.stopPropagation();
    openEventsWithFilter({ src_ip: d.filterIp });
  });
  onValue('filterCategory', d => { openEventsWithFilter({ category: d.filterCategory }); });

  // Инциденты
  registerAlertActions({
    onButton, onValue, modals, toast, loadSection, changeAlertStatus, openMassRespond, runMassSteps,
  });
  function changeAlertStatus(id, status, message) {
    return withBusy(`alert-${id}`, async () => {
      await apiPatch(ctx, `/alerts/${id}`, { status });
      toast(message, 'success');
      await loadAlerts();
    });
  }
  onValue('groupExclude', d => {
    const group = alertsState.groups.find((g) => g.rule_id === d.groupExclude);
    modals.exclusion = {
      name: `Исключить: ${String(group?.label || d.groupExclude).slice(0, 80)}`,
      action: 'suppress_alerts',
      ...EMPTY_EXCLUSION_FILTER, server_id: alertsState.filter.server_id || '', rule_id: d.groupExclude,
    };
    render();
  });
  onButton('caSubmit', async () => {
    if (!modals.closeAlerts) return;
    const m = modals.closeAlerts;
    const status = String(container.querySelector('[data-ca="status"]')?.value || 'resolved');
    const note = String(container.querySelector('[data-ca="note"]')?.value || '').trim();
    await withBusy('close-alerts', async () => {
      const body = { status };
      if (note) body.note = note;
      if (m.ids) body.ids = m.ids; else body.filter = m.filter;
      const res = await apiPost(ctx, '/alerts/bulk-status', body);
      modals.closeAlerts = null;
      selectedAlerts.clear();
      toast(`Закрыто инцидентов: ${fmtNum(res?.updated)}`, 'success');
      await loadAlerts();
    });
  });

  onButton('mrShowReview', () => {
    closeAllModals();
    alertsState.filter.status = 'open';
    alertsState.filter.offset = 0;
    navigate('alerts');
    void loadSection();
  });
  onValue('alertEvents', (d, event) => {
    event.stopPropagation();
    const aid = Number(d.alertEvents);
    const alert = alertsState.alerts.find((x) => Number(x.id) === aid)
      || (modals.caseDetail?.data?.alert && Number(modals.caseDetail.data.alert.id) === aid ? modals.caseDetail.data.alert : null)
      || (Array.isArray(overview?.recent_alerts) ? overview.recent_alerts.find((x) => Number(x.id) === aid) : null);
    const label = alert ? String(alert.title || '') : '';
    closeAllModals();
    openEventsWithFilter({
      alert_id: String(aid),
      alert_label: label,
      linked: d.linked || '',
    });
  });

  // Блокировки
  onValue('blockIp', (d, event) => {
    event.stopPropagation();
    modals.blockIp = {
      ip: d.blockIp,
      serverId: d.blockServer ? Number(d.blockServer) : null,
      allNodes: !d.blockServer,
      reason: '',
    };
    render();
  });
  onButton('bmSubmit', async () => {
    const target = container.querySelector('[data-bm="target"]');
    const duration = container.querySelector('[data-bm="duration"]');
    const reason = container.querySelector('[data-bm="reason"]');
    const targetVal = target ? String(target.value) : '';
    const durationMin = duration ? num(duration.value, 1440) : 1440;
    const m = modals.blockIp;
    if (!m) return;
    await withBusy('block-ip', async () => {
      await doBlockIp(m.ip, targetVal ? Number(targetVal) : null, !targetVal, reason?.value || '', durationMin);
      modals.blockIp = null;
      if (['response', 'alerts', 'overview'].includes(section)) await loadSection(true);
    });
  });
  onValue('unblockIp', async d => {
    await withBusy(`unblock-${d.unblockIp}-${d.unblockServer}`, async () => {
      await doUnblockIp(d.unblockIp, d.unblockServer);
      if (section === 'response' || section === 'alerts') await loadSection(true);
    });
  });
  onValue('killSsh', async d => {
    const ok = await ctx.confirm?.({
      title: 'Сбросить SSH-сессии',
      message: `На ноде ${nodeName(d.killServer)} будут принудительно завершены SSH-сессии с IP ${d.killSsh}. Продолжить?`,
      confirmLabel: 'Сбросить сессии',
      danger: true,
    });
    if (!ok) return;
    await withBusy('kill-ssh', async () => {
      await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.killServer), src_ip: d.killSsh });
      toast(`SSH-сессии ${d.killSsh} завершены`, 'success');
    });
  });
  onValue('killPid', async d => {
    const ok = await ctx.confirm?.({
      title: 'Завершить процесс',
      message: `Процесс PID ${d.killPid} на ноде ${nodeName(d.killServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
      confirmLabel: 'Убить процесс',
      danger: true,
    });
    if (!ok) return;
    await withBusy('kill-pid', async () => {
      await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.killServer), pid: Number(d.killPid) });
      toast(`Процесс ${d.killPid} завершён`, 'success');
    });
  });
  onButton('quickBlock', async () => {
    const ip = String(container.querySelector('[data-qb="ip"]')?.value || '').trim();
    const serverVal = String(container.querySelector('[data-qb="server_id"]')?.value || '');
    const duration = num(container.querySelector('[data-qb="duration"]')?.value, 1440);
    const reason = String(container.querySelector('[data-qb="reason"]')?.value || '').trim();
    if (!ip) {
      toast('Укажите IP-адрес для блокировки', 'error');
      return;
    }
    await withBusy('quick-block', async () => {
      await doBlockIp(ip, serverVal ? Number(serverVal) : null, !serverVal, reason, duration);
      await loadSection(true);
    });
  });

  // Ноды
  onValue('nodeInstall', d => {
    const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeInstall));
    modals.install = {
      serverId: Number(d.nodeInstall),
      name: node?.name || node?.host || `#${d.nodeInstall}`,
      reinstall: Boolean(node?.installed),
      modules: node?.modules && typeof node.modules === 'object' ? {...node.modules} : moduleChecks(STARTER),
    };
    render();
  });
  onValue('imPreset', d => {
    if (!modals.install) return;
    const chosen=COLLECTOR_PROFILES.find(([id])=>id===d.imPreset);
    if(chosen) {modals.install.modules=moduleChecks(chosen[2]);render();}
  });
  onValue('imSubmit', async d => {
    const modObj = {};
    let selectedCount = 0;
    for (const input of container.querySelectorAll('[data-im-module]')) {
      const key = input.dataset.imModule;
      modObj[key] = Boolean(input.checked);
      if (input.checked) selectedCount++;
    }
    if (selectedCount === 0) {
      toast('Выберите хотя бы один модуль сбора', 'error');
      return;
    }
    await withBusy('install', async () => {
      await apiPost(ctx, `/nodes/${d.imSubmit}/install`, { modules: modObj });
      modals.install = null;
      toast('Агент установлен', 'success');
      ctx.onChanged?.();
      await loadSection(true);
    });
  });
  onValue('nodeSync', async d => {
    await withBusy(`node-${d.nodeSync}`, async () => {
      const res = await apiPost(ctx, `/nodes/${d.nodeSync}/sync`);
      const pulled = num(res?.events_pulled ?? res?.pulled ?? res?.events);
      const newAlerts = num(res?.alerts_created ?? res?.new_alerts ?? res?.alerts);
      toast(`Синхронизация завершена: событий ${pulled}, новых инцидентов ${newAlerts}`, 'success');
      await loadSection(true);
    });
  });
  onValue('nodeLogs', async d => {
    const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeLogs));
    modals.logs = { nodeId: Number(d.nodeLogs), name: node?.name || node?.host || `#${d.nodeLogs}` };
    logsData = { loading: true, text: '', nodeId: Number(d.nodeLogs) };
    render();
    try {
      const data = await apiFetch(ctx, `/nodes/${d.nodeLogs}/logs?lines=120`);
      if (disposed) return;
      logsData = { loading: false, text: typeof data?.logs === 'string' ? data.logs : (Array.isArray(data?.logs) ? data.logs.join('\n') : ''), nodeId: Number(d.nodeLogs) };
    } catch (err) {
      if (!disposed) logsData = { loading: false, text: errText(err, 'Не удалось загрузить журнал'), nodeId: Number(d.nodeLogs) };
    }
    if (!disposed) render();
  });
  onValue('nodeRemove', async d => {
    const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeRemove));
    const ok = await ctx.confirm?.({
      title: 'Удалить агента',
      message: `Агент Сирены будет удалён с ноды «${node?.name || d.nodeRemove}»: сбор событий и активные блокировки агента прекратятся. Продолжить?`,
      confirmLabel: 'Удалить агента',
      danger: true,
    });
    if (!ok) return;
    await withBusy(`node-${d.nodeRemove}`, async () => {
      await apiPost(ctx, `/nodes/${d.nodeRemove}/remove`);
      toast('Агент удалён с ноды', 'success');
      ctx.onChanged?.();
      await loadSection(true);
    });
  });

  // Реагирование из инспектора событий
  onValue('evBlockNode', d => {
    modals.event = null;
    modals.blockIp = { ip: d.evBlockNode, serverId: Number(d.evServer), allNodes: false, reason: '' };
    render();
  });
  onValue('evBlockAll', d => {
    modals.event = null;
    modals.blockIp = { ip: d.evBlockAll, serverId: null, allNodes: true, reason: '' };
    render();
  });
  onValue('evKillSsh', async d => {
    const ok = await ctx.confirm?.({
      title: 'Завершить SSH-сессии',
      message: `На ноде ${nodeName(d.evServer)} будут завершены все SSH-сессии с IP ${d.evKillSsh}. Продолжить?`,
      confirmLabel: 'Завершить сессии',
      danger: true,
    });
    if (!ok) return;
    await withBusy('ev-kill-ssh', async () => {
      await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.evServer), src_ip: d.evKillSsh });
      toast(`SSH-сессии ${d.evKillSsh} завершены`, 'success');
    });
  });
  onValue('evKillPid', async d => {
    const ok = await ctx.confirm?.({
      title: 'Завершить процесс',
      message: `Процесс PID ${d.evKillPid} на ноде ${nodeName(d.evServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
      confirmLabel: 'Завершить процесс',
      danger: true,
    });
    if (!ok) return;
    await withBusy('ev-kill-pid', async () => {
      await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.evServer), pid: Number(d.evKillPid) });
      toast(`Процесс ${d.evKillPid} завершён`, 'success');
    });
  });
  onValue('evFilterIp', d => {
    modals.event = null;
    openEventsWithFilter({ src_ip: d.evFilterIp });
  });

  // Исключения
  onValue('alertExclude', d => {
    const a = alertsState.alerts.find((x) => Number(x.id) === Number(d.alertExclude));
    if (!a) return;
    openExclusion({
      name: `Исключить: ${String(a.title || 'инцидент').slice(0, 80)}`,
      server_id: a.server_id || '', rule_id: a.rule_id || '', src_ip: a.src_ip || '',
      preset: {
        ip: a.src_ip || '', rule_id: a.rule_id || '', server_id: a.server_id || '',
        username: a.username || '', process_name: a.process_name || '', title: a.title || '',
      },
    });
  });
  onValue('evExclude', d => {
    const ev = modals.event || eventsState.events.find((x) => Number(x.id) === Number(d.evExclude));
    if (ev) {
      modals.event = null;
      modals.exclusion = {
        name: `Исключить: ${String(ev.title || 'событие').slice(0, 80)}`,
        action: 'suppress_alerts',
        server_id: ev.server_id || '',
        rule_id: '',
        category: ev.category || '',
        event_type: ev.event_type || '',
        src_ip: ev.src_ip || '',
        username: ev.username || '',
        process_name: ev.process_name || '',
        cmdline_contains: ev.cmdline ? String(ev.cmdline).slice(0, 120) : '',
        file_path_contains: ev.file_path || '',
        title_contains: '',
      };
      render();
    }
  });
  onButton('exNew', () => openExclusion());
  onValue('exEdit', d => {
    const ex = exclusions.find((x) => Number(x.id) === Number(d.exEdit));
    if (!ex) return;
    let expiresDays = '';
    if (ex.expires_at) {
      const left = Math.ceil((Date.parse(ex.expires_at) - Date.now()) / 86400000);
      expiresDays = left > 0 ? String(Math.min(365, left)) : '';
    }
    const values = {
      id: Number(ex.id), name: ex.name || '', action: ex.action || 'suppress_alerts',
      expires_days: expiresDays, resolve_matching: false,
    };
    for (const key of Object.keys(EMPTY_EXCLUSION_FILTER)) values[key] = ex[key] || '';
    openExclusion(values);
  });
  onButton('exmPreview', async () => {
    if (!modals.exclusion) return;
    const modal = modals.exclusion;
    const form = readExclusionForm();
    Object.assign(modal, form);
    await withBusy('ex-save', async () => {
      const res = await apiPost(ctx, '/exclusions/preview', exclusionFilter(form));
      if (modals.exclusion === modal) modal.preview = res;
    });
  });
  onValue('exmPreset', d => {
    if (!modals.exclusion) return;
    Object.assign(modals.exclusion, readExclusionForm());
    const pre = modals.exclusion.preset || {};
    const m = modals.exclusion;
    if (d.exmPreset === 'ip' || d.exmPreset === 'subnet') {
      const ip = d.exmPreset === 'subnet' ? exclusionSubnet(pre.ip) : pre.ip || '';
      Object.assign(m, EMPTY_EXCLUSION_FILTER, { src_ip: ip });
    } else if (d.exmPreset === 'rule_server') {
      Object.assign(m, EMPTY_EXCLUSION_FILTER, { rule_id: pre.rule_id || '', server_id: pre.server_id || '' });
    } else if (d.exmPreset === 'exact') {
      Object.assign(m, {
        rule_id: pre.rule_id || '', server_id: pre.server_id || '', src_ip: pre.ip || '',
        username: pre.username || '', process_name: pre.process_name || '', title_contains: pre.title || '',
      });
    }
    m.preview = null;
    render();
  });
  onButton('exmSubmit', async () => {
    const editing = modals.exclusion?.id ? Number(modals.exclusion.id) : null;
    const form = readExclusionForm();
    const expiry = String(form.expires_days || '');
    const resolveMatching = Boolean(container.querySelector('[data-exm="resolve_matching"]')?.checked);
    const body = {
      name: form.name || 'Правило исключения',
      ...exclusionFilter(form),
      expires_days: expiry === '' ? null : Number(expiry),
      resolve_matching: resolveMatching,
    };
    await withBusy('ex-save', async () => {
      if (resolveMatching) {
        const preview = await apiPost(ctx, '/exclusions/preview', body);
        const matches = num(preview?.matches);
        if (matches > 0) {
          const ok = await ctx.confirm?.({
            title: editing ? 'Сохранить исключение' : 'Добавить исключение',
            message: `Правило закроет открытых инцидентов: ${matches}${num(preview?.critical) ? `, среди них критических: ${num(preview.critical)}` : ''}. Продолжить?`,
            confirmLabel: 'Сохранить и закрыть',
            danger: false,
          });
          if (!ok) return;
        }
      }
      const res = editing
        ? await apiPatch(ctx, `/exclusions/${editing}`, body)
        : await apiPost(ctx, '/exclusions', body);
      modals.exclusion = null;
      const closed = num(res?.resolved_alerts);
      toast(closed > 0
        ? `Исключение сохранено, закрыто инцидентов: ${closed}`
        : editing ? 'Правило исключения обновлено' : 'Правило исключения добавлено', 'success');
      await loadExclusions();
      await loadSection(true);
    });
  });
  onValue('exToggle', async d => {
    const nextEnabled = d.exEnabled === '1' ? false : true;
    await withBusy(`ex-${d.exToggle}`, async () => {
      await apiPatch(ctx, `/exclusions/${d.exToggle}`, { enabled: nextEnabled });
      toast(nextEnabled ? 'Правило включено' : 'Правило выключено', 'info');
      await loadExclusions();
    });
  });
  onValue('exDelete', async d => {
    const ok = await ctx.confirm?.({ title: 'Удалить исключение', message: 'Удалить это правило исключения?', confirmLabel: 'Удалить', danger: true });
    if (!ok) return;
    await withBusy(`ex-${d.exDelete}`, async () => {
      await apiFetch(ctx, `/exclusions/${d.exDelete}`, { method: 'DELETE' });
      toast('Исключение удалено', 'info');
      await loadExclusions();
    });
  });

  // Настройки
  onButton('settingsSave', async () => {
    const read = (key) => container.querySelector(`[data-st="${key}"]`);
    const clampNum = (v, min, max) => Math.max(min, Math.min(max, num(v, min)));
    const whitelistRaw = String(read('allowlist_ips')?.value || '');
    const body = {
      poll_interval_sec: clampNum(read('poll_interval_sec')?.value, 10, 300),
      retention_days: clampNum(read('retention_days')?.value, 1, 90),
      max_events: Math.max(5000, num(read('max_events')?.value, 100000)),
      telegram_min_severity: String(read('telegram_min_severity')?.value || 'high'),
      ssh_bruteforce_threshold: clampNum(read('ssh_bruteforce_threshold')?.value, 3, 200),
      port_scan_threshold: clampNum(read('port_scan_threshold')?.value, 5, 500),
      ignore_panel_ssh: Boolean(read('ignore_panel_ssh')?.checked),
      fail2ban_autoclose: Boolean(read('fail2ban_autoclose')?.checked),
      allowlist_ips: whitelistRaw.split('\n').map((line) => line.trim()).filter(Boolean),
    };
    await withBusy('settings-save', async () => {
      const saved = await apiFetch(ctx, '/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      settings = saved && typeof saved === 'object' ? saved : { ...(settings || {}), ...body };
      if (saved?.failed_nodes?.length) {
        toast(`Настройки сохранены в панели, но не применены на нодах: ${saved.failed_nodes.join(', ')}. Повторите сохранение.`, 'error');
      } else {
        toast('Настройки сохранены', 'success');
      }
    });
  });

  // Техники и IP-адреса
  onValue('pivotIp', (d, event) => {
    event.stopPropagation();
    if (isAdmin() && (!modals.caseDetail || isLinux(modals.caseDetail.data?.alert))) void openIpPivot(d.pivotIp);
    else openEntity('ip',d.pivotIp,modals.caseDetail?.id);
  });
  onValue('globalBanIp', async d => {
    const ip = d.globalBanIp;
    const ok = await ctx.confirm?.({
      title: `Заблокировать ${ip} на всех нодах?`,
      message: 'IP будет добавлен в фаервол на всех нодах с установленным агентом Сирены (кроме защищённых и адреса панели).',
      confirmLabel: 'Заблокировать везде',
      danger: true,
    });
    if (!ok) return;
    await withBusy('global-ban', async () => {
      const res = await apiPost(ctx, '/response/block-ip-global', { ip, ttl_minutes: 1440 });
      toast(`Глобальный бан ${ip}: нод заблокировано ${num(res?.blocked?.length)}, ошибок ${num(res?.failed?.length)}`, res?.failed?.length ? 'warning' : 'success');
      if (modals.pivot?.ip === ip) await openIpPivot(ip);
      if (modals.caseDetail?.id) await openCaseDetail(modals.caseDetail.id);
    });
  });

  // Карточка расследования
  onValue('openCase', d => { void openCaseDetail(num(d.openCase)); });
  onValue('caseTab', d => {
    if (!modals.caseDetail) return;
    modals.caseDetail.tab = d.caseTab;
    render();
  });
  onButton('openNewCase', () => {
    closeAllModals();
    modals.newCase = { server_id: nodes[0]?.server_id || '', title: '', severity: 'medium', src_ip: '', description: '', hypothesis: '', tags: '', event_ids: [] };
    render();
  });
  onValue('evToCase', d => {
    const ev = modals.event;
    if (!isLinux(ev)) return;
    const evId = num(d.evToCase);
    closeAllModals();
    modals.newCase = {
      server_id: ev?.server_id || nodes[0]?.server_id || '',
      title: ev?.title ? `Расследование: ${ev.title}` : `Расследование события #${evId}`,
      severity: ev?.severity || 'medium',
      src_ip: ev?.src_ip || '',
      description: ev?.summary || '',
      hypothesis: '',
      tags: ev?.category || '',
      event_ids: [evId],
    };
    render();
  });
  onValue('portToCase', d => {
    const sid = num(d.portToCase);
    const proto = String(d.portProto || 'tcp').toUpperCase();
    const port = num(d.portNum);
    const proc = d.portProc || '';
    const pid = num(d.portPid);
    closeAllModals();
    modals.newCase = {
      server_id: sid,
      title: `Проверка порта ${proto}/${port}${proc ? ` (${proc})` : ''}`,
      severity: 'high',
      src_ip: '',
      description: `Обнаружен слушающий порт ${proto}/${port} на ноде ${nodeName(sid)}${proc ? `, процесс ${proc}` : ''}${pid > 1 ? ` (PID ${pid})` : ''}.`,
      hypothesis: '',
      tags: 'ports',
      process_name: proc,
      pid: pid > 1 ? pid : undefined,
      event_ids: [],
    };
    render();
  });
  onButton('createCaseSubmit', async () => {
    if (!modals.newCase) return;
    const q = (k) => container.querySelector(`[data-nc="${k}"]`)?.value ?? '';
    const title = String(q('title')).trim();
    const server_id = num(q('server_id'));
    if (!title || !server_id) { toast('Укажите заголовок и ноду', 'error'); return; }
    const tags = String(q('tags')).split(',').map((t) => t.trim()).filter(Boolean);
    const payload = {
      server_id,
      title,
      severity: String(q('severity') || 'medium'),
      src_ip: String(q('src_ip')).trim() || undefined,
      description: String(q('description')).trim(),
      hypothesis: String(q('hypothesis')).trim(),
      tags,
      process_name: modals.newCase.process_name,
      pid: modals.newCase.pid,
      event_ids: modals.newCase.event_ids || [],
    };
    Object.assign(modals.newCase,{...payload,tags:tags.join(', ')});
    const draft = modals.newCase;
    await withBusy('create-case', async () => {
      const res = await apiPost(ctx, '/alerts', payload);
      toast('Расследование создано', 'success');
      if (section === 'alerts') await loadAlerts();
      if (disposed || modals.newCase!==draft) return;
      if (res?.alert?.id) await openCaseDetail(res.alert.id);
      else { closeAllModals(); render(); }
    });
  });
  onValue('caseSave', async d => {
    if (!modals.caseDetail) return;
    const id = num(d.caseSave);
    const q = (k) => container.querySelector(`[data-ce="${k}"]`)?.value ?? '';
    const tags = String(q('tags')).split(',').map((t) => t.trim()).filter(Boolean);
    const card = modals.caseDetail;
    const patch = {
      title: String(q('title')).trim(),
      status: String(q('status')),
      severity: String(q('severity')),
      hypothesis: String(q('hypothesis')),
      resolution_note: String(q('resolution_note')),
      tags,
    };
    await withBusy('case-save', async () => {
      const updated = await apiPatch(ctx, `/alerts/${id}`,patch);
      if (disposed || modals.caseDetail!==card) return;
      toast('Карточка расследования сохранена', 'success');
      // Заметка и результаты подбора событий принадлежат открытому делу.
      // Сохраняем их при обновлении хронологии после правки карточки.
      const original = card.data;
      original.alert = {...original.alert,...patch,...updated?.alert};
      card.draft = {};
      card.tab = 'timeline';
      const fresh = await apiFetch(ctx,`/alerts/${id}`).catch(()=>null);
      if (disposed || modals.caseDetail!==card) return;
      if (fresh?.alert && card.data===original) card.data = fresh;
      if (section==='alerts') await loadAlerts();
    });
  });
  onValue('caseAddNote', async d => {
    if (!modals.caseDetail) return;
    const id = num(d.caseAddNote);
    const title = String(container.querySelector('[data-cn="title"]')?.value || '').trim();
    const content = String(container.querySelector('[data-cn="content"]')?.value || '').trim();
    if (!content) { toast('Введите текст заметки', 'error'); return; }
    await withBusy('case-note', async () => {
      const res = await apiPost(ctx, `/alerts/${id}/notes`, { title, content });
      if (modals.caseDetail?.id === id) {
        modals.caseDetail.data = res;
        modals.caseDetail.noteContent = ''; modals.caseDetail.noteTitle = '';
        modals.caseDetail.traceId = null; modals.caseDetail.tracePage = null;
        render();
      }
      toast('Заметка добавлена', 'success');
    });
  });
  onValue('caseTriage', async d => {
    if (!modals.caseDetail || !isAdmin() || !isLinux(modals.caseDetail.data?.alert)) return;
    const id = num(d.caseTriage);
    await withBusy('case-triage', async () => {
      const res = await apiPost(ctx, `/alerts/${id}/triage`, {});
      if (modals.caseDetail?.id === id) {
        modals.caseDetail.data = res;
        render();
      }
      toast('Снапшот Triage собран и прикреплён к хронологии', 'success');
    });
  });
  onValue(['caseEvFind', 'caseEvPreset'], async d => {
    if (!modals.caseDetail?.data?.alert) return;
    const current = modals.caseDetail;
    const a = current.data.alert;
    current.searchQ = String(container.querySelector('[data-case-ev-search]')?.value || '').trim();
    current.searchCategory = String(container.querySelector('[data-case-ev-cat]')?.value || '').trim();
    await withBusy('case-ev-search', async () => {
      const p = new URLSearchParams({limit:'50'});
      if (!isAdmin()) p.set('case_id',String(a.id));
      if (current.searchCategory) p.set('category',current.searchCategory);
      if (current.searchQ && !d.caseEvPreset) p.set('q',current.searchQ);
      if (d.caseEvPreset === 'ip' && a.src_ip) p.set('src_ip',a.src_ip);
      if (d.caseEvPreset === 'window' || d.caseEvPreset === 'node') p.set('server_id',String(a.server_id));
      if (d.caseEvPreset === 'window') {
        const baseMs = Date.parse(current.data.evidence?.last_ts || a.last_seen_at || a.first_seen_at || '') || Date.now();
        p.set('from', new Date(baseMs - 3600 * 1000).toISOString());
        p.set('to', new Date(baseMs + 3600 * 1000).toISOString());
      }
      const res = await apiFetch(ctx, `/events?${p.toString()}`);
      if (modals.caseDetail!==current) return;
      const linkedSet = new Set(list(current.data.events).map(e=>Number(e.id)));
      current.searchDone = true;
      current.searchResults = list(res?.events).filter(e=>isEvidence(e) && !linkedSet.has(Number(e.id)) && !list(e.alert_ids).includes(a.id));
      current.searchTruncated = num(res?.total)>50;
    });
  });
  onValue('caseEvReset', () => {
    if (!modals.caseDetail) return;
    modals.caseDetail.selectedEventIds.clear();
    modals.caseDetail.searchQ = '';
    modals.caseDetail.searchCategory = '';
    modals.caseDetail.searchDone = false;
    modals.caseDetail.searchResults = [];
    render();
  });
  onValue('caseLinkSelected', async d => {
    if (!modals.caseDetail) return;
    const id = num(d.caseLinkSelected);
    const ids = [...modals.caseDetail.selectedEventIds];
    if (!ids.length) return;
    await withBusy('case-link', async () => {
      const res = await apiPost(ctx, `/alerts/${id}/events`, { event_ids: ids });
      if (modals.caseDetail?.id === id) {
        modals.caseDetail.data = res;
        modals.caseDetail.selectedEventIds = new Set();
        modals.caseDetail.searchResults = [];
        render();
      }
      toast(`Привязано событий: ${num(res?.linked, ids.length)}`, 'success');
    });
  });
  onValue('caseUnlinkEv', async d => {
    if (!modals.caseDetail) return;
    const evId = num(d.caseUnlinkEv);
    const caseId = num(d.caseId);
    await withBusy(`case-unlink-${evId}`, async () => {
      const res = await apiFetch(ctx, `/alerts/${caseId}/events/${evId}`, { method: 'DELETE' });
      if (modals.caseDetail?.id === caseId) {
        modals.caseDetail.data = res;
      }
      toast('Событие отвязано', 'success');
    });
  });
  onValue('caseExport', async d => {
    const id = num(d.caseExport);
    const fmt = d.caseExportFmt === 'json' ? 'json' : 'md';
    try {
      const data = modals.caseDetail?.data || await apiFetch(ctx, `/alerts/${id}`);
      if (fmt === 'json') {
        downloadBlob(`sirena-case-${id}.json`, JSON.stringify(data, null, 2), 'application/json;charset=utf-8');
      } else {
        const md = caseMarkdown(data);
        downloadBlob(`sirena-case-${id}.md`, md, 'text/markdown;charset=utf-8');
      }
    } catch (err) {
      toast(errText(err, 'Не удалось выгрузить отчёт'), 'error');
    }
  });

  // Порты нод
  onButton('portsApply', () => {
    portsState.filter.server_id = String(container.querySelector('[data-pf="server_id"]')?.value || '');
    portsState.filter.protocol = String(container.querySelector('[data-pf="protocol"]')?.value || '');
    portsState.filter.classification = String(container.querySelector('[data-pf="classification"]')?.value || '');
    portsState.filter.q = String(container.querySelector('[data-pf="q"]')?.value || '').trim();
    void loadSection();
  });
  onButton('portsScanAll', async () => {
    await withBusy('ports-scan', async () => {
      const res = await apiPost(ctx, '/ports/scan', {});
      toast(`Просканировано нод: ${num(res?.scanned)}${res?.errors?.length ? `, ошибок: ${res.errors.length}` : ''}`, res?.errors?.length ? 'warning' : 'success');
      await loadPorts();
      render();
    });
  });
  onValue('nodePorts', async d => {
    const sid = num(d.nodePorts);
    await withBusy(`node-${sid}`, async () => {
      await apiPost(ctx, `/nodes/${sid}/ports/scan`, {});
      portsState.filter = { server_id: String(sid), protocol: '', classification: '', q: '' };
      navigate('ports');
    });
  });
  onValue('portBaselineOpen', d => {
    closeAllModals();
    modals.baseline = {
      server_id: num(d.portBaselineOpen),
      protocol: d.portProto || 'tcp',
      port: num(d.portNum),
      process_name: d.portProc || '',
    };
    render();
  });
  onButton('portBaselineSubmit', async () => {
    if (!modals.baseline) return;
    const comment = String(container.querySelector('[data-bl-comment]')?.value || '').trim();
    const payload = { ...modals.baseline, comment };
    await withBusy('port-baseline', async () => {
      await apiPost(ctx, '/ports/baseline', payload);
      closeAllModals();
      toast('Порт добавлен в baseline', 'success');
      await loadPorts();
    });
  });
  onValue('portUnbaseline', async d => {
    await withBusy(`port-unbaseline-${d.portUnbaseline}`, async () => {
      await apiFetch(ctx, `/ports/baseline/${num(d.portUnbaseline)}`, { method: 'DELETE' });
      toast('Одобрение порта снято', 'success');
      await loadPorts();
    });
  });

  // Fail2ban
  onValue('nodeFail2ban', d => {
    const sid = num(d.nodeFail2ban);
    const n = nodes.find((x) => Number(x.server_id) === sid);
    const f = fail2banNodes.find((x) => Number(x.server_id) === sid) || null;
    closeAllModals();
    modals.fail2ban = { server_id: sid, name: n?.name || nodeName(sid), node: f };
    render();
  });
  onValue('f2bRefresh', async d => {
    const sid = num(d.f2bRefresh);
    await withBusy(`f2b-${sid}`, async () => {
      const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/refresh`, {});
      if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
      const list = await apiFetch(ctx, '/fail2ban').catch(() => null);
      if (list?.nodes) fail2banNodes = list.nodes;
      if (list?.totals) fail2banTotals = list.totals;
      toast('Статус Fail2ban обновлён', 'success');
      render();
    });
  });
  onValue('f2bApply', async d => {
    const sid = num(d.f2bApply);
    const q = (k) => container.querySelector(`[data-f2b="${k}"]`);
    const payload = {
      bantime: num(q('bantime')?.value, 3600),
      findtime: num(q('findtime')?.value, 600),
      maxretry: num(q('maxretry')?.value, 5),
      sshd_enabled: Boolean(q('sshd_enabled')?.checked),
      bantime_increment: Boolean(q('bantime_increment')?.checked),
      recidive_enabled: Boolean(q('recidive_enabled')?.checked),
      nginx_enabled: Boolean(q('nginx_enabled')?.checked),
    };
    await withBusy(`f2b-${sid}`, async () => {
      const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/configure`, payload);
      if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
      const list = await apiFetch(ctx, '/fail2ban').catch(() => null);
      if (list?.nodes) fail2banNodes = list.nodes;
      if (list?.totals) fail2banTotals = list.totals;
      toast('Fail2ban настроен и перезапущен', 'success');
      render();
    });
  });
  onButton('f2bCheckAll', async () => {
    if (fail2banView.checkAll || !fail2banNodes.length) return;
    const list = fail2banNodes.map((n) => Number(n.server_id));
    fail2banView.checkAll = { done: 0, total: list.length, errors: 0 };
    render();
    for (const sid of list) {
      try {
        await apiPost(ctx, `/nodes/${sid}/fail2ban/refresh`, {});
      } catch {
        fail2banView.checkAll.errors++;
      }
      if (disposed) return;
      fail2banView.checkAll.done++;
      render();
    }
    const failed = num(fail2banView.checkAll?.errors);
    fail2banView.checkAll = null;
    try {
      const data = await apiFetch(ctx, '/fail2ban');
      fail2banNodes = Array.isArray(data?.nodes) ? data.nodes : [];
      fail2banTotals = data?.totals || null;
    } catch { /* список обновится при следующей загрузке */ }
    if (!disposed) {
      toast(failed ? `Проверка Fail2ban завершена, ошибок: ${fmtNum(failed)}` : 'Проверка Fail2ban завершена', failed ? 'warning' : 'success');
      render();
    }
  });
  onValue('f2bUnban', async d => {
    const sid = num(d.f2bServer);
    const ok = await ctx.confirm?.({
      title: 'Разблокировать адрес?',
      message: `${d.f2bUnban} будет разбанен в jail ${d.f2bJail} на ноде ${nodeName(sid)}.`,
      confirmLabel: 'Разблокировать',
      danger: false,
    });
    if (!ok) return;
    await withBusy(`f2b-${sid}`, async () => {
      const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/unban`, { jail: d.f2bJail, ip: d.f2bUnban });
      if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
      toast(`IP ${d.f2bUnban} разбанен в ${d.f2bJail}`, 'success');
      render();
    });
  });
  onValue('f2bRemove', async d => {
    const sid = num(d.f2bRemove);
    const ok = await ctx.confirm?.({
      title: 'Удалить конфиг Fail2ban Сирены?',
      message: 'Файл /etc/fail2ban/jail.d/dementia-sirena.local будет удалён, а служба fail2ban перезагружена.',
      confirmLabel: 'Удалить конфиг',
      danger: true,
    });
    if (!ok) return;
    await withBusy(`f2b-${sid}`, async () => {
      const res = await apiPost(ctx, `/nodes/${sid}/fail2ban/remove`, { stop_service: false });
      if (modals.fail2ban?.server_id === sid) modals.fail2ban.node = res.fail2ban;
      toast('Конфиг Fail2ban Сирены удалён', 'success');
      render();
    });
  });

  // Аудит гигиены
  onValue('nodeHygiene', async d => {
    const sid = num(d.nodeHygiene);
    if (section === 'security') {
      try {
        const list = await apiFetch(ctx, '/hygiene');
        if (disposed || hasOpenModal()) return;
        hygieneNodes = list.nodes || [];
      } catch (err) {
        toast(errText(err, 'Не удалось загрузить аудит'), 'error');
        return;
      }
    }
    const n = nodes.find((x) => Number(x.server_id) === sid);
    const h = hygieneNodes.find((x) => Number(x.server_id) === sid) || null;
    closeAllModals();
    modals.hygiene = { server_id: sid, name: n?.name || nodeName(sid), data: h };
    render();
  });
  onValue('hygieneScanOne', async d => {
    const sid = num(d.hygieneScanOne);
    await withBusy(`hyg-${sid}`, async () => {
      const res = await apiPost(ctx, `/nodes/${sid}/hygiene/scan`, {});
      if (modals.hygiene?.server_id === sid) modals.hygiene.data = res;
      const list = await apiFetch(ctx, '/hygiene').catch(() => null);
      if (list?.nodes) hygieneNodes = list.nodes;
      if (section === 'security') await loadSection(true);
      toast(`Оценка гигиены: ${num(res?.score)}/${num(res?.max_score, 100)}`, 'success');
      render();
    });
  });
  onButton('hygieneScanAll', async () => {
    await withBusy('hygiene-all', async () => {
      const res = await apiPost(ctx, '/hygiene/scan', {});
      const list = await apiFetch(ctx, '/hygiene').catch(() => null);
      if (list?.nodes) hygieneNodes = list.nodes;
      toast(`Проверено нод: ${num(res?.results?.length)}${res?.errors?.length ? `, ошибок: ${res.errors.length}` : ''}`, res?.errors?.length ? 'warning' : 'success');
      render();
    });
  });

  // Пользовательские правила корреляции
  onButton('openRuleModal', () => {
    closeAllModals();
    modals.rule = {};
    render();
  });
  onButton('ruleCreateSubmit', async () => {
    const q = (k) => container.querySelector(`[data-rl="${k}"]`);
    const payload = {
      name: String(q('name')?.value || '').trim(),
      server_id: q('server_id')?.value ? num(q('server_id').value) : null,
      category: String(q('category')?.value || '') || null,
      event_type: String(q('event_type')?.value || '').trim() || null,
      match_text: String(q('match_text')?.value || '').trim(),
      severity: String(q('severity')?.value || 'medium'),
      threshold: num(q('threshold')?.value, 1),
      window_sec: num(q('window_sec')?.value, 300),
      notify_tg: Boolean(q('notify_tg')?.checked),
    };
    await withBusy('rule-create', async () => {
      await apiPost(ctx, '/rules', payload);
      closeAllModals();
      await loadRules();
      toast('Правило корреляции создано', 'success');
      render();
    });
  });
  onValue('ruleToggle', async d => {
    const id = num(d.ruleToggle);
    const next = d.ruleEnabled !== '1';
    await withBusy(`rule-${id}`, async () => {
      await apiPatch(ctx, `/rules/${id}`, { enabled: next });
      await loadRules();
    });
  });
  onValue('ruleDelete', async d => {
    const id = num(d.ruleDelete);
    const ok = await ctx.confirm?.({
      title: 'Удалить правило корреляции?',
      message: 'Пользовательское правило будет удалено и больше не будет создавать инциденты.',
      confirmLabel: 'Удалить',
      danger: true,
    });
    if (!ok) return;
    await withBusy(`rule-${id}`, async () => {
      await apiFetch(ctx, `/rules/${id}`, { method: 'DELETE' });
      await loadRules();
      toast('Правило удалено', 'success');
    });
  });

  const clickableSelector = clickSelector();
  async function onClick(event) {
    if (disposed) return;
    const el = event.target.closest(securitySelector) || event.target.closest(clickableSelector);
    if (!el || !container.contains(el)) return;
    for (const key of Object.keys(el.dataset)) {
      const action = clickActions.get(key);
      if (action && (!action.requiresValue || el.dataset[key])) {
        return action.handle(el.dataset, event, el);
      }
    }
  }

  function onChange(event) {
    if (disposed) return;
    const el = /** @type {Field} */ (event.target);
    if (!(el instanceof HTMLElement)) return;
    if (modals.install && MODULES.some(m=>m.key===el.dataset.imModule)) {
      modals.install.modules[el.dataset.imModule]=!!el.checked;
      for(const button of container.querySelectorAll('[data-im-preset]')) {
        const preset=COLLECTOR_PROFILES.find(([id])=>id===button.dataset.imPreset);
        const active=!!preset && MODULES.every(m=>(modals.install.modules[m.key]!==false)===preset[2].includes(m.key));
        button.setAttribute('aria-pressed',String(active));
        button.className=active ? BTN_PRIMARY:BTN;
      }
      return;
    }
    if (el.dataset.ce && modals.caseDetail) {
      modals.caseDetail.draft[el.dataset.ce==='tags'?'tagsText':el.dataset.ce] = el.value;
      return;
    }
    if (el.dataset.svFile) { void readStudioFile(el); return; }
    if (el.dataset.svField) { updateStudioField(el,true); return; }
    if (modals.hygiene && ['hours','drop_points'].includes(el.dataset.auditOption)) {
      modals.hygiene[el.dataset.auditOption] = Number(el.value);
      return;
    }
    if (el.dataset.timelineFilter !== undefined) { security.node = el.value; void loadSection(true); return; }
    if (el.dataset.reportHour) { security.hours[el.dataset.reportHour] = Number(el.value); return; }
    if (el.dataset.threatRegion !== undefined) {
      selectThreatCountry(el.value);
      return;
    }
    if (response.onBlockChange(el)) return;
    if (el.dataset?.f !== undefined && el.hasAttribute('data-f')) {
      const prevServerId = eventsState.filter.server_id;
      readFilterInputs();
      if (el.dataset.f === 'server_id' && eventsState.filter.alert_id && eventsState.filter.server_id !== prevServerId) {
        eventsState.filter.alert_id = '';
        eventsState.filter.alert_label = '';
        pendingEventsFilter = null;
        render();
      }
      eventsState.filter.offset = 0;
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-af')) {
      const key = el.dataset.af;
      alertsState.filter[key] = String(el.value || '');
      alertsState.filter.offset = 0;
      selectedAlerts.clear();
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-alert-select')) {
      const id = Number(el.dataset.alertSelect);
      if (el.checked) selectedAlerts.add(id); else selectedAlerts.delete(id);
      render();
      return;
    }
    if (el.hasAttribute?.('data-mr-scope')) {
      if (modals.mass && modals.mass.phase === 'form') {
        const allNodes = el.dataset.mrScope === 'all';
        if (modals.mass.form.allNodes !== allNodes) {
          modals.mass.form.allNodes = allNodes;
          void openMassRespond({ ...modals.mass.scope, all_nodes: allNodes });
        }
      }
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve')) {
      if (modals.mass) modals.mass.form.resolve = Boolean(el.checked);
      return;
    }
    if (el.hasAttribute?.('data-case-pick-ev') && modals.caseDetail) {
      const eid = Number(el.dataset.casePickEv);
      if (el.checked && modals.caseDetail.selectedEventIds.size>=100) {el.checked=false; return toast('За один раз можно привязать до 100 событий.','error');}
      if (el.checked) modals.caseDetail.selectedEventIds.add(eid);
      else modals.caseDetail.selectedEventIds.delete(eid);
      render();
      return;
    }
    if (el.hasAttribute?.('data-pf') && el.tagName === 'SELECT') {
      portsState.filter[el.dataset.pf] = String(el.value || '');
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve-existing')) {
      if (modals.mass) modals.mass.form.resolveExisting = Boolean(el.checked);
    }
  }

  function onInputDebounced(event) {
    if (disposed) return;
    const el = /** @type {Field} */ (event.target);
    if (el.dataset?.ce && modals.caseDetail) {
      modals.caseDetail.draft[el.dataset.ce==='tags'?'tagsText':el.dataset.ce] = el.value;
      return;
    }
    if (el.dataset?.cn && modals.caseDetail) {
      modals.caseDetail[el.dataset.cn==='title'?'noteTitle':'noteContent'] = el.value;
      return;
    }
    if (el.dataset?.svField) { updateStudioField(el,false); return; }
    if (el.dataset?.winField) {
      const id = Number(el.dataset.winId);
      const draft = windowsDraft.get(id) || windows.find(h => h.id === id);
      windowsDraft.set(id,{...draft,[el.dataset.winField]:el.type === 'checkbox' ? el.checked : el.value});
      return;
    }
    if (response.onResponseInput(el)) return;
    if (el.hasAttribute?.('data-afq')) {
      clearTimeout(filterTimer);
      filterTimer = setTimeout(() => {
        if (disposed) return;
        alertsState.filter.q = String(el.value || '').trim();
        alertsState.filter.offset = 0;
        selectedAlerts.clear();
        void loadSection(true);
      }, 500);
      return;
    }
    if (el.hasAttribute?.('data-f2b-search')) {
      fail2banView.q = String(el.value || '');
      clearTimeout(fail2banTimer);
      fail2banTimer = setTimeout(() => { if (!disposed) render(); }, 250);
      return;
    }
    if (!(el instanceof HTMLElement) || !el.hasAttribute?.('data-f')) return;
    if (el.tagName !== 'INPUT' || el.type === 'datetime-local') return;
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => {
      if (disposed) return;
      readFilterInputs();
      eventsState.filter.offset = 0;
      void loadSection(true);
    }, 500);
  }

  function onKeydown(event) {
    if (event.target?.dataset?.eventOpen && (event.key==='Enter'||event.key===' ') && container.contains(event.target)) {
      event.preventDefault();
      event.target.click();
      return;
    }
    if (event.target?.dataset?.svField && container.contains(event.target) && event.key === 'Enter') {
      const key = event.target.dataset.svField;
      const action = key === 'entity-q' ? 'entity-search' : key === 'query' && (event.ctrlKey || event.metaKey) ? 'hunt-run'
        : key === 'hunt-value' ? 'hunt-add' : key === 'hunt-name' ? 'hunt-save' : null;
      if (action) { event.preventDefault(); void onStudioAction({sv:action}); return; }
    }
    if (event.key === 'Tab' && hasOpenModal() && container.contains(event.target)) {
      const dialog = container.querySelector('[role="dialog"]');
      const controls = [...(dialog?.querySelectorAll('button:not(:disabled),input:not(:disabled),textarea:not(:disabled),select:not(:disabled),summary,[tabindex="0"]') || [])]
        .filter(el => el.getClientRects().length);
      if (controls.length && event.target === (event.shiftKey ? controls[0] : controls.at(-1))) {
        event.preventDefault();
        (event.shiftKey ? controls.at(-1) : controls[0]).focus();
      }
    }
    if (event.target?.dataset?.heatCell && container.contains(event.target) && event.key.startsWith('Arrow')) {
      const [day, h] = event.target.dataset.heatCell.split('-').map(Number);
      const nextDay = day + Number(event.key === 'ArrowDown') - Number(event.key === 'ArrowUp');
      const nextHour = h + Number(event.key === 'ArrowRight') - Number(event.key === 'ArrowLeft');
      const cell = container.querySelector(`[data-heat-cell="${(nextDay + 7) % 7}-${(nextHour + 24) % 24}"]`);
      event.preventDefault();
      cell?.focus();
      cell?.click();
      return;
    }
    if (event.key !== 'Escape') return;
    if (hasOpenModal()) {
      closeAllModals();
      render();
    }
  }

  function onBackdropClick(event) {
    if (disposed) return;
    const backdrop = event.target.closest?.('[data-modal-backdrop]');
    if (backdrop && event.target === backdrop) {
      closeAllModals();
      render();
    }
  }

  // ---------- Инициализация ----------

  const clickHandler = (e) => { void onClick(e); };
  container.addEventListener('click', clickHandler);
  container.addEventListener('click', onBackdropClick);
  container.addEventListener('change', onChange);
  container.addEventListener('input', onInputDebounced);
  document.addEventListener('keydown', onKeydown);

  render();
  void loadSection();

  const timer = setInterval(() => {
    const hasModal = hasOpenModal();
    if (!disposed && !document.hidden && autoRefresh && shouldPoll() && !loading && !hasModal && !busy.size && !response.hasSelection()
        && !(section === 'response' && (response.isPending() || container.querySelector('[data-st]:focus')))) void loadSection(true);
  }, POLL_MS);

  return () => {
    disposed = true;
    clearInterval(timer);
    cancelFilterTimers();
    response.dispose();
    container.removeEventListener('click', clickHandler);
    container.removeEventListener('click', onBackdropClick);
    container.removeEventListener('change', onChange);
    container.removeEventListener('input', onInputDebounced);
    document.removeEventListener('keydown', onKeydown);
    container.innerHTML = '';
  };
}
