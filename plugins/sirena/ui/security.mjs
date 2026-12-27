import {
  ALERT_STATUS_LABEL, BTN, BTN_PRIMARY, disclosure, esc, fmtNum, fmtTime, fmtTimeShort, INPUT_CLS, num,
  sevBadge, statCard,
} from './components.mjs';
import { apiFetch } from './io.mjs';

// Report filters and schedules are local to the security page. Register its
// actions before generic nested cards to preserve click priority.
export function createSecurityView({ container, ctx, isBusy, nodeName, toast, withBusy, loadSection, render }) {
  const security = { priority: '', data: null, request: 0, page: 0, kind: 'daily', report: 'daily', node: '', hours: {} };
  const priorities = ['', 'Высокий', 'Средний', 'Низкий'];
  const scoreDelta = value => value == null ? '—' : value > 0 ? '+' + value : String(value);

  function auditPanels(s) {
    const tasks = s.recommendations || [];
    const changes = s.changes || [];
    const visible = tasks.filter(t => !security.priority || t.priority === Number(security.priority));
    const filters = priorities.map((label, index) => {
      const key = String(index || '');
      return `<button type="button" class="${security.priority === key ? BTN_PRIMARY : BTN}" aria-pressed="${security.priority === key}" data-priority="${index}">${label || 'Все'} · ${index ? tasks.filter(t => t.priority === index).length : tasks.length}</button>`;
    }).join('');
    return disclosure(container, 'priorities', 'Рекомендации · ' + tasks.length, `
      <div class="flex flex-wrap gap-2">${filters}</div>
      <div style="max-height:22rem;overflow:auto" class="space-y-2">${visible.map(t => `
        <div class="bg-card rounded-xl p-3 flex flex-wrap items-center justify-between gap-2">
          <div class="min-w-0 flex-1">
            <div class="text-xs ${t.priority === 1 ? 'text-bad' : t.priority === 2 ? 'text-warn' : 'text-muted'}">${priorities[t.priority]} · ${esc(nodeName(t.server_id))}</div>
            <div class="text-sm text-ink break-words">${esc(t.title)}</div>
            <div class="text-xs text-muted break-words">${esc(t.fix)}</div>
          </div>
          <button type="button" data-node-hygiene="${t.server_id}" class="${BTN}">Аудит</button>
        </div>`).join('') || '<p class="text-xs text-muted">Рекомендаций нет</p>'}</div>`) +
      disclosure(container, 'audit-changes', 'Изменения конфигурации и доступа · ' + changes.length, `
        <p class="text-xs text-muted">Фильтры хронологии · ${security.node ? esc(nodeName(security.node)) : 'все ноды'} · ${security.kind === 'daily' ? '24 часа' : '7 дней'}. До 50 последних записей.</p>
        <div class="space-y-2" style="max-height:20rem;overflow:auto">${changes.map(c => `
          <div class="rounded-xl bg-card p-3 break-words">
            <div class="text-xs text-muted">${esc(fmtTime(c.ts))} · ${esc(nodeName(c.server_id))}</div>
            <div class="text-sm text-ink">${esc(c.title || c.changes.join(' · '))}</div>
            ${c.title && c.changes.length ? `<div class="text-xs text-muted">${c.changes.map(esc).join(' · ')}</div>` : ''}
          </div>`).join('') || '<p class="text-xs text-muted">Изменений за период не зарегистрировано</p>'}</div>`);
  }

  function renderAuditHistory(m, section) {
    if (section !== 'security') return '';
    const n = security.data?.nodes.find(item => item.server_id === m.server_id);
    if (!n) return '';
    const history = n.history || [];
    const p = n.audit_policy || {};
    const select = (field, title, values, units) => `<label class="block text-xs text-muted">${title}
      <select class="${INPUT_CLS}" data-audit-option="${field}">${values.map(v =>
        `<option value="${v}" ${v === (m[field] ?? p[field] ?? 0) ? 'selected' : ''}>${v ? v + units : 'Выключено'}</option>`).join('')}</select></label>`;
    return `
      ${n.installed && !ctx.readOnly ? disclosure(container, 'audit-options', 'Аудит и Telegram · ' + (p.hours ? 'каждые ' + p.hours + ' ч' : 'вручную'), `
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${select('hours','Интервал аудита',[0,6,12,24,168],' ч')}
          ${select('drop_points','Падение оценки для Telegram',[0,1,5,10,20],' б.')}
        </div>
        <p class="text-xs text-muted">Сравнение с предыдущей успешной проверкой, в том числе ручной. В чат поступят название ноды и обе оценки.</p>
        ${p.next_at ? `<p class="text-xs text-muted">Следующая проверка · ${esc(fmtTime(p.next_at))}</p>` : ''}
        <button type="button" data-audit-save="${n.server_id}" class="${BTN}" ${isBusy('audit-save') ? 'disabled' : ''}>Сохранить</button>`) : ''}
      ${p.error ? '<p class="text-xs text-bad">Проверка по расписанию не удалась. Повтор через час.</p>' : ''}
      ${history.length ? `<div class="rounded-xl bg-paper p-3 space-y-2">
        <div class="text-sm font-semibold text-ink">История оценок · ${history.length}</div>
        <div class="flex gap-1 items-end" style="height:54px">${[...history].reverse().map(h =>
          `<span class="rounded-lg" title="${esc(fmtTime(h.checked_at))} · ${h.score}/100" style="flex:1;max-width:28px;min-height:2px;height:${h.score}%;background:var(--color-${h.delta < 0 ? 'warn' : 'info'})"></span>`).join('')}</div>
        <div style="max-height:10rem;overflow:auto">${history.map(h => `
          <div class="text-xs text-muted border-t border-line py-2">
            <b class="text-ink">${h.score}/100 · ${scoreDelta(h.delta)}</b> · ${esc(fmtTime(h.checked_at))} · ${h.source === 'scheduled' ? 'по расписанию' : h.source === 'import' ? 'до обновления' : 'вручную'}
            ${h.changes.length ? '<div>' + h.changes.map(esc).join(' · ') + '</div>' : ''}
            ${h.delivery ? `<div>Telegram · ${h.delivery === 'sent' ? 'отправлено' : 'нет подтверждения'}</div>` : ''}
          </div>`).join('')}</div>
      </div>` : ''}`;
  }

  async function saveAuditPolicy(id, m) {
    if (!m || m.server_id !== id || ctx.readOnly || isBusy('audit-save')) return;
    const p = security.data.nodes.find(n => n.server_id === id)?.audit_policy || {};
    const hours = m.hours ?? p.hours ?? 0;
    const drop_points = m.drop_points ?? p.drop_points ?? 0;
    if ((hours || drop_points) && !await ctx.confirm?.({
      title: 'Сохранить настройки аудита?',
      message: `${m.name} · ${hours ? 'проверка каждые ' + hours + ' ч' : 'ручной аудит'} · ${drop_points ? 'Telegram при падении оценки от ' + drop_points + ' б.' : 'уведомления выключены'}`,
      confirmLabel: 'Сохранить',
    })) return;
    await withBusy('audit-save', async () => {
      await apiFetch(ctx, '/security/audit', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: id, hours, drop_points }) });
      await loadSection(true);
      toast('Настройки аудита сохранены', 'success');
    });
  }

  function printSecurityReport() {
    const s = security.data;
    const report = s.reports[security.report];
    const page = window.open('', '_blank');
    if (!page) { toast('Разрешите открытие окна для сохранения PDF', 'error'); return; }
    page.opener = null;
    const tasks = s.recommendations || [];
    page.document.title = 'Sirena · ' + report.period;
    const css = page.document.createElement('style');
    css.textContent = `
      @page {size:A4; margin:17mm}
      body{color:#182634;font:11pt/1.45 Arial,sans-serif;max-width:180mm;margin:0 auto;overflow-wrap:anywhere}
      header{color:#05665e;font-weight:bold;letter-spacing:2px;border-bottom:3px solid #08786d;padding-bottom:8px}
      h1{font-size:23pt;margin:14px 0 0}h2{font-size:15pt;margin:22px 0 8px;break-after:avoid}
      small{font-size:9pt;color:#536579}table{width:100%;border-collapse:collapse;font-size:10pt;table-layout:fixed}
      th,td{text-align:left;padding:7px 4px;border-bottom:1px solid #cdd9df}th{color:#05665e}
      tr,article{break-inside:avoid}article{padding:9px 0;border-top:1px solid #d6e1e7}
      .kpi{display:flex;gap:12px;margin:18px 0}.kpi div{flex:1;border-left:3px solid #08786d;padding-left:9px}
      .kpi b{display:block;font-size:19pt} .priority{font-weight:bold;color:#066a64}
      @media screen{body{padding:24px}}
    `;
    page.document.head.append(css);
    const metric = (label,value) => `<div><small>${label}</small><b>${esc(value)}</b></div>`;
    page.document.body.innerHTML = `<header>SIRENA &nbsp; / &nbsp; БЕЗОПАСНОСТЬ</header>
      <h1>${security.report === 'weekly' ? 'Недельный отчёт' : 'Сводка за сутки'}</h1>
      <small>${esc(report.period)} UTC · сформировано ${esc(fmtTime(new Date().toISOString()))}</small>
      <div class="kpi">${metric('События',fmtNum(report.events))}${metric('Новые инциденты',fmtNum(report.incidents))}${metric('Блокировки',fmtNum(report.blocks))}</div>
      <small>По сохранённым данным. Срок хранения · ${num(s.retention_days)} дн.</small>
      <h2>Текущее состояние нод</h2>
      <p>Агенты на связи · ${s.healthy} из ${s.nodes.length} &nbsp; Незакрытые инциденты · ${s.incidents} &nbsp; Критические · ${s.critical}</p>
      <table><thead><tr><th>Нода</th><th>Оценка</th><th>Изменение</th><th>Проверка</th><th>Инциденты</th></tr></thead><tbody>
      ${s.nodes.map(n => `<tr><td>${esc(n.name || '#' + n.server_id)}</td><td>${n.score ?? '—'}</td>
      <td>${scoreDelta(n.history?.[0]?.delta)}</td><td>${n.audit_stale ? 'Устарела' : n.checked_at ? esc(fmtTimeShort(n.checked_at)) : 'Нет данных'}</td><td>${n.incidents}</td></tr>`).join('')}</tbody></table>
      <h2>Рекомендации · ${tasks.length}</h2>
      ${tasks.map(t => `<article><small class="priority">${priorities[t.priority]} · ${esc(nodeName(t.server_id))}</small><br>
      <b>${esc(t.title)}</b><br>${esc(t.fix)}</article>`).join('') || 'Нет рекомендаций'}`;
    page.focus();
    page.print();
  }

  function renderSecurity(loadError) {
    const s = security.data;
    if (loadError || !s) return `<div class="text-sm text-muted">${esc(loadError || 'Загрузка…')}</div>`;
    const status = { running: 'На связи', error: 'Ошибка', stopped: 'Остановлен', stale: 'Нет синхронизации', missing: 'Нет агента' };
    const total = s.nodes.length;
    const last = Math.max(0, Math.ceil(total / 5) - 1);
    security.page = Math.min(last, Math.max(0, security.page));
    const offset = security.page * 5;
    const nodeRows = s.nodes.slice(offset, offset + 5).map(n => {
      const color = n.score == null || n.audit_stale ? 'muted' : n.score >= 80 ? 'ok' : n.score >= 50 ? 'warn' : 'bad';
      const agentTone = n.agent === 'running' ? 'text-ok' : n.agent === 'missing' ? 'text-muted' : 'text-warn';
      return `<div class="border-t border-line py-3 space-y-2">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <div class="min-w-0">
            <div class="flex flex-wrap gap-2 items-center">
              <strong class="text-sm text-ink break-all">${esc(n.name || '#' + n.server_id)}</strong>
              <span class="text-xs ${agentTone}">${status[n.agent]}</span>
              ${n.critical ? `<span class="text-xs text-bad">Критических · ${n.critical}</span>` : ''}
            </div>
            <div class="text-xs text-muted mt-1">Синхронизация · ${n.last_sync_at ? esc(fmtTime(n.last_sync_at)) : 'нет данных'} · Незакрытых · ${n.incidents}</div>
          </div>
          <div style="width:10rem">
            <div class="flex justify-between gap-2 text-xs">
              <span class="text-muted">${n.audit_stale ? 'Аудит устарел' : 'Аудит'}</span>
              <b style="color:var(--color-${color})">${n.score === null ? 'Нет проверки' : n.score + '/100'}</b>
            </div>
            <div class="bg-soft rounded-lg mt-1"><div class="rounded-lg" style="height:5px;width:${n.score ?? 0}%;background:var(--color-${color})"></div></div>
          </div>
        </div>
        ${n.last_error ? `<div class="text-xs text-bad break-all">${esc(n.last_error)}</div>` : ''}
        ${n.findings.length ? `<div class="text-xs text-muted">Проверить · ${n.findings.map(esc).join(' · ')}</div>` : ''}
        <div class="flex gap-2 flex-wrap items-center">
          <button type="button" class="${BTN}" data-node-hygiene="${n.server_id}">Аудит</button>
          <button type="button" class="${BTN}" data-security-node="${n.server_id}">Хронология</button>
          ${n.installed && !ctx.readOnly ? `<button type="button" class="${BTN}" data-node-sync="${n.server_id}" ${isBusy('node-' + n.server_id) ? 'disabled' : ''}>Синхронизировать</button>` : ''}
          ${n.checked_at ? `<span class="text-xs text-faint">Проверка · ${esc(fmtTime(n.checked_at))}</span>` : ''}
        </div>
      </div>`;
    }).join('');
    const action = { created: 'Создан', status_change: 'Изменён статус', note_added: 'Заметка', auto_block: 'Автоматизация',
      events_linked: 'Привязаны события', event_unlinked: 'Отвязано событие', triage_collected: 'Диагностика' };
    const timeline = s.timeline.map(row => `<li class="flex gap-3 py-2 border-t border-line">
      <div class="shrink-0 text-xs text-muted">${esc(fmtTimeShort(row.ts))}<div class="mt-1">${sevBadge(row.severity)}</div></div>
      <div class="min-w-0">
        <button type="button" data-open-case="${row.id}" class="text-sm text-info text-left break-words">#${row.id} ${esc(row.title)}</button>
        <div class="text-xs text-muted mt-1">${esc(nodeName(row.server_id))} · ${esc(action[row.action] || 'Изменение')} · Сейчас · ${esc(ALERT_STATUS_LABEL[row.status] || row.status)}</div>
        ${row.detail ? `<div class="mt-1 text-xs text-faint break-all">${esc(row.detail)}</div>` : ''}
      </div>
    </li>`).join('');
    const schedules = s.schedules.map(r => {
      const hour = security.hours[r.kind] ?? r.hour;
      const label = r.kind === 'daily' ? 'Каждый день' : 'По понедельникам';
      return `<div class="border-t border-line pt-3 space-y-2">
        <div class="flex flex-wrap gap-2 items-center">
          <b class="text-sm text-ink">${label}</b>
          <span class="text-xs ${r.enabled ? 'text-ok' : 'text-muted'}">${r.enabled ? 'Включено · ' + r.hour + ':00 UTC' : 'Выключено'}</span>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap items-center gap-2">
          <select class="${INPUT_CLS}" style="width:auto" aria-label="${label}, час UTC" data-report-hour="${r.kind}">
            ${Array.from({ length: 24 }, (_, i) => `<option value="${i}" ${hour === i ? 'selected' : ''}>${String(i).padStart(2,'0')}:00 UTC</option>`).join('')}
          </select>
          <button type="button" class="${BTN}" data-report-save="${r.kind}" ${isBusy('report') ? 'disabled' : ''}>${r.enabled ? 'Сохранить время' : 'Включить'}</button>
          ${r.enabled ? `<button type="button" class="${BTN}" data-report-stop="${r.kind}" ${isBusy('report') ? 'disabled' : ''}>Отключить</button>` : ''}
        </div>`}
        ${r.tried_at ? `<div class="text-xs ${r.sent_at ? 'text-muted' : 'text-warn'}">${r.sent_at ? 'Отправлено · ' + esc(fmtTime(r.sent_at)) : 'Нет подтверждения · ' + esc(fmtTime(r.tried_at)) + ' · попыток ' + r.attempts + ' из 3'}</div>` : ''}
      </div>`;
    }).join('');
    const tabs = (target, labels, selected) => labels.map(([key,label]) =>
      `<button type="button" class="${key === selected ? BTN_PRIMARY : BTN}" aria-pressed="${key === selected}" data-security-${target}="${key}">${label}</button>`).join('');
    return `<div class="space-y-4">
      <div class="grid grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
        ${statCard('Агенты на связи', s.healthy + ' / ' + total, 'Работают и передают данные', 'server', s.healthy < total ? 'text-warn' : 'text-ok')}
        ${statCard('Свежие проверки', s.fresh + ' / ' + total, 'За последние 7 дней', 'shield')}
        ${statCard('Незакрытые инциденты', fmtNum(s.incidents), 'На локальных нодах', 'activity')}
        ${statCard('Критические', fmtNum(s.critical), 'Среди незакрытых', 'alert', s.critical ? 'text-bad' : 'text-ok')}
      </div>
      ${auditPanels(s)}
      <section class="bg-card rounded-2xl border border-line p-4 space-y-2">
        <div class="flex items-center justify-between flex-wrap gap-2">
          <h3 class="font-semibold text-sm text-ink">Состояние нод</h3>
          ${last ? `<div class="flex items-center gap-2 text-xs text-muted"><button type="button" class="${BTN}" data-security-page="-1" ${!security.page ? 'disabled' : ''}>Назад</button>
          ${security.page + 1} / ${last + 1}<button type="button" class="${BTN}" data-security-page="1" ${security.page === last ? 'disabled' : ''}>Далее</button></div>` : ''}
        </div>
        <p class="text-xs text-muted">Сначала критические инциденты и проблемы агентов. Порог задержки · ${s.staleSeconds} с. Оценка отражает настройки на момент аудита.</p>
        ${nodeRows || '<p class="text-sm text-muted">Нет локальных нод</p>'}
      </section>
      <section class="bg-card rounded-2xl border border-line p-4 space-y-3" data-timeline>
        <div class="flex items-center justify-between flex-wrap gap-2">
          <h3 class="font-semibold text-sm text-ink">Хронология инцидентов</h3>
          <div class="flex gap-2">${tabs('kind', [['daily','24 часа'],['weekly','7 дней']], security.kind)}</div>
        </div>
        <select data-timeline-filter class="${INPUT_CLS}" aria-label="Нода для хронологии">
          <option value="">Все ноды</option>${s.nodes.map(n => `<option value="${n.server_id}" ${String(n.server_id) === security.node ? 'selected' : ''}>${esc(n.name || '#' + n.server_id)}</option>`).join('')}
        </select>
        <ol data-range="${security.kind}-${security.node}" style="max-height:23rem;overflow:auto">${timeline || '<li class="text-xs text-muted">Нет изменений за период</li>'}</ol>
      </section>
      ${disclosure(container, 'reports', 'Отчёты и PDF · рассылки Telegram · включено ' + s.schedules.filter(r => r.enabled).length + ' из 2', `
        <div class="space-y-3 p-3 rounded-xl bg-card">
          <p class="text-xs text-muted">Предпросмотр по всем нодам за завершённые периоды UTC. Отправка в чат администратора панели по отдельному расписанию.</p>
          <div class="flex flex-wrap gap-2">${tabs('report', [['daily','За вчера'],['weekly','Прошлая неделя']], security.report)}</div>
          <button type="button" data-report-print class="${BTN}">Печать / Сохранить PDF</button>
          <pre class="text-xs text-ink bg-soft rounded-xl p-3" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(s.reports[security.report].text)}</pre>
          ${schedules}
        </div>`)}
    </div>`;
  }

  async function changeReport(kind, enabled) {
    if (ctx.readOnly || isBusy('report')) return;
    const r = security.data.schedules.find(item => item.kind === kind);
    if (!r) return;
    const hour = enabled ? security.hours[kind] ?? r.hour : r.hour;
    if (enabled && !await ctx.confirm?.({
      title: 'Включить отправку в Telegram?',
      message: `${kind === 'daily' ? 'Каждый день' : 'По понедельникам'} в ${hour}:00 UTC в чат администратора будут поступать сводки с названиями нод. Если время уже прошло, первая отправка возможна при ближайшем опросе.`,
      confirmLabel: 'Подтвердить',
    })) return;
    await withBusy('report', async () => {
      await apiFetch(ctx, '/security/reports', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind, enabled, hour }) });
      delete security.hours[kind];
      await loadSection(true);
      toast(enabled ? 'Расписание сохранено' : 'Рассылка отключена', 'success');
    });
  }

  function registerSecurityActions({ onButton, onValue, getHygiene }) {
    onValue('priority', d => { security.priority = d.priority === '0' ? '' : d.priority; render(); });
    onButton('reportPrint', () => printSecurityReport());
    onValue('auditSave', d => saveAuditPolicy(Number(d.auditSave), getHygiene()));
    onValue('securityPage', d => { security.page += Number(d.securityPage); render(); });
    onValue('securityReport', d => { security.report = d.securityReport; render(); });
    onValue(['securityKind', 'securityNode'], async d => {
      if (d.securityKind) security.kind = d.securityKind;
      if (d.securityNode) security.node = d.securityNode;
      await loadSection(true);
      if (d.securityNode) container.querySelector('[data-timeline]')?.scrollIntoView?.({ block: 'nearest' });
    });
    onValue(['reportSave', 'reportStop'], d => changeReport(d.reportSave || d.reportStop, !!d.reportSave));
  }

  return { security, renderAuditHistory, renderSecurity, registerSecurityActions };
}
