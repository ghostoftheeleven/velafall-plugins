import {
  ALERT_STATUS_LABEL, BTN, BTN_PRIMARY, catLabel, disclosure, esc, fmtAgo, fmtNum, fmtTime, icon,
  INPUT_CLS, num, sevBadge, statCard,
} from './components.mjs';

// Geometry comes from the independently generated map in the single-file client.
export function createAnalyticsView({ container, render, land, points }) {
  const analyticsState = {
    inline: false,
    mitreMatrix: [],
    fetching: false,
    country: '',
    hour: '',
    days: 7,
    data: null,
    loaded: false,
    error: '',
    requestId: 0,
  };

  function renderThreats(t) {
    if (!t) return '';
    const subtitle = 'События с IP источника и уровнем от среднего. География отражает адрес сети, а не местоположение человека.';
    if (!t.total) return `<section class="bg-card rounded-2xl border border-line p-4">
      <div class="text-sm font-semibold text-ink">Источники угроз</div>
      <p class="mt-1 text-xs text-muted">За период нет событий с IP источника и уровнем от среднего.</p></section>`;
    const region = new Intl.DisplayNames(['ru'], { type: 'region' });
    const name = code => code ? region.of(code) || code : 'Страна неизвестна';
    const chosen = t.countries.find(c => c.code === analyticsState.country);
    const peak = t.countries[0]?.hits || 1;
    const ordered = t.countries.filter(c => c !== chosen);
    if (chosen) ordered.push(chosen);
    const dots = ordered.map(c => {
      const point = points[c.code];
      if (!point) return '';
      const radius = 4 + 12 * Math.sqrt(c.hits / peak);
      const color = chosen === c ? 'var(--color-warn)' : 'var(--color-info)';
      return `<g data-threat-country="${c.code}" style="cursor:pointer" transform="translate(${point.join(' ')})">
        <title>${esc(name(c.code))} · ${fmtNum(c.hits)} событий</title>
        <circle r="${radius + 4}" fill="${color}" opacity=".19"/>
        <circle r="${radius}" fill="${color}" stroke="var(--color-card)" stroke-width="1.5"/>
      </g>`;
    }).join('');
    const countryList = t.countries.slice(0, 5).map(c => `
      <button type="button" class="block w-full text-left text-xs py-1.5" data-threat-country="${c.code}" aria-pressed="${chosen === c}">
        <span class="flex justify-between gap-2"><span class="${chosen === c ? 'text-brand font-semibold' : 'text-ink'}">${esc(name(c.code))}</span>
        <span class="font-mono text-muted">${fmtNum(c.hits)}</span></span>
        <span class="block rounded-lg bg-soft mt-1"><span class="block rounded-lg" style="background:var(--color-${chosen === c ? 'warn' : 'info'});height:4px;width:${100 * c.hits / peak}%"></span></span>
      </button>`).join('');
    const sourceCards = (chosen ? chosen.top : t.sources).map(r => {
      const color = r.score >= 70 ? 'text-bad' : r.score >= 40 ? 'text-warn' : 'text-info';
      return `<div class="py-2 border-t border-line flex flex-wrap items-center justify-between gap-2">
        <div class="min-w-0">
          <div class="flex items-center flex-wrap gap-2">
            <span class="font-mono text-sm text-ink break-all">${esc(r.ip)}</span>
            <span class="font-mono font-semibold text-xs ${color}">${r.score}/100</span>
          </div>
          <div class="text-xs text-muted mt-1 break-words">${esc(name(r.country))} · ${r.asn ? 'AS' + r.asn + ' ' + esc(r.provider) : 'ASN неизвестен'}</div>
          <div class="text-xs text-muted mt-1">Событий · ${fmtNum(r.hits)} · Нод · ${r.nodes}</div>
          <div class="text-xs text-faint">Баллы за уровень +${r.severity} · частоту +${r.volume} · охват +${r.spread}</div>
        </div>
        <button type="button" data-analytics-source="${esc(r.ip)}" class="${BTN}">События</button>
      </div>`;
    }).join('');
    const map = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3 min-w-0">
      <div class="flex items-center justify-between flex-wrap gap-2">
        <h3 class="font-semibold text-sm text-ink">География источников</h3>
        <span class="text-xs text-muted">${fmtNum(t.unique)} IP · ${fmtNum(t.total)} событий</span>
      </div>
      <p class="text-xs text-muted">${subtitle}</p>
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div class="lg:col-span-2 rounded-xl bg-paper border border-line flex items-center min-w-0">
          <svg viewBox="0 0 800 400" class="w-full" style="display:block;height:auto" role="img" aria-label="География источников по числу событий">
            <path d="${land}" fill="var(--color-muted)" opacity=".32"/>${dots}
          </svg>
        </div>
        <div class="space-y-2 min-w-0">
          <div class="text-xs text-muted">Страна определена · ${fmtNum(t.located)} из ${fmtNum(t.total)} событий</div>
          ${t.countries.length ? `<select data-threat-region aria-label="Страна источника" class="${INPUT_CLS}">
            <option value="">Все страны</option>${t.countries.map(c => `<option value="${c.code}" ${chosen === c ? 'selected' : ''}>${esc(name(c.code))} · ${fmtNum(c.hits)}</option>`).join('')}
          </select>${countryList}` : '<p class="text-sm text-ink">Нет данных о странах</p>'}
          <div class="text-xs text-muted">${chosen ? `${esc(name(chosen.code))} · ${fmtNum(chosen.sources)} IP · ${fmtNum(chosen.hits)} событий` : 'Размер точки показывает число событий.'}</div>
        </div>
      </div>
      ${!t.located || !t.identified ? '<p class="text-xs text-muted">Для определения страны и ASN нужны Python geoip2 и базы GeoLite2 Country и ASN в /usr/share/GeoIP на нодах. Данные пополняются при синхронизации.</p>' : ''}
      ${disclosure(container, 'risk', 'Репутация IP · ' + (chosen ? name(chosen.code) + ' · топ-3' : 'все страны · топ-10'), `
        <p class="text-xs text-muted">Локальная оценка риска за период. Максимальный уровень даёт 15, 35 или 50 баллов. Каждое удвоение числа событий добавляет 5 баллов до 30, каждая дополнительная нода — 10 до 20. Оценка не запускает блокировку.</p>
        ${sourceCards}`, !!chosen)}
    </section>`;

    const max = Math.max(1, ...t.heat.flat());
    const dayNames = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
    const hourLabel = h => String(h).padStart(2, '0');
    const heatLabel = (day, h) => `${dayNames[day]} · ${hourLabel(h)}:00 UTC · событий ${fmtNum(t.heat[day][h])}`;
    const heat = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3 min-w-0">
      <h3 class="text-sm font-semibold text-ink">Активность по часам · UTC</h3>
      <div class="text-xs text-muted">Сумма по дням недели за период. Чем насыщеннее цвет, тем больше событий.</div>
      <div style="overflow-x:auto">
        <div class="text-xs text-muted font-mono" style="display:grid;grid-template-columns:2rem repeat(24,minmax(18px,1fr));gap:3px;min-width:560px">
          <span></span>${t.heat[0].map((_, h) => `<span class="text-center">${h % 3 === 0 ? hourLabel(h) : ''}</span>`).join('')}
          ${t.heat.map((row, day) => `<span>${dayNames[day]}</span>${row.map((count, h) => {
            const label = heatLabel(day, h);
            const cell = `${day}-${h}`;
            return `<button type="button" data-heat-cell="${cell}" tabindex="${cell === (analyticsState.hour || '0-0') ? 0 : -1}" title="${label}" aria-label="${label}" style="height:20px;border-radius:4px;background:${count ? 'var(--color-info)' : 'var(--color-soft)'};opacity:${count ? .16 + .84 * count / max : 1}"></button>`;
          }).join('')}`).join('')}
        </div>
      </div>
      <div data-heat-label aria-live="polite" class="text-xs text-muted">${analyticsState.hour ? heatLabel(...analyticsState.hour.split('-').map(Number)) : `Максимум за часовой интервал · ${fmtNum(max)}. Выберите ячейку мышью или стрелками.`}</div>
    </section>`;
    const ranking = (label, items, title) => `<div class="min-w-0 p-3 rounded-xl bg-card">
      <div class="text-sm text-ink font-semibold mb-2">${label}</div>
      ${items.map(r => `<div class="flex justify-between gap-2 border-t border-line py-2 text-xs">
        <span class="text-ink break-words min-w-0">${esc(title(r))}</span>
        <span class="text-muted shrink-0">${fmtNum(r.hits)} событий · ${fmtNum(r.sources)} IP</span>
      </div>`).join('') || '<span class="text-xs text-muted">Нет данных</span>'}</div>`;
    return `<div data-threat-dashboard class="space-y-4">
      ${map}${heat}
      ${disclosure(container, 'networks', 'Ноды и сети · топ-10', `<div class="text-xs text-muted">Все страны · ASN определён для ${fmtNum(t.identified)} из ${fmtNum(t.total)} событий</div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${ranking('Ноды по числу событий', t.nodes, r => r.name || '#' + r.server_id)}
          ${ranking('ASN и владельцы сетей', t.networks, r => 'AS' + r.asn + ' ' + r.provider)}
        </div>`)}
    </div>`;
  }

  function selectThreatCountry(code) {
    analyticsState.country = code;
    render();
    const risk = container.querySelector('details[data-panel="risk"]');
    if (risk) risk.open = true;
    container.querySelector('[data-threat-region]')?.focus({ preventScroll: true });
  }

  function renderAnalytics(loading) {
    const state = analyticsState;
    const { mitreMatrix } = state;
    const periodBtn = (days, label) => {
      const active = state.days === days;
      const cls = active ? 'bg-brand text-on-accent font-bold' : 'text-muted';
      return `<button type="button" data-analytics-days="${days}" aria-pressed="${active}" class="min-h-9 inline-flex items-center rounded-lg px-3 text-xs btn-press ${cls}">${label}</button>`;
    };
    const header = `<div class="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
      <div class="min-w-0">
        <div class="text-xs text-muted mt-1" style="max-width:46rem;">Динамика событий, распределение категорий и корреляция источников атак между нодами. Корреляция носит аналитический характер и не запускает автоматическое реагирование.</div>
      </div>
      <div class="flex items-center gap-2 flex-wrap shrink-0">
        <div class="inline-flex items-center rounded-xl border border-line bg-soft p-1" role="group" aria-label="Период аналитики">
          ${periodBtn(1, 'Сегодня UTC')}${periodBtn(7, '7 дней')}${periodBtn(30, '30 дней')}
        </div>
      </div>
    </div>`;

    if ((!state.loaded || loading) && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">${[1, 2, 3, 4].map(() => '<div class="bg-card border border-line rounded-2xl p-4"><div style="height:12px;width:55%;border-radius:6px;background:var(--color-soft);"></div><div class="mt-3" style="height:26px;width:42%;border-radius:7px;background:var(--color-soft);"></div><div class="mt-2" style="height:10px;width:70%;border-radius:5px;background:var(--color-soft);"></div></div>').join('')}</div>
        <div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">Загрузка аналитики…</div>
      </div>`;
    }

    if (state.error && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-6 text-center space-y-3">
          <div class="flex justify-center text-bad">${icon('alert', 'h-8 w-8')}</div>
          <div class="text-base font-semibold text-ink">Аналитика временно недоступна</div>
          <div class="text-sm text-bad" style="max-width:38rem;margin:0 auto;">${esc(state.error)}</div>
          <div class="flex justify-center"><button type="button" data-refresh class="${BTN_PRIMARY}">${icon('refresh', 'h-4 w-4')}Повторить</button></div>
        </div>
      </div>`;
    }

    const data = state.data || {};
    const totalEvents = num(data.total_events);
    const totalAlerts = num(data.total_alerts);
    const openAlerts = num(data.open_alerts);
    const affectedNodes = Array.isArray(data.affected_nodes) ? data.affected_nodes.length : num(data.affected_nodes);
    const daily = (Array.isArray(data.daily) ? data.daily : [])
      .map((row) => ({ date: String(row?.date || ''), events: num(row?.events), alerts: num(row?.alerts) }))
      .filter((row) => row.date || row.events || row.alerts)
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));
    const categories = (Array.isArray(data.categories) ? data.categories : [])
      .map((row) => ({ category: String(row?.category || ''), count: num(row?.count) }))
      .filter((row) => row.category && row.count > 0)
      .sort((a, b) => b.count - a.count);
    const groups = (Array.isArray(data.groups) ? data.groups : [])
      .map((row) => ({
        source: String(row?.source || row?.src_ip || ''),
        nodes: (Array.isArray(row?.nodes) ? row.nodes : [])
          .map((node) => String(typeof node === 'object' && node ? (node.name || node.host || node.server_id || '') : node || ''))
          .filter(Boolean),
        count: num(row?.count),
        severity: String(row?.severity || 'info'),
        last_at: row?.last_at || row?.last_seen_at || '',
      }))
      .filter((row) => row.source && row.nodes.length >= 2);
    const actions = (Array.isArray(data.actions) ? data.actions : [])
      .map((row) => ({ ts: row?.ts || row?.created_at || '', action: String(row?.action || ''), actor: String(row?.actor || ''), detail: String(row?.detail || '') }))
      .filter((row) => row.ts || row.action || row.actor || row.detail);
    const hasDailyActivity = daily.some((row) => row.events > 0 || row.alerts > 0);
    const hasData = totalEvents > 0 || totalAlerts > 0 || openAlerts > 0 || affectedNodes > 0
      || hasDailyActivity || categories.length > 0 || groups.length > 0 || actions.length > 0;

    if (!hasData) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-8 text-center space-y-3">
          <div class="flex justify-center text-info">${icon('activity', 'h-9 w-9')}</div>
          <div class="text-lg font-semibold text-ink">За выбранный период событий не обнаружено</div>
          <div class="text-sm text-muted" style="max-width:34rem;margin:0 auto;">Попробуйте увеличить период анализа или вернуться позже — аналитика обновляется по мере поступления событий с нод.</div>
        </div>
      </div>`;
    }

    const fmtDay = (value) => {
      const time = Date.parse(value || '');
      if (!Number.isFinite(time)) return esc(value || '—');
      return esc(new Date(time).toLocaleDateString('ru-RU', { day: '2-digit', month: 'short' }));
    };
    const actionLabel = (action) => {
      const labels = {
        status_change: 'Изменение статуса инцидента',
        ssh_response_resolve: 'Реагирование на перебор SSH',
        exclusion_resolve: 'Закрытие по правилу исключения',
        case_created: 'Создание расследования',
        case_update: 'Обновление карточки расследования',
        events_linked: 'Привязка событий к инциденту',
        event_unlinked: 'Отвязка события от инцидента',
        note_added: 'Добавление заметки в инцидент',
        triage_collected: 'Сбор диагностики (Triage)',
        port_baseline_add: 'Одобрение порта (baseline)',
        port_baseline_remove: 'Снятие одобрения порта',
        fail2ban_configure: 'Настройка Fail2ban',
        fail2ban_unban: 'Разбан IP в Fail2ban',
        fail2ban_remove: 'Удаление конфига Fail2ban',
        global_block_ip: 'Глобальная блокировка IP',
        block_ip: 'Блокировка IP',
        unblock_ip: 'Разблокировка IP',
        kill_pid: 'Завершение процесса',
        kill_ssh: 'Завершение SSH-сессий',
        custom_rule_created: 'Создание правила корреляции',
      };
      if (labels[action]) return labels[action];
      if (/^[a-z0-9_.:-]+$/i.test(action || '')) return 'Действие оператора';
      return action || 'Действие оператора';
    };
    const actionDetail = (detail) => String(detail || '').replace(
      /статус (open|ack|investigating|contained|resolved|false_positive) → (open|ack|investigating|contained|resolved|false_positive)/,
      (_match, from, to) => `статус ${ALERT_STATUS_LABEL[from] || from} → ${ALERT_STATUS_LABEL[to] || to}`,
    );
    const plural = (count, forms) => {
      const abs = Math.abs(num(count)) % 100;
      const digit = abs % 10;
      if (abs > 10 && abs < 20) return forms[2];
      if (digit > 1 && digit < 5) return forms[1];
      if (digit === 1) return forms[0];
      return forms[2];
    };

    const kpis = `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 rounded-xl overflow-hidden border border-line" style="background:var(--color-line);gap:1px">
      ${statCard('События', fmtNum(totalEvents), `за ${state.days === 1 ? 'сегодня (UTC)' : `${state.days} ${plural(state.days, ['день', 'дня', 'дней'])}`}`, 'activity', 'text-info')}
      ${statCard('Инциденты', fmtNum(totalAlerts), 'создано за период', 'alert', totalAlerts > 0 ? 'text-warn' : 'text-ok')}
      ${statCard('Открытые инциденты', fmtNum(openAlerts), 'требуют внимания оператора', 'shield', openAlerts > 0 ? 'text-bad' : 'text-ok')}
      ${statCard('Затронуто нод', fmtNum(affectedNodes), 'с событиями за период', 'server', 'text-info')}
    </div>`;

    const trendBody = (() => {
      if (!daily.length) return '<div class="text-xs text-faint py-8 text-center">Нет данных по дням за выбранный период</div>';
      const width = 720;
      const height = 190;
      const padL = 38;
      const padR = 14;
      const padT = 16;
      const padB = 34;
      const chartW = width - padL - padR;
      const chartH = height - padT - padB;
      const max = Math.max(1, ...daily.map((row) => Math.max(row.events, row.alerts)));
      const step = chartW / Math.max(1, daily.length);
      const barW = Math.max(3, Math.min(16, step * 0.28));
      const y = (value) => padT + chartH - (value / max) * chartH;
      const grid = [0, 0.5, 1].map((part) => {
        const yy = padT + chartH - chartH * part;
        const value = Math.round(max * part);
        return `<line x1="${padL}" y1="${yy}" x2="${width - padR}" y2="${yy}" stroke="var(--color-line)" stroke-width="1" stroke-dasharray="${part === 0 ? 'none' : '3 4'}"/><text x="${padL - 7}" y="${yy + 3}" text-anchor="end" font-size="10" fill="currentColor">${fmtNum(value)}</text>`;
      }).join('');
      const bars = daily.map((row, index) => {
        const center = padL + step * index + step / 2;
        const eventsH = Math.max(row.events > 0 ? 2 : 0, padT + chartH - y(row.events));
        const alertsH = Math.max(row.alerts > 0 ? 2 : 0, padT + chartH - y(row.alerts));
        return `<g>
          <title>${fmtDay(row.date)} — события: ${fmtNum(row.events)}, инциденты: ${fmtNum(row.alerts)}</title>
          <rect x="${(center - barW - 1).toFixed(2)}" y="${y(row.events).toFixed(2)}" width="${barW.toFixed(2)}" height="${eventsH.toFixed(2)}" rx="2" fill="var(--color-info)"/>
          <rect x="${(center + 1).toFixed(2)}" y="${y(row.alerts).toFixed(2)}" width="${barW.toFixed(2)}" height="${alertsH.toFixed(2)}" rx="2" fill="var(--color-bad)"/>
        </g>`;
      }).join('');
      const labelIndexes = daily.length <= 8
        ? daily.map((_, index) => index)
        : [...new Set([0, Math.floor((daily.length - 1) / 2), daily.length - 1])];
      const labels = labelIndexes.map((index) => {
        const row = daily[index];
        const center = padL + step * index + step / 2;
        const anchor = index === 0 ? 'start' : index === daily.length - 1 ? 'end' : 'middle';
        const x = index === 0 ? padL : index === daily.length - 1 ? width - padR : center;
        return `<text x="${x.toFixed(2)}" y="${height - 10}" text-anchor="${anchor}" font-size="10" fill="currentColor">${fmtDay(row.date)}</text>`;
      }).join('');
      return `<div style="overflow-x:auto;"><div style="min-width:34rem;">
        <svg viewBox="0 0 ${width} ${height}" class="w-full text-faint" role="img" aria-label="Динамика событий и инцидентов по дням" style="display:block;height:auto;">
          ${grid}${bars}${labels}
        </svg>
      </div></div>`;
    })();

    const trend = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Дневная динамика</div>
          <div class="text-xs text-faint mt-0.5">События и созданные инциденты по датам</div>
        </div>
        <div class="flex items-center gap-3 text-xs text-faint">
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-info);display:inline-block;"></span>События</span>
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-bad);display:inline-block;"></span>Инциденты</span>
        </div>
      </div>
      <div class="mt-3">${trendBody}</div>
    </section>`;

    const maxCategory = Math.max(1, ...categories.map((row) => row.count));
    const categoryTotal = Math.max(1, categories.reduce((sum, row) => sum + row.count, 0));
    const categoriesHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Категории событий</div>
          <div class="text-xs text-faint mt-0.5">Нажмите на категорию, чтобы открыть ленту событий</div>
        </div>
        <span class="text-info">${icon('activity', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${categories.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Категорий за период нет</div>' : categories.slice(0, 10).map((row) => {
          const pct = Math.max(2, Math.round((row.count / maxCategory) * 100));
          const share = Math.round((row.count / categoryTotal) * 100);
          return `<button type="button" data-filter-category="${esc(row.category)}" class="w-full btn-press" style="text-align:left;">
            <div class="flex items-center justify-between gap-2 text-xs">
              <span class="text-ink truncate">${esc(catLabel(row.category))}</span>
              <span class="font-mono text-muted tabular-nums shrink-0">${fmtNum(row.count)} · ${share}%</span>
            </div>
            <div style="height:7px;border-radius:4px;background:var(--color-soft);margin-top:5px;overflow:hidden;">
              <div style="height:100%;width:${pct}%;background:var(--color-info);border-radius:4px;"></div>
            </div>
          </button>`;
        }).join('')}
      </div>
    </section>`;

    const groupsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-start justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Скоррелированные источники</div>
          <div class="text-xs text-faint mt-0.5">Один источник затронул минимум две ноды. Автоматическое реагирование не выполняется.</div>
        </div>
        <span class="text-warn">${icon('zap', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${groups.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Пересечений источников между нодами не обнаружено</div>' : groups.slice(0, 8).map((row) => {
          const shownNodes = row.nodes.slice(0, 4);
          const restNodes = row.nodes.length - shownNodes.length;
          return `<article class="border border-line rounded-xl p-3 bg-paper">
            <div class="flex items-start justify-between gap-2 flex-wrap">
              <div class="min-w-0">
                <div class="font-mono text-sm text-ink break-all">${esc(row.source)}</div>
                <div class="mt-1 text-xs text-faint">${fmtNum(row.count)} ${plural(row.count, ['событие', 'события', 'событий'])} · последняя активность ${fmtAgo(row.last_at)}</div>
              </div>
              <div class="flex items-center gap-2 shrink-0">${sevBadge(row.severity)}</div>
            </div>
            <div class="mt-2.5 flex items-center gap-1.5 flex-wrap">
              ${shownNodes.map((node) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-muted">${esc(node)}</span>`).join('')}
              ${restNodes > 0 ? `<span class="text-xs text-faint">+${fmtNum(restNodes)}</span>` : ''}
            </div>
            <div class="mt-3 flex items-center justify-between gap-2 flex-wrap">
              <span class="text-xs text-faint">Затронуто: <span class="font-mono tabular-nums text-muted">${fmtNum(row.nodes.length)} ${plural(row.nodes.length, ['нода', 'ноды', 'нод'])}</span></span>
              <button type="button" data-analytics-source="${esc(row.source)}" class="${BTN}">${icon('eye', 'h-4 w-4')}События источника</button>
            </div>
          </article>`;
        }).join('')}
      </div>
    </section>`;

    const actionsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Лента действий операторов</div>
          <div class="text-xs text-faint mt-0.5">Ручные решения и изменения статусов за выбранный период</div>
        </div>
        <span class="text-info">${icon('logs', 'h-4 w-4')}</span>
      </div>
      <div class="mt-4">
        ${actions.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Действий операторов за период не зафиксировано</div>' : `<ol class="space-y-0" style="list-style:none;margin:0;padding:0;">${actions.slice(0, 12).map((row, index) => `
          <li class="flex gap-3">
            <div class="flex flex-col items-center shrink-0" style="width:14px;">
              <span style="width:9px;height:9px;border-radius:9999px;background:${index === 0 ? 'var(--color-info)' : 'var(--color-line)'};margin-top:5px;box-shadow:0 0 0 3px var(--color-card);"></span>
              ${index < Math.min(actions.length, 12) - 1 ? '<span style="width:1px;flex:1;background:var(--color-line);min-height:28px;"></span>' : ''}
            </div>
            <div class="min-w-0 flex-1 pb-4">
              <div class="flex items-center gap-2 flex-wrap text-xs">
                <span class="font-mono text-faint tabular-nums">${fmtTime(row.ts)}</span>
                ${row.actor ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 bg-soft text-muted">${esc(row.actor)}</span>` : ''}
              </div>
              <div class="mt-1 text-sm text-ink">${esc(actionLabel(row.action))}</div>
              ${row.detail ? `<div class="mt-0.5 text-xs text-muted break-words">${esc(actionDetail(row.detail))}</div>` : ''}
            </div>
          </li>`).join('')}</ol>`}
      </div>
    </section>`;

    const staleError = state.error ? `<div class="rounded-xl border border-line bg-bad-soft px-3.5 py-2.5 text-sm text-bad flex items-center justify-between gap-2 flex-wrap">
      <span>${esc(state.error)}. Показаны последние загруженные данные.</span>
      <button type="button" data-refresh class="${BTN}">Повторить</button>
    </div>` : '';

    const mitreHtml = mitreMatrix.length > 0 ? `<section class="bg-card border border-line rounded-2xl p-4 sm:p-5">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Матрица MITRE ATT&amp;CK</div>
          <div class="text-xs text-faint mt-0.5">Зафиксированные тактики и техники за ${state.days} дн.</div>
        </div>
        <span class="font-mono text-xs text-faint tabular-nums">${fmtNum(mitreMatrix.length)} техник</span>
      </div>
      <div class="mt-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
        ${mitreMatrix.slice(0, 24).map((m) => `<button type="button" data-mitre-jump="${esc(m.technique)}" class="text-left rounded-xl border border-line bg-paper p-2.5 btn-press">
          <div class="flex items-center justify-between gap-1">
            <span class="font-mono text-xs font-semibold text-ink">${esc(m.technique)}</span>
            ${sevBadge(m.max_severity)}
          </div>
          <div class="text-xs text-muted truncate mt-1">${esc(m.tactic)}</div>
          <div class="text-xs text-faint font-mono tabular-nums mt-1">событий: ${fmtNum(m.events)} · инц.: ${fmtNum(m.alerts)}</div>
        </button>`).join('')}
      </div>
    </section>` : '';

    return `<div class="space-y-4">
      ${header}
      ${staleError}
      ${kpis}
      ${trend}
      ${renderThreats(data.threats)}
      <div class="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div class="xl:col-span-2">${categoriesHtml}</div>
        <div class="xl:col-span-3">${groupsHtml}</div>
      </div>
      ${disclosure(container, 'mitre', 'Тактики и техники MITRE', mitreHtml)}
      ${disclosure(container, 'actions', 'Действия операторов', actionsHtml)}
    </div>`;
  }

  function registerAnalyticsActions({ onValue, openEventsWithFilter, refresh }) {
    onValue('threatCountry', d => {
      selectThreatCountry(d.threatCountry === analyticsState.country ? '' : d.threatCountry);
    });
    onValue('heatCell', (d, _event, el) => {
      analyticsState.hour = d.heatCell;
      const previous = container.querySelector('[data-heat-cell][tabindex="0"]');
      if (previous) previous.tabIndex = -1;
      el.tabIndex = 0;
      const label = container.querySelector('[data-heat-label]');
      if (label) label.textContent = el.title;
    });
    onValue('analyticsDays', d => {
      if (analyticsState.fetching) return;
      const nextDays = num(d.analyticsDays);
      if (![1, 7, 30].includes(nextDays)) return;
      if (nextDays !== analyticsState.days) {
        analyticsState.days = nextDays;
        analyticsState.country = '';
        analyticsState.hour = '';
        analyticsState.mitreMatrix = [];
        analyticsState.data = null;
        analyticsState.loaded = false;
        analyticsState.error = '';
        void refresh();
      }
    });
    onValue('analyticsSource', (d, event) => {
      event.stopPropagation();
      openEventsWithFilter({ src_ip: d.analyticsSource }, true);
    });
    onValue('mitreJump', d => { openEventsWithFilter({ q: d.mitreJump }, true); });
  }

  return { analyticsState, renderAnalytics, selectThreatCountry, registerAnalyticsActions };
}
