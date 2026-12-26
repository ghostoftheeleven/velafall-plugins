// Shared by ingestion and offline review. Only reads the supplied event database.
// A live caller must pass newly inserted rows with their panel event IDs.
export function createSirenaDetection({ db, limits = {}, imports = false } = {}) {
  const liveOrigins = ['live', 'windows', 'panel'];
  const textFields = ['title', 'summary', 'cmdline', 'file_path', 'raw_log'];
  const keys = new Set([
    'server_id', 'category', 'event_type', 'severity', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
    'username', 'pid', 'process_name', 'file_path', 'mitre_tactic', 'mitre_technique',
    'actor_key', 'entity_id', 'origin', 'source_origin', 'country', 'asn',
  ]);
  const fields = new Set([...keys, ...textFields, 'match_text']);
  const numeric = new Set(['server_id', 'src_port', 'dst_port', 'pid', 'asn']);
  const severities = new Set(['info', 'low', 'medium', 'high', 'critical']);
  const ruleFields = new Set([
    'id', 'version', 'name', 'enabled', 'severity', 'server_id', 'category', 'event_type', 'match_text',
    'window_sec', 'threshold', 'distinct', 'group_by', 'steps', 'notify_tg', 'mitre_tactic', 'mitre_technique',
    'hit_count', 'last_hit_at', 'created_at', 'updated_at', 'server_name',
  ]);
  const isMap = v => v !== null && typeof v === 'object' && !Array.isArray(v)
    && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
  const values = v => Array.isArray(v) ? v : [v];
  const present = v => v !== null && v !== undefined && v !== '';
  function valueOf(row, field) {
    if (field !== 'source_origin') return row[field];
    if (liveOrigins.includes(row.origin)) return row.origin;
    return liveOrigins.includes(row.source_origin) ? row.source_origin : null;
  }
  const lower = v => String(v).toLowerCase();
  const iso = ms => new Date(ms).toISOString();
  const invalid = msg => { throw new Error(msg); };

  function integer(v, key, min, max) {
    if (typeof v === 'string' && /^-?\d{1,16}$/.test(v)) v = Number(v);
    if (!Number.isSafeInteger(v) || v < min || v > max) invalid('Проверьте значение ' + key + ' (' + min + '…' + max + ')');
    return v;
  }

  function flag(v, fallback, key) {
    if (v === undefined) return fallback;
    if (v === 1 || v === true) return true;
    if (v === 0 || v === false) return false;
    invalid('Проверьте переключатель ' + key);
  }

  function text(v, key, length) {
    if (typeof v !== 'string' || v.length > length || !v.trim() || /[\u0000-\u001f\u007f]/.test(v)) {
      invalid('Укажите ' + key + ' длиной до ' + length + ' символов');
    }
    return v;
  }

  function normalizeValue(field, value, op) {
    if (numeric.has(field)) {
      const min = field === 'server_id' ? -Number.MAX_SAFE_INTEGER : field.endsWith('_port') ? 1 : 0;
      const max = field.endsWith('_port') ? 65535 : field === 'asn' ? 4294967295 : Number.MAX_SAFE_INTEGER;
      return integer(value, field, min, max);
    }
    const val = text(value, field, field === 'file_path' ? 300 : 240);
    if (!op || op === 'neq') {
      if (field === 'severity' && !severities.has(lower(val))) invalid('Неизвестный уровень события');
      if (field === 'origin' && ![...liveOrigins, 'import', 'archive'].includes(lower(val))) invalid('Неизвестный источник');
      if (field === 'source_origin' && !liveOrigins.includes(lower(val))) invalid('Неизвестный исходный источник');
    }
    return val;
  }

  function normalizeStep(raw) {
    if (!isMap(raw) || !Object.keys(raw).length || Object.keys(raw).length > 12) invalid('Шаг должен содержать от 1 до 12 условий');
    const step = {};
    for (const [key, input] of Object.entries(raw)) {
      const [field, op] = key.split('|');
      if (!fields.has(field) || key.split('|').length > 2) invalid('Неизвестное поле или модификатор шага');
      if (op !== undefined && (!['contains', 'startswith', 'endswith', 'neq'].includes(op)
          || field === 'match_text' || (numeric.has(field) && op !== 'neq'))) {
        invalid('Оператор не поддерживается для поля ' + field);
      }
      const list = values(input);
      if (!list.length || list.length > 16) invalid('Укажите от 1 до 16 значений');
      const normalized = list.map(val => normalizeValue(field, val, op));
      step[key] = Array.isArray(input) ? [...new Set(normalized)] : normalized[0];
    }
    return step;
  }

  function normalize(raw) {
    if (!isMap(raw) || Object.keys(raw).some(key => !ruleFields.has(key))) invalid('Неизвестное поле правила');
    if (raw.severity !== undefined && !severities.has(raw.severity)) invalid('Неизвестная критичность правила');
    const simple = Object.fromEntries(['category', 'event_type', 'match_text']
      .filter(k => present(raw[k])).map(k => [k, raw[k]]));
    const steps = raw.steps === undefined ? [simple] : raw.steps;
    if (!Array.isArray(steps) || steps.length < 1 || steps.length > 5) invalid('Укажите от 1 до 5 шагов');
    if (raw.steps !== undefined && Object.keys(simple).some(k => steps[0]?.[k] !== simple[k])) {
      invalid('Условия первого шага расходятся с полями правила');
    }
    const group = raw.group_by ?? [];
    if (!Array.isArray(group) || group.length > 4 || new Set(group).size !== group.length || group.some(k => !keys.has(k))) {
      invalid('Группировка допускает до четырёх разных полей');
    }
    const groupBy = group.length ? group.slice() : ['server_id'];
    const distinct = present(raw.distinct) ? raw.distinct : null;
    if (distinct !== null && (!keys.has(distinct) || groupBy.includes(distinct))) invalid('Выберите отдельное поле для подсчёта разных значений');
    return {
      ...(raw.id == null ? {} : { id: integer(raw.id, 'id', 1, Number.MAX_SAFE_INTEGER) }),
      version: integer(raw.version ?? 1, 'version', 1, Number.MAX_SAFE_INTEGER),
      name: text(raw.name, 'название', 120).trim(),
      severity: raw.severity ?? 'medium',
      enabled: flag(raw.enabled, true, 'enabled'),
      notify_tg: flag(raw.notify_tg, true, 'notify_tg'),
      server_id: present(raw.server_id) ? normalizeValue('server_id', raw.server_id) : null,
      mitre_tactic: present(raw.mitre_tactic) ? text(raw.mitre_tactic, 'тактику', 64) : null,
      mitre_technique: present(raw.mitre_technique) ? text(raw.mitre_technique, 'технику', 32) : null,
      window_sec: integer(raw.window_sec ?? 300, 'window_sec', 10, 86400),
      threshold: integer(raw.threshold ?? 1, 'threshold', 1, 1000),
      group_by: groupBy, distinct, steps: steps.map(normalizeStep),
    };
  }

  function templates() {
    return [
      { name: 'Ошибки и вход SSH в одну учётную запись', severity: 'high', group_by: ['server_id', 'src_ip', 'username'],
        window_sec: 1800, threshold: 3, steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], mitre_technique: 'T1078' },
      { name: 'Ошибки SSH с одного IP на трёх серверах', group_by: ['src_ip'], window_sec: 600, threshold: 3,
        distinct: 'server_id', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },
      { name: 'Отказы для разных логинов SSH', group_by: ['server_id', 'src_ip'], window_sec: 300, threshold: 6,
        distinct: 'username', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },
      { name: 'Вход SSH и изменение ключей на сервере', group_by: ['server_id'], window_sec: 600,
        steps: [{ event_type: 'ssh_login' }, { event_type: 'drift_ssh_key' }], mitre_technique: 'T1098.004' },
      { name: 'Изменение службы и новый слушающий порт', group_by: ['server_id'], window_sec: 300,
        steps: [{ event_type: 'drift_systemd_unit' }, { event_type: 'listen_added' }] },
      { name: 'Выдача доступа VPN на нескольких нодах одним администратором', group_by: ['actor_key'],
        distinct: 'server_id', threshold: 2, window_sec: 600,
        steps: [{ source_origin: 'panel', event_type: ['vpn_client_created','vpn_client_enabled'] }] },
      { name: 'Новый источник VPN после изменения конфигурации на ноде', group_by: ['server_id'], window_sec: 900,
        steps: [{ source_origin: 'panel', event_type: 'vpn_config_updated' }, { event_type: 'vpn_new_source' }] },
      { name: 'Расширение прав контейнера Docker', group_by: ['server_id','entity_id'], severity: 'high',
        steps: [{ category: 'docker', event_type: 'docker_access_changed', severity: 'high' }] },
    ].map(t => normalize({ ...t, enabled: false, notify_tg: false }));
  }

  function compileStep(step) {
    const tests = Object.entries(step).map(([fieldOp, val]) => {
      const [field, op] = fieldOp.split('|');
      const list = values(val).map(lower);
      if (field === 'match_text') return row => textFields.some(k => {
        if (!row[k]) return false;
        const haystack = lower(row[k]);
        return list.some(needle => haystack.includes(needle));
      });
      if (!op || op === 'neq') {
        const choices = new Set(list);
        return row => {
          const value = valueOf(row, field);
          return present(value) && (choices.has(lower(value)) !== (op === 'neq'));
        };
      }
      const method = { startswith: 'startsWith', endswith: 'endsWith', contains: 'includes' }[op];
      return row => {
        const value = valueOf(row, field);
        if (!present(value)) return false;
        const haystack = lower(value);
        return list.some(term => haystack[method](term));
      };
    });
    return row => tests.every(test => test(row));
  }

  const sshRule = normalize({
    name: 'Успешный вход SSH после серии неудачных попыток', severity: 'critical',
    steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], group_by: ['server_id', 'src_ip'],
    threshold: 3, window_sec: 1800, mitre_tactic: 'Initial Access', mitre_technique: 'T1078',
  });

  function compile(rule) {
    const columns = new Set(rule.group_by);
    if (rule.distinct) columns.add(rule.distinct);
    for (const step of rule.steps) {
      for (const key of Object.keys(step)) {
        const [field] = key.split('|');
        if (field === 'match_text') textFields.forEach(f => columns.add(f));
        else columns.add(field);
      }
    }
    return {
      rule,
      id: rule === sshRule ? 'ssh_compromise_suspected' : 'custom_' + (rule.id ?? 'preview'),
      tests: rule.steps.map(compileStep),
      types: rule.steps.every(step => step.event_type)
        ? new Set(rule.steps.flatMap(step => values(step.event_type)).map(lower)) : null,
      byUser: rule.steps.map(s => Object.keys(s).some(k => k.split('|')[0] === 'username')),
      columns,
      duration: rule.window_sec * 1000,
      history: rule.threshold > 1 || rule.steps.length > 1,
      groups: new Map(),
    };
  }

  // Budgets are per call, shared by every rule and group in the batch.
  function budget(options, replay) {
    const cap = (key, ceiling, otherwise = ceiling) => {
      const bound = integer(limits[key] ?? ceiling, key, 1, ceiling);
      return Math.min(bound, integer(options[key] ?? otherwise, key, 1, ceiling));
    };
    const duration = cap('max_ms', 1000, replay ? 300 : 150);
    const deadline = performance.now() + duration;
    const intakeDeadline = deadline - duration / 4;
    const maxRows = cap('limit', 10000, replay ? 5000 : 10000);
    const maxRules = cap('max_rules', 128);
    // A full collector page can legitimately contain 500 independent groups.
    // Keep response previews smaller than the ingestion budget.
    const maxMatches = cap('max_matches', replay ? 100 : 512);
    const maxLinks = cap('max_links', 6000);
    const maxCandidates = cap('max_candidates', 32000);
    const result = { matches: [], scanned: 0, truncated: false, warnings: [] };
    const warn = msg => {
      result.truncated = true;
      if (!result.warnings.includes(msg) && result.warnings.length < 8) result.warnings.push(msg);
    };
    let stopped = false;
    let intakeClosed = false;
    let readingClosed = false;
    let partial = false;
    let bytes = 0;
    let links = 0;
    let candidates = 0;
    function incomplete(msg) {
      partial = true;
      warn(msg);
    }
    function expired() {
      if (!stopped && performance.now() >= deadline) {
        result.timed_out = true;
        warn('Достигнут предел времени корреляции');
        stopped = true;
      }
      return stopped;
    }
    // Reserve part of the time for evaluating already classified evidence.
    // A row can fan out to many usernames and rules, so cap that separately.
    function canClassify() {
      if (!intakeClosed && performance.now() >= intakeDeadline) {
        result.timed_out = true;
        incomplete('Достигнут предел времени отбора событий');
        intakeClosed = true;
      }
      return !stopped && !intakeClosed;
    }
    function candidate() {
      if (++candidates <= maxCandidates) return true;
      incomplete('Достигнут предел числа событий в группах правил');
      intakeClosed = true;
      return false;
    }
    const canRead = () => !readingClosed && canClassify();
    function consume(row) {
      // Cap string storage as well as row count. The caller also bounds a single row.
      if (result.scanned >= maxRows) {
        incomplete('Достигнут предел числа проверяемых записей');
        readingClosed = true;
        return false;
      }
      for (const k in row) if (typeof row[k] === 'string') bytes += row[k].length * 2;
      if (bytes > 16 * 1024 * 1024) {
        incomplete('Достигнут предел объёма данных корреляции');
        readingClosed = true;
        return false;
      }
      ++result.scanned;
      return true;
    }
    function emit(hit) {
      if (result.matches.length >= maxMatches || links + hit.event_ids.length > maxLinks) {
        warn('Достигнут предел результатов или связей с событиями');
        stopped = true;
        return;
      }
      links += hit.event_ids.length;
      if (partial) {
        hit.evidence_truncated = true;
        hit.reason += ' Проверена только часть исходных событий.';
        hit.description = hit.reason;
        if (!Object.hasOwn(hit.group, 'src_ip')) hit.src_ip = null;
      }
      result.matches.push(hit);
    }
    return { result, maxRows, maxRules, untilId: options.until_id ?? Infinity, warn, incomplete, expired, canClassify, canRead, candidate, consume, emit,
      linkSlots: () => maxLinks - links };
  }

  function members(raw, details, count) {
    // Older collectors only sent a list of names. A list with several names
    // establishes one attempt for each, not "count" attempts for the first.
    if (details && Object.hasOwn(details, 'user_counts')) {
      if (!isMap(details.user_counts)) return new Map();
      const names = Object.entries(details.user_counts);
      const unknown = details.unattributed_count ?? 0;
      if (names.length > 12 || !Number.isSafeInteger(unknown) || unknown < 0
        || names.some(([name, n]) => !name || name.length > 64 || !Number.isSafeInteger(n) || n < 1)
        || names.reduce((s, [, n]) => s + n, unknown) > count) return new Map();
      return new Map(names);
    }
    if (Array.isArray(details?.usernames)) {
      const names = [...new Set(details.usernames)];
      if (names.length > 12 || names.length > count || names.some(n => typeof n !== 'string' || n.length > 64 || !n)) return new Map();
      return new Map(names.map(name => [name, names.length === 1 ? count : 1]));
    }
    return new Map(raw.username ? [[raw.username, count]] : []);
  }

  function eventInfo(raw, fresh, b) {
    let at = Date.parse(raw.ts);
    let end = raw.end_ts ? Date.parse(raw.end_ts) : at;
    const count = raw.count ?? 1;
    let users = null;
    let row = raw;
    if (raw.event_type === 'ssh_failed') {
      let details = raw.details;
      if (!details && raw.details_json) {
        try { details = JSON.parse(raw.details_json); } catch { details = { truncated: true }; }
      }
      // Old agents used the flush time for ts and kept the real interval here.
      if (!raw.end_ts && details?.first_ts && details?.last_ts) {
        const first = Date.parse(details.first_ts);
        const last = Date.parse(details.last_ts);
        if (first <= last && last <= at && at - last <= 60000) {
          at = first;
          end = last;
        }
      }
      users = details?.truncated ? new Map() : members(raw, details, count);
      const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;
      if (raw.username !== username) row = { ...raw, username };
    }
    if (!Number.isSafeInteger(raw.id) || raw.id < 1 || !Number.isSafeInteger(raw.server_id)
      || !Number.isFinite(at) || !Number.isFinite(end) || end < at || !Number.isSafeInteger(count) || count < 1 || count > 1000000) {
      b.incomplete('Пропущена запись с некорректным временем, номером или счётчиком');
      return null;
    }
    return { row, at, end, count, users, fresh };
  }

  function included(plan, ev, exclude) {
    const row = ev.row;
    if (plan.rule.server_id !== null && row.server_id !== plan.rule.server_id) return null;
    if (plan.rule === sshRule && (row.origin !== 'live' || row.server_id <= 0 || !row.src_ip
        || !['ssh_failed', 'ssh_login'].includes(row.event_type))) return null;
    if (!exclude) return ev;
    if (exclude(row, plan.id)) return null;
    // Suppressing one name in a shared SSH bucket must not charge those
    // attempts to a different account, nor suppress all other attempts.
    if (!ev.users?.size || row.username) return ev;
    const users = new Map();
    let count = ev.count;
    for (const [username, n] of ev.users) {
      if (exclude({ ...row, username, count: n }, plan.id)) count -= n;
      else users.set(username, n);
    }
    if (!count) return null;
    if (count === ev.count) return ev;
    const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;
    return { ...ev, row: { ...row, count, username }, users, count, named: null };
  }

  function classify(plan, event, b, exclude) {
    const ev = included(plan, event, exclude);
    if (!ev) return;
    const { rule } = plan;
    const groupsByUser = rule.group_by.includes('username');
    const named = ev.users && plan.columns.has('username')
      ? ev.named ??= Array.from(ev.users, ([username, count]) => ({ ...ev.row, username, count })) : null;
    const variants = groupsByUser && named ? named : [ev.row];
    for (const row of variants) {
      const parts = rule.group_by.map(k => valueOf(row, k));
      if (!parts.every(present)) continue;
      const key = JSON.stringify(parts);
      if (!ev.fresh && !plan.groups.has(key)) continue;
      let mask = 0;
      let amount = groupsByUser && named ? row.count : ev.count;
      let names = named;
      for (let i = 0; i < plan.tests.length; i++) {
        const test = plan.tests[i];
        if (!groupsByUser && named && plan.byUser[i]) {
          const selected = named.filter(test);
          if (!selected.length) continue;
          if (i === 0) {
            names = selected;
            amount = selected.reduce((sum, r) => sum + r.count, 0);
          }
        } else if (!test(row)) continue;
        mask |= 1 << i;
      }
      if (!mask) continue;
      let distinct = null;
      if (rule.distinct) {
        const value = valueOf(row, rule.distinct);
        distinct = rule.distinct === 'username' && names ? names.map(r => r.username)
          : present(value) ? [value] : [];
        if (!distinct.length) mask &= ~1;
        if (!mask) continue;
      }
      if (!b.candidate()) return;
      if (!plan.groups.has(key)) {
        const group = Object.fromEntries(rule.group_by.map((k, i) => [k, parts[i]]));
        plan.groups.set(key, { key, group, events: [] });
      }
      plan.groups.get(key).events.push({ ev, mask, amount, distinct, row });
    }
  }

  function readRows(b, columns, selector, terms, from, to, visit, imported = false) {
    if (!terms.length || !b.canRead()) return;
    if (!db?.prepare) invalid('Не подключено хранилище событий');
    // Every branch is an indexed equality followed by a bounded time range.
    // MERGE UNION ALL avoids sorting all occurrences of several origins/types.
    // No negative predicate or user string is interpolated into this SQL.
    const table = imported ? 'plg_sirena_import_events' : 'plg_sirena_events';
    const historical = imported || (selector === 'origin' && !liveOrigins.includes(terms[0]));
    // Older archives can lack the source column. Do not infer the original
    // platform of a historical row from a label or a host number.
    const readSource = historical && columns.has('source_origin')
      && db.prepare('PRAGMA table_info(' + table + ')').all().some(col => col.name === 'source_origin');
    const select = Array.from(columns).filter(k => k !== 'source_origin' || readSource).join(',');
    const where = selector === 'event_type' ? 'event_type COLLATE NOCASE' : selector;
    const prefix = 'SELECT ' + select + ' FROM ' + table + ' WHERE ' + where;
    // A deferred live batch must see its original ID range. Filter inside
    // each index seek so later arrivals cannot exhaust its row allowance.
    const bounded = Number.isSafeInteger(b.untilId);
    const range = ' AND ts >= ? AND ts <= ?' + (bounded ? ' AND id <= ?' : '');
    // Each index ends with an implicit rowid ASC. Reverse both keys together
    // to avoid a temp sort even for a burst sharing one timestamp.
    const tie = selector === 'src_ip' || selector === 'server_id' ? 'ASC' : 'DESC';
    // A wide SSH batch can include hundreds of addresses. Seek once per
    // address in index order instead of scanning every server's SSH history.
    const manyIps = selector === 'src_ip' && terms.length > 8;
    const sql = manyIps
      ? prefix + ' IN (' + terms.map(() => '?').join(',') + ')' + range + ' ORDER BY src_ip, ts DESC, id ASC LIMIT ?'
      : terms.map(() => prefix + ' = ?' + range).join(' UNION ALL ') + ' ORDER BY ts DESC, id ' + tie + ' LIMIT ?';
    const bounds = [iso(from), iso(to)];
    if (bounded) bounds.push(b.untilId);
    const args = manyIps ? [...terms, ...bounds] : terms.flatMap(term => [term, ...bounds]);
    const stmt = db.prepare(sql);
    for (const row of stmt.iterate(...args, Math.max(1, b.maxRows - b.result.scanned + 1))) {
      if (!b.canRead() || !b.consume(row)) break;
      visit(row);
    }
  }

  function columnsFor(plans, exclude) {
    const columns = new Set(['id', 'ts', 'end_ts', 'origin', 'suppressed', 'server_id', 'event_type',
      'src_ip', 'username', 'process_name', 'count']);
    if (exclude) for (const k of ['category', 'title', 'cmdline', 'file_path']) columns.add(k);
    for (const plan of plans) for (const k of plan.columns) columns.add(k);
    // Only SSH aggregates need the extra JSON. This avoids transferring large
    // unrelated payloads for arbitrary filters and for offline playback.
    columns.add("CASE WHEN event_type='ssh_failed' THEN details_json END AS details_json");
    return columns;
  }

  function selectorFor(plans) {
    const uses = key => plans.every(plan => plan.rule.group_by.includes(key));
    const terms = (key, max) => {
      const unique = new Set();
      for (const plan of plans) for (const g of plan.groups.values()) {
        unique.add(g.group[key]);
        if (unique.size > max) return null;
      }
      return [...unique];
    };
    if (uses('src_ip')) {
      const ips = terms('src_ip', 512);
      if (ips) return ['src_ip', ips];
    }
    const all = plans.flatMap(p => p.rule.steps);
    if (all.every(step => step.event_type)) {
      const types = [...new Set(all.flatMap(step => values(step.event_type)).map(lower))];
      if (types.length <= 12 && types.every(v => /^[a-z0-9._-]+$/.test(v))) return ['event_type', types];
    }
    if (uses('server_id')) {
      const servers = terms('server_id', 8);
      if (servers) return ['server_id', servers];
    }
    return ['origin', liveOrigins];
  }

  function liveHistory(plans, incoming, b, exclude) {
    if (!plans.length || !b.canRead()) return;
    const [selector, terms] = selectorFor(plans);
    const projection = columnsFor(plans, exclude);
    const durations = new Map();
    for (const plan of plans) for (const group of plan.groups.values()) {
      for (const { ev, mask } of group.events) {
        if (plan.rule === sshRule && !(mask & 2)) continue;
        durations.set(ev, Math.max(durations.get(ev) ?? 0, plan.duration));
      }
    }
    // Leave headroom for the flush timestamp of pre-2.0 SSH aggregates.
    const onlyLogins = plans.length === 1 && plans[0].rule === sshRule;
    const timeWindows = Array.from(durations, ([ev, duration]) =>
      [ev.end - duration, ev.at + (onlyLogins ? 0 : duration) + 60000]);
    const ranges = [];
    for (const [from, to] of timeWindows.sort((a, b) => a[0] - b[0])) {
      const prev = ranges.at(-1);
      if (prev && from <= prev[1]) prev[1] = Math.max(prev[1], to);
      else ranges.push([from, to]);
    }
    if (ranges.length > 16) b.incomplete('Часть разрозненных интервалов не вошла в проверку');
    for (const [from, to] of ranges.slice(-16).reverse()) {
      if (!b.canRead()) break;
      readRows(b, projection, selector, terms, from, to, row => {
        if (incoming.has(row.id) || row.suppressed || !liveOrigins.includes(row.origin)) return;
        const ev = eventInfo(row, false, b);
        if (!ev) return;
        const type = lower(row.event_type);
        for (const plan of plans) {
          if (plan.types && !plan.types.has(type)) continue;
          if (!b.canClassify()) break;
          classify(plan, ev, b, exclude);
        }
      });
    }
  }

  // In the usual SSH noise-only batch there are no successes to explain.
  // First check the sparse login index, and fetch failures only for groups
  // with a possible terminal event. This also handles a late failure batch.
  function sshHistory(plan, incoming, b, exclude) {
    const waiting = new Map();
    const seen = new Set(incoming);
    let from = Infinity;
    let to = -Infinity;
    for (const [key, g] of plan.groups) {
      // A fresh login for this IP may belong to another window. Any fresh
      // failure can still explain an earlier delivery of a different login.
      let minEnd = Infinity;
      let maxStart = -Infinity;
      for (const { ev, mask } of g.events) {
        if (!(mask & 1)) continue;
        minEnd = Math.min(minEnd, ev.end);
        maxStart = Math.max(maxStart, ev.at);
      }
      if (minEnd === Infinity) continue;
      waiting.set(key, [minEnd, maxStart + plan.duration]);
      from = Math.min(minEnd, from);
      to = Math.max(maxStart + plan.duration, to);
    }
    if (waiting.size) {
      readRows(b, columnsFor([plan], exclude), 'event_type', ['ssh_login'], from, to, row => {
        if (row.suppressed || row.origin !== 'live' || seen.has(row.id)) return;
        const window = waiting.get(JSON.stringify([row.server_id, row.src_ip]));
        if (!window) return;
        const ev = eventInfo(row, false, b);
        if (!ev || ev.at < window[0] || ev.end > window[1]) return;
        seen.add(row.id);
        classify(plan, ev, b, exclude);
      });
      for (const [key, g] of plan.groups) if (!g.events.some(e => e.mask & 2)) plan.groups.delete(key);
    }
    if (plan.groups.size) liveHistory([plan], seen, b, exclude);
  }

  // A group is swept by start time. Entries become eligible for a following
  // step only once their interval has ended. A Fenwick tree over start ranks
  // gives the latest possible start of a qualifying first step in O(log n).
  // For distinct counts, only the most recent occurrence owns each rank.
  function counter(size, threshold) {
    const tree = new Float64Array(size + 1);
    const latest = new Map();
    let total = 0;
    let fresh = -1;
    function update(index, delta) {
      total += delta;
      for (let k = index + 1; k <= size; k += k & -k) tree[k] += delta;
    }
    function add(index, item) {
      if (!(item.mask & 1)) return;
      if (item.ev.fresh) fresh = Math.max(index, fresh);
      if (!item.distinct) return update(index, item.amount);
      for (const value of item.distinct) {
        const previous = latest.get(value);
        if (previous !== undefined) {
          if (previous >= index) continue;
          update(previous, -1);
        }
        latest.set(value, index);
        update(index, 1);
      }
    }
    function start(needFresh) {
      if (total < threshold || (needFresh && fresh < 0)) return -1;
      let rank = total - threshold;
      let index = 0;
      for (let bit = 1 << (31 - Math.clz32(size)); bit; bit >>>= 1) {
        const next = index + bit;
        if (next <= size && tree[next] <= rank) {
          rank -= tree[next];
          index = next;
        }
      }
      return needFresh ? Math.min(fresh, index) : index;
    }
    return { add, start };
  }

  // Keep the latest feasible prefix both with and without a fresh row. An
  // unrelated newly arrived row must never reopen a historic occurrence.
  function chains(plan, events, b) {
    const last = plan.tests.length - 1;
    const counterA = counter(events.length, plan.rule.threshold);
    const byEnd = events.map((_, i) => i).sort((a, z) => events[a].ev.end - events[z].ev.end || a - z);
    const hits = [];
    if (!last) {
      for (let k = 0; k < byEnd.length; ++k) {
        if (!(k & 255) && b.expired()) break;
        const index = byEnd[k];
        const item = events[index];
        counterA.add(index, item);
        const first = counterA.start(true);
        if (first >= 0 && item.ev.end - events[first].ev.at <= plan.duration) hits.push([index]);
      }
      return hits;
    }
    const best = [];
    const recent = [];
    let completed = 0;
    function retain(set, stage, path) {
      if (path && (!set[stage] || path.first >= set[stage].first)) set[stage] = path;
    }
    for (let index = 0; index < events.length; ++index) {
      if (!(index & 255) && b.expired()) break;
      const item = events[index];
      while (completed < byEnd.length && byEnd[completed] < index && events[byEnd[completed]].ev.end <= item.ev.at) {
        const i = byEnd[completed++];
        const done = events[i];
        counterA.add(i, done);
        if (done.paths) for (const [stage, path, fresh] of done.paths) {
          retain(best, stage, path);
          retain(recent, stage, fresh);
        }
      }
      for (let stage = 1; stage <= last; ++stage) {
        if (!(item.mask & (1 << stage))) continue;
        const extend = needFresh => {
          const prefix = stage === 1 ? { first: counterA.start(needFresh), tail: [] }
            : (needFresh ? recent : best)[stage - 1];
          if (!prefix || prefix.first < 0 || item.ev.end - events[prefix.first].ev.at > plan.duration) return null;
          return { first: prefix.first, tail: [...prefix.tail, index] };
        };
        const path = extend(false);
        if (!path) continue;
        const fresh = item.ev.fresh ? path : extend(true);
        if (stage === last) {
          if (fresh) hits.push(fresh.tail);
        } else {
          (item.paths ??= []).push([stage, path, fresh]);
        }
      }
    }
    return hits;
  }

  // When the evidence budget is tight, keep a witness for every required
  // step, its threshold, account attribution and a newly inserted event.
  // If even that will not fit, emit() rejects the result and warns.
  function evidence(rule, eligible, firstN, last, sameAccount, slots) {
    if (eligible.length <= slots) return eligible;
    const chosen = new Set(eligible.slice(firstN));
    chosen.add(last);
    if (![...chosen].some(r => r.ev.fresh)) chosen.add(eligible.find(r => r.ev.fresh));
    const seen = new Set();
    let remaining = rule.threshold;
    let account = sameAccount >= 3 ? 3 : 0;
    function keep(item) {
      chosen.add(item);
      if (item.distinct) {
        for (const value of item.distinct) seen.add(value);
        remaining = rule.threshold - seen.size;
      } else remaining -= item.amount;
      if (account > 0) account -= item.ev.users?.get(last.row.username) ?? 0;
    }
    for (let i = 0; i < firstN; ++i) if (chosen.has(eligible[i])) keep(eligible[i]);
    for (let i = 0; i < firstN && account > 0; ++i) {
      const item = eligible[i];
      if (!chosen.has(item) && item.ev.users?.has(last.row.username)) keep(item);
    }
    for (let i = 0; i < firstN && remaining > 0; ++i) {
      const item = eligible[i];
      if (chosen.has(item) || item.distinct?.every(value => seen.has(value))) continue;
      keep(item);
    }
    for (let i = 0; i < firstN && chosen.size < slots; ++i) chosen.add(eligible[i]);
    return eligible.filter(item => chosen.has(item));
  }

  function occurrence(plan, bucket, tail, b) {
    const { rule } = plan;
    const { group, key, events } = bucket;
    const last = events[tail.at(-1)];
    const fence = events[tail[0]];
    const start = last.ev.end - plan.duration;
    const eligible = [];
    const distinct = new Set();
    let total = 0;
    let sameAccount = 0;
    // Keep every relevant time-bounded observation, including the ones that
    // contributed to a threshold before this batch. Never charge the last
    // source for all observations when the rule is grouped by a wider key.
    let lo = 0, hi = events.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (events[mid].ev.at < start) lo = mid + 1;
      else hi = mid;
    }
    const ordered = rule.steps.length > 1;
    for (let i = lo; i < events.length; ++i) {
      const current = events[i];
      if (ordered ? i >= tail[0] : current.ev.at > last.ev.end) break;
      if (!(current.mask & 1)) continue;
      if (ordered ? current.ev.end > fence.ev.at
        : (current.ev.end > last.ev.end || (current.ev.end === last.ev.end && i > tail[0]))) continue;
      eligible.push(current);
      total += current.amount;
      if (current.distinct) for (const v of current.distinct) distinct.add(v);
      if (rule === sshRule && last.row.username) sameAccount += current.ev.users?.get(last.row.username) ?? 0;
    }
    const count = rule.distinct ? distinct.size : total;
    if (count < rule.threshold) return;
    const firstN = eligible.length;
    if (ordered) for (const index of tail) eligible.push(events[index]);
    if (!eligible.some(r => r.ev.fresh)) return;

    const one = field => {
      const value = eligible[0].row[field];
      return present(value) && eligible.every(e => e.row[field] === value) ? value : null;
    };
    const ssh = rule === sshRule;
    const src = one('src_ip');
    const username = ssh ? last.row.username || null : one('username');
    const fingerprint = ssh ? 'ssh_comp:' + last.row.server_id + ':' + src + ':' + (username || '')
      : 'custom:' + (rule.id ?? 'preview') + ':v' + rule.version + ':' + key;
    let reason = 'Порог — ' + rule.threshold + '. '
      + (rule.distinct ? 'Разных значений ' + rule.distinct : 'Событий первого шага')
      + ' за ' + rule.window_sec + ' с — ' + count + '. Группировка по ' + rule.group_by.join(', ') + '.';
    if (ordered) reason += ' Шагов по порядку — ' + rule.steps.length + '.';
    if (ssh) {
      reason = 'Ошибок с этого IP за 30 минут до входа — ' + total + '. '
        + (sameAccount ? 'Из них для той же учётной записи — ' + sameAccount + '.' : 'Совпал только IP.');
      if (sameAccount < 3) reason += ' За общим адресом могут быть разные пользователи.';
    }
    const proof = evidence(rule, eligible, firstN, last, sameAccount, b.linkSlots());
    if (proof.length < eligible.length) {
      b.warn('Часть записей не вошла в доказательства из-за предела числа связей');
      reason += ' В доказательствах ' + proof.length + ' из ' + eligible.length + ' записей.';
    }
    const serverIds = [...new Set(eligible.map(item => item.row.server_id))];
    b.emit({
      rule_id: plan.id, version: rule.version, fingerprint, server_id: last.row.server_id, server_ids: serverIds,
      severity: ssh && sameAccount < 3 ? 'high' : rule.severity,
      title: ssh ? rule.name + ' (' + src + ')' : rule.name,
      description: reason, reason, src_ip: src, username, process_name: ssh ? 'sshd' : one('process_name'),
      mitre_tactic: rule.mitre_tactic, mitre_technique: rule.mitre_technique, notify_tg: rule.notify_tg,
      count, sample_event_id: last.row.id, event_ids: proof.map(item => item.row.id),
      ...(proof.length < eligible.length ? { evidence_truncated: true } : {}),
      first_ts: iso(eligible[0].ev.at), last_ts: iso(last.ev.end), group,
    });
  }

  function evaluate(plan, b) {
    for (const bucket of plan.groups.values()) {
      if (b.expired()) break;
      const events = bucket.events;
      if (events.length < plan.tests.length) continue;
      if (plan.rule.threshold > 1 && events.reduce((n, e) => n + (e.mask & 1 ? e.amount : 0), 0) < plan.rule.threshold) continue;
      events.sort((a, z) => a.ev.at - z.ev.at || a.ev.end - z.ev.end || a.row.id - z.row.id);
      const hits = chains(plan, events, b);
      hits.sort((a, z) => events[z.at(-1)].ev.end - events[a.at(-1)].ev.end || z.at(-1) - a.at(-1));
      const covered = new Map();
      for (const tail of hits) {
        if (b.expired()) break;
        const last = events[tail.at(-1)];
        const key = plan.rule === sshRule ? last.row.username : '';
        if (last.ev.end >= (covered.get(key) ?? Infinity)) continue;
        occurrence(plan, bucket, tail, b);
        covered.set(key, last.ev.end - plan.duration);
      }
    }
  }

  function finish(b) {
    b.result.matches.sort((a, z) => z.last_ts.localeCompare(a.last_ts) || z.sample_event_id - a.sample_event_id);
    return b.result;
  }

  function match(inserted, rules = [], options = {}) {
    if (!Array.isArray(inserted) || !Array.isArray(rules)) invalid('Ожидаются пакеты событий и правил');
    const b = budget(options, false);
    const incoming = new Set();
    const rows = [];
    const byType = new Map();
    for (const raw of inserted) {
      if (!b.canRead() || !b.consume(raw)) break;
      if (incoming.has(raw.id) || !liveOrigins.includes(raw.origin) || raw.suppressed) continue;
      incoming.add(raw.id);
      const event = eventInfo(raw, true, b);
      if (event) {
        rows.push(event);
        const type = lower(raw.event_type);
        if (!byType.has(type)) byType.set(type, []);
        byType.get(type).push(event);
      }
    }
    const classifyNew = plan => {
      const sources = plan.types ? Array.from(plan.types, key => byType.get(key) ?? []) : [rows];
      for (const source of sources) for (const ev of source) {
        if (!b.canClassify()) return plan;
        classify(plan, ev, b, options.exclude);
      }
      return plan;
    };
    if (options.ssh !== false && (byType.has('ssh_login') || byType.has('ssh_failed'))) {
      const ssh = classifyNew(compile(sshRule));
      sshHistory(ssh, incoming, b, options.exclude);
      evaluate(ssh, b);
    }
    const complex = [];
    let enabled = 0;
    for (const raw of rules) {
      if (raw?.enabled === false || raw?.enabled === 0) continue;
      if (++enabled > b.maxRules) {
        b.warn('Достигнут предел числа активных правил');
        break;
      }
      if (!b.canClassify()) break;
      let rule;
      try { rule = normalize(raw); }
      catch (err) {
        b.warn('Правило ' + (Number.isSafeInteger(raw?.id) ? '№' + raw.id : 'без номера') + ' пропущено. ' + err.message);
        continue;
      }
      const plan = classifyNew(compile(rule));
      if (!plan.groups.size) continue;
      if (plan.history) complex.push(plan);
      else evaluate(plan, b);
    }
    for (const byIp of [true, false]) {
      const plans = complex.filter(p => p.rule.group_by.includes('src_ip') === byIp);
      liveHistory(plans, incoming, b, options.exclude);
    }
    for (const plan of complex) evaluate(plan, b);
    return finish(b);
  }

  function range(options = {}) {
    const date = (value, fallback) => {
      if (value == null || value === '') return fallback;
      if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:T(?:[01]\d|2[0-3]):\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2}))?$/.test(value)) {
        invalid('Укажите дату в ISO 8601 с часовым поясом');
      }
      const time = Date.parse(value);
      const day = value.slice(0, 10);
      if (!Number.isFinite(time) || iso(time).length !== 24 || !iso(Date.parse(day)).startsWith(day)) invalid('Проверьте дату и время');
      return iso(time);
    };
    const from = date(options.from, '0000-01-01T00:00:00.000Z');
    const to = date(options.to, '9999-12-31T23:59:59.999Z');
    if (from > to) invalid('Начало периода позже окончания');
    return { from, to };
  }

  function replay(rule, options = {}) {
    const plan = compile(normalize(rule));
    const b = budget(options, true);
    const origin = options.origin ?? 'live';
    if (!['live', 'import', 'archive'].includes(origin)) invalid('Выберите рабочую историю, импорт или архив');
    const period = range(options);
    const from = Date.parse(period.from), to = Date.parse(period.to);
    const origins = origin === 'live' ? liveOrigins : [origin];
    const imported = imports === true && origin === 'import';
    const batch = options.import_id == null ? null : integer(options.import_id, 'import_id', 1, Number.MAX_SAFE_INTEGER);
    if (batch !== null && !imported) invalid('Пакет доступен только при проверке отдельного журнала импорта');
    const selector = batch === null ? 'origin' : 'batch_id';
    readRows(b, columnsFor([plan], options.exclude), selector, batch === null ? origins : [batch], from, to, row => {
      if (!origins.includes(row.origin) || (row.suppressed && options.include_suppressed !== true)) return;
      const ev = eventInfo(row, true, b);
      if (ev && ev.at >= from && ev.end <= to) classify(plan, ev, b, options.exclude);
    }, imported);
    evaluate(plan, b);
    return finish(b);
  }

  // Deliberately small YAML grammar: indented maps, scalar values, and
  // homogeneous scalar lists. No tags, references, implicit dates, or merges.
  function yaml(source) {
    function split(line, delim) {
      let quote = '', start = 0;
      const out = [];
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (quote) {
          if (c === '\\' && quote === '"') ++i;
          else if (c === "'" && quote === "'" && line[i + 1] === "'") ++i;
          else if (c === quote) quote = '';
        } else if (c === '"' || c === "'") quote = c;
        else if (c === delim) {
          if (delim === '#' && (i === 0 || line[i - 1] === ' ')) return line.slice(0, i);
          if (delim !== '#') {
            out.push(line.slice(start, i).trim());
            start = i + 1;
          }
        }
      }
      if (quote) invalid('Sigma YAML содержит незакрытую кавычку');
      if (delim === '#') return line;
      out.push(line.slice(start).trim());
      return out;
    }

    function scalar(input) {
      if (!input || input.length > 1024) invalid('Некорректное значение Sigma YAML');
      if (input.startsWith('"')) {
        try {
          const value = JSON.parse(input);
          if (typeof value === 'string') return value;
        } catch { /* Invalid double-quoted string. */ }
        invalid('Проверьте двойные кавычки Sigma YAML');
      }
      if (input.startsWith("'")) {
        if (!/^'(?:[^']|'')*'$/.test(input)) invalid('Проверьте одинарные кавычки Sigma YAML');
        return input.slice(1, -1).replaceAll("''", "'");
      }
      if (/^[!&*{}[\]|>@%`~]|^-(?: |$)|:(?: |$)|^(?:true|false|null|yes|no|on|off)$/i.test(input)) {
        invalid('Неподдерживаемая конструкция Sigma YAML');
      }
      if (/^-?(?:0|[1-9]\d*)$/.test(input)) return Number(input);
      return input;
    }

    const lines = [];
    for (const raw of source.split(/\r?\n/)) {
      if (raw.includes('\t') || raw.length > 1024 || lines.length >= 256) invalid('Проверьте длину строк и пробелы в Sigma YAML');
      const line = split(raw, '#').trimEnd();
      if (!line || (!lines.length && line === '---')) continue;
      const body = line.trimStart();
      lines.push({ body, indent: line.length - body.length });
    }
    if (lines.at(-1)?.body === '...') lines.pop();
    let pos = 0;
    function parse(indent, depth) {
      if (depth > 4 || lines[pos]?.indent !== indent) invalid('Проверьте вложенность Sigma YAML');
      const list = lines[pos].body.startsWith('- ');
      const obj = list ? [] : Object.create(null);
      while (pos < lines.length && lines[pos].indent === indent) {
        const { body } = lines[pos++];
        if (list) {
          if (!body.startsWith('- ')) invalid('Ожидается список значений Sigma YAML');
          obj.push(scalar(body.slice(2).trim()));
        } else {
          const pair = /^([a-zA-Z_][a-zA-Z0-9._|-]*):(?: +(.+))?$/.exec(body);
          if (!pair || ['__proto__', 'prototype', 'constructor'].includes(pair[1]) || Object.hasOwn(obj, pair[1])) {
            invalid('Проверьте ключи и повторы в Sigma YAML');
          }
          const [, key, value] = pair;
          if (!value) {
            if (!(lines[pos]?.indent > indent)) invalid('Нет значения поля Sigma YAML');
            obj[key] = parse(lines[pos].indent, depth + 1);
          } else if (value.startsWith('[') && value.endsWith(']')) {
            obj[key] = split(value.slice(1, -1), ',').map(scalar);
          } else obj[key] = scalar(value);
        }
      }
      return obj;
    }
    const result = parse(0, 0);
    if (pos !== lines.length) invalid('Проверьте отступы Sigma YAML');
    return result;
  }

  function sigmaJSON(source) {
    let result;
    try { result = JSON.parse(source); }
    catch { invalid('Некорректный JSON правила Sigma'); }
    // JSON.parse alone quietly replaces earlier values of duplicate keys.
    const stack = [];
    for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}]/g)) {
      if (token[0] === '{') stack.push(new Set());
      else if (token[0] === '}') stack.pop();
      else if (/^\s*:/.test(source.slice(token.index + token[0].length))) {
        const name = JSON.parse(token[0]);
        if (stack.at(-1)?.has(name)) invalid('Повторяющийся ключ в Sigma JSON');
        stack.at(-1)?.add(name);
      }
    }
    return result;
  }

  function sigma(input) {
    if (typeof input === 'string') {
      if (input.length > 32768) invalid('Правило Sigma превышает 32 768 символов');
      const source = input.trim();
      input = source.startsWith('{') ? sigmaJSON(source) : yaml(source);
    }
    const header = ['title', 'id', 'name', 'status', 'description', 'author', 'references', 'date', 'modified',
      'tags', 'level', 'fields', 'license', 'falsepositives', 'taxonomy', 'logsource', 'detection'];
    if (!isMap(input) || Object.keys(input).some(k => !header.includes(k))
      || (Object.hasOwn(input, 'taxonomy') && input.taxonomy !== 'sigma')) invalid('Неподдерживаемый заголовок Sigma');
    const { logsource: source, detection } = input;
    if (!isMap(source) || Object.keys(source).some(k => !['product', 'service', 'category', 'definition'].includes(k))
      || (Object.hasOwn(source, 'product') && source.product !== 'linux')) invalid('Поддерживается источник Linux');
    if (!isMap(detection) || typeof detection.condition !== 'string'
      || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(detection.condition)
      || !Object.hasOwn(detection, detection.condition) || Object.keys(detection).length !== 2
      || !isMap(detection[detection.condition])) invalid('Поддерживается одно условие Sigma с именем выборки');
    const selection = detection[detection.condition];
    if (!Object.keys(selection).length || Object.keys(selection).length > 12) invalid('Проверьте число условий Sigma');
    const aliases = {
      User: 'username', Image: 'file_path', TargetFilename: 'file_path', CommandLine: 'cmdline',
      ProcessName: 'process_name', ProcessId: 'pid', SourceIp: 'src_ip', SourceIP: 'src_ip', SourcePort: 'src_port',
      DestinationIp: 'dst_ip', DestinationIP: 'dst_ip', DestinationPort: 'dst_port', EventType: 'event_type', Message: 'raw_log',
    };
    const step = {};
    for (const [fieldOp, val] of Object.entries(selection)) {
      const [rawField, ...mods] = fieldOp.split('|');
      const field = Object.hasOwn(aliases, rawField) ? aliases[rawField] : rawField;
      const key = [field, ...mods].join('|');
      if (!fields.has(field) || field === 'match_text' || Object.hasOwn(step, key)
        || mods.length > 1 || values(val).length > 16 || values(val).some(v => typeof v === 'string' && /[*?]/.test(v))) {
        invalid('Проверьте поля и модификаторы Sigma. Маски * и ? не поддерживаются');
      }
      step[key] = val;
    }
    const restrict = (key, val) => {
      if (Object.hasOwn(step, key)) {
        const list = values(step[key]);
        if (!list.length || list.some(v => typeof v !== 'string' || !values(val).includes(lower(v)))) {
          invalid('Условие расходится с источником Sigma');
        }
      } else step[key] = val;
    };
    if (Object.hasOwn(step, 'origin')) restrict('origin', 'live');
    restrict('source_origin', 'live');
    const categories = { process_creation: 'exec', network_connection: 'network', file_event: 'fim' };
    if (Object.hasOwn(source, 'category')) {
      if (typeof source.category !== 'string' || !Object.hasOwn(categories, source.category)) invalid('Неизвестная категория Sigma');
      restrict('category', categories[source.category]);
      if (source.category === 'network_connection') restrict('event_type', 'net_connect');
      if (source.category === 'process_creation') restrict('event_type', ['execve', 'suspicious_exec']);
      if (source.category === 'file_event') restrict('event_type', ['fim_created', 'fim_modified', 'fim_deleted']);
    }
    if (Object.hasOwn(source, 'service')) {
      if (source.service !== 'sshd') invalid('Поддерживается служба sshd');
      restrict('category', 'ssh');
      restrict('process_name', 'sshd');
    }
    if (!source.product && !source.category && !source.service) invalid('Укажите источник Sigma');
    if (input.level !== undefined && !['informational', 'low', 'medium', 'high', 'critical'].includes(input.level)) {
      invalid('Неизвестная критичность Sigma');
    }
    const tags = input.tags ?? [];
    if (!Array.isArray(tags) || tags.length > 64 || tags.some(t => typeof t !== 'string')) invalid('Некорректные теги Sigma');
    const technique = tags.find(t => /^attack\.t\d{4}(?:\.\d{3})?$/i.test(t))?.slice(7).toUpperCase();
    return normalize({
      name: input.title, severity: input.level === 'informational' ? 'info' : input.level,
      enabled: false, notify_tg: false, steps: [step], mitre_technique: technique,
    });
  }

  return { normalize, sigma, templates, match, replay, range };
}

// Shared by the live caller, the read-only retry worker and the standalone tool.
function sirenaIpv4Bits(input) {
  const parts=String(input||'').split('.');
  if(parts.length!==4)return null;
  let value=0n;
  for(const part of parts) {
    if(!/^\d{1,3}$/.test(part))return null;
    const n=Number(part);
    if(n>255)return null;
    value=(value<<8n)+BigInt(n);
  }
  return {version:4,bits:value,width:32};
}
function sirenaIpv6Bits(input) {
  let text=String(input||'');
  if(!text||text.includes('%'))return null;
  if(text.includes('.')) {
    const at=text.lastIndexOf(':');
    if(at<0)return null;
    const v4=sirenaIpv4Bits(text.slice(at+1));
    if(!v4)return null;
    const n=Number(v4.bits);
    text=text.slice(0,at)+':'+((n>>>16)&65535).toString(16)+':'+(n&65535).toString(16);
  }
  const halves=text.split('::');
  if(halves.length>2)return null;
  const parseHalf=part=>!part?[]:part.split(':').map(x=>{
    if(!/^[0-9a-fA-F]{1,4}$/.test(x))return null;
    return parseInt(x,16);
  });
  const head=parseHalf(halves[0]),tailParts=parseHalf(halves[1]||'');
  if(!head||!tailParts||head.some(x=>x==null)||tailParts.some(x=>x==null))return null;
  if(halves.length===1&&head.length!==8)return null;
  if(head.length+tailParts.length>8)return null;
  const zeros=Array(8-head.length-tailParts.length).fill(0);
  const groups=halves.length===1?head:[...head,...zeros,...tailParts];
  if(groups.length!==8)return null;
  let value=0n;
  for(const group of groups)value=(value<<16n)+BigInt(group);
  return {version:6,bits:value,width:128};
}
function sirenaIpBits(input) {
  return sirenaIpv4Bits(input)||sirenaIpv6Bits(input);
}
function sirenaCanonIp(parsed) {
  if(parsed.version===4) {
    const n=Number(parsed.bits);
    return [(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join('.');
  }
  const groups=[];
  for(let i=0;i<8;i++)groups.push(Number((parsed.bits>>BigInt((7-i)*16))&0xffffn).toString(16));
  let bestAt=-1,bestLen=0;
  for(let i=0;i<8;) {
    if(groups[i]!=='0'){i++;continue;}
    let end=i;
    while(end<8&&groups[end]==='0')end++;
    if(end-i>bestLen){bestAt=i;bestLen=end-i;}
    i=end;
  }
  if(bestLen<2)return groups.join(':');
  const left=groups.slice(0,bestAt).join(':'),right=groups.slice(bestAt+bestLen).join(':');
  return left+'::'+right;
}
export function sirenaNormalizeIpOrCidr(input) {
  const text=String(input||'').trim();
  if(!text||text.length>80)return null;
  const [addr,prefixText,extra]=text.split('/');
  if(extra!==undefined)return null;
  const parsed=sirenaIpBits(addr);
  if(!parsed)return null;
  if(prefixText===undefined)return sirenaCanonIp(parsed);
  if(!/^\d+$/.test(prefixText))return null;
  const prefix=Number(prefixText);
  const min=parsed.version===4?8:16,max=parsed.version===4?32:128;
  if(prefix<min||prefix>max)return null;
  const shift=BigInt(parsed.width-prefix);
  const network=(parsed.bits>>shift)<<shift;
  return sirenaCanonIp({...parsed,bits:network})+'/'+prefix;
}
function sirenaIpMatches(value,pattern) {
  const ip=sirenaIpBits(value);
  if(!ip)return false;
  const [addr,prefixText]=String(pattern).split('/');
  const network=sirenaIpBits(addr);
  if(!network||network.version!==ip.version)return false;
  if(prefixText===undefined)return ip.bits===network.bits;
  const prefix=Number(prefixText);
  const shift=BigInt(ip.width-prefix);
  return (ip.bits>>shift)===(network.bits>>shift);
}

// Shared by the live caller and the read-only retry worker.
export function sirenaExclusionMatches(ex, serverId, item, ruleId = null) {
  if (ex.server_id !== null && ex.server_id !== undefined && Number(ex.server_id) !== Number(serverId)) return false;
  if (ex.rule_id && ruleId !== null && ex.rule_id !== ruleId) return false;
  if (ex.rule_id && ruleId === null && item.rule_id && ex.rule_id !== item.rule_id) return false;
  if (ex.rule_id && ruleId === null && !item.rule_id) return false;
  if (ex.category && item.category !== ex.category) return false;
  if (ex.event_type && item.event_type !== ex.event_type) return false;
  if (ex.src_ip && !sirenaIpMatches(item.src_ip || '', ex.src_ip)) return false;
  if (ex.username && (item.username || '') !== ex.username) return false;
  if (ex.process_name && (item.process_name || '') !== ex.process_name) return false;
  if (ex.cmdline_contains && !String(item.cmdline || item.description || '').toLowerCase().includes(ex.cmdline_contains.toLowerCase())) return false;
  if (ex.file_path_contains && !String(item.file_path || item.title || '').toLowerCase().includes(ex.file_path_contains.toLowerCase())) return false;
  if (ex.title_contains && !String(item.title || '').toLowerCase().includes(ex.title_contains.toLowerCase())) return false;
  return true;
}

export function sirenaRuleFilter(skip, bruteId) {
  if (!skip.length) return undefined;
  return (ev, id) => skip.some(ex => sirenaExclusionMatches(ex, ev.server_id, ev,
    id === 'custom_' + bruteId ? 'ssh_bruteforce' : id));
}

// Match one persisted ingestion batch. Retention may remove rows between the
// live pass and the retry; evaluate the remainder without moving the upper
// bound, so later arrivals are never joined into old evidence.
export function sirenaRecheckMatch({ db, detection, ids, active = [], skip = [], bruteId, max_ms = 300 }) {
  const empty = { matches: [], scanned: 0, truncated: false, warnings: [], missing: true };
  if (!Array.isArray(ids) || !ids.length || ids.length > 500 || !ids.every(Number.isSafeInteger)) return empty;
  const rows = db.prepare(`SELECT * FROM plg_sirena_events
    WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id`).all(JSON.stringify(ids));
  if (!rows.length) return empty;
  const result = detection.match(rows, active, {
    max_ms, until_id: Math.max(...ids), exclude: sirenaRuleFilter(skip, bruteId),
  });
  return { ...result, missing: rows.length !== ids.length };
}
