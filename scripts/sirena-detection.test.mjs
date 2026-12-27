import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createSirenaDetection } from '../plugins/sirena/core/detection.mjs';
import { timedDetection } from './sirena-test-clock.mjs';

const ts = seconds => new Date(Date.parse('2026-03-16T00:00:00Z') + Math.round(1000 * seconds)).toISOString();
const ip = '192.0.2.11';
const base = { name: 'Проба', id: 8, version: 3, threshold: 3, window_sec: 60, steps: [{ event_type: 'check' }] };
const fail = { event_type: 'ssh_failed', src_ip: ip, username: 'demo', process_name: 'sshd', category: 'ssh', count: 3 };
const login = { ...fail, event_type: 'ssh_login', count: 1 };

function fixture(t, withSource = false) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  // A standalone archive has no plugin tables other than the normalized events.
  db.exec(`CREATE TABLE plg_sirena_events (
    id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, ts TEXT NOT NULL, end_ts TEXT, ingested_at TEXT,
    category TEXT, event_type TEXT, severity TEXT, title TEXT, summary TEXT, src_ip TEXT, dst_ip TEXT,
    src_port INTEGER, dst_port INTEGER, username TEXT, pid INTEGER, process_name TEXT, cmdline TEXT, file_path TEXT,
    mitre_tactic TEXT, mitre_technique TEXT, count INTEGER, details_json TEXT, raw_log TEXT, actor_key TEXT,
    entity_id TEXT, origin TEXT NOT NULL, suppressed INTEGER NOT NULL, country TEXT, asn INTEGER
    ${withSource ? ',source_origin TEXT' : ''});
    CREATE INDEX idx_plg_sirena_events_ip_ts ON plg_sirena_events(src_ip,ts DESC);
    CREATE INDEX idx_plg_sirena_events_srv_ts ON plg_sirena_events(server_id,ts DESC);
    CREATE INDEX idx_plg_sirena_type_time ON plg_sirena_events(event_type COLLATE NOCASE,ts);
    CREATE INDEX idx_plg_sirena_origin_ts ON plg_sirena_events(origin,ts);`);
  const keys = db.prepare('PRAGMA table_info(plg_sirena_events)').all().map(row => row.name);
  const statement = db.prepare('INSERT INTO plg_sirena_events VALUES(' + keys.map(() => '?').join(',') + ')');
  const get = db.prepare('SELECT * FROM plg_sirena_events WHERE id=?');
  function add(sec, patch = {}) {
    const row = { server_id: 1, ts: ts(sec), count: 1, event_type: 'check', category: 'web', severity: 'info',
      title: 'Проверка', origin: 'live', suppressed: 0, ingested_at: ts(3601 + sec), ...patch };
    const id = statement.run(...keys.map(k => row[k] ?? null)).lastInsertRowid;
    return get.get(id);
  }
  return { db, add, det: createSirenaDetection({ db }) };
}

test('Новые события не занимают лимит отложенной проверки даже в том же окне времени', t => {
  const {add, det} = fixture(t);
  const first = add(1, fail);
  const last = add(20, login);
  for (let i = 0; i < 20; i++) add(10, fail);
  const result = det.match([last], [], {limit: 4, until_id: last.id});
  assert.equal(result.truncated, false);
  assert.deepEqual(result.matches[0].event_ids, [first.id, last.id]);
  assert.equal(result.matches[0].count, 3);
});

test('Простые правила нормализуются без мутаций, версии и источники сохраняются', () => {
  const { normalize, templates } = createSirenaDetection();
  const old = Object.freeze({ id: 15, category: 'web', match_text: 'Ошибка', enabled: 1, notify_tg: 0,
    server_id: null, event_type: null, name: 'Порог', threshold: 2, window_sec: 300, severity: 'high', hit_count: 7 });
  const result = normalize(old);
  assert.deepEqual(result.steps, [{ category: 'web', match_text: 'Ошибка' }]);
  assert.deepEqual(result.group_by, ['server_id']);
  assert.equal(result.version, 1);
  assert.equal(result.id, 15);
  assert.equal(result.enabled, true);
  assert.equal(result.notify_tg, false);
  assert.deepEqual(normalize(result), result);
  assert.equal(normalize({ ...base, server_id: 0 }).server_id, 0);
  assert.equal(normalize({ ...base, server_id: '-8' }).server_id, -8);
  assert.equal(normalize({ ...base, steps: [{ dst_port: '443' }] }).steps[0].dst_port, 443);
  assert.ok(templates().length >= 5);
  for (const rule of templates()) assert.deepEqual(normalize(rule), rule);
  templates()[0].steps[0].event_type = 'changed';
  assert.equal(templates()[0].steps[0].event_type, 'ssh_failed');
});

test('Отказ при неподдерживаемых условиях вместо неявного ослабления правила', () => {
  const { normalize } = createSirenaDetection();
  for (const patch of [
    { name: '' }, { name: 'a\nb' }, { severity: 'unknown' }, { id: -1 }, { enabled: 'false' }, { version: 0 },
    { steps: [] }, { steps: [{}] }, { steps: [{ noSuchField: 'ignored' }] },
    { steps: [{ src_ip: [] }] }, { steps: [{ 'username|regex': 'x' }] }, { steps: [{ 'username|contains|all': ['a', 'b'] }] },
    { steps: [{ 'asn|contains': '5' }] }, { steps: [{ pid: 'NaN' }] }, { steps: [{ dst_port: 65536 }] },
    { steps: [{ 'match_text|neq': 'x' }] }, { steps: [{ severity: 'unsupported' }] },
    { steps: [{ source_origin: 'archive' }] },
    { group_by: ['username', 'username'] }, { group_by: ['cmdline'] }, { distinct: 'unsupported' }, { distinct: false },
    { threshold: 1001 }, { window_sec: 9 }, { window_sec: 86401 }, { query: 'unknown' },
    { event_type: 'other' }, { group_by: ['server_id'], distinct: 'server_id' },
  ]) assert.throws(() => normalize({ ...base, ...patch }), Error, JSON.stringify(patch));
});

test('Порог по группе, доказательства и версия без присваивания чужого IP', t => {
  const { add, det } = fixture(t);
  const rows = [1, 2, 3, 4, 5].map(i => add(i, { src_ip: '192.0.2.' + i }));
  const rule = { ...base, threshold: 5 };
  assert.deepEqual(det.match(rows, [{ ...rule, group_by: ['src_ip'] }]).matches, []);
  const { matches, truncated } = det.match(rows, [rule]);
  assert.equal(truncated, false);
  assert.equal(matches.length, 1);
  const [hit] = matches;
  assert.equal(hit.src_ip, null);
  assert.equal(hit.version, 3);
  assert.equal(hit.rule_id, 'custom_8');
  assert.equal(hit.count, 5);
  assert.deepEqual(hit.group, { server_id: 1 });
  assert.deepEqual(hit.event_ids, [1, 2, 3, 4, 5]);
  assert.equal(hit.sample_event_id, 5);
  assert.equal(hit.first_ts, ts(1));
  assert.equal(hit.last_ts, ts(5));
  assert.match(hit.reason, /5/);
  const v4 = det.match(rows, [{ ...rule, version: 4 }]).matches[0];
  assert.notEqual(v4.fingerprint, hit.fingerprint);
  assert.equal(det.match([add(6, { src_ip: ip, count: 5 })], [{ ...rule, group_by: ['src_ip'] }]).matches[0].src_ip, ip);
  assert.deepEqual(det.match([add(7, { count: 5 })], [{ ...rule, group_by: ['src_ip'] }]).matches, []);
});

test('Поддержка прежнего буквального match_text, Unicode, % и _ без LIKE', t => {
  const { add, det } = fixture(t);
  const rule = { id: 3, name: 'Текст', match_text: 'ошибка_%', threshold: 2 };
  for (const [title, hits] of [['ОшибкаXYZ', 0], ['ОШИБКА_%', 0], ['Ошибка_%', 1]]) {
    assert.equal(det.match([add(1, { title })], [rule]).matches.length, hits);
  }
  const ev = add(2, { raw_log: 'ОШИБКА_%', title: 'пусто' });
  assert.deepEqual(det.match([ev, ev], [rule]).matches[0].event_ids, [2, 3, 4]);
});

test('Структурированные условия поддерживают AND, OR, отрицание и численные поля', t => {
  const { add, det } = fixture(t);
  const rule = { ...base, threshold: 1, steps: [{
    'country|neq': ['RU', 'US'], 'username|startswith': 'ТЕС', 'process_name|endswith': 'sh', 'raw_log|contains': 'ошиб',
    origin: ['live', 'windows'], dst_port: 443, asn: [64500, 64501], entity_id: 'edge', actor_key: 'user:1',
  }] };
  const sample = { username: 'тест', country: 'DE', asn: 64500, process_name: 'bash', raw_log: 'ОШИБКА', dst_port: 443,
    entity_id: 'edge', actor_key: 'user:1' };
  const good = add(10, sample);
  for (const p of [{ country: null }, { country: 'ru' }, { origin: 'panel' }, { asn: 64502 }, { actor_key: 'user:2' }]) add(10, { ...sample, ...p });
  assert.deepEqual(det.replay(rule).matches[0].event_ids, [good.id]);
  assert.deepEqual(det.replay({ ...rule, steps: [{ 'origin|startswith': 'pa', 'severity|contains': 'nf' }] })
    .matches[0].event_ids, [4]);
});

test('Корреляция SSH при отложенной, перемешанной и повторной доставке', t => {
  for (const delivery of ['normal', 'trailing', 'split']) {
    const { add, det } = fixture(t);
    const aggregate = { ...fail, end_ts: ts(2), details_json: JSON.stringify({ user_counts: { demo: 3 } }) };
    const a = delivery === 'normal' ? add(0, aggregate) : add(17, login);
    const z = delivery === 'normal' ? add(17, login) : add(0, aggregate);
    const result = det.match(delivery === 'split' ? [z] : [z, a, a]);
    assert.deepEqual(result.warnings, []);
    assert.equal(result.matches.length, 1);
    const [hit] = result.matches;
    assert.equal(hit.rule_id, 'ssh_compromise_suspected');
    assert.equal(hit.fingerprint, 'ssh_comp:1:' + ip + ':demo');
    assert.equal(hit.severity, 'critical');
    assert.equal(hit.count, 3);
    assert.deepEqual(hit.event_ids, delivery === 'normal' ? [a.id, z.id] : [z.id, a.id]);
    assert.equal(hit.first_ts, ts(0));
    assert.equal(hit.last_ts, ts(17));
    assert.equal(hit.sample_event_id, delivery === 'normal' ? z.id : a.id);
    // There is a historic match, but the new failure happened after this login.
    assert.equal(det.match([add(25, fail)]).matches.length, 0);
  }
});

test('Старое время выпуска агрегата SSH сохраняет порядок реальных событий', t => {
  const { add, det } = fixture(t);
  const success = add(17, login);
  const old = add(19, { ...fail, details_json: JSON.stringify({ first_ts: ts(0), last_ts: ts(2), usernames: ['demo'] }) });
  const hit = det.match([old]).matches[0];
  assert.equal(hit.first_ts, ts(0));
  assert.equal(hit.last_ts, ts(17));
  assert.equal(hit.sample_event_id, success.id);
  assert.equal(hit.severity, 'critical');
});

test('Свежий вход из другого окна не скрывает отложенную ошибку со знакомого IP', t => {
  const { det, add } = fixture(t);
  const past = add(15, login);
  const late = add(7, fail);
  const other = add(5000, login);
  const { matches, truncated } = det.match([other, late]);
  assert.equal(truncated, false);
  assert.deepEqual(matches.map(hit => hit.event_ids), [[late.id, past.id]]);
});

test('Не засчитывать будущие попытки и частично пересекающиеся временные окна', t => {
  const { det, add } = fixture(t);
  const success = add(1800, login);
  for (const data of [
    add(1798, { ...fail, end_ts: ts(1801) }), add(-0.001, fail), add(1800.001, fail),
    add(1, { ...fail, server_id: 2 }), add(1, { ...fail, src_ip: '192.0.2.12' }),
    add(1, { ...fail, origin: 'import' }), add(1, { ...fail, suppressed: 1 }),
  ]) assert.deepEqual(det.match([data]).matches, []);
  assert.deepEqual(det.match([success]).matches, []);
  add(0, { ...fail, end_ts: ts(0.1) });
  const [hit] = det.match([success]).matches;
  assert.equal(hit.count, 3);
  assert.deepEqual(hit.event_ids, [9, 1]);
  assert.deepEqual(det.match([success], [], { ssh: false }).matches, []);
});

test('Один IP за NAT не подтверждает логин, явные счётчики учитываются раздельно', t => {
  const { det, add } = fixture(t);
  const group = { ...base, steps: [{ event_type: 'ssh_failed' }], group_by: ['server_id', 'username'] };
  add(0, { ...fail, count: 8, details_json: JSON.stringify({ user_counts: { demo: 2, other: 6 } }) });
  const a = add(4, login);
  assert.equal(det.match([a]).matches[0].severity, 'high');
  const [hit] = det.replay(group).matches;
  assert.deepEqual(hit.group, { server_id: 1, username: 'other' });
  assert.equal(hit.count, 6);
  assert.equal(det.replay({ ...group, steps: [{ event_type: 'ssh_failed', username: 'demo' }] }).matches.length, 0);
  const k = add(2, { ...fail, count: 1 });
  assert.equal(det.match([k]).matches[0].severity, 'critical');
  const active = { ...det.templates()[0], id: 1, enabled: true };
  assert.equal(det.match([k], [active], { ssh: false }).matches[0].count, 3);
  assert.deepEqual(det.replay({ ...group, distinct: 'username', group_by: ['server_id'], threshold: 2 }).matches[0].count, 2);
});

test('Старый смешанный агрегат SSH, а также недостоверные счётчики не доказывают одну запись', t => {
  for (const details of [{ usernames: ['demo','other'] }, { user_counts: { demo: 4 } },
    { user_counts: { demo: 1 }, unattributed_count: 2 }, { user_counts: {} }, { truncated: true }]) {
    const { det, add } = fixture(t);
    add(1, { ...fail, details_json: JSON.stringify(details) });
    assert.equal(det.match([add(4, login)]).matches[0].severity, 'high');
  }
});

test('Исключение отдельного логина из смешанного агрегата не скрывает остальные попытки', t => {
  const { det, add } = fixture(t);
  const a = add(1, { ...fail, count: 5, details_json: JSON.stringify({ user_counts: { demo: 3, other: 2 } }) });
  const z = add(4, { ...login, username: 'other' });
  const exclude = row => row.event_type === 'ssh_failed' && row.username === 'demo';
  assert.equal(det.match([z]).matches[0].count, 5);
  assert.deepEqual(det.match([z], [], { exclude }).matches, []);
  const rule = { ...base, threshold: 1, group_by: ['username'], steps: [{ event_type: 'ssh_failed' }] };
  for (const result of [det.match([a], [rule], { exclude }), det.replay(rule, { exclude })]) {
    assert.deepEqual(result.matches.map(hit => [hit.username, hit.count]), [['other', 2]]);
  }
});

test('Разные хосты, отложенная ступень, вложенные задержки и скользящее окно без сброса на границе минут', t => {
  const { det, add } = fixture(t);
  const x = { actor_key: 'acc:demo', src_ip: ip };
  const chain = { ...base, threshold: 2, window_sec: 10, distinct: 'server_id', group_by: ['actor_key'],
    steps: [{ event_type: 'check' }, { event_type: 'review' }, { event_type: 'finish' }] };
  const a = add(59, { ...x, count: 10, server_id: 1 });
  const a2 = add(60, { ...x, count: 12, server_id: 1 });
  const c = add(68, { ...x, event_type: 'finish', server_id: -1, origin: 'windows' });
  const b = add(62, { ...x, event_type: 'review', server_id: 0, origin: 'panel' });
  assert.deepEqual(det.match([b, a2, c], [chain]).matches, []);
  const late = add(61, { ...x, server_id: 2 });
  const [hit] = det.match([late], [chain]).matches;
  assert.equal(hit.count, 2);
  assert.deepEqual(hit.event_ids, [a.id, a2.id, late.id, b.id, c.id]);
  assert.deepEqual(hit.server_ids, [1, 2, 0, -1]);
  assert.deepEqual(hit.group, { actor_key: 'acc:demo' });
  assert.deepEqual(det.replay(chain).matches, [hit]);
  assert.deepEqual(det.match([add(64, { ...x, actor_key: 'acc:other', event_type: 'review' })], [chain]).matches, []);
  assert.deepEqual(det.match([add(70, { ...x, event_type: 'review' })], [chain]).matches, []);
  assert.deepEqual(det.replay({ ...chain, server_id: 1 }).matches, []);
});

test('Одно событие не может одновременно выполнить несколько шагов', t => {
  const { det, add } = fixture(t);
  const chain = { ...base, threshold: 1, steps: Array(5).fill({ category: 'web' }) };
  const rows = [0, 0, 1, 2].map(n => add(n));
  assert.deepEqual(det.match(rows, [chain]).matches, []);
  assert.deepEqual(det.match([add(4)], [chain]).matches[0].event_ids, [1, 2, 3, 4, 5]);
  assert.deepEqual(det.replay(chain, { from: ts(0.1) }).matches, []);
});

test('Старая цепочка не переоткрывается из-за свежего события за пределами эпизода', t => timedDetection(() => {
  const { det, add } = fixture(t);
  const chain = { ...base, threshold: 1, window_sec: 10,
    steps: [{ event_type: 'check' }, { event_type: 'review' }, { event_type: 'done' }] };
  const a = add(10), b = add(14, { event_type: 'review' }), c = add(16, { event_type: 'done' });
  function matches(event) {
    const result = det.match([event], [chain]);
    assert.equal(result.truncated, false);
    return result.matches;
  }
  assert.deepEqual(matches(add(15)), []);
  assert.deepEqual(matches(add(5)), []);
  const row = add(13, { event_type: 'review' });
  assert.deepEqual(matches(row)[0].event_ids, [a.id, row.id, c.id]);
  assert.deepEqual(matches(a)[0].event_ids, [a.id, b.id, c.id]);
}));

test('События с разных машин не смешиваются автоматически', t => {
  const { det, add } = fixture(t);
  const rows = [1,2,3].map(server_id => add(server_id, { server_id, src_ip: ip }));
  assert.deepEqual(det.match(rows, [base]).matches, []);
  const cross = { ...base, group_by: ['src_ip'], distinct: 'server_id' };
  const [hit] = det.match([rows[2]], [cross]).matches;
  assert.equal(hit.count, 3);
  assert.deepEqual(hit.server_ids, [1,2,3]);
  assert.deepEqual(hit.event_ids, [1,2,3]);
});

test('Приём из архива и импорта возможен только в отдельных чтениях, без записи в базу', t => {
  const { det, db, add } = fixture(t);
  const trusted = add(0, { count: 2 });
  const imported = add(1, { origin: 'import', count: 4 });
  const archived = add(1, { origin: 'archive', count: 5 });
  const suppressed = add(2, { suppressed: 1, count: 6 });
  const rows = [trusted, imported, archived, suppressed];
  db.exec('PRAGMA query_only=ON');
  assert.deepEqual(det.match(rows, [base]).matches, []);
  assert.deepEqual(det.replay(base).matches, []);
  for (const [origin, count, eventId] of [['import',4,imported.id],['archive',5,archived.id]]) {
    const replay = det.replay({ ...base, enabled: false }, { origin });
    assert.equal(replay.scanned, 1);
    assert.deepEqual(replay.matches[0].event_ids, [eventId]);
    assert.equal(replay.matches[0].count, count);
  }
  assert.equal(det.replay(base, { include_suppressed: true }).matches[0].count, 8);
  assert.throws(() => det.replay(base, { origin: 'all' }));
  assert.throws(() => det.replay(base, { from: ts(3), to: ts(2) }));
  assert.throws(() => det.replay(base, { to: '2026-03-16T02:00:00' }));
  assert.throws(() => det.replay(base, { limit: 50001 }));
  assert.equal(det.replay(base, { origin: 'import', from: '2026-03-16T01:00:01+01:00', to: ts(1) }).matches.length, 1);
  assert.equal(det.replay(base, { origin: 'archive', to: ts(0.99) }).matches.length, 0);
});

test('Одинаковые границы UTC применяются до извлечения архивов и при повторной проверке', () => {
  const { range } = createSirenaDetection();
  assert.deepEqual(range({ from: '2026-03-16T03:00:00+03:00', to: '2026-03-16T00:01Z' }), { from: ts(0), to: ts(60) });
  assert.equal(range({ from: '2026-03-16' }).from, ts(0));
  assert.deepEqual(range(range()), range());
  for (const from of ['2026-02-29', '2026-03-16T24:00Z', '2026-03-16T00:01', '2026-04-31T12:00Z', 12345]) {
    assert.throws(() => range({ from }));
  }
});

test('Отдельный журнал импорта и выбранный пакет не попадают в живые дела даже при совпадающих ID', t => {
  const { db, add, det } = fixture(t);
  const { sql } = db.prepare("SELECT sql FROM sqlite_master WHERE name='plg_sirena_events'").get();
  db.exec(sql.replace('plg_sirena_events (', 'plg_sirena_import_events (batch_id INTEGER,') + `;
    CREATE INDEX idx_import_origin ON plg_sirena_import_events(origin,ts);
    CREATE INDEX idx_import_batch ON plg_sirena_import_events(batch_id,ts);`);
  add(0, { count: 2 });
  add(1, { origin: 'import', count: 4 });
  add(2, { origin: 'import', count: 5 });
  db.exec(`INSERT INTO plg_sirena_import_events SELECT (id > 2) + 1, * FROM plg_sirena_events;
    DELETE FROM plg_sirena_events WHERE id > 1;
    PRAGMA query_only=ON`);
  const queries = [];
  const engine = createSirenaDetection({ imports: true, db: { prepare(stmt) {
    queries.push(stmt);
    return db.prepare(stmt);
  } } });
  assert.deepEqual(engine.replay(base).matches, []);
  assert.deepEqual(det.replay(base, { origin: 'import' }).matches, []);
  assert.deepEqual(engine.replay(base, { origin: 'import' }).matches[0].event_ids, [2,3]);
  for (const [import_id, id] of [[1,2], [2,3]]) {
    assert.deepEqual(engine.replay(base, { origin: 'import', import_id }).matches[0].event_ids, [id]);
  }
  assert.throws(() => det.replay(base, { origin: 'import', import_id: 1 }));
  assert.throws(() => engine.replay(base, { origin: 'archive', import_id: 1 }));
  assert.throws(() => engine.replay(base, { origin: 'import', import_id: 'any' }));
  for (const query of queries) checkPlan(db, query);
});

test('Отключённые правила и исключения не подмешивают ответы из истории', t => {
  const { det, add } = fixture(t);
  add(0, { count: 2, title: 'Плановая проверка' });
  const ev = add(1);
  const excluded = (row, id) => id === 'custom_8' && row.title === 'Плановая проверка';
  assert.deepEqual(det.match([ev], [{ ...base, enabled: 0 }]).matches, []);
  assert.deepEqual(det.match([ev], [base], { exclude: excluded }).matches, []);
  assert.deepEqual(det.replay(base, { exclude: excluded }).matches, []);
  assert.equal(det.match([ev], [base]).matches.length, 1);
  assert.equal(det.match([ev], [{ ...base, id: 33 }], { exclude: excluded }).matches.length, 1);
  assert.ok(det.match([ev], [{ ...base, threshold: -1 }]).warnings.length);
});

test('Ограничения количества строк, правил, результатов и доказательств видны вызывающему коду', t => {
  const { db, add } = fixture(t);
  const rows = [0, 2, 4, 6].map(i => add(i, { src_ip: '192.0.2.' + (10 + i) }));
  for (const limits of [{ limit: 2 }, { max_matches: 1 }, { max_links: 2 }, { max_candidates: 2 }]) {
    const det = createSirenaDetection({ db, limits });
    const data = det.replay({ ...base, threshold: 1, group_by: ['src_ip'] });
    assert.ok(data.truncated);
    assert.ok(data.warnings[0]);
    assert.ok(data.matches.length <= 2);
    assert.ok(data.scanned <= (limits.limit ?? 4));
  }
  const det = createSirenaDetection({ db, limits: { max_rules: 1 } });
  assert.ok(det.match(rows, [base, { ...base, id: 9 }]).truncated);
  assert.equal(det.replay({ ...base, threshold: 1 }, { limit: 4 }).truncated, false);
  const [partial] = det.replay({ ...base, threshold: 1 }, { limit: 1 }).matches;
  assert.equal(partial.sample_event_id, 4);
  assert.equal(partial.src_ip, null);
  assert.equal(partial.evidence_truncated, true);
  assert.match(partial.reason, /часть исходных событий/);
});

test('Ограничение объёма доказательств сохраняет порог, свежую запись, логин и связь с пользователем', t => {
  const { det, add } = fixture(t);
  for (let i = 0; i < 10; ++i) add(i, { ...fail, username: 'other' });
  const same = add(10, fail);
  const success = add(11, login);
  const result = det.match([success], [], { max_links: 2 });
  assert.ok(result.truncated);
  const [hit] = result.matches;
  assert.ok(hit.evidence_truncated);
  assert.equal(hit.count, 33);
  assert.deepEqual(hit.event_ids, [same.id, success.id]);
  assert.equal(hit.severity, 'critical');
  assert.match(hit.reason, /2 из 12/);
  const short = det.match([success], [], { max_links: 1 });
  assert.ok(short.truncated);
  assert.deepEqual(short.matches, []);
  const step = add(16, { event_type: 'review' });
  const chain = { ...base, threshold: 2, distinct: 'username', steps: [{ event_type: 'ssh_failed' }, { event_type: 'review' }] };
  const replay = det.match([same], [chain], { ssh: false, max_links: 3 });
  assert.ok(replay.truncated);
  assert.deepEqual(replay.matches[0].event_ids, [1, same.id, step.id]);
  assert.deepEqual(det.match([same], [chain], { ssh: false, max_links: 2 }).matches, []);
});

test('Остановка при превышении бюджета времени сообщается в результате', t => {
  const { det, add } = fixture(t);
  add(1);
  add(2);
  let time = 0;
  t.mock.method(performance, 'now', () => ++time);
  assert.ok(det.replay(base, { max_ms: 2 }).truncated);
  assert.throws(() => det.replay(base, { max_ms: 1001 }));
});

const sigmaExample = {
  title: 'Запуск процесса',
  logsource: { product: 'linux', category: 'process_creation' },
  detection: {
    selection: { 'Image|endswith': ['/ssh', '/scp'], 'CommandLine|contains': 'host#2' },
    condition: 'selection',
  },
  tags: ['attack.execution', 'attack.t1059.004'],
  level: 'high',
};
const yamlExample = `---
title: Запуск процесса
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/ssh'
      - "/scp"
    CommandLine|contains: 'host#2' # comment
  condition: selection
tags: [attack.execution, attack.t1059.004]
level: high
...`;

test('Выборка Sigma одинаково читается из простого YAML, JSON и объекта', t => {
  const { det, add } = fixture(t);
  const rule = det.sigma(sigmaExample);
  assert.deepEqual(det.sigma(yamlExample), rule);
  assert.deepEqual(det.sigma(JSON.stringify(sigmaExample)), rule);
  assert.equal(rule.mitre_technique, 'T1059.004');
  assert.equal(rule.enabled, false);
  assert.equal(rule.notify_tg, false);
  assert.equal(rule.severity, 'high');
  const relevant = { category: 'exec', event_type: 'execve', file_path: '/usr/bin/ssh', cmdline: 'ssh HOST#2' };
  add(1, relevant);
  add(2, { ...relevant, category: 'network' });
  add(3, { ...relevant, origin: 'windows' });
  add(4, { ...relevant, file_path: '/usr/bin/bash' });
  add(5, { ...relevant, cmdline: 'ssh host#1' });
  add(6, { ...relevant, event_type: 'cron_suspicious' });
  assert.deepEqual(det.replay(rule).matches[0].event_ids, [1]);
  assert.equal(det.sigma({ ...sigmaExample, level: 'informational' }).severity, 'info');
  const service = det.sigma(`title: Вход по SSH
logsource:
    product: linux
    service: sshd
detection:
    login:
        event_type: ssh_login
        User: demo
    condition: login
level: medium`);
  const ssh = add(7, login);
  assert.deepEqual(det.replay(service).matches[0].event_ids, [ssh.id]);
});

test('Sigma при проверке архива и импорта опирается на явный исходный источник', t => {
  for (const withSource of [false, true]) {
    const { det, add } = fixture(t, withSource);
    const rule = det.sigma(sigmaExample);
    const fields = { category: 'exec', event_type: 'execve', file_path: '/usr/bin/ssh', cmdline: 'ssh host#2' };
    const real = add(1, { ...fields, source_origin: 'windows' });
    const other = add(2, { ...fields, origin: 'windows', source_origin: 'live' });
    assert.deepEqual(det.replay(rule).matches[0].event_ids, [real.id]);
    assert.deepEqual(det.match([other], [{ ...rule, enabled: true }]).matches, []);
    for (const origin of ['archive', 'import']) {
      const sample = add(3, { ...fields, origin, source_origin: 'live' });
      add(4, { ...fields, origin });
      add(5, { ...fields, origin, source_origin: 'windows' });
      const replay = det.replay(rule, { origin });
      assert.equal(replay.truncated, false);
      assert.deepEqual(replay.matches.flatMap(hit => hit.event_ids), withSource ? [sample.id] : []);
      assert.deepEqual(det.match([sample], [{ ...rule, enabled: true }]).matches, []);
      const native = { ...base, threshold: 1, steps: [{ origin }], group_by: ['source_origin'] };
      assert.equal(det.replay(native, { origin }).matches.length, withSource ? 2 : 0);
    }
  }
});

test('Sigma отклоняет неоднозначные поля, неподдерживаемые языковые конструкции и двойные ключи', () => {
  const { sigma } = createSirenaDetection();
  const bad = [
    null, {}, '{', 'title:', 'a'.repeat(32769), yamlExample + '\n---\ntitle: второй',
    yamlExample.replace("'/ssh'", '*name'), yamlExample.replace("'/ssh'", '&name abc'),
    yamlExample.replace("'/ssh'", '!custom hello'), yamlExample.replace("'/ssh'", 'null'),
    yamlExample.replace('  product', '\tproduct'), yamlExample.replace('level: high', 'level: high\nlevel: low'),
    yamlExample.replace("'/ssh'", "'/ss*'"), yamlExample.replace("'/ssh'", "'/ss?'"),
    yamlExample.replace('level: high', '__proto__: evil'), yamlExample.replace('high', 'inline: mapping'),
    yamlExample.replace('Image|endswith','Image|re'), yamlExample.replace('Image|endswith','ParentImage'),
    yamlExample.replace('CommandLine|contains', 'Image|endswith'),
    yamlExample.replace('condition: selection', 'condition: 1 of selection*'),
    yamlExample.replace('condition: selection', 'condition: selection and not ignored'),
    yamlExample.replace('linux','windows'), yamlExample.replace('process_creation','unknown'), yamlExample.replace('high', 'info'),
    yamlExample.replace('condition: selection', 'condition: selection\n  ignored:\n    User: alice'),
    JSON.stringify(sigmaExample).replace('"title":', '"title":"hidden","title":'),
    { ...sigmaExample, correlation: { type: 'temporal' } },
    { ...sigmaExample, detection: { selection: { Image: 'name', file_path: 'file' }, condition: 'selection' } },
    { ...sigmaExample, detection: { selection: { Image: 'name', origin: 'archive' }, condition: 'selection' } },
    { ...sigmaExample, detection: { selection: {}, condition: 'selection' } },
  ];
  for (const rule of bad) assert.throws(() => sigma(rule), Error, JSON.stringify(rule));
});

// Exhaustive reference matcher for small inputs. It does not reuse any of the
// production sweep code. One fresh row must participate, even when it arrived
// after an otherwise matching historic prefix.
function reference(rows, stages, fresh, threshold, distinct) {
  const events = rows.map(r => ({ ...r, at: Date.parse(r.ts), end: Date.parse(r.end_ts) }))
    .sort((a, b) => a.at - b.at || a.end - b.end || a.id - b.id);
  const within = (bucket, tail) => {
    const n = distinct ? new Set(bucket.map(r => r.username)).size : bucket.reduce((count,r) => count + r.count, 0);
    return n >= threshold && [...tail, ...bucket].some(r => fresh.has(r.id));
  };
  if (stages.length === 1) return events.some(last => within(events.filter(r => stages[0].includes(r.event_type)
      && r.end <= last.end && r.at >= last.end - 10000), []));
  function visit(index, tail) {
    if (tail.length + 1 === stages.length) {
      const bucket = events.slice(0, events.indexOf(tail[0])).filter(r => stages[0].includes(r.event_type)
        && r.end <= tail[0].at && r.at >= tail.at(-1).end - 10000);
      return within(bucket, tail);
    }
    for (let i = index; i < events.length; ++i) {
      const e = events[i];
      if (!stages[tail.length + 1].includes(e.event_type) || (tail.length && tail.at(-1).end > e.at)) continue;
      if (visit(i + 1, [...tail, e])) return true;
    }
    return false;
  }
  return visit(0, []);
}

test('Сверка скользящих окон и цепочек с полным перебором на коротких историях', t => {
  const { det, db, add } = fixture(t);
  // Compare match semantics independently of scheduling pauses. The budget
  // exhaustion test above advances this same clock past the real deadline.
  let ticks = 0;
  t.mock.method(performance, 'now', () => ++ticks / 1000);
  let seed = 316;
  const rand = n => {
    seed = (1664525 * seed + 1013904223) >>> 0;
    return Math.floor((seed / 2 ** 32) * n);
  };
  for (let run = 0; run < 400; run++) {
    db.exec('DELETE FROM plg_sirena_events');
    const rows = Array.from({ length: 10 }, () => {
      const start = rand(19);
      return add(start, { end_ts: ts(start + rand(5)), event_type: ['a','b','c'][rand(3)],
        count: 1 + rand(2), username: 'u' + rand(3) });
    });
    const steps = Array.from({ length: 1 + rand(4) }, () => ({ event_type: [['a'],['b'],['b','c'],['a','b','c']][rand(4)] }));
    const rule = { ...base, threshold: 1 + rand(3), distinct: rand(2) ? 'username' : null, window_sec: 10, steps };
    const subset = rows.filter(() => rand(4) === 0);
    const fresh = new Set(subset.map(r => r.id));
    const stages = steps.map(s => s.event_type);
    const expected = reference(rows, stages, fresh, rule.threshold, rule.distinct);
    const result = det.match(subset, [rule]);
    assert.equal(result.truncated, false);
    assert.equal(!!result.matches.length, expected, 'Итерация ' + run);
    for (const hit of result.matches) {
      assert.equal(new Set(hit.event_ids).size, hit.event_ids.length);
      assert.ok(reference(rows.filter(r => hit.event_ids.includes(r.id)), stages, fresh, rule.threshold, rule.distinct));
    }
  }
});

function checkPlan(db, sql) {
  const plan = db.prepare('EXPLAIN QUERY PLAN ' + sql).all(...Array((sql.match(/\?/g) ?? []).length).fill(1));
  assert.ok(plan.some(item => item.detail.includes('USING INDEX')), JSON.stringify(plan));
  assert.ok(!plan.some(item => /SCAN plg_sirena_|TEMP B-TREE/.test(item.detail)), JSON.stringify(plan));
}

test('Шумный поток SSH не требует загрузки истории всех нод, окна используют индексы', t => {
  const bench = process.env.SIRENA_DETECTION_BENCH === '1';
  // Disk contention must not turn a query-plan assertion into a timing test.
  return bench ? noisyFlow(t, true) : timedDetection(() => noisyFlow(t, false));
});

function noisyFlow(t, bench) {
  const { db, add } = fixture(t);
  const n = bench ? 100000 : 2048;
  db.prepare(`WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<?)
    INSERT INTO plg_sirena_events (ts,origin,server_id,suppressed,event_type,category,count,src_ip,username)
    SELECT ?, 'live', 7, 0, 'ssh_failed', 'ssh', 1, '192.0.2.' || (i%200 + 20), 'demo' FROM seq`).run(n, ts(1));
  const queries = new Set();
  const det = createSirenaDetection({ db: {
    prepare(stmt) {
      queries.add(stmt);
      return db.prepare(stmt);
    },
  } });
  const errors = Array.from({ length: 500 }, (_, i) => add(2+i/1000,
    { ...fail, src_ip: '198.51.100.' + (i % 200 + 1) }));
  const probe = (title, fn) => {
    const times = [];
    let result;
    for (let i = 0; i < (bench ? 15 : 1); ++i) {
      const start = performance.now();
      result = fn();
      times.push(performance.now()-start);
    }
    if (bench) {
      times.sort((a,b) => a-b);
      t.diagnostic(JSON.stringify({ operation: title, rows: n, scanned: result.scanned, truncated: result.truncated,
        matches: result.matches.length, median_ms: +times[Math.floor(times.length / 2)].toFixed(2), max_ms: +times.at(-1).toFixed(2) }));
    }
    return result;
  };
  const errorBatch = probe('пакет из 500 агрегатов SSH', () => det.match(errors));
  assert.equal(errorBatch.truncated, false);
  assert.equal(errorBatch.scanned, 500);
  assert.deepEqual(errorBatch.matches, []);
  const brute = { ...base, id: Number.MAX_SAFE_INTEGER, threshold: 20, window_sec: 600, group_by: ['server_id', 'src_ip'],
    steps: [{ event_type: 'ssh_failed', origin: 'live' }] };
  const noise = probe('проверка порога SSH на 200 IP', () => det.match(errors, [brute]));
  assert.equal(noise.scanned, 1000);
  assert.equal(noise.truncated, false);
  assert.deepEqual(noise.matches, []);
  const loginEvent = add(4, { ...login, src_ip: errors[0].src_ip });
  const hit = probe('один успешный вход', () => det.match([loginEvent]));
  assert.equal(hit.matches[0].count, 9);
  assert.ok(hit.scanned < 10);
  const alpha = add(5, { event_type: 'alpha', count: 2 });
  const beta = add(6, { event_type: 'beta' });
  const types = probe('поиск по двум типам', () => det.match([beta],
    [{ ...base, steps: [{ event_type: ['alpha', 'beta'] }] }], { ssh: false }));
  assert.deepEqual(types.matches[0].event_ids, [alpha.id, beta.id]);
  assert.equal(types.scanned, 3);
  const local = add(500, { title: 'alpha', count: 3 });
  const host = probe('текст на ноде', () => det.match([local],
    [{ ...base, steps: [{ match_text: 'alpha' }] }], { ssh: false }));
  assert.deepEqual(host.matches[0].event_ids, [local.id]);
  assert.equal(host.scanned, 2);
  const review = probe('выборка истории', () => det.replay(base, { limit: bench ? 5000 : 100 }));
  assert.ok(review.truncated);
  assert.ok(review.scanned <= (bench ? 5000 : 100));
  for (const sql of queries) checkPlan(db, sql);
}
