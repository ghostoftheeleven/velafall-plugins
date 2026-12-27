import assert from 'node:assert/strict';
import test from 'node:test';
import { builtinSignal } from '../plugins/sirena/runtime/signals.mjs';

const server = { id: 4 };

test('встроенный сигнал использует локальный номер события, сохраняет агрегаты и различает службы', () => {
  const event = Object.freeze({ id: 10, count: 7, src_ip: '192.0.2.9', process_name: 'sample' });
  for (const [event_type, rule, fingerprint] of [
    ['ftp_auth_failed', 'ftp_bruteforce', 'ftp_bf:4:sample:192.0.2.9'],
    ['db_auth_failed', 'db_bruteforce', 'db_bf:4:sample:192.0.2.9'],
    ['mail_auth_failed', 'mail_bruteforce', 'mail_bf:4:192.0.2.9'],
    ['midnight_auth_failed', 'midnight_bruteforce', 'web:4:midnight_auth_failed:192.0.2.9'],
    ['web_auth_failed', 'web_attack', 'web:4:web_auth_failed:192.0.2.9'],
  ]) {
    const data = Object.freeze({ ...event, event_type });
    const hit = builtinSignal(server, data);
    assert.equal(hit.rule_id, rule);
    assert.equal(hit.fingerprint, fingerprint);
    assert.equal(hit.count, 7);
    assert.equal(hit.sample_event_id, 10);
  }
  assert.equal(builtinSignal(server, { ...event, event_type:'pam_auth_failed' }).count, 1);
});

test('маршрутизация по типу не обходит условия источника и уровня, неизвестные записи пропускаются', () => {
  for (const event_type of ['ssh_overflow', 'docker_access_changed', 'listen_added', 'docker_event',
    'port_scan', 'ssh_failed', 'ssh_login', 'unknown', 'constructor', '__proto__']) {
    assert.equal(builtinSignal(server, { event_type }), null, event_type);
  }
  const docker = { event_type: 'docker_access_changed', id: 42, category: 'docker' };
  assert.equal(builtinSignal(server, { ...docker, severity: 'low' }), null);
  assert.equal(builtinSignal(server, { ...docker, severity: 'high' }).fingerprint, 'docker_access:4:42');
  const ssh = builtinSignal(server, { event_type:'ssh_overflow', category:'ssh', count:93, id:17 });
  assert.equal(ssh.count, 93);
  assert.equal(ssh.evidence_truncated, true);
  assert.equal(ssh.sample_event_id, 17);
});
