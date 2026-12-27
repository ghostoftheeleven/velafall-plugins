import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { register as registerVless } from '../plugins/vless-reality/server.mjs';
import { register as registerAwg } from '../plugins/amneziawg/server.mjs';

function loadPlugin({ paused = false, protocol = 'vless' } = {}) {
  const register = protocol === 'awg' ? registerAwg : registerVless;
  let provider;
  let intervalCallback;
  let intervalMs;
  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (route, handler) => { handlers[`${method}${route}`] = handler; };
  }
  const db = {
    prepare: () => ({
      all: () => [],
      get: () => undefined,
      run: () => ({ changes: 0 }),
    }),
  };
  register({
    router,
    db,
    asyncHandler: (fn) => fn,
    HttpError: class extends Error {
      constructor(status, message) {
        super(message);
        this.status = status;
      }
    },
    registerProtocolProvider: (name, value) => {
      assert.equal(name, protocol);
      provider = value;
    },
    registerNodeTeardown: () => {},
    registerUninstallBlocker: () => {},
    registerNodeBadges: () => {},
    scheduleInterval: (callback, ms) => {
      intervalCallback = callback;
      intervalMs = ms;
    },
    migration: { isBackgroundPaused: () => paused },
  });
  assert.ok(provider);
  return { provider, intervalCallback, intervalMs, handlers };
}

function executableScript(script) {
  const patched = script.replace('if [ "$EUID" -ne 0 ]; then', 'if false; then');
  assert.notEqual(patched, script, 'test harness must patch only the root-user gate');
  return patched;
}

const DOCKER_MOCK = `#!/bin/sh
ROOT="\${MOCK_ROOT:?MOCK_ROOT is required}"
CONTAINERS="$ROOT/containers"
mkdir -p "$CONTAINERS"

container_dir() {
  printf '%s/%s' "$CONTAINERS" "$1"
}

container_value() {
  sed -n "s/^$2=//p" "$(container_dir "$1")/state" 2>/dev/null | head -n 1
}

set_running() {
  dir=$(container_dir "$1")
  [ -d "$dir" ] || exit 1
  managed=$(container_value "$1" managed)
  printf 'running=%s\nmanaged=%s\n' "$2" "\${managed:-1}" > "$dir/state"
  if [ "$2" = 1 ]; then : > "$ROOT/listening"; else rm -f "$ROOT/listening"; fi
}

cmd=\${1:-}
[ $# -eq 0 ] || shift
case "$cmd" in
  --version)
    echo 'Docker version mock'
    ;;
  info|pull)
    ;;
  exec)
    [ "$*" = "amnezia-awg awg show awg0" ] && [ -f "$(container_dir amnezia-awg)/state" ]
    ;;
  ps)
    ls -1 "$CONTAINERS" 2>/dev/null || true
    ;;
  inspect)
    format=''
    name=''
    while [ $# -gt 0 ]; do
      case "$1" in
        --format|-f)
          format=$2
          shift 2
          ;;
        *)
          name=$1
          shift
          ;;
      esac
    done
    dir=$(container_dir "$name")
    [ -d "$dir" ] || exit 1
    case "$format" in
      *State.Running*)
        [ "$(container_value "$name" running)" = 1 ] && echo true || echo false
        ;;
      *Config.Labels*)
        if [ "$(container_value "$name" managed)" = 1 ]; then
          echo 'map[io.dementia-panel.managed:vless-reality]'
        fi
        ;;
      *Mounts*)
        cat "$dir/mounts" 2>/dev/null || true
        ;;
    esac
    ;;
  run)
    is_validation=0
    for arg in "$@"; do
      [ "$arg" = '--rm' ] && is_validation=1
    done
    if [ "$is_validation" = 1 ]; then
      exit "\${MOCK_VALIDATE_EXIT:-0}"
    fi
    name=''
    mountspec=''
    while [ $# -gt 0 ]; do
      case "$1" in
        --name)
          name=$2
          shift 2
          ;;
        -v)
          mountspec=$2
          shift 2
          ;;
        *)
          shift
          ;;
      esac
    done
    [ -n "$name" ] || exit 1
    dir=$(container_dir "$name")
    mkdir -p "$dir"
    running=\${MOCK_RUN_RUNNING:-1}
    printf 'running=%s\nmanaged=1\n' "$running" > "$dir/state"
    if [ -n "$mountspec" ]; then
      source=\${mountspec%%:*}
      rest=\${mountspec#*:}
      destination=\${rest%%:*}
      printf '%s %s\n' "$source" "$destination" > "$dir/mounts"
    fi
    if [ "$running" = 1 ]; then : > "$ROOT/listening"; else rm -f "$ROOT/listening"; fi
    echo mock-container-id
    ;;
  rm)
    name=''
    for arg in "$@"; do
      case "$arg" in -*) ;; *) name=$arg ;; esac
    done
    [ -n "$name" ] && rm -r "$(container_dir "$name")" 2>/dev/null || true
    if [ ! -d "$(container_dir dementia-xray)" ]; then rm -f "$ROOT/listening"; fi
    ;;
  rename)
    mv "$(container_dir "$1")" "$(container_dir "$2")"
    ;;
  stop)
    set_running "$1" 0
    ;;
  start)
    set_running "$1" 1
    ;;
  logs)
    echo 'mock xray logs'
    ;;
  *)
    echo "unsupported docker command: $cmd" >&2
    exit 1
    ;;
esac
`;

const UFW_MOCK = `#!/bin/sh
ROOT="\${MOCK_ROOT:?MOCK_ROOT is required}"
PORTS="$ROOT/ufw-ports"
if [ "\${1:-}" = status ]; then
  echo 'Status: active'
  echo
  if [ -f "$PORTS" ]; then
    while IFS= read -r port; do
      [ -n "$port" ] && printf '%s/tcp ALLOW Anywhere\n' "$port"
    done < "$PORTS"
  fi
  if [ -f "$ROOT/ufw-tail" ]; then exec cat "$ROOT/ufw-tail"; fi
  exit 0
fi
if [ "\${1:-}" = allow ]; then
  printf '%s\n' "$2" >> "$ROOT/ufw-allow"
  case "$2" in */udp) exit 0 ;; esac
  port=\${2%/tcp}
  if ! grep -Fxq "$port" "$PORTS" 2>/dev/null; then
    printf '%s\n' "$port" >> "$PORTS"
  fi
  exit 0
fi
if [ "\${1:-}" = '--force' ] && [ "\${2:-}" = delete ]; then
  port=\${4%/tcp}
  tmp="$PORTS.tmp"
  if [ -f "$PORTS" ]; then
    grep -Fxv "$port" "$PORTS" > "$tmp" 2>/dev/null || true
  else
    : > "$tmp"
  fi
  mv -f "$tmp" "$PORTS"
  exit 0
fi
exit 0
`;

const SS_MOCK = `#!/bin/sh
if [ -f "$MOCK_ROOT/listening" ]; then
  printf 'tcp LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:*\n' "\${VLESS_PORT}"
fi
`;

function writeExecutable(file, content) {
  fs.writeFileSync(file, content, { mode: 0o755 });
}

function writeMockContainer(root, name, { running = 1, managed = 1, xrayDir }) {
  const dir = path.join(root, 'containers', name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'state'), `running=${running}\nmanaged=${managed}\n`);
  fs.writeFileSync(path.join(dir, 'mounts'), `${xrayDir} /etc/xray\n`);
  fs.writeFileSync(path.join(dir, 'identity'), 'original-container\n');
}

function readMockContainer(root, name) {
  const dir = path.join(root, 'containers', name);
  if (!fs.existsSync(dir)) return null;
  const state = Object.fromEntries(fs.readFileSync(path.join(dir, 'state'), 'utf8')
    .trim().split('\n').map((line) => line.split('=')));
  return {
    ...state,
    mounts: fs.readFileSync(path.join(dir, 'mounts'), 'utf8'),
    identity: fs.existsSync(path.join(dir, 'identity')) ? fs.readFileSync(path.join(dir, 'identity'), 'utf8').trim() : null,
  };
}

function deployFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vless-deploy-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bin = path.join(root, 'bin');
  const xrayDir = path.join(root, 'xray');
  fs.mkdirSync(bin);
  fs.mkdirSync(xrayDir);
  // Only test doubles and local file utilities are visible to the scripts.
  for (const cmd of ['awk', 'base64', 'cat', 'chmod', 'cp', 'grep', 'head', 'ls', 'mkdir', 'mv', 'rm', 'rmdir', 'sed']) {
    fs.symlinkSync('/usr/bin/' + cmd, path.join(bin, cmd));
  }
  writeExecutable(path.join(bin, 'uname'), '#!/bin/sh\necho x86_64\n');
  writeExecutable(path.join(bin, 'docker'), DOCKER_MOCK);
  writeExecutable(path.join(bin, 'ufw'), UFW_MOCK);
  writeExecutable(path.join(bin, 'ss'), SS_MOCK);
  writeExecutable(path.join(bin, 'sleep'), '#!/bin/sh\nexit 0\n');
  writeExecutable(path.join(bin, 'apt-get'), '#!/bin/sh\nexit 0\n');
  writeExecutable(path.join(bin, 'sysctl'), '#!/bin/sh\nexit 0\n');
  fs.writeFileSync(path.join(root, 'ufw-ports'), '8443\n');
  fs.writeFileSync(path.join(xrayDir, 'config.json'), '{"old":true}\n', { mode: 0o600 });
  fs.writeFileSync(path.join(xrayDir, 'dementia.env'), 'VLESS_PORT=8443\nXRAY_IMAGE=old-image\n', { mode: 0o600 });
  fs.writeFileSync(path.join(xrayDir, 'firewall-state'), 'ufw_tcp_8443=1\n', { mode: 0o600 });
  writeMockContainer(root, 'dementia-xray', { running: 1, managed: 1, xrayDir });
  fs.writeFileSync(path.join(root, 'listening'), '');
  return { root, bin, xrayDir };
}

function runDeploy(fixture, { replacementRunning, validateExit = 0, cdnPort = '' }) {
  const { provider } = loadPlugin();
  const env = {
    PATH: fixture.bin,
    MOCK_ROOT: fixture.root,
    MOCK_RUN_RUNNING: replacementRunning ? '1' : '0',
    MOCK_VALIDATE_EXIT: String(validateExit),
    XRAY_CONF_DIR: fixture.xrayDir,
    XRAY_CONTAINER: 'dementia-xray',
    XRAY_IMAGE: 'mock-image',
    XRAY_CONF_B64: Buffer.from('{"new":true}\n').toString('base64'),
    VLESS_PORT: '9443',
    XRAY_CDN_PORT: cdnPort,
    PANEL_IP: '',
  };
  const result = spawnSync('/bin/bash', ['-s'], {
    // Keep the Bash fallback local even if the mock ss reports no listener.
    input: executableScript(provider.getDeployScript()).replaceAll('/dev/tcp/', '${MOCK_ROOT}/dev/tcp/'),
    env,
    encoding: 'utf8',
    timeout: 60_000,
  });
  // A killed process must never satisfy a negative deployment assertion.
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

test('VLESS deploy script is valid bash', () => {
  const { provider } = loadPlugin();
  const result = spawnSync('bash', ['-n'], {
    input: provider.getDeployScript(),
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
});

test('VLESS health interval callback returns a promise', async () => {
  const { intervalCallback, intervalMs } = loadPlugin();
  assert.equal(intervalMs, 6 * 60 * 60 * 1000);
  const returned = intervalCallback();
  assert.equal(typeof returned?.then, 'function');
  await assert.doesNotReject(returned);
});

test('VLESS health interval callback returns a promise while migrations pause background work', async () => {
  const { intervalCallback } = loadPlugin({ paused: true });
  const returned = intervalCallback();
  assert.equal(typeof returned?.then, 'function');
  await assert.doesNotReject(returned);
});

test('invalid VLESS config is rejected before the running container is touched', (t) => {
  const fixture = deployFixture(t);
  const result = runDeploy(fixture, { replacementRunning: true, validateExit: 1 });
  assert.notEqual(result.status, 0, result.stdout + result.stderr);
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'config.json'), 'utf8'), '{"old":true}\n');
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'dementia.env'), 'utf8'), 'VLESS_PORT=8443\nXRAY_IMAGE=old-image\n');
  const current = readMockContainer(fixture.root, 'dementia-xray');
  assert.equal(current?.running, '1');
  assert.equal(current?.identity, 'original-container');
  assert.equal(fs.readFileSync(path.join(fixture.root, 'ufw-ports'), 'utf8'), '8443\n');
  assert.deepEqual(fs.readdirSync(fixture.xrayDir).filter((name) => name.includes('.rollback-')), []);
});

test('failed VLESS redeploy restores config, environment, firewall state and the previous container', (t) => {
  const fixture = deployFixture(t);
  const result = runDeploy(fixture, { replacementRunning: false });
  assert.notEqual(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stderr + result.stdout, /Откат изменений Xray/);
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'config.json'), 'utf8'), '{"old":true}\n');
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'dementia.env'), 'utf8'), 'VLESS_PORT=8443\nXRAY_IMAGE=old-image\n');
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'firewall-state'), 'utf8'), 'ufw_tcp_8443=1\n');
  assert.equal(fs.readFileSync(path.join(fixture.root, 'ufw-ports'), 'utf8'), '8443\n');
  const restored = readMockContainer(fixture.root, 'dementia-xray');
  assert.equal(restored?.running, '1');
  assert.equal(restored?.managed, '1');
  assert.equal(restored?.identity, 'original-container');
  assert.equal(restored?.mounts, `${fixture.xrayDir} /etc/xray\n`);
  const containerNames = fs.readdirSync(path.join(fixture.root, 'containers')).sort();
  assert.deepEqual(containerNames, ['dementia-xray']);
  assert.deepEqual(fs.readdirSync(fixture.xrayDir).filter((name) => name.includes('.rollback-')), []);
});

test('successful VLESS redeploy removes the backup only after the replacement is healthy', (t) => {
  const fixture = deployFixture(t);
  const result = runDeploy(fixture, { replacementRunning: true });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /---DEMENTIA_OK---/);
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'config.json'), 'utf8'), '{"new":true}\n');
  assert.match(fs.readFileSync(path.join(fixture.xrayDir, 'dementia.env'), 'utf8'), /VLESS_PORT=9443/);
  assert.match(fs.readFileSync(path.join(fixture.xrayDir, 'firewall-state'), 'utf8'), /ufw_tcp_9443=1/);
  assert.match(fs.readFileSync(path.join(fixture.root, 'ufw-ports'), 'utf8'), /^9443$/m);
  const current = readMockContainer(fixture.root, 'dementia-xray');
  assert.equal(current?.running, '1');
  assert.equal(current?.identity, null);
  const containerNames = fs.readdirSync(path.join(fixture.root, 'containers')).sort();
  assert.deepEqual(containerNames, ['dementia-xray']);
  assert.deepEqual(fs.readdirSync(fixture.xrayDir).filter((name) => name.includes('.rollback-')), []);
});

// A producer writes the header and matching rules first, then more than a pipe can buffer.
// An early grep exit must not make an active UFW look inactive under Bash pipefail.
function longUfwStatus(t) {
  const fixture = deployFixture(t);
  fs.writeFileSync(path.join(fixture.root, 'ufw-allow'), '');
  fs.writeFileSync(path.join(fixture.root, 'ufw-tail'), '12000/udp ALLOW Anywhere\n'.repeat(100_000));
  return fixture;
}

test('VLESS reads long UFW output and records only newly added TCP ports', (t) => {
  const fixture = longUfwStatus(t);
  fs.appendFileSync(path.join(fixture.root, 'ufw-ports'), '10443\n');
  const result = runDeploy(fixture, { replacementRunning: true, cdnPort: '10443' });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(fs.readFileSync(path.join(fixture.xrayDir, 'firewall-state'), 'utf8'), 'ufw_tcp_8443=1\nufw_tcp_9443=1\n');
  assert.equal(fs.readFileSync(path.join(fixture.root, 'ufw-allow'), 'utf8'), '9443/tcp\n');
  assert.equal(fs.readFileSync(path.join(fixture.root, 'ufw-ports'), 'utf8'), '8443\n10443\n9443\n');
});

test('AmneziaWG reads long UFW output and requests only its UDP port', (t) => {
  const fixture = longUfwStatus(t);
  const script = loadPlugin({ protocol: 'awg' }).provider.getDeployScript();
  // AWG has fixed host directories, so redirect all writes to the fixture.
  const result = spawnSync('/bin/bash', ['-s'], {
    input: executableScript(script).replaceAll('/etc/', '${MOCK_ROOT}/etc/').replaceAll('/opt/', '${MOCK_ROOT}/opt/'),
    env: {
      PATH: fixture.bin, MOCK_ROOT: fixture.root,
      AWG_PORT: '51820', AWG_NETWORK: '10.8.0.0/24', AWG_CONF_B64: Buffer.from('[Interface]\n').toString('base64'),
    },
    encoding: 'utf8', timeout: 60_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(fs.readFileSync(path.join(fixture.root, 'ufw-allow'), 'utf8'), '51820/udp\n');
});

test('VLESS deploy accepts aarch64 (ARM64) and rejects unsupported architectures', (t) => {
  const armFixture = deployFixture(t);
  writeExecutable(path.join(armFixture.bin, 'uname'), '#!/bin/sh\necho aarch64\n');
  const armResult = runDeploy(armFixture, { replacementRunning: true });
  assert.equal(armResult.status, 0, armResult.stdout + armResult.stderr);

  const armv7Fixture = deployFixture(t);
  writeExecutable(path.join(armv7Fixture.bin, 'uname'), '#!/bin/sh\necho armv7l\n');
  const armv7Result = runDeploy(armv7Fixture, { replacementRunning: true });
  assert.notEqual(armv7Result.status, 0);
  assert.match(armv7Result.stdout + armv7Result.stderr, /архитектура armv7l не поддерживается/);
});
