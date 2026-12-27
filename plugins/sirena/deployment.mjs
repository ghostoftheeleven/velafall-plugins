// Build input only. The published ESM and the WSS worker get exactly the same script.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const AGENT_VERSION = '1.5.0';
export const LEGACY_COLLECTOR_SHA256 = 'ad7f12cb186b154a2e522ed09c15aaf93d547f04140794e059ab0c39f4c8a83d';
export const AGENT_SCRIPT = readFileSync(new URL('./collector.py', import.meta.url), 'utf8');

// Inspect only the chains managed by Sirena. A failed read must never confirm removal.
const FIREWALL_SCRIPT = String.raw`
import ipaddress, json, os, re, subprocess

def run(*args):
    return subprocess.check_output(args, universal_newlines=True, timeout=15)

def entries(backend):
    if backend == 'nftables':
        rules = run('nft', '-n', '-a', 'list', 'chain', 'inet', 'sirena', 'input')
        for line in rules.splitlines():
            match = re.fullmatch(r'\s*ip6? saddr (\S+) drop\s+# handle (\d+)\s*', line)
            if not match and ' saddr ' in line and ' drop' in line:
                raise ValueError('Unrecognized nftables rule')
            if match:
                yield str(ipaddress.ip_address(match[1])), ['nft', 'delete', 'rule', 'inet', 'sirena', 'input', 'handle', match[2]]
    else:
        for line in run(backend, '-S', 'SIRENA_BLOCK').splitlines():
            match = re.fullmatch(r'-A SIRENA_BLOCK -s (\S+) -j DROP', line)
            if not match and line.startswith('-A ') and ' -j DROP' in line:
                raise ValueError('Unrecognized iptables rule')
            if match:
                net = ipaddress.ip_network(match[1])
                if net.num_addresses == 1:
                    yield str(net.network_address), [backend, '-D', 'SIRENA_BLOCK', '-s', match[1], '-j', 'DROP']

if os.environ['SIRENA_MODE'] == 'unblock':
    raw = os.environ['SIRENA_TARGET_IP']
    target = ipaddress.ip_address(raw)
    backend = os.environ['SIRENA_BACKEND']
    if backend == 'iptables' and target.version == 6:
        backend = 'ip6tables'
    if backend not in ('nftables', 'iptables', 'ip6tables'):
        raise ValueError('Unknown firewall')
    for address, command in list(entries(backend)):
        if address == str(target):
            run(*command)
    if any(address == str(target) for address, _ in entries(backend)):
        raise RuntimeError('Rule still present')
    print('UNBLOCKED:' + raw)
else:
    reader = None
    try:
        import geoip2.database
        reader = geoip2.database.Reader('/usr/share/GeoIP/GeoLite2-Country.mmdb')
    except Exception:
        pass
    inventory = {}
    for backend in ('nftables', 'iptables', 'ip6tables'):
        try:
            addresses = dict.fromkeys(address for address, _ in entries(backend))
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if reader:
            for address in addresses:
                try:
                    addresses[address] = reader.country(address).country.iso_code
                except Exception:
                    pass
        inventory[backend] = addresses
    print(json.dumps({'chains': inventory, 'geo': bool(reader)}))
`;

// The deployment code and the on-disk writer share exactly the same redaction logic.
const REDACTION = AGENT_SCRIPT.slice(AGENT_SCRIPT.indexOf('# Shared with pull'), AGENT_SCRIPT.indexOf('# End of shared redaction.'));
const PULL_READER = String.raw`import contextlib, json, os, re, stat, subprocess, sys
try:
    os.nice(max(0, 10 - os.nice(0)))
except OSError:
    pass

cursor = int(sys.argv[1]) if sys.argv[1].isdigit() else 0
limit = min(max(int(sys.argv[2]) if sys.argv[2].isdigit() else 500, 1), 500)
ev_path = sys.argv[3]
meta_path = sys.argv[4]
max_id = cursor
events = []
oldest_id = latest_id = gap_count = 0
buffer_bytes = 0
budget = 1024 * 1024
MAX_JOURNAL_LINE = 65536


def journal_open(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("Invalid journal file")
    return os.fdopen(fd, "rb", buffering=4096)


def parse_entry(line):
    if not line or len(line) > MAX_JOURNAL_LINE:
        return None
    try:
        entry = json.loads(line)
        if isinstance(entry, dict) and type(entry.get("id")) is int and 0 < entry["id"] < (1 << 53):
            return entry
    except (ValueError, RecursionError):
        pass
    return None


def records(fh, end):
    while fh.tell() < end:
        line = fh.readline(min(end - fh.tell(), MAX_JOURNAL_LINE + 1))
        if not line:
            break
        if len(line) > MAX_JOURNAL_LINE:
            while line and not line.endswith(b"\n") and fh.tell() < end:
                line = fh.readline(min(end - fh.tell(), MAX_JOURNAL_LINE))
            continue
        entry = parse_entry(line)
        if entry:
            yield entry


def last_entry(fh, end):
    # The common no-op poll reads just the head and tail of each open file.
    carry = b""
    while end:
        pos = max(0, end - 4096)
        fh.seek(pos)
        lines = (fh.read(end - pos) + carry).split(b"\n")
        carry = lines.pop(0)[:MAX_JOURNAL_LINE] if pos else b""
        for line in reversed(lines):
            entry = parse_entry(line)
            if entry:
                return entry
        end = pos
    return None


def seek_after(fh, end, after):
    # IDs increase monotonically. Bisect by byte position, then scan a final short range.
    lo, hi = 0, end
    while hi - lo > 8192:
        mid = (lo + hi) // 2
        fh.seek(mid - 1)
        if fh.read(1) != b"\n":
            while fh.tell() < end:
                chunk = fh.readline(min(end - fh.tell(), MAX_JOURNAL_LINE))
                if not chunk or chunk.endswith(b"\n"):
                    break
        candidate = next(records(fh, end), None)
        if candidate and candidate["id"] <= after:
            lo = fh.tell()
        else:
            hi = mid
    fh.seek(lo)


def journals(stack):
    # Open active first so rotation between opens can be detected by an inode collision.
    for _ in range(3):
        streams, identities = [], set()
        for path in (ev_path, ev_path + ".1"):
            try:
                fh = stack.enter_context(journal_open(path))
            except FileNotFoundError:
                continue
            info = os.fstat(fh.fileno())
            identities.add((info.st_dev, info.st_ino))
            streams.append((fh, info.st_size))
        if len(identities) == len(streams):
            return reversed(streams)
    raise OSError("Concurrent journal rotation")


def wire_size(value):
    # The Go helper wraps stdout in another JSON string and escapes HTML characters.
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")
    extra = sum(encoded.count(c) for c in (b"<", b">", b"&"))
    return len(encoded) + encoded.count(b'"') + encoded.count(b"\\") + 5 * extra + 1


def snapshot(filename="state.json"):
    try:
        with journal_open(os.path.join(os.path.dirname(ev_path), filename)) as fh:
            obj = json.loads(fh.read(32768))
            return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


state = snapshot()
generation = state.get("generation") or snapshot("generation.json").get("generation")
meta = {}
if isinstance(generation, str) and re.fullmatch(r"[a-f0-9]{32}", generation):
    meta["generation"] = generation

with contextlib.ExitStack() as stack:
    pages = []
    for fh, end in journals(stack):
        buffer_bytes += end
        first = next(records(fh, end), None)
        if not first:
            continue
        last = last_entry(fh, end) or first
        oldest_id = oldest_id or first["id"]
        latest_id = max(latest_id, last["id"])
        pages.append((fh, end, first["id"], last["id"]))
    for fh, end, first, last in pages:
        if last <= max_id:
            continue
        if first > max_id:
            fh.seek(0)
        else:
            seek_after(fh, end, max_id)
        for rec in records(fh, end):
            rid = rec["id"]
            if rid <= max_id:
                continue
            # Legacy 1.4.4 files can still contain unredacted command lines.
            rec = scrub(rec)
            budget -= wire_size(rec)
            if budget < 0 and events:
                break
            gap_count += rid - max_id - 1
            events.append(rec)
            max_id = rid
            if len(events) >= limit:
                break
        if len(events) >= limit or budget <= 0:
            break

partial = latest_id > max_id
diagnostics = {"buffer_bytes": buffer_bytes, "sources": {}}
saved = state.get("diagnostics")
if isinstance(saved, dict):
    sampled = saved.get("sampled_at")
    if isinstance(sampled, str) and len(sampled) <= 32:
        diagnostics["sampled_at"] = sampled
    for field in ("dropped", "write_errors", "parse_errors", "throttled"):
        n = saved.get(field)
        if type(n) is int and 0 <= n < (1 << 53):
            diagnostics[field] = n
    sources = saved.get("sources")
    if isinstance(sources, dict):
        for key, value in sources.items():
            if len(diagnostics["sources"]) >= 24:
                break
            if re.fullmatch(r"[a-z0-9_-]{1,32}", key) and isinstance(value, dict):
                status = value.get("state")
                if status in ("idle", "disabled", "running", "sampled", "unavailable", "limited"):
                    last = value.get("last_event_at")
                    diagnostics["sources"][key] = {"state": status, "last_event_at": last[:32] if isinstance(last, str) else None}

running = subprocess.run(["systemctl", "is-active", "--quiet", os.environ["SIRENA_SERVICE"]], timeout=5).returncode == 0
auditd_mode = "unknown"
try:
    with journal_open(meta_path) as meta_file:
        for ln in meta_file.read(2048).decode("utf-8", "replace").splitlines():
            if ln.startswith("auditd_mode="):
                auditd_mode = ln.split("=", 1)[1].strip()
except FileNotFoundError:
    pass
`;

// Lookup stays on the node that recorded the source. Missing databases are optional.
const SOURCE_LOOKUP = String.raw`
def source_profiles(events):
    ips = set(os.environ.get("SIRENA_LOOKUP", "").split())
    ips.update(e["src_ip"] for e in events if isinstance(e.get("src_ip"), str))
    if not ips:
        return {}
    try:
        import geoip2.database
    except Exception:
        return {}
    found = {}
    for kind in ("Country", "ASN"):
        try:
            with geoip2.database.Reader("/usr/share/GeoIP/GeoLite2-" + kind + ".mmdb") as reader:
                for ip in ips:
                    try:
                        if kind == "Country":
                            code = reader.country(ip).country.iso_code
                            if code:
                                found.setdefault(ip, {})["country"] = code
                        else:
                            record = reader.asn(ip)
                            found.setdefault(ip, {}).update(asn=record.autonomous_system_number,
                                provider=(record.autonomous_system_organization or "")[:120])
                    except Exception:
                        continue
        except Exception:
            continue
    return found
`;

// Configuration snapshots stay on the node. Exclude runtime counters and dynamic block lists.
const AUDIT_FINGERPRINTS = String.raw`
import hashlib
def fingerprint(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def firewall_snapshot():
    if shutil.which("nft"):
        raw = subprocess.check_output(["nft", "-s", "-n", "list", "ruleset"], text=True,
                                      stderr=subprocess.DEVNULL, timeout=5)
        rules = re.split(r"(?m)(?=^table )", raw)
        return fingerprint("nft\n" + "".join(part for part in rules
            if not re.match(r"^table \S+ (sirena|f2b-table)\s", part)))
    tables = []
    for command in ("iptables-save", "ip6tables-save"):
        if shutil.which(command):
            raw = subprocess.check_output([command], text=True, stderr=subprocess.DEVNULL, timeout=5)
            tables.append(command)
            for line in raw.splitlines():
                if line.startswith(("#", "-A SIRENA_BLOCK ", "-A f2b-")):
                    continue
                tables.append(re.sub(r"\[\d+:\d+\]", "[0:0]", line))
    return fingerprint("\n".join(tables)) if tables else None

snapshots = {}
for key,path in [('collector','/opt/dementia-sirena/config.json'),('unit','/etc/systemd/system/velafall-sirena.service')]:
    try:
        fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size < 1024*1024:
                snapshots[key] = hashlib.sha256(stream.read(1024*1024)).hexdigest()
    except OSError:
        pass
try:
    with open('/etc/passwd', encoding='utf-8') as accounts:
        snapshots['users'] = sorted({line.split(':', 1)[0] for line in accounts if line.count(':') >= 6})
except Exception:
    pass
if sshd_t.strip():
    snapshots["ssh"] = fingerprint(ssh_source + "\n" + sshd_t)
try:
    snapshots["firewall"] = firewall_snapshot()
except Exception:
    pass
`;

const PERMISSIONS = String.raw`
import os, stat
def collector_permissions(repair=False):
    root = os.open('/opt', os.O_DIRECTORY | os.O_NOFOLLOW)
    handles = []
    try:
        stat_root = os.fstat(root)
        if stat_root.st_uid or stat_root.st_mode & 0o022:
            raise ValueError('untrusted parent')
        directory = os.open('dementia-sirena', os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        handles.append((directory,0o700))
        if os.fstat(directory).st_uid:
            raise ValueError('invalid owner')
        for name,mode in [('config.json',0o600),('agent.py',0o700),('meta.env',0o600),('events.jsonl',0o600),
                          ('events.jsonl.1',0o600),('state.json',0o600),('generation.json',0o600),('drift_baseline.json',0o600)]:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                if name in ('events.jsonl','events.jsonl.1','state.json','generation.json','drift_baseline.json'):
                    continue
                raise
            handles.append((fd,mode))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
                raise ValueError('invalid collector file')
        if repair:
            for fd,mode in handles:
                os.fchmod(fd,mode)
        return all(stat.S_IMODE(os.fstat(fd).st_mode)==mode for fd,mode in handles)
    finally:
        for fd,_ in handles:
            os.close(fd)
        os.close(root)
`;

const LINUX_CHECKS = String.raw`
import hashlib
def unit_active(name):
    try:
        return subprocess.run(['systemctl','is-active','--quiet',name],timeout=4,stderr=subprocess.DEVNULL).returncode == 0
    except (OSError,subprocess.TimeoutExpired):
        return False
if os.path.lexists('/opt/dementia-sirena'):
    try:
        correct = collector_permissions()
    except (OSError,ValueError):
        correct = False
    add('sirena_permissions','Доступ к данным Сирены','pass' if correct else 'fail',10,
        'Только root' if correct else 'Проверьте владельца, тип и режим файлов','Ограничьте права в меню обслуживания коллектора.')
    intact = False
    try:
        legacy = False
        meta_fd = os.open('/opt/dementia-sirena/meta.env',os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        with os.fdopen(meta_fd,'rb') as metadata:
            versions = [row for row in metadata.read(1024).splitlines() if row.startswith(b'agent_version=')]
            if versions == [b'agent_version=1.4.4']:
                legacy = True
            elif versions != [b'agent_version=${AGENT_VERSION}']:
                raise OSError("Unrecognized collector version")
        fd = os.open('/opt/dementia-sirena/agent.py',os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as stream:
            if stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_size < 1024*1024:
                digest = hashlib.sha256(stream.read(1024*1024))
                intact = digest.hexdigest() == '${createHash('sha256').update(AGENT_SCRIPT).digest('hex')}' if not legacy else digest.hexdigest() == '${LEGACY_COLLECTOR_SHA256}'
    except OSError:
        pass
    add('sirena_integrity','Целостность коллектора','pass' if intact else 'fail',15,
        'SHA-256 совпадает' if intact else 'Версия отличается или файл недоступен','Проверьте версию и историю изменений перед переустановкой.')
    active = unit_active(os.environ.get('SIRENA_SERVICE','velafall-sirena'))
    add('sirena_service','Служба Сирены','pass' if active else 'fail',10,
        'Активна' if active else 'Не удалось подтвердить запуск','Проверьте журнал коллектора.')
active = unit_active('auditd')
add('auditd_service','Системный аудит auditd','pass' if active else 'warn',5,
    'Активен' if active else 'Не подтверждён','Проверьте состояние службы и правила аудита.')
try:
    with open('/etc/passwd') as source:
        roots = [row for row in source if row.split(':')[2]=='0']
    root_ok = len(roots)==1 and roots[0].startswith('root:')
    add('privileged_accounts','Учётные записи с UID 0','pass' if root_ok else 'fail',10,
        'Только root' if root_ok else 'Нет единственной записи root с UID 0','Проверьте локальные привилегированные учётные записи.')
except (OSError,IndexError):
    add('privileged_accounts','Учётные записи с UID 0','warn',10,'Нет данных')
for key,title in [('protected_hardlinks','Защита жёстких ссылок'),('protected_symlinks','Защита символических ссылок')]:
    try:
        with open('/proc/sys/fs/'+key) as source:
            enabled = source.read().strip() == '1'
        add(key,title,'pass' if enabled else 'warn',3,'Включена' if enabled else 'Выключена','Проверьте fs.'+key+' в настройках ядра.')
    except OSError:
        add(key,title,'warn',3,'Параметр недоступен')
`;

export const DEPLOY_SCRIPT = [
  '#!/bin/bash',
  'set -euo pipefail',
  'umask 077',
  '',
  'MODE="${SIRENA_MODE:-}"',
  'BASE_DIR=/opt/dementia-sirena',
  'AGENT_FILE="$BASE_DIR/agent.py"',
  'CONFIG_FILE="$BASE_DIR/config.json"',
  'EVENTS_FILE="$BASE_DIR/events.jsonl"',
  'META_FILE="$BASE_DIR/meta.env"',
  'UNIT_FILE=/etc/systemd/system/velafall-sirena.service',
  'OLD_UNIT=/etc/systemd/system/dementia-sirena.service',
  'SERVICE=velafall-sirena',
  'if [ ! -f "$UNIT_FILE" ] && [ -f "$OLD_UNIT" ]; then SERVICE=dementia-sirena; fi',
  'export SIRENA_SERVICE="$SERVICE"',
  'AUDIT_RULES=/etc/audit/rules.d/99-dementia-sirena.rules',
  'STATUS_START=---DEMENTIA_SIRENA_STATUS---',
  'STATUS_END=---END_DEMENTIA_SIRENA_STATUS---',
  'PULL_START=---DEMENTIA_SIRENA_PULL---',
  'PULL_END=---END_DEMENTIA_SIRENA_PULL---',
  'LOGS_START=---DEMENTIA_SIRENA_LOGS---',
  'LOGS_END=---END_DEMENTIA_SIRENA_LOGS---',
  'PORTS_START=---DEMENTIA_SIRENA_PORTS---',
  'PORTS_END=---END_DEMENTIA_SIRENA_PORTS---',
  'FAIL2BAN_START=---DEMENTIA_SIRENA_FAIL2BAN---',
  'FAIL2BAN_END=---END_DEMENTIA_SIRENA_FAIL2BAN---',
  'TRIAGE_START=---DEMENTIA_SIRENA_TRIAGE---',
  'TRIAGE_END=---END_DEMENTIA_SIRENA_TRIAGE---',
  'HYGIENE_START=---DEMENTIA_SIRENA_HYGIENE---',
  'HYGIENE_END=---END_DEMENTIA_SIRENA_HYGIENE---',
  '',
  'if [ "$EUID" -ne 0 ]; then',
  '  echo "Ошибка: скрипт Сирены должен выполняться с правами root (sudo)." >&2',
  '  exit 1',
  'fi',
  '',
  'case "$MODE" in',
  '  install|configure|status|pull|block|unblock|inventory|kill-pid|kill-ssh|logs|remove|ports|fail2ban-status|fail2ban-install|fail2ban-unban|fail2ban-remove|triage|hygiene|protect) ;;',
  '  *) echo "Ошибка: неизвестная операция Сирены: $MODE" >&2; exit 1 ;;',
  'esac',
  '',
  'detect_fw_backend() {',
  '  if command -v nft >/dev/null 2>&1; then',
  '    printf "nftables"',
  '  elif command -v iptables >/dev/null 2>&1; then',
  '    printf "iptables"',
  '  else',
  '    printf "none"',
  '  fi',
  '}',
  '',
  'init_firewall() {',
  '  local fw',
  '  fw="$(detect_fw_backend)"',
  '  if [ "$fw" = "nftables" ]; then',
  '    nft list table inet sirena >/dev/null 2>&1 || nft add table inet sirena',
  '    nft list chain inet sirena input >/dev/null 2>&1 || nft add chain inet sirena input "{ type filter hook input priority -10; policy accept; }"',
  '  elif [ "$fw" = "iptables" ]; then',
  '    iptables -N SIRENA_BLOCK 2>/dev/null || true',
  '    iptables -C INPUT -j SIRENA_BLOCK 2>/dev/null || iptables -I INPUT 1 -j SIRENA_BLOCK',
  '    if command -v ip6tables >/dev/null 2>&1; then',
  '      ip6tables -N SIRENA_BLOCK 2>/dev/null || true',
  '      ip6tables -C INPUT -j SIRENA_BLOCK 2>/dev/null || ip6tables -I INPUT 1 -j SIRENA_BLOCK',
  '    fi',
  '  fi',
  '}',
  '',
  "remove_sirena_rules() {",
  "  [ -f \"$AUDIT_RULES\" ] || return 0",
  "  # Only remove exact rules from our own file. Never flush the host's audit configuration.",
  "  if command -v auditctl >/dev/null 2>&1; then",
  "    local entry",
  "    while IFS= read -r entry; do",
  "      case \"$entry\" in",
  "        '-a always,exit -F arch=b64 -S execve -k sirena_exec'|'-a always,exit -F arch=b32 -S execve -k sirena_exec'|'-a always,exit -F arch=b64 -S init_module,finit_module -k sirena_mod')",
  "          local -a owned",
  "          read -ra owned <<< \"$entry\"",
  "          owned[0]=-d",
  "          auditctl \"${owned[@]}\" >/dev/null 2>&1 || true ;;",
  "        '-w /'*' -p wa -k sirena_'*|'-w /'*' -p x -k sirena_exec')",
  "          local op path perm flags key name extra",
  "          read -r op path perm flags key name extra <<< \"$entry\"",
  "          if [[ -z \"$extra\" && \"$path\" =~ ^/[a-zA-Z0-9_./-]+$ && \"$perm\" == \"-p\" && \"$key\" == \"-k\" && \"$name\" =~ ^sirena_(auth|cron|systemd|exec)$ ]]; then",
  "            auditctl -W \"$path\" -p \"$flags\" -k \"$name\" >/dev/null 2>&1 || true",
  "          fi ;;",
  "      esac",
  "    done < \"$AUDIT_RULES\"",
  "  fi",
  "  rm -f \"$AUDIT_RULES\"",
  "  if command -v augenrules >/dev/null 2>&1; then augenrules >/dev/null 2>&1 || true; fi",
  "}",
  "",
  "setup_auditd() {",
  "  remove_sirena_rules",
  "  if [ \"${SIRENA_MOD_AUDITD:-1}\" != \"1\" ]; then",
  "    printf \"disabled\"",
  "    return 0",
  "  fi",
  "  # Use an administrator-provided audit daemon only. No package install or global process tracing.",
  "  if ! command -v auditctl >/dev/null 2>&1 || ! systemctl is-active --quiet auditd 2>/dev/null ||",
  "     ! auditctl -s 2>/dev/null | grep -Eq '^enabled[[:space:]]+1$'; then",
  "    printf \"fallback\"",
  "    return 0",
  "  fi",
  "  mkdir -p /etc/audit/rules.d",
  "  local exe",
  "  : > \"$AUDIT_RULES\"",
  "  for exe in /usr/bin/passwd /usr/bin/crontab /usr/bin/curl /usr/bin/wget /usr/sbin/useradd /usr/sbin/usermod /usr/sbin/visudo /usr/sbin/insmod /usr/sbin/modprobe /usr/sbin/nft /usr/sbin/iptables; do",
  "    if [ -f \"$exe\" ] && [ ! -L \"$exe\" ]; then",
  "      printf '%s\\n' \"-w $exe -p x -k sirena_exec\" >> \"$AUDIT_RULES\"",
  "    fi",
  "  done",
  "  chmod 600 \"$AUDIT_RULES\"",
  "  if [ -s \"$AUDIT_RULES\" ] && auditctl -R \"$AUDIT_RULES\" >/dev/null 2>&1; then",
  "    if command -v augenrules >/dev/null 2>&1; then augenrules >/dev/null 2>&1 || true; fi",
  "    printf \"active\"",
  "  else",
  "    remove_sirena_rules",
  "    printf \"fallback\"",
  "  fi",
  "}",
  '',
  'read_meta() {',
  '  local key="$1" fallback="$2" val=""',
  '  if [ -f "$META_FILE" ]; then',
  '    val="$(sed -n "s/^${key}=//p" "$META_FILE" 2>/dev/null | head -n 1 || true)"',
  '  fi',
  '  if [ -n "$val" ]; then printf "%s" "$val"; else printf "%s" "$fallback"; fi',
  '}',
  '',
  'print_status() {',
  '  local running="false" auditd_mode fw_backend ver events_cnt',
  '  if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then running="true"; fi',
  '  auditd_mode="$(read_meta auditd_mode unknown)"',
  '  fw_backend="$(detect_fw_backend)"',
  '  ver="$(read_meta agent_version 1.0.0)"',
  '  events_cnt=0',
  '  if [ -f "$EVENTS_FILE" ]; then events_cnt="$(wc -l < "$EVENTS_FILE" 2>/dev/null | tr -d "[:space:]" || echo 0)"; fi',
  '  [ -n "$events_cnt" ] || events_cnt=0',
  '  printf "%s\n" "$STATUS_START"',
  `  printf '{"running":%s,"auditd_mode":"%s","firewall_backend":"%s","agent_version":"%s","events_buffered":%s}\\n' "$running" "$auditd_mode" "$fw_backend" "$ver" "$events_cnt"`,
  '  printf "%s\n" "$STATUS_END"',
  '}',
  '',
  'if [ "$MODE" = "configure" ]; then',
  '  python3 - "$CONFIG_FILE" <<\'PY\'',
  'import base64, json, os, sys',
  'path = sys.argv[1]',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'config = json.loads(base64.b64decode(raw))["config"]',
  'with open(path, encoding="utf-8") as fh:',
  '    current = json.load(fh)',
  'if current != config:',
  '    with open(path + ".tmp", "w", encoding="utf-8") as fh:',
  '        json.dump(config, fh, ensure_ascii=False, indent=2)',
  '    open(path + ".pending", "a").close()',
  '    os.replace(path + ".tmp", path)',
  'PY',
  '  if [ -f "$CONFIG_FILE.pending" ]; then',
  '    systemctl restart "$SERVICE"',
  '    systemctl is-active --quiet "$SERVICE"',
  '    rm -f "$CONFIG_FILE.pending"',
  '  fi',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "install" ]; then',
  '  if ! command -v python3 >/dev/null 2>&1; then',
  '    if command -v apt-get >/dev/null 2>&1; then',
  '      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true',
  '      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 >/dev/null 2>&1',
  '    elif command -v dnf >/dev/null 2>&1; then',
  '      dnf install -y -q python3 >/dev/null 2>&1',
  '    elif command -v yum >/dev/null 2>&1; then',
  '      yum install -y -q python3 >/dev/null 2>&1',
  '    else',
  '      echo "Ошибка: python3 не найден и пакетный менеджер не поддерживается." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  mkdir -p "$BASE_DIR"',
  '  chmod 700 "$BASE_DIR"',
  '  python3 - "$AGENT_FILE" "$CONFIG_FILE" <<\'PY\'',
  'import base64, json, os, sys',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'if not raw:',
  '    sys.stderr.write("Ошибка: не передан payload агента Сирены.\\n")',
  '    sys.exit(1)',
  'data = json.loads(base64.b64decode(raw).decode("utf-8"))',
  'import hashlib, tempfile',
  `expected = "${createHash('sha256').update(AGENT_SCRIPT).digest('hex')}" if os.environ.get("SIRENA_INSTALL_VERSION") != "1.4.4" else "${LEGACY_COLLECTOR_SHA256}"`,
  "if hashlib.sha256(data[\"agent\"].encode(\"utf-8\")).hexdigest() != expected:",
  "    sys.exit(\"Unexpected Sirena collector\")",
  "compile(data[\"agent\"], sys.argv[1], \"exec\")",
  "def replace_file(path, body, mode):",
  "    stream = tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), delete=False)",
  "    try:",
  "        with stream:",
  "            os.fchmod(stream.fileno(), mode)",
  "            stream.write(body.encode(\"utf-8\"))",
  "        os.replace(stream.name, path)",
  "    except Exception:",
  "        os.unlink(stream.name)",
  "        raise",
  "replace_file(sys.argv[2], json.dumps(data[\"config\"], ensure_ascii=False, indent=2), 0o600)",
  "replace_file(sys.argv[1], data[\"agent\"], 0o700)",
  'PY',
  '  chmod 700 "$AGENT_FILE"',
  '  chmod 600 "$CONFIG_FILE"',
  '  AUDIT_MODE="$(setup_auditd)"',
  '  init_firewall',
  `  install_version=${AGENT_VERSION}`,
  '  if [ "${SIRENA_INSTALL_VERSION:-}" = "1.4.4" ]; then install_version=1.4.4; fi',
  '  cat > "$META_FILE" <<META',
  'agent_version=$install_version',
  'auditd_mode=$AUDIT_MODE',
  'installed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)',
  'META',
  '  chmod 600 "$META_FILE"',
  '  cat > "$UNIT_FILE" <<\'UNIT\'',
  '[Unit]',
  'Description=Velafall Panel Sirena SIEM Agent',
  'After=network-online.target',
  'Wants=network-online.target',
  '',
  '[Service]',
  'Type=simple',
  'ExecStart=/usr/bin/python3 -I -B /opt/dementia-sirena/agent.py',
  'Restart=always',
  'RestartSec=10',
  'Nice=15',
  'IOSchedulingClass=idle',
  'CPUWeight=10',
  'IOWeight=10',
  'MemoryHigh=64M',
  'MemoryMax=96M',
  'CPUQuota=10%',
  'UMask=0077',
  '',
  '[Install]',
  'WantedBy=multi-user.target',
  'UNIT',
  '  chmod 644 "$UNIT_FILE"',
  '  systemctl daemon-reload',
  '  systemctl enable velafall-sirena',
  '  if [ -f "$OLD_UNIT" ]; then',
  '    systemctl disable --now dementia-sirena',
  '    rm -f "$OLD_UNIT"',
  '    systemctl daemon-reload',
  '  fi',
  '  SERVICE=velafall-sirena',
  '  export SIRENA_SERVICE="$SERVICE"',
  '  systemctl restart "$SERVICE"',
  '  sleep 1',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "status" ]; then',
  '  print_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "pull" ]; then',
  '  CURSOR="${SIRENA_CURSOR:-0}"',
  '  LIMIT="${SIRENA_LIMIT:-500}"',
  '  printf "%s\n" "$PULL_START"',
  '  python3 - "$CURSOR" "$LIMIT" "$EVENTS_FILE" "$META_FILE" <<\'PY\'',
  'import re',
  REDACTION,
  PULL_READER,
  SOURCE_LOOKUP,
  'print(json.dumps({"profiles": source_profiles(events), "partial": partial, "cursor": max_id, "events": events,',
  '    "oldest_id": oldest_id, "latest_id": latest_id, "gap_count": gap_count, "diagnostics": diagnostics,',
  '    "running": running, "auditd_mode": auditd_mode, **meta}, ensure_ascii=False, separators=(",", ":")))',
  'PY',
  '  printf "%s\n" "$PULL_END"',
  '  exit 0',
  'fi',
  '',
  'block_one() {',
  '  local IP="$1"',
  '  if [ -z "$IP" ]; then echo "Ошибка: не указан IP." >&2; exit 1; fi',
  '  if command -v ip >/dev/null 2>&1; then',
  '    if ip -o addr show 2>/dev/null | awk \'{print $4}\' | cut -d/ -f1 | grep -Fxq "$IP"; then',
  '      echo "Ошибка: нельзя заблокировать локальный адрес интерфейса ноды ($IP)." >&2',
  '      exit 1',
  '    fi',
  '    if ip route show default 2>/dev/null | awk \'{for (i=1;i<=NF;i++) if ($i=="via") print $(i+1)}\' | grep -Fxq "$IP" || ip -6 route show default 2>/dev/null | awk \'{for (i=1;i<=NF;i++) if ($i=="via") print $(i+1)}\' | grep -Fxq "$IP"; then',
  '      echo "Ошибка: нельзя заблокировать шлюз по умолчанию ноды ($IP)." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  if [ "$FW" = "nftables" ]; then',
  '    local family=ip',
  '    if [[ "$IP" == *:* ]]; then family=ip6; fi',
  '    nft list chain inet sirena input | grep -F "$family saddr $IP drop" >/dev/null || nft add rule inet sirena input "$family" saddr "$IP" drop',
  '    nft list chain inet sirena input | grep -F "$family saddr $IP drop" >/dev/null',
  '  elif [ "$FW" = "iptables" ]; then',
  '    if [[ "$IP" == *:* ]]; then',
  '      ip6tables -C SIRENA_BLOCK -s "$IP" -j DROP 2>/dev/null || ip6tables -A SIRENA_BLOCK -s "$IP" -j DROP',
  '      ip6tables -C SIRENA_BLOCK -s "$IP" -j DROP',
  '    else',
  '      iptables -C SIRENA_BLOCK -s "$IP" -j DROP 2>/dev/null || iptables -A SIRENA_BLOCK -s "$IP" -j DROP',
  '      iptables -C SIRENA_BLOCK -s "$IP" -j DROP',
  '    fi',
  '  else',
  '    echo "Ошибка: на ноде не найден nftables или iptables." >&2',
  '    exit 1',
  '  fi',
  '  echo "BLOCKED:$FW:$IP"',
  '}',
  '',
  'if [ "$MODE" = "block" ]; then',
  '  if [ "${SIRENA_AUTOMATIC:-0}" = "1" ]; then',
  '    command -v ip >/dev/null && ip -o addr show >/dev/null && ip route show default >/dev/null || exit 1',
  '    if [[ "${SIRENA_TARGET_IP:-}" == *:* ]]; then ip -6 route show default >/dev/null || exit 1; fi',
  '  fi',
  '  init_firewall',
  '  FW="$(detect_fw_backend)"',
  '  read -ra targets <<< "${SIRENA_TARGET_IP:-}"',
  '  set +e',
  '  for target in "${targets[@]}"; do',
  '    (set -e; block_one "$target")',
  '  done',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "unblock" ] || [ "$MODE" = "inventory" ]; then',
  "  python3 - <<'SIRENA_FW'",
  FIREWALL_SCRIPT,
  'SIRENA_FW',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "kill-pid" ]; then',
  '  TPID="${SIRENA_TARGET_PID:-}"',
  '  if ! [[ "$TPID" =~ ^[0-9]+$ ]] || [ "$TPID" -le 1 ]; then',
  '    echo "Ошибка: некорректный PID." >&2',
  '    exit 1',
  '  fi',
  '  if [ "$TPID" -eq "$$" ] || [ "$TPID" -eq "$PPID" ]; then',
  '    echo "Ошибка: нельзя завершить текущую сессию панели." >&2',
  '    exit 1',
  '  fi',
  '  if ! kill -0 "$TPID" 2>/dev/null; then',
  '    echo "Процесс PID $TPID уже завершён."',
  '    exit 0',
  '  fi',
  '  PCOMM="$(cat "/proc/$TPID/comm" 2>/dev/null | tr -d "\\r\\n" || true)"',
  '  PEXE="$(readlink -f "/proc/$TPID/exe" 2>/dev/null || true)"',
  '  PBASE="$(basename "$PEXE" 2>/dev/null || true)"',
  '  for cname in "$PCOMM" "$PBASE"; do',
  '    case "$cname" in',
  '      systemd|init|sshd|dockerd|containerd|containerd-shim|containerd-shim-runc-v2|runc|systemd-journald|systemd-udevd|systemd-networkd|systemd-resolved|dbus-daemon|dbus-broker|amneziawg-go|xray|caddy|sirena-agent|dementia-sirena|cron|crond|fail2ban-server|nft|iptables)',
  '        echo "Ошибка: процесс $cname (PID $TPID) является защищённым системным сервисом." >&2',
  '        exit 1',
  '        ;;',
  '    esac',
  '  done',
  '  kill -TERM "$TPID" 2>/dev/null || true',
  '  sleep 1',
  '  if kill -0 "$TPID" 2>/dev/null; then',
  '    kill -KILL "$TPID" 2>/dev/null || true',
  '  fi',
  '  echo "KILLED_PID:$TPID:${PCOMM:-unknown}:${PEXE:-unknown}"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "kill-ssh" ]; then',
  '  TARGET_IP="${SIRENA_TARGET_IP:-}"',
  '  TARGET_USER="${SIRENA_TARGET_USER:-}"',
  '  KILLED=0',
  '  PROTECTED_PIDS=","',
  '  p="$$"',
  '  while [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null; do',
  '    PROTECTED_PIDS="${PROTECTED_PIDS}${p},"',
  '    p="$(ps -o ppid= -p "$p" 2>/dev/null | tr -d "[:space:]" || echo 1)"',
  '  done',
  '  MASTER_PID="$(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -n 1 | tr -d "[:space:]" || true)"',
  '  if [ -n "$MASTER_PID" ]; then PROTECTED_PIDS="${PROTECTED_PIDS}${MASTER_PID},"; fi',
  '  if [ -n "$TARGET_IP" ] && command -v ss >/dev/null 2>&1; then',
  '    while IFS= read -r pid; do',
  '      [ -z "$pid" ] && continue',
  '      case "$PROTECTED_PIDS" in *,"$pid",*) continue ;; esac',
  '      kill -TERM "$pid" 2>/dev/null && KILLED=$((KILLED + 1)) || true',
  '    done < <(ss -tnpH 2>/dev/null | awk -v ip="$TARGET_IP" \'index($0, "sshd") { r=$5; sub(/:[0-9]+$/, "", r); gsub(/^\\[|\\]$/, "", r); sub(/^::ffff:/, "", r); if (r == ip) print }\' | sed -n "s/.*pid=\\([0-9]\\+\\).*/\\1/p" | sort -u)',
  '  elif [ -n "$TARGET_USER" ]; then',
  '    while IFS= read -r pid; do',
  '      [ -z "$pid" ] && continue',
  '      case "$PROTECTED_PIDS" in *,"$pid",*) continue ;; esac',
  '      kill -TERM "$pid" 2>/dev/null && KILLED=$((KILLED + 1)) || true',
  '    done < <(pgrep -u "$TARGET_USER" -f "sshd:" 2>/dev/null || true)',
  '  fi',
  '  echo "KILLED_SSH:$KILLED"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "logs" ]; then',
  '  LINES="${SIRENA_LOG_LINES:-120}"',
  '  if ! [[ "$LINES" =~ ^[0-9]+$ ]] || [ "$LINES" -lt 10 ] || [ "$LINES" -gt 1000 ]; then LINES=120; fi',
  '  printf "%s\n" "$LOGS_START"',
  "  journalctl -u \"$SERVICE\" -n \"$LINES\" --no-pager 2>&1 | python3 -I - 3<&0 <<'PYLOGS' || true",
  "import os, re",
  REDACTION,
  "with os.fdopen(3, \"rb\") as stream:",
  "    budget = 1024 * 1024",
  "    while budget > 0:",
  "        data = stream.readline(4097)",
  "        if not data:",
  "            break",
  "        budget -= len(data)",
  "        if len(data) > 4096:",
  "            while budget > 0 and data and not data.endswith(b\"\\n\"):",
  "                data = stream.readline(4097)",
  "                budget -= len(data)",
  "            print(MASK)",
  "        else:",
  "            print(redact_text(data.decode(\"utf-8\", \"replace\").rstrip(\"\\n\"), 1000))",
  "PYLOGS",
  '  printf "%s\n" "$LOGS_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "ports" ]; then',
  '  printf "%s\\n" "$PORTS_START"',
  '  python3 - <<\'PYPORTS\'',
  'import json, os, re, subprocess',
  REDACTION,
  'docker_ports = {}',
  'try:',
  '    out = subprocess.check_output(["docker", "ps", "--format", "{{.Names}}\\t{{.Ports}}"], text=True, stderr=subprocess.DEVNULL, timeout=8)',
  '    for ln in out.splitlines():',
  '        if "\\t" not in ln: continue',
  '        cname, pstr = ln.split("\\t", 1)',
  '        for m in re.finditer(r":(\\d+)->\\d+/(tcp|udp)", pstr):',
  '            docker_ports[(m.group(2), int(m.group(1)))] = cname',
  'except Exception:',
  '    pass',
  'items = []',
  'seen = set()',
  'try:',
  '    out = subprocess.check_output(["ss", "-tunlpH"], text=True, stderr=subprocess.DEVNULL, timeout=10)',
  '    for ln in out.splitlines():',
  '        parts = ln.split()',
  '        if len(parts) < 5: continue',
  '        proto = parts[0].lower()',
  '        if proto.startswith("tcp"): proto = "tcp"',
  '        elif proto.startswith("udp"): proto = "udp"',
  '        else: continue',
  '        local = parts[4]',
  '        if "]:" in local:',
  '            addr, port_s = local.rsplit("]:", 1)',
  '            addr = addr.lstrip("[")',
  '        elif ":" in local:',
  '            addr, port_s = local.rsplit(":", 1)',
  '        else:',
  '            continue',
  '        addr = addr.split("%")[0] or "*"',
  '        try:',
  '            port = int(port_s)',
  '        except ValueError:',
  '            continue',
  '        key = (proto, addr, port)',
  '        if key in seen: continue',
  '        seen.add(key)',
  '        rest = " ".join(parts[6:]) if len(parts) > 6 else ""',
  '        pm = re.search(r"\\"([^\\"]+)\\"", rest)',
  '        pidm = re.search(r"pid=(\\d+)", rest)',
  '        proc = pm.group(1) if pm else ""',
  '        pid = int(pidm.group(1)) if pidm else None',
  '        cmdline = ""',
  '        if pid:',
  '            try:',
  '                with open(f"/proc/{pid}/cmdline", "rb") as f:',
  '                    cmdline = f.read(2048).replace(b"\\x00", b" ").decode("utf-8", "ignore").strip()[:260]',
  '            except Exception:',
  '                pass',
  '        ext = addr not in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54")',
  '        items.append({',
  '            "protocol": proto,',
  '            "bind_addr": addr,',
  '            "port": port,',
  '            "pid": pid,',
  '            "process_name": proc,',
  '            "cmdline": redact_text(cmdline, 260),',
  '            "docker_container": docker_ports.get((proto, port), ""),',
  '            "external": ext,',
  '        })',
  'except Exception:',
  '    pass',
  'print(json.dumps({"ports": items}, ensure_ascii=False))',
  'PYPORTS',
  '  printf "%s\\n" "$PORTS_END"',
  '  exit 0',
  'fi',
  '',
  'emit_fail2ban_status() {',
  '  printf "%s\\n" "$FAIL2BAN_START"',
  '  python3 - <<\'PYF2B\'',
  'import json, os, re, shutil, subprocess',
  'installed = bool(shutil.which("fail2ban-client"))',
  'running = False',
  'version = ""',
  'jails = []',
  'config = {}',
  'if installed:',
  '    try:',
  '        version = subprocess.check_output(["fail2ban-client", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=5).splitlines()[0].strip()[:80]',
  '    except Exception:',
  '        pass',
  '    try:',
  '        rc = subprocess.call(["systemctl", "is-active", "--quiet", "fail2ban"])',
  '        running = (rc == 0)',
  '    except Exception:',
  '        pass',
  '    if running:',
  '        try:',
  '            out = subprocess.check_output(["fail2ban-client", "status"], text=True, stderr=subprocess.DEVNULL, timeout=8)',
  '            m = re.search(r"Jail list:\\s*(.*)", out)',
  '            names = [x.strip() for x in (m.group(1).split(",") if m else []) if x.strip()]',
  '            for jname in names[:20]:',
  '                jinfo = {"name": jname, "currently_failed": 0, "total_failed": 0, "currently_banned": 0, "total_banned": 0, "banned_ips": []}',
  '                try:',
  '                    jo = subprocess.check_output(["fail2ban-client", "status", jname], text=True, stderr=subprocess.DEVNULL, timeout=6)',
  '                    for fld, rx in [("currently_failed", r"Currently failed:\\s*(\\d+)"), ("total_failed", r"Total failed:\\s*(\\d+)"), ("currently_banned", r"Currently banned:\\s*(\\d+)"), ("total_banned", r"Total banned:\\s*(\\d+)")]:',
  '                        mm = re.search(rx, jo)',
  '                        if mm: jinfo[fld] = int(mm.group(1))',
  '                    bm = re.search(r"Banned IP list:\\s*(.*)", jo)',
  '                    if bm: jinfo["banned_ips"] = [ip.strip() for ip in bm.group(1).split() if ip.strip()][:200]',
  '                except Exception:',
  '                    pass',
  '                jails.append(jinfo)',
  '        except Exception:',
  '            pass',
  'cfg_path = "/etc/fail2ban/jail.d/dementia-sirena.local"',
  'if os.path.isfile(cfg_path):',
  '    try:',
  '        with open(cfg_path, "r", encoding="utf-8", errors="ignore") as f:',
  '            txt = f.read()',
  '        config["managed"] = True',
  '        for k in ("bantime", "findtime", "maxretry", "banaction", "ignoreip", "bantime.increment"):',
  '            mm = re.search(rf"^{re.escape(k)}\\s*=\\s*(.+)$", txt, re.M)',
  '            if mm: config[k] = mm.group(1).strip()',
  '        for sec, flag in (("sshd", "sshd_enabled"), ("recidive", "recidive_enabled"), ("nginx-http-auth", "nginx_enabled")):',
  '            sm = re.search(rf"^\\[{re.escape(sec)}\\]([\\s\\S]*?)(?=^\\[|\\Z)", txt, re.M)',
  '            if sm:',
  '                em = re.search(r"^enabled\\s*=\\s*(\\S+)", sm.group(1), re.M)',
  '                if em: config[flag] = em.group(1).strip().lower() in ("true", "1", "yes")',
  '    except Exception:',
  '        pass',
  'print(json.dumps({"installed": installed, "running": running, "version": version, "jails": jails, "config": config}, ensure_ascii=False))',
  'PYF2B',
  '  printf "%s\\n" "$FAIL2BAN_END"',
  '}',
  '',
  'if [ "$MODE" = "fail2ban-status" ]; then',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-install" ]; then',
  '  if ! command -v fail2ban-client >/dev/null 2>&1; then',
  '    if command -v apt-get >/dev/null 2>&1; then',
  '      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban >/dev/null',
  '    elif command -v dnf >/dev/null 2>&1; then',
  '      dnf install -y -q fail2ban >/dev/null',
  '    elif command -v yum >/dev/null 2>&1; then',
  '      yum install -y -q fail2ban >/dev/null',
  '    else',
  '      echo "Ошибка: не найден поддерживаемый пакетный менеджер (apt/dnf/yum) для установки fail2ban." >&2',
  '      exit 1',
  '    fi',
  '  fi',
  '  mkdir -p /etc/fail2ban/jail.d',
  '  python3 - <<\'PYF2BCFG\'',
  'import base64, json, os, shutil',
  'pf = os.environ.get("SIRENA_PAYLOAD_FILE", "")',
  'raw = open(pf, encoding="utf-8").read().strip() if pf else os.environ.get("SIRENA_PAYLOAD_B64", "").strip()',
  'cfg = json.loads(base64.b64decode(raw).decode("utf-8")) if raw else {}',
  'bantime = int(cfg.get("bantime", 3600))',
  'findtime = int(cfg.get("findtime", 600))',
  'maxretry = int(cfg.get("maxretry", 5))',
  'inc = "true" if cfg.get("bantime_increment", True) else "false"',
  'banaction = str(cfg.get("banaction") or ("nftables-multiport" if shutil.which("nft") else "iptables-multiport"))',
  'ignore_ips = ["127.0.0.1/8", "::1"] + [str(x) for x in (cfg.get("ignoreip") or []) if str(x)]',
  'ignore_line = " ".join(dict.fromkeys(ignore_ips))',
  'backend = "systemd" if shutil.which("journalctl") else "auto"',
  'lines = [',
  '    "# Managed by Dementia Sirena",',
  '    "[DEFAULT]",',
  '    f"bantime = {bantime}",',
  '    f"findtime = {findtime}",',
  '    f"maxretry = {maxretry}",',
  '    f"bantime.increment = {inc}",',
  '    f"banaction = {banaction}",',
  '    f"ignoreip = {ignore_line}",',
  '    f"backend = {backend}",',
  '    "",',
  ']',
  'if cfg.get("sshd_enabled", True):',
  '    sshd_port = int(cfg.get("sshd_port", 22))',
  '    lines += ["[sshd]", "enabled = true", f"port = {sshd_port}", f"backend = {backend}", ""]',
  'else:',
  '    lines += ["[sshd]", "enabled = false", ""]',
  'if cfg.get("recidive_enabled", False):',
  '    lines += ["[recidive]", "enabled = true", "bantime = 86400", "findtime = 86400", "maxretry = 3", ""]',
  'if cfg.get("nginx_enabled", False) and os.path.isdir("/var/log/nginx"):',
  '    lines += ["[nginx-http-auth]", "enabled = true", ""]',
  'with open("/etc/fail2ban/jail.d/dementia-sirena.local", "w", encoding="utf-8") as f:',
  '    f.write("\\n".join(lines))',
  'PYF2BCFG',
  '  chmod 640 /etc/fail2ban/jail.d/dementia-sirena.local',
  '  systemctl enable fail2ban >/dev/null 2>&1 || true',
  '  systemctl restart fail2ban',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-unban" ]; then',
  '  JAIL="${SIRENA_F2B_JAIL:-}"',
  '  IP="${SIRENA_TARGET_IP:-}"',
  '  if [ -z "$JAIL" ] || [ -z "$IP" ]; then echo "Ошибка: не указаны jail или IP." >&2; exit 1; fi',
  '  fail2ban-client set "$JAIL" unbanip "$IP" >/dev/null',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "fail2ban-remove" ]; then',
  '  rm -f /etc/fail2ban/jail.d/dementia-sirena.local',
  '  if [ "${SIRENA_F2B_STOP:-0}" = "1" ]; then',
  '    systemctl disable --now fail2ban >/dev/null 2>&1 || true',
  '  else',
  '    systemctl reload fail2ban >/dev/null 2>&1 || systemctl restart fail2ban >/dev/null 2>&1 || true',
  '  fi',
  '  emit_fail2ban_status',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "triage" ]; then',
  '  printf "%s\\n" "$TRIAGE_START"',
  '  python3 - <<\'PYTRIAGE\'',
  'import json, os, re, subprocess',
  REDACTION,
  'def run(cmd, limit=4000):',
  '    try:',
  "        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=8)[:limit]",
  "        return \"\\n\".join(redact_text(line, 1000) for line in out.splitlines())",
  '    except Exception as e:',
  '        return f"(ошибка сбора: {e})"',
  'tpid = os.environ.get("SIRENA_TARGET_PID", "").strip()',
  'tip = os.environ.get("SIRENA_TARGET_IP", "").strip()',
  'data = {',
  '    "hostname": run(["hostname"], 120).strip(),',
  '    "uptime": run(["uptime"], 200).strip(),',
  '    "who": run(["who"], 1500).strip(),',
  '    "last": run(["last", "-n", "12"], 2000).strip(),',
  '    "top_processes": run(["ps", "-eo", "pid,ppid,user,%cpu,%mem,etime,args", "--sort=-%cpu"], 4000).strip(),',
  '    "sockets": run(["ss", "-tunapH"], 4500).strip(),',
  '    "timers": run(["systemctl", "list-timers", "--no-pager"], 2500).strip(),',
  '}',
  'if tpid.isdigit() and int(tpid) > 1:',
  '    data["target_process"] = run(["ps", "-fp", tpid, "-o", "pid,ppid,user,%cpu,%mem,lstart,args"], 1200).strip()',
  'if tip:',
  '    lines = [ln for ln in data["sockets"].splitlines() if tip in ln]',
  '    data["target_ip_sockets"] = "\\n".join(lines[:30])',
  'print(json.dumps(data, ensure_ascii=False))',
  'PYTRIAGE',
  '  printf "%s\\n" "$TRIAGE_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "protect" ]; then',
  "  /usr/bin/python3 -I - <<'PYPROTECT'",
  PERMISSIONS,
  'if not collector_permissions(True): raise SystemExit(1)',
  'print("protected")',
  'PYPROTECT',
  '  exit 0',
  'fi',
  'if [ "$MODE" = "hygiene" ]; then',
  '  printf "%s\\n" "$HYGIENE_START"',
  '  python3 - <<\'PYHYGIENE\'',
  'import json, os, re, shutil, subprocess',
  'checks = []',
  'def add(cid, title, status, weight, detail, fix=""):',
  '    checks.append({"id": cid, "title": title, "status": status, "weight": weight, "detail": detail, "fix": fix})',
  'sshd_t = ""',
  'ssh_source = "effective"',
  'try:',
  '    sshd_t = subprocess.check_output(["sshd", "-T"], text=True, stderr=subprocess.DEVNULL, timeout=5)',
  'except Exception:',
  '    try:',
  '        with open("/etc/ssh/sshd_config", "r", encoding="utf-8", errors="ignore") as f:',
  '            ssh_source = "file"',
  '            sshd_t = f.read()',
  '    except Exception:',
  '        pass',
  'def ssh_opt(name):',
  '    m = re.search(rf"^\\s*{name}\\s+(\\S+)", sshd_t, re.M | re.I)',
  '    return m.group(1).lower() if m else ""',
  'pw_auth = ssh_opt("passwordauthentication")',
  'if pw_auth == "no":',
  '    add("ssh_password_auth", "Вход по паролю SSH отключён", "pass", 20, "PasswordAuthentication = no")',
  'else:',
  '    add("ssh_password_auth", "Вход по паролю SSH", "fail", 20, f"PasswordAuthentication = {pw_auth or \'yes (по умолчанию)\'}", "Проверьте вход по ключу перед установкой PasswordAuthentication no")',
  'root_login = ssh_opt("permitrootlogin")',
  'if root_login in ("no", "prohibit-password", "without-password"):',
  '    add("ssh_root_login", "Ограничен вход root по SSH", "pass", 15, f"PermitRootLogin = {root_login}")',
  'else:',
  '    add("ssh_root_login", "Вход root по паролю SSH", "warn", 15, f"PermitRootLogin = {root_login or \'yes\'}", "Установите PermitRootLogin prohibit-password или no")',
  'ssh_port = ssh_opt("port") or "22"',
  'if ssh_port != "22":',
  '    add("ssh_port", "Нестандартный порт SSH", "pass", 10, f"Порт SSH: {ssh_port}")',
  'else:',
  '    add("ssh_port", "Стандартный порт SSH (22)", "warn", 10, "Порт 22 чаще сканируется ботами", "При возможности перенесите SSH на нестандартный порт")',
  'fw_ok = False',
  'fw_detail = "Не обнаружен активный фаервол"',
  'if shutil.which("ufw"):',
  '    try:',
  '        uo = subprocess.check_output(["ufw", "status"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "Status: active" in uo:',
  '            fw_ok = True',
  '            fw_detail = "UFW активен"',
  '    except Exception: pass',
  'if not fw_ok and shutil.which("nft"):',
  '    try:',
  '        no = subprocess.check_output(["nft", "list", "ruleset"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "policy drop" in no:',
  '            fw_ok = True',
  '            fw_detail = "nftables (policy drop)"',
  '    except Exception: pass',
  'if not fw_ok and shutil.which("iptables"):',
  '    try:',
  '        io = subprocess.check_output(["iptables", "-S", "INPUT"], text=True, stderr=subprocess.DEVNULL, timeout=4)',
  '        if "-P INPUT DROP" in io:',
  '            fw_ok = True',
  '            fw_detail = "iptables (INPUT DROP)"',
  '    except Exception: pass',
  'add("firewall", "Сетевой экран (Firewall)", "pass" if fw_ok else "warn", 20, fw_detail, "" if fw_ok else "Настройте UFW / nftables с политикой drop по умолчанию")',
  'f2b_active = False',
  'if shutil.which("fail2ban-client"):',
  '    f2b_active = subprocess.call(["systemctl", "is-active", "--quiet", "fail2ban"]) == 0',
  'add("fail2ban", "Защита Fail2ban", "pass" if f2b_active else "warn", 15, "Служба fail2ban активна" if f2b_active else "Fail2ban не установлен или остановлен", "" if f2b_active else "Установите и включите Fail2ban прямо из Сирены")',
  'auto_upd = os.path.isfile("/etc/apt/apt.conf.d/20auto-upgrades") or os.path.isfile("/etc/dnf/automatic.conf")',
  'add("auto_updates", "Автообновления безопасности", "pass" if auto_upd else "warn", 10, "Настроены" if auto_upd else "Конфиг unattended-upgrades / dnf-automatic не найден", "" if auto_upd else "Установите unattended-upgrades")',
  'reboot_req = os.path.isfile("/var/run/reboot-required")',
  'add("reboot_pending", "Ожидание перезагрузки ядра", "warn" if reboot_req else "pass", 10, "Требуется перезагрузка после обновлений" if reboot_req else "Перезагрузка не требуется")',
  PERMISSIONS,
  LINUX_CHECKS,
  'max_score = sum(c["weight"] for c in checks)',
  'score = sum(c["weight"] if c["status"] == "pass" else (c["weight"] // 2 if c["status"] == "warn" else 0) for c in checks)',
  AUDIT_FINGERPRINTS,
  'print(json.dumps({"score": score, "max_score": max_score, "checks": checks, "snapshots": snapshots}, ensure_ascii=False))',
  'PYHYGIENE',
  '  printf "%s\\n" "$HYGIENE_END"',
  '  exit 0',
  'fi',
  '',
  'if [ "$MODE" = "remove" ]; then',
  '  systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true',
  '  rm -f "$UNIT_FILE" "$OLD_UNIT"',
  '  systemctl daemon-reload >/dev/null 2>&1 || true',
  '  remove_sirena_rules',
  '  if command -v nft >/dev/null 2>&1; then',
  '    nft delete table inet sirena 2>/dev/null || true',
  '  fi',
  '  if command -v iptables >/dev/null 2>&1; then',
  '    while iptables -C INPUT -j SIRENA_BLOCK 2>/dev/null; do iptables -D INPUT -j SIRENA_BLOCK; done',
  '    iptables -F SIRENA_BLOCK 2>/dev/null || true',
  '    iptables -X SIRENA_BLOCK 2>/dev/null || true',
  '  fi',
  '  if command -v ip6tables >/dev/null 2>&1; then',
  '    while ip6tables -C INPUT -j SIRENA_BLOCK 2>/dev/null; do ip6tables -D INPUT -j SIRENA_BLOCK; done',
  '    ip6tables -F SIRENA_BLOCK 2>/dev/null || true',
  '    ip6tables -X SIRENA_BLOCK 2>/dev/null || true',
  '  fi',
  '  rm -rf "$BASE_DIR"',
  '  echo "REMOVED_OK"',
  '  exit 0',
  'fi',
].join('\n');
