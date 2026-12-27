import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';
import { DatabaseSync } from 'node:sqlite';
import { gzipSync, gunzipSync } from 'node:zlib';
import { Worker } from 'node:worker_threads';

/**
 * Сирена (SIRENA) — SIEM & Intrusion Response Engine for Node Audit.
 * Серверный ESM-модуль официального runtime-плагина для Velafall Panel Runtime v2/v4.
 */

const AGENT_VERSION = '1.5.0';
export const LEGACY_COLLECTOR_SHA256 = 'ad7f12cb186b154a2e522ed09c15aaf93d547f04140794e059ab0c39f4c8a83d';
const STATUS_START = '---DEMENTIA_SIRENA_STATUS---';
const STATUS_END = '---END_DEMENTIA_SIRENA_STATUS---';
const PULL_START = '---DEMENTIA_SIRENA_PULL---';
const PULL_END = '---END_DEMENTIA_SIRENA_PULL---';
const LOGS_START = '---DEMENTIA_SIRENA_LOGS---';
const LOGS_END = '---END_DEMENTIA_SIRENA_LOGS---';
const PORTS_START = '---DEMENTIA_SIRENA_PORTS---';
const PORTS_END = '---END_DEMENTIA_SIRENA_PORTS---';
const FAIL2BAN_START = '---DEMENTIA_SIRENA_FAIL2BAN---';
const FAIL2BAN_END = '---END_DEMENTIA_SIRENA_FAIL2BAN---';
const TRIAGE_START = '---DEMENTIA_SIRENA_TRIAGE---';
const TRIAGE_END = '---END_DEMENTIA_SIRENA_TRIAGE---';
const HYGIENE_START = '---DEMENTIA_SIRENA_HYGIENE---';
const HYGIENE_END = '---END_DEMENTIA_SIRENA_HYGIENE---';

const SETTINGS_KEY = 'plg_sirena_config';
const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const VALID_ALERT_STATUSES = new Set(['open', 'ack', 'investigating', 'contained', 'resolved', 'false_positive']);
const VALID_CATEGORIES = new Set([
  'ssh', 'auth', 'exec', 'network', 'fim', 'docker', 'systemd', 'firewall',
  'anomaly', 'web', 'wordpress', 'database', 'mail',
  'vpn', 'dns', 'ftp', 'waf', 'malware', 'kernel', 'panel', 'windows',
]);
const MAX_ALERTS_PER_SERVER = 1000;
const MAX_OPEN_ALERTS_PER_RULE_NODE = 100;
const CLOSED_ALERT_STATUSES = ['resolved', 'false_positive', 'dismissed'];
const ANALYTICS_ALLOWED_DAYS = new Set([1, 7, 30]);
const MAX_AUDIT_ACTIONS = 10000;

const DEFAULT_MODULES = {
  ssh: true,
  auditd: true,
  network: true,
  fim: true,
  docker: true,
  systemd: true,
  web: true,
  services: true,
  vpn: true,
  docker_logs: true,
};
// Keep the legacy defaults for saved partial configurations. A first
// installation opts into the costlier sources explicitly.
const INITIAL_MODULES=Object.fromEntries(Object.keys(DEFAULT_MODULES).map(k=>[k,['ssh','fim','systemd'].includes(k)]));

const DEFAULT_SETTINGS = {
  poll_interval_sec: 30,
  retention_days: 14,
  max_events: 100000,
  telegram_min_severity: 'high',
  ssh_bruteforce_threshold: 6,
  port_scan_threshold: 15,
  allowlist_ips: [],
  ignore_panel_ssh: true,
  fail2ban_autoclose: true,
};

const AGENT_SCRIPT = String.raw`#!/usr/bin/env python3
"""
Dementia Sirena Node Agent (stdlib only).
Collects SSH/Auth, Auditd/Proc Exec, Network/Firewall, FIM, Docker & Systemd events
into a bounded JSONL ring buffer with monotonic IDs for cursor-based SSH pull.
"""
import collections
import contextlib
import fnmatch
import ipaddress
import itertools
import select
import stat
import hashlib
import json
import os
import re
import signal
import socket
import shlex
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

BASE_DIR = "/opt/dementia-sirena"
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_PATH = os.path.join(BASE_DIR, "state.json")
EVENTS_PATH = os.path.join(BASE_DIR, "events.jsonl")
EVENTS_ROTATED = os.path.join(BASE_DIR, "events.jsonl.1")
MAX_LOG_BYTES = 15 * 1024 * 1024

STOP_EVENT = threading.Event()

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"(?:curl|wget)\s+[^\n|]*\|\s*(?:ba)?sh\b", re.I), "Загрузка и исполнение скрипта через pipe", "T1059.004", "critical"),
    (re.compile(r"\bbash\s+-i\s+>&\s*/dev/tcp/", re.I), "Интерактивный reverse shell (bash /dev/tcp)", "T1059.004", "critical"),
    (re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.I), "Сетевое перенаправление через /dev/tcp", "T1059.004", "critical"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*\s(?:-e|-c)\s", re.I), "Подозрительный netcat shell (-e/-c)", "T1059", "critical"),
    (re.compile(r"\bpython[23]?\s+-c\s+.*socket\.socket", re.I), "Подозрительный Python socket one-liner", "T1059.006", "critical"),
    (re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh\b", re.I), "Декодирование base64 с выполнением в shell", "T1027", "critical"),
    (re.compile(r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\s+(?:/tmp/|/dev/shm/|/var/tmp/)", re.I), "Выдача прав на исполнение в временном каталоге", "T1222.002", "high"),
    (re.compile(r"^(?:/tmp/|/dev/shm/|/var/tmp/)\S+", re.I), "Запуск исполняемого файла из временного каталога", "T1059", "critical"),
    (re.compile(r"\b(?:history\s+-c|shred\s+-|rm\s+-rf?\s+/var/log/|chattr\s+\+[ia])", re.I), "Попытка сокрытия следов или фиксации файлов", "T1070", "high"),
    (re.compile(r"\b(?:xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b", re.I), "Признаки криптомайнера или известного вредоноса", "T1496", "critical"),
]

NOISY_BINARIES = {
    "/usr/bin/journalctl", "/bin/journalctl", "/usr/bin/ss", "/bin/ss",
    "/usr/sbin/ss", "/sbin/ss", "/usr/bin/awk", "/usr/bin/sed",
    "/usr/bin/grep", "/bin/grep", "/usr/bin/cat", "/bin/cat",
    "/usr/bin/date", "/bin/date", "/usr/bin/sleep", "/bin/sleep",
    "/usr/bin/ps", "/bin/ps", "/usr/bin/df", "/bin/df", "/usr/bin/free",
    "/usr/bin/uptime", "/usr/bin/stat", "/usr/bin/id", "/usr/bin/whoami",
    "/usr/bin/true", "/bin/true", "/usr/bin/false", "/bin/false",
}

AGENT_PATH = os.path.join(BASE_DIR, "agent.py")


def is_sirena_agent_process(exe, cmdline, pid=None, ppid=None):
    own_pid = os.getpid()
    if pid == own_pid or ppid == own_pid:
        return True

    agent_path = os.path.realpath(AGENT_PATH)
    exe_path = os.path.realpath(exe) if exe else ""
    if exe_path and exe_path == agent_path:
        return True

    try:
        argv = shlex.split(cmdline or "")
    except ValueError:
        argv = (cmdline or "").split()
    system_python = os.path.realpath("/usr/bin/python3")
    if len(argv) >= 2 and exe_path and exe_path == system_python:
        interpreter = os.path.basename(argv[0])
        args = argv[1:]
        while args and args[0] in ("-I", "-B"):
            args.pop(0)
        script_path = os.path.realpath(args[0]) if args else ""
        if re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", interpreter) and script_path == agent_path:
            return True
    return False


def is_trusted_sshd_journal_entry(systemd_unit, comm):
    unit = str(systemd_unit or "").lower()
    if unit in ("ssh.service", "sshd.service"):
        return True
    if unit.startswith("sshd@") and unit.endswith(".service"):
        return True
    return str(comm or "") == "sshd"


def is_sshd_log_source(unit):
    u = str(unit or "").lower()
    if u in ("ssh", "sshd", "ssh.service", "sshd.service"):
        return True
    return u.startswith("sshd@") and u.endswith(".service")


def journal_auth_source(entry):
    systemd_unit = str(entry.get("_SYSTEMD_UNIT") or "")
    comm = str(entry.get("_COMM") or "")
    ident = str(entry.get("SYSLOG_IDENTIFIER") or "")
    if is_trusted_sshd_journal_entry(systemd_unit, comm):
        return "sshd"
    if ident and ident.lower() != "sshd":
        return ident
    return systemd_unit or comm


# Shared with pull, diagnostics and manual inventory. Never load code from a node into a task.
SECRET_KEY = re.compile(
    r"(?i)(?:^|[_-])(?:password|passwd|passphrase|pass|pwd|token|key|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth(?:orization)?|cookie|secret|(?:client|shared)[_-]?secret|"
    r"private[_-]?key|preshared[_-]?key|psk|credentials?|session(?:[_-]?id)?|signature|uuid)$"
)
SECRET_TEXT = re.compile(
    r"""(?ix)
    (?:\b(?:[a-z0-9]{1,24}[_-]){0,3}(?:password|passwd|passphrase|pass|pwd|token|api[_-]?key|
        access[_-]?token|refresh[_-]?token|auth(?:orization)?|cookie|secret|(?:client|shared)[_-]?secret|
        private[_-]?key|preshared[_-]?key|psk|credentials?|session(?:[_-]?id)?|signature|uuid|key)
        \b(?:\\?["']|%22)?\s*(?:[:=]|%3[da]))
    |(?:^|\s)--?(?:password|passwd|passphrase|pass|token|auth|secret|api[_-]?key|user|u)(?:\s+|=)
    |\b(?:bearer|basic)\s+[a-z0-9+/._=-]{5}
    |\b(?:vless|vmess|trojan|ss|vpn|wg|hysteria2|tuic)://
    |\b[a-z][a-z0-9+.-]{0,20}://[^/\s@]{1,512}@
    |-----BEGIN\s+(?:\w+\s+)*PRIVATE\s+KEY-----
    |\beyJ[\w-]{8,}\.[\w-]{4,}\.
    |\b(?:xox[baprs]-|github_pat_|gh[pousr]_|sk-(?:live-|proj-)?)[a-z0-9_-]{12}
    |\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b
    |\b(?:bot)?\d{6,12}:[a-z0-9_-]{30,}
    """
)
SECRET_COMPACT = re.compile(r"(?i)\b(?:mysql(?:dump)?|mariadb|redis-cli|sshpass)\b.*?(?:\s-p|\s-a\s)")
SECRET_HINT = re.compile(r"[:=%-]|(?i:\b(?:bearer|basic|eyJ|gh[pousr]_|github_pat_))")
MASK = "[скрыто]"


def redact_text(value, limit=1200):
    # Fail closed for quoted/multiline values, command pipelines and truncated log lines.
    text = str(value)[:max(2048, limit + 256)]
    if not SECRET_HINT.search(text):
        return text[:limit]
    if "-" in text and SECRET_COMPACT.search(text):
        return MASK
    marker = SECRET_TEXT.search(text)
    if marker:
        return (text[:marker.start()] + MASK)[:limit]
    return text[:limit]


def scrub(value, depth=0, field=""):
    if isinstance(value, str):
        return redact_text(value, 2000 if field == "raw_log" else 1000)
    if depth >= 5:
        return None
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if len(out) >= 48:
                break
            name = str(key)[:96]
            if field == "user_counts":
                if type(item) is int and item > 0 and re.fullmatch(r"[a-zA-Z0-9_.@+-]{1,64}", name):
                    out[name] = item
                continue
            if SECRET_KEY.search(name):
                out[name] = MASK
            else:
                out[name] = scrub(item, depth + 1, name)
        return out
    if isinstance(value, list):
        return [scrub(x, depth + 1, field) for x in value[:32]]
    return value
# End of shared redaction.


# The source clock is scoped to one callback. A previous journal item must never date a later sample.
SOURCE = threading.local()
MAX_BUCKETS = 256
MAX_LINE = 16384
MAX_FILE_EVENTS = 256
MAX_FILE_HANDLES = 32
MAX_FOLLOWERS = 4
MAX_FIM_FILES = 512
MAX_FIM_BYTES = 2 * 1024 * 1024
MAX_PROC_ENTRIES = 256
MAX_PROC_READS = 32
MAX_PROC_TRACKED = 4096
MAX_PROC_BYTES = 4096
MAX_CONNECTIONS = 2048
MAX_BODY = 256 * 1024
MAX_SOURCES = 24


def iso_utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def utc_now():
    return iso_utc(time.time())


def event_time():
    return getattr(SOURCE, "ts", None) or utc_now()


def source_time(raw, divisor=1):
    try:
        seconds = float(raw) / divisor
        if seconds > 0 and seconds <= time.time() + 300:
            return iso_utc(seconds)
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    return None


def file_time(line):
    # Without a zone use the host's local time. No year is guessed for old syslog records.
    raw = line[:40]
    try:
        if len(raw) >= 19 and raw[0:4].isdigit() and raw[4] in ("/", "-") and raw[10] in (" ", "T"):
            iso = re.match(r"^(\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d)(?:[.,](\d+))?(Z|[+-]\d\d:?\d\d)?", raw)
            if iso:
                main, fraction, zone = iso.groups()
                value = main.replace("/", "-") + "." + (fraction or "0")[:6].ljust(6, "0")
                if zone:
                    zone = "+00:00" if zone == "Z" else zone
                    value += zone if ":" in zone else zone[:3] + ":" + zone[3:]
                return source_time(datetime.fromisoformat(value).timestamp())
        if line.startswith("{"):
            stamp = re.search(r'"(?:ts|StartUTC|time)"\s*:\s*("[0-9T:,.Z+-]{19,36}"|\d{10}(?:\.\d{1,9})?)', line[:2048])
            if stamp:
                value = stamp.group(1)
                return file_time(value.strip('"')) if value.startswith('"') else source_time(value)
        if "[" in line[:100]:
            match = re.search(r"\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d\d)(\d\d)\]", line[:150])
            if match:
                day, mon, year, hour, zone, minutes = match.groups()
                month = ("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(mon) + 1)
                return source_time(datetime.fromisoformat(f"{year}-{month:02d}-{day}T{hour}{zone}:{minutes}").timestamp())
    except (ValueError, OverflowError, OSError):
        pass
    return None


def dispatch(name, callback, *args, **meta):
    SOURCE.name = name
    SOURCE.ts = meta.get("ts")
    SOURCE.clock = meta.get("clock", "observed") if SOURCE.ts else "observed"
    try:
        callback(*args)
    except Exception:
        HEALTH.bump("parse_errors")
    finally:
        SOURCE.ts = None
        SOURCE.name = None
        SOURCE.clock = "observed"


class Health:
    def __init__(self):
        self.lock = threading.Lock()
        self.counters = dict.fromkeys(("dropped", "write_errors", "parse_errors", "throttled"), 0)
        self.sources = {}

    def bump(self, field, count=1):
        with self.lock:
            self.counters[field] += count

    def drop(self, count=1):
        with self.lock:
            self.counters["throttled"] += 1
            self.counters["dropped"] += count

    def source(self, name, state=None, ts=None):
        with self.lock:
            if len(self.sources) >= MAX_SOURCES and name not in self.sources:
                return
            record = self.sources.setdefault(name, {"state": "idle", "last_event_at": None})
            if state is not None:
                record["state"] = state
            if ts and record["state"] == "idle":
                record["state"] = "running"
            if ts and ts > (record["last_event_at"] or ""):
                record["last_event_at"] = ts

    def snapshot(self):
        with self.lock:
            return dict(self.counters, sampled_at=utc_now(), sources={k: dict(v) for k, v in self.sources.items()})


HEALTH = Health()


class Budget:
    """Token bucket with no worker queue. Slow low-priority traffic cannot starve urgent records."""

    def __init__(self, rate, capacity):
        self.rate = rate
        self.capacity = capacity
        self.left = float(capacity)
        self.last = time.monotonic()

    def take(self):
        now = time.monotonic()
        self.left = min(self.capacity, self.left + max(0, now - self.last) * self.rate)
        self.last = now
        if self.left < 1:
            return False
        self.left -= 1
        return True


def regular_file(path, mode="rb"):
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    flags |= (os.O_WRONLY | os.O_APPEND | os.O_CREAT) if mode == "ab" else os.O_RDONLY
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (mode == "ab" and (info.st_nlink != 1 or info.st_uid != os.geteuid())):
            raise OSError("Invalid journal file")
        return os.fdopen(fd, mode, buffering=0 if mode == "ab" else 8192)
    except Exception:
        os.close(fd)
        raise


def read_object(path, size=32768):
    try:
        with regular_file(path) as fh:
            obj = json.loads(fh.read(size))
            if isinstance(obj, dict):
                return obj
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return {}


def save_object(path, data):
    tmp = path + "." + os.urandom(8).hex()
    with open(tmp, "x", encoding="utf-8") as fh:
        try:
            os.fchmod(fh.fileno(), 0o600)
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
            fh.close()
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def bucket_times(bucket):
    return {key: bucket[key] for key in ("first_ts", "last_ts", "time_source", "collector") if key in bucket}


def observe(bucket):
    now = event_time()
    if "first_ts" not in bucket:
        bucket["first_ts"] = now
        bucket["last_ts"] = now
        bucket["time_source"] = getattr(SOURCE, "clock", "observed")
        name = getattr(SOURCE, "name", None)
        if name:
            bucket["collector"] = name
    else:
        bucket["first_ts"] = min(bucket["first_ts"], now)
        bucket["last_ts"] = max(bucket["last_ts"], now)


def make_room(buckets, key, limit=MAX_BUCKETS):
    if key in buckets or len(buckets) < limit:
        return True
    HEALTH.drop()
    return False


def bounded_user(user):
    value = str(user or "")
    return value if re.fullmatch(r"[a-zA-Z0-9_.@+-]{1,64}", value) else None


def load_config():
    default_mods = {
        "ssh": True, "auditd": True, "network": True, "fim": True,
        "docker": True, "systemd": True, "web": True, "services": True,
        "vpn": True, "docker_logs": True,
    }
    defaults = {
        "modules": dict(default_mods),
        "allowlist_ips": [],
        "ssh_bruteforce_threshold": 6,
        "port_scan_threshold": 15,
        "ignore_panel_ssh": True,
    }
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            defaults.update(data)
    except Exception:
        pass
    mods = defaults.get("modules")
    if not isinstance(mods, dict):
        defaults["modules"] = dict(default_mods)
    else:
        for k, v in default_mods.items():
            mods.setdefault(k, v)
    defaults["allowlist_set"] = {str(x).strip() for x in (defaults.get("allowlist_ips") or []) if str(x).strip()}
    return defaults


class EventWriter:
    def __init__(self):
        self._lock = threading.Lock()
        checkpoint = read_object(STATE_PATH)
        self._next_id = self._load_last_id(checkpoint) + 1
        # A rollback to 1.4.4 rewrites state.json without generation. Keep the identity separately too.
        identity = os.path.join(os.path.dirname(STATE_PATH), "generation.json")
        saved = read_object(identity).get("generation")
        generation = str(checkpoint.get("generation") or (saved if self._next_id > 1 else ""))
        self.generation = generation if re.fullmatch(r"[a-f0-9]{32}", generation) else os.urandom(16).hex()
        if self.generation != saved:
            try:
                save_object(identity, {"generation": self.generation})
            except OSError:
                HEALTH.bump("write_errors")
        self._output = None
        self._repair_tail = False
        self._size = 0
        self._last_save = 0
        self._failed_overflow = None
        self._budget = {"normal": Budget(6, 96), "urgent": Budget(15, 128), "summary": Budget(1, 4),
                        "failed": Budget(12, 128), "auth": Budget(12, 96)}
        self._save_last_id()

    def _load_last_id(self, state):
        last_id = state.get("last_id", 0)
        if type(last_id) is not int or not 0 <= last_id < (1 << 53):
            last_id = 0
        # The checkpoint may lag behind the journal after an unclean stop. Search from the tail.
        for path in (EVENTS_PATH, EVENTS_ROTATED):
            try:
                with regular_file(path) as fh:
                    end = fh.seek(0, os.SEEK_END)
                    if end and path == EVENTS_PATH:
                        fh.seek(-1, os.SEEK_END)
                        if fh.read(1) != b"\n":
                            with regular_file(path, "ab") as output:
                                output.write(b"\n")
                    tail = b""
                    while end:
                        size = min(end, 16384)
                        end -= size
                        fh.seek(end)
                        lines = (fh.read(size) + tail).split(b"\n")
                        tail = lines.pop(0)[:65536] if end else b""
                        for line in reversed(lines):
                            if not line:
                                continue
                            try:
                                rid = json.loads(line)["id"]
                                if type(rid) is int and 0 < rid < (1 << 53):
                                    return max(last_id, rid)
                            except (ValueError, KeyError, TypeError, RecursionError):
                                HEALTH.bump("parse_errors")
            except FileNotFoundError:
                continue
        return last_id

    def _save_last_id(self):
        try:
            save_object(STATE_PATH, {
                "generation": self.generation, "last_id": self._next_id - 1, "updated_at": utc_now(),
                "diagnostics": HEALTH.snapshot(),
            })
            self._last_save = time.monotonic()
        except OSError:
            HEALTH.bump("write_errors")

    def _close_output(self):
        if self._output:
            self._output.close()
            self._output = None

    def _append(self, data):
        if not self._output:
            self._output = regular_file(EVENTS_PATH, "ab")
            self._size = os.fstat(self._output.fileno()).st_size
            if self._repair_tail and self._size:
                with regular_file(EVENTS_PATH) as tail:
                    tail.seek(-1, os.SEEK_END)
                    if tail.read(1) != b"\n":
                        if self._output.write(b"\n") != 1:
                            raise OSError("Incomplete repair")
                        self._size += 1
            self._repair_tail = False
        if self._size and self._size + len(data) > MAX_LOG_BYTES:
            self._close_output()
            os.replace(EVENTS_PATH, EVENTS_ROTATED)
            self._output = regular_file(EVENTS_PATH, "ab")
            self._size = 0
        if self._output.write(data) != len(data):
            raise OSError("Incomplete write")
        self._size += len(data)

    def emit(self, event):
        with self._lock:
            severity = str(event.get("severity") or "info")
            event_type = str(event.get("event_type") or "generic")[:64]
            count = max(1, int(event.get("count") or 1))
            if event_type in ("ssh_login", "fail2ban_ban", "fail2ban_unban"):
                group = "auth"
            elif event_type == "ssh_failed":
                group = "failed"
            elif event_type == "ssh_overflow":
                group = "summary"
            else:
                group = "urgent" if severity in ("high", "critical") else "normal"
            if not self._budget[group].take():
                if group != "summary":
                    HEALTH.drop(count)
                if group == "failed":
                    times = event.get("details") or {}
                    first = times.get("first_ts") or event.get("ts") or event_time()
                    last = times.get("last_ts") or first
                    batch = self._failed_overflow or {"first_ts": first, "last_ts": last, "count": 0}
                    batch["first_ts"] = min(batch["first_ts"], first)
                    batch["last_ts"] = max(batch["last_ts"], last)
                    batch["count"] += count
                    self._failed_overflow = batch
                return
            details = dict(event["details"]) if isinstance(event.get("details"), dict) else {}
            ts = event.get("ts") or details.get("last_ts") or event_time()
            source = details.get("collector") or getattr(SOURCE, "name", None) or event.get("category", "anomaly")
            details.setdefault("collector", source)
            details.setdefault("time_source", getattr(SOURCE, "clock", "observed"))
            rec = {
                "id": self._next_id, "ts": ts, "category": event.get("category", "anomaly"),
                "event_type": event_type, "severity": severity, "title": str(event.get("title", "Событие"))[:240],
                "count": count, "details": details,
            }
            for key, limit in (("summary", 600), ("src_ip", 64), ("dst_ip", 64), ("username", 64),
                               ("process_name", 120), ("cmdline", 1000), ("file_path", 300),
                               ("mitre_tactic", 80), ("mitre_technique", 32), ("raw_log", 1200)):
                if event.get(key):
                    rec[key] = str(event[key])[:limit]
            for key in ("src_port", "dst_port", "pid"):
                if event.get(key) is not None:
                    rec[key] = event[key]
            if event_type in ("vpn_auth_success", "vpn_new_source") and details.get("peer_ref"):
                rec["entity_id"] = "vpn:" + details["peer_ref"]
            rec = scrub(rec)
            if rec.get("raw_log") and rec["raw_log"] in (rec.get("cmdline"), rec.get("summary")):
                rec.pop("raw_log")
            data = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "replace")
            if len(data) > 32768:
                HEALTH.drop(count)
                return
            try:
                self._append(data)
            except OSError:
                self._repair_tail = True
                self._close_output()
                HEALTH.bump("write_errors")
                if group != "summary":
                    HEALTH.bump("dropped", count)
                return
            self._next_id += 1
            HEALTH.source(source, ts=ts)
            if self._next_id % 128 == 0 and time.monotonic() - self._last_save >= 10:
                self._save_last_id()

    def _flush_pressure(self):
        # At most one extra entry per checkpoint, regardless of address cardinality.
        # Never invent attribution for events over the per-address budget.
        with self._lock:
            batch, self._failed_overflow = self._failed_overflow, None
        if batch:
            self.emit({
                "category": "ssh", "event_type": "ssh_overflow", "severity": "high",
                "title": "Достигнут лимит подробных записей SSH",
                "summary": "Ошибок входа без детализации по адресу и пользователю: " + str(batch["count"]),
                "ts": batch["last_ts"], "count": batch["count"],
                "details": dict(bucket_times(batch), time_source="aggregate", collector="ssh", reduced=True),
            })

    def checkpoint(self):
        self._flush_pressure()
        with self._lock:
            if time.monotonic() - self._last_save >= 60:
                self._save_last_id()

    def flush_state(self):
        self._flush_pressure()
        with self._lock:
            self._close_output()
            self._save_last_id()


def is_ignored_ip(ip, cfg):
    if not ip:
        return False
    ip = ip.strip()
    if ip in ("127.0.0.1", "::1", "0.0.0.0", "::", "*"):
        return True
    if ip.startswith("127.") or ip.startswith("::ffff:127."):
        return True
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip in cfg.get("allowlist_set", set())


def normalize_ip(raw):
    if not raw:
        return None
    s = raw.strip().strip("[]")
    if len(s) > 64:
        return None
    if s.startswith("::ffff:"):
        s = s[7:]
    if "%" in s:
        s = s.split("%", 1)[0]
    return s or None


def decode_audit_hex(val):
    if not val:
        return ""
    if val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if len(val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", val):
        try:
            raw = bytes.fromhex(val)
            return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except Exception:
            return val
    return val


def check_suspicious_cmdline(cmdline):
    if not cmdline:
        return None
    for rx, desc, tech, sev in SUSPICIOUS_CMD_PATTERNS:
        if rx.search(cmdline):
            return (desc, tech, sev)
    return None


class SshAuthCollector:
    def __init__(self, writer, cfg):
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _flush_buckets(self, force=False, only_ip=None):
        now = time.monotonic()
        # Emission and removal are serialized with successful logins for the same source.
        with self._agg_lock:
            for key in list(self._agg):
                item = self._agg[key]
                if only_ip is not None and item["ip"] != only_ip:
                    continue
                if force or now - item["first_t"] >= 14:
                    self._emit_fail(self._agg.pop(key))

    def _emit_fail(self, item):
        users = sorted(item["user_counts"])
        cnt = item["count"]
        unattributed = cnt - sum(item["user_counts"].values())
        sev = "high" if cnt >= int(self.cfg.get("ssh_bruteforce_threshold", 6)) else ("medium" if cnt >= 3 else "low")
        self.writer.emit({
            "ts": item["last_ts"],
            "category": "ssh", "event_type": "ssh_failed", "severity": sev,
            "title": f"Неудачный вход SSH ({cnt}x)" if cnt > 1 else "Неудачный вход SSH",
            "summary": f"IP {item['ip']} -> логины: {', '.join(users) if users else 'неизвестно'}",
            "src_ip": item["ip"], "username": users[0] if len(users) == 1 and not unattributed else None, "process_name": "sshd",
            "mitre_tactic": "Credential Access", "mitre_technique": "T1110", "count": cnt,
            "details": dict(bucket_times(item), usernames=users, reason=item["reason"],
                            user_counts=item["user_counts"], unattributed_count=unattributed),
            "raw_log": item["sample_raw"],
        })

    def _record_fail(self, ip, user, reason, raw):
        ip = normalize_ip(ip)
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        key = (ip, reason)
        with self._agg_lock:
            bucket = self._agg.get(key)
            if not bucket:
                if len(self._agg) >= MAX_BUCKETS:
                    # Emit the oldest group early instead of evicting login evidence silently.
                    self._emit_fail(self._agg.pop(next(iter(self._agg))))
                bucket = {"ip": ip, "reason": reason, "count": 0, "user_counts": {},
                          "first_t": time.monotonic(), "sample_raw": raw[:512]}
                self._agg[key] = bucket
            observe(bucket)
            bucket["count"] += 1
            name = bounded_user(user)
            counts = bucket["user_counts"]
            if name and (name in counts or len(counts) < 12):
                counts[name] = counts.get(name, 0) + 1

    def _parse_line(self, unit, msg):
        if not msg:
            return

        ssh_source = is_sshd_log_source(unit)
        m = re.search(r"Failed\s+(password|publickey)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(3), m.group(2), f"failed_{m.group(1)}", msg)
            return

        m = re.search(r"Invalid user\s+(\S+)\s+from\s+(\S+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(2), m.group(1), "invalid_user", msg)
            return

        m = re.search(r"Connection closed by (?:authenticating|invalid) user\s+(\S+)\s+(\S+)\s+port\s+(\d+)", msg) if ssh_source else None
        if m:
            self._record_fail(m.group(2), m.group(1), "preauth_closed", msg)
            return

        m = re.search(r"Accepted\s+(publickey|password|keyboard-interactive\S*)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)(.*)", msg) if ssh_source else None
        if m:
            method, user, ip, port, rest = m.group(1), m.group(2), normalize_ip(m.group(3)), int(m.group(4)), m.group(5)
            if not ip or is_ignored_ip(ip, self.cfg):
                return
            self._flush_buckets(force=True, only_ip=ip)
            fp_m = re.search(r"(SHA256:\S+|MD5:\S+)", rest or "")
            fp = fp_m.group(1) if fp_m else None
            sev = "medium" if method == "password" else "info"
            self.writer.emit({
                "category": "ssh",
                "event_type": "ssh_login",
                "severity": sev,
                "title": f"Успешный вход SSH ({user})",
                "summary": f"Метод: {method}, IP: {ip}:{port}" + (f", ключ: {fp}" if fp else ""),
                "src_ip": ip,
                "src_port": port,
                "username": user,
                "process_name": "sshd",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1078",
                "details": {"method": method, "fingerprint": fp},
                "raw_log": msg,
            })
            return

        if "sudo" in (unit or "").lower() or "COMMAND=" in msg:
            m = re.search(r"^\s*(\S+)\s*:.*PWD=([^;]+);\s*USER=([^;]+);\s*COMMAND=(.+)$", msg)
            if m:
                actor, pwd, target, cmd = m.group(1), m.group(2).strip(), m.group(3).strip(), m.group(4).strip()
                susp = check_suspicious_cmdline(cmd)
                sev = susp[2] if susp else ("medium" if target == "root" else "low")
                self.writer.emit({
                    "category": "auth",
                    "event_type": "sudo_exec",
                    "severity": sev,
                    "title": f"Команда sudo от {actor} → {target}",
                    "summary": cmd[:200],
                    "username": actor,
                    "process_name": "sudo",
                    "cmdline": cmd,
                    "mitre_tactic": "Privilege Escalation",
                    "mitre_technique": susp[1] if susp else "T1548.003",
                    "details": {"target_user": target, "pwd": pwd},
                    "raw_log": msg,
                })
                return
            if "authentication failure" in msg.lower() or "NOT in sudoers" in msg:
                u_m = re.search(r"^\s*(\S+)\s*:", msg)
                self.writer.emit({
                    "category": "auth",
                    "event_type": "sudo_failed",
                    "severity": "high",
                    "title": "Отказ или ошибка sudo",
                    "summary": msg[:240],
                    "username": u_m.group(1) if u_m else None,
                    "process_name": "sudo",
                    "mitre_tactic": "Privilege Escalation",
                    "mitre_technique": "T1548.003",
                    "raw_log": msg,
                })
                return

        if any(tok in msg.lower() for tok in ("new user:", "new group:", "password changed for", "delete user", "add '")):
            self.writer.emit({
                "category": "auth",
                "event_type": "user_change",
                "severity": "high",
                "title": "Изменение учётных записей или паролей",
                "summary": msg[:260],
                "process_name": unit or "usermod",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1136",
                "raw_log": msg,
            })
            return

        # PAM authentication failures (non-sshd services: login, su, chpasswd, etc.)
        u_l = (unit or "").lower()
        m_l = msg.lower()
        if ("pam_unix" in m_l or "pam_faillock" in m_l) and ("authentication failure" in m_l or "account locked" in m_l) and "sshd" not in u_l:
            rhost_m = re.search(r"\brhost=([^\s;]+)", msg)
            user_m = re.search(r"\buser=([^\s;]+)", msg)
            ip = normalize_ip(rhost_m.group(1)) if rhost_m else None
            usr = user_m.group(1) if user_m else None
            if not (ip and is_ignored_ip(ip, self.cfg)):
                self.writer.emit({
                    "category": "auth",
                    "event_type": "pam_auth_failed",
                    "severity": "high" if "account locked" in m_l else "medium",
                    "title": f"Ошибка PAM-аутентификации ({unit or 'pam'})",
                    "summary": f"Пользователь: {usr or '—'}, источник: {ip or 'local'} — {msg[:180]}",
                    "src_ip": ip,
                    "username": usr,
                    "process_name": unit or "pam",
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110",
                    "raw_log": msg[:1500],
                })
            return

        # Cron: подозрительные команды и изменение crontab
        if u_l in ("cron", "crond", "crontab") or "crontab" in u_l:
            cmd_m = re.search(r"\(([^)]+)\)\s+CMD\s+\((.+)\)\s*$", msg)
            if cmd_m:
                actor, cmd = cmd_m.group(1).strip(), cmd_m.group(2).strip()
                susp = check_suspicious_cmdline(cmd)
                if susp:
                    self.writer.emit({
                        "category": "exec",
                        "event_type": "cron_suspicious",
                        "severity": susp[2],
                        "title": f"Подозрительная команда в cron ({actor}): {susp[0]}",
                        "summary": cmd[:220],
                        "username": actor,
                        "process_name": "cron",
                        "cmdline": cmd,
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1053.003",
                        "raw_log": msg[:1500],
                    })
                return
            tamper_m = re.search(r"\(([^)]+)\)\s+(REPLACE|EDIT|DELETE)\s+\(([^)]+)\)", msg)
            if tamper_m:
                actor, action, target = tamper_m.group(1), tamper_m.group(2), tamper_m.group(3)
                self.writer.emit({
                    "category": "auth",
                    "event_type": "cron_tamper",
                    "severity": "medium",
                    "title": f"Изменение crontab ({action}) пользователем {actor}",
                    "summary": f"Цель: {target} — {msg[:200]}",
                    "username": actor,
                    "process_name": "crontab",
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1053.003",
                    "raw_log": msg[:1500],
                })



    @staticmethod
    def _split_auth_line(line):
        iso = re.match(r"^\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if iso:
            return iso.group(1), iso.group(2)
        traditional = re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if traditional:
            return traditional.group(1), traditional.group(2)
        return "auth", line

def limited_command(args, limit=MAX_BODY, timeout=4):
    """Bound bytes as well as runtime, including for large socket tables."""
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        output = bytearray()
        end = time.monotonic() + timeout
        try:
            while not STOP_EVENT.is_set():
                left = end - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], min(left, 1))[0]:
                    if left <= 0:
                        raise TimeoutError()
                    continue
                chunk = os.read(proc.stdout.fileno(), min(limit + 1 - len(output), 16384))
                if not chunk:
                    if proc.wait(timeout=max(0.1, end - time.monotonic())) != 0:
                        raise OSError("Snapshot failed")
                    return output.decode("utf-8", "replace")
                output.extend(chunk)
                if len(output) > limit:
                    HEALTH.bump("throttled")
                    raise OverflowError()
            raise InterruptedError()
        finally:
            if proc.poll() is None:
                proc.kill()


def stream_lines(stream, max_lines=256):
    count = 0
    start = time.monotonic()
    skip = False
    while not STOP_EVENT.is_set():
        raw = stream.readline(MAX_LINE + 1)
        if not raw:
            return
        count += 1
        if count >= max_lines:
            delay = 1 - (time.monotonic() - start)
            if delay > 0:
                HEALTH.bump("throttled")
                if STOP_EVENT.wait(delay):
                    return
            start = time.monotonic()
            count = 0
        if skip or len(raw) > MAX_LINE:
            if not skip:
                HEALTH.drop()
            skip = not raw.endswith(b"\n")
            continue
        yield raw.decode("utf-8", "replace").rstrip("\n")


class JournalCollector(threading.Thread):
    AUTH_IDENTIFIERS = ("sshd", "sudo", "su", "login", "CRON", "crond", "crontab", "useradd", "usermod",
                        "userdel", "passwd", "chpasswd")
    SERVICE_IDENTIFIERS = ("postgres", "postgresql", "mysqld", "mysql", "mariadb", "mariadbd", "redis",
                           "redis-server", "mongod", "mongodb", "clickhouse-server", "vsftpd", "proftpd",
                           "pure-ftpd", "postfix/smtpd", "postfix", "dovecot", "stalwart")
    FIELDS = "MESSAGE,_SYSTEMD_UNIT,_COMM,SYSLOG_IDENTIFIER,_TRANSPORT,__REALTIME_TIMESTAMP"

    def __init__(self, ssh, net, sysd, services):
        super().__init__(daemon=True, name="journal")
        self.ssh, self.net, self.sysd, self.services = ssh, net, sysd, services
        self.auth_fallback = threading.Event()

    def _matches(self):
        filters, identifiers = [], []
        if self.ssh:
            filters.extend(["_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service",
                            "_SYSTEMD_UNIT=sshd@.service", "_COMM=sshd"])
            identifiers.extend(self.AUTH_IDENTIFIERS)
        if self.net:
            filters.append("_TRANSPORT=kernel")
        if self.sysd:
            identifiers.extend(("systemd", "clamd", "clamscan", "clamav-daemon"))
        if self.services:
            identifiers.extend(self.SERVICE_IDENTIFIERS)
            filters.extend("_SYSTEMD_UNIT=" + unit + ".service" for unit in self.SERVICE_IDENTIFIERS if "/" not in unit)
        # Repeated values of the same field are ORed by journalctl. Different fields require '+'.
        result = []
        for field in ("_SYSTEMD_UNIT=", "_COMM=", "_TRANSPORT=", "SYSLOG_IDENTIFIER="):
            terms = [v for v in filters if v.startswith(field)]
            if field == "SYSLOG_IDENTIFIER=":
                terms = [field + name for name in identifiers]
            if terms:
                if result:
                    result.append("+")
                result.extend(terms)
        return result

    def _consume(self, entry):
        msg = entry.get("MESSAGE")
        if isinstance(msg, list):
            msg = bytes(msg[:MAX_LINE]).decode("utf-8", "replace")
        if not isinstance(msg, str):
            return
        ts = source_time(entry.get("__REALTIME_TIMESTAMP"), 1000000)
        ident = str(entry.get("SYSLOG_IDENTIFIER") or "")
        unit = str(entry.get("_SYSTEMD_UNIT") or "")
        if self.net and entry.get("_TRANSPORT") == "kernel":
            dispatch("kernel", self.net._kernel, msg, ts=ts, clock="journal")
        elif self.ssh and (ident in self.AUTH_IDENTIFIERS or is_trusted_sshd_journal_entry(unit, entry.get("_COMM"))):
            dispatch("ssh", self.ssh._parse_line, journal_auth_source(entry), msg, ts=ts, clock="journal")
        elif self.sysd and ident == "systemd":
            dispatch("systemd", self.sysd._parse_systemd, msg, ts=ts, clock="journal")
        elif self.sysd and ident in ("clamd", "clamscan", "clamav-daemon"):
            dispatch("clamav", self.sysd._parse_clamav_line, msg, ts=ts, clock="journal")
        elif self.services:
            dispatch("services", self.services._parse_service_line, ident or unit, msg, ts=ts, clock="journal")

    def run(self):
        matches = self._matches()
        if not matches:
            return
        fields = ["--output-fields=" + self.FIELDS]
        retry = 5
        while not STOP_EVENT.is_set():
            cmd = ["journalctl", "--no-pager", "-n", "0", "-f", "-o", "json"] + fields + matches
            try:
                with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
                    try:
                        self.auth_fallback.clear()
                        HEALTH.source("journal", "running")
                        for line in stream_lines(proc.stdout):
                            retry = 5
                            try:
                                self._consume(json.loads(line))
                            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                                HEALTH.bump("parse_errors")
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                        elif proc.returncode:
                            # Older systemd versions do not support --output-fields.
                            fields = []
            except OSError:
                pass
            if STOP_EVENT.is_set():
                break
            self.auth_fallback.set()
            HEALTH.source("journal", "unavailable")
            STOP_EVENT.wait(retry)
            retry = min(300, retry * 2)


class FileTailer(threading.Thread):
    """One reader for regular logs. Keep bounded fragments across polls and reopen on rotation."""

    def __init__(self, journal, audit, web, vpn):
        super().__init__(daemon=True, name="log-files")
        self.journal, self.audit, self.web, self.vpn = journal, audit, web, vpn
        self.handles = collections.OrderedDict()
        self.refresh_after = 0
        self.first = True
        self.auth = False

    def _paths(self):
        if self.journal.ssh and self.auth:
            path = "/var/log/auth.log" if os.path.isfile("/var/log/auth.log") else "/var/log/secure"
            yield path, "ssh", lambda s: self.journal.ssh._parse_line(*self.journal.ssh._split_auth_line(s))
        if self.audit and self.audit.requested:
            yield "/var/log/audit/audit.log", "auditd", self.audit._parse_audit
        if self.journal.net:
            yield "/var/log/fail2ban.log", "fail2ban", self.journal.net._parse_fail2ban
        if self.journal.sysd:
            for path in ("/var/log/clamav/clamav.log", "/var/log/clamav/freshclam.log"):
                yield path, "clamav", self.journal.sysd._parse_clamav_line
        if self.journal.services:
            for path, svc in self.journal.services.FILE_MAP:
                yield path, "services", lambda s, unit=svc: self.journal.services._parse_service_line(unit, s)
        if self.vpn:
            for pattern in self.vpn.XRAY_LOG_GLOBS:
                for path in paths_for(pattern):
                    yield path, "vpn", lambda s: self.vpn._parse_vpn_line("xray", s)
        if self.web:
            for pattern in self.web.LOG_GLOBS:
                for path in paths_for(pattern):
                    yield path, "web", self.web._parse_log_line

    def _open(self, path, source, callback, initial):
        try:
            fh = regular_file(path)
            if initial:
                fh.seek(0, os.SEEK_END)
            self.handles[path] = [fh, os.fstat(fh.fileno()).st_ino, source, callback, b"", False]
            if source == "auditd":
                self.audit.active = True
            HEALTH.source(source, "running")
        except OSError:
            if source == "auditd":
                self.audit.active = False
                HEALTH.source(source, "sampled")

    def _refresh(self):
        self.auth = self.journal.auth_fallback.is_set()
        if not self.auth:
            for path in ("/var/log/auth.log", "/var/log/secure"):
                if path in self.handles:
                    self.handles.pop(path)[0].close()
        for path, source, callback in self._paths():
            if path in self.handles or (source != "auditd" and not os.path.isfile(path)):
                continue
            if len(self.handles) >= MAX_FILE_HANDLES:
                HEALTH.source("files", "limited")
                HEALTH.bump("throttled")
                break
            self._open(path, source, callback, self.first or source == "ssh")
        self.first = False
        self.refresh_after = time.monotonic() + 60

    def _read(self, path, limit):
        handle = self.handles[path]
        fh, inode, name, callback = handle[:4]
        try:
            info = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info and info.st_ino == inode and info.st_size < fh.tell():
            fh.seek(0)
            handle[4:] = [b"", False]
        for i in range(limit):
            chunk = fh.readline(MAX_LINE + 1)
            if not chunk:
                if not info or info.st_ino != inode:
                    self.handles.pop(path)[0].close()
                    if info:
                        self._open(path, name, callback, False)
                    elif name == "auditd":
                        self.audit.active = False
                        HEALTH.source(name, "sampled")
                return i
            if handle[5] or len(handle[4]) + len(chunk) > MAX_LINE:
                if not handle[5]:
                    HEALTH.drop()
                handle[4:] = [b"", not chunk.endswith(b"\n")]
                continue
            if not chunk.endswith(b"\n"):
                handle[4] += chunk
                continue
            line = (handle[4] + chunk).decode("utf-8", "replace").strip()
            handle[4] = b""
            if line:
                dispatch(name, callback, line, ts=file_time(line), clock="file")
        return limit

    def _poll(self):
        if time.monotonic() >= self.refresh_after or self.auth != self.journal.auth_fallback.is_set():
            self._refresh()
        left = MAX_FILE_EVENTS
        for path in list(self.handles):
            try:
                self.handles.move_to_end(path)
                left -= self._read(path, min(left, 96))
            except OSError:
                if path in self.handles:
                    handle = self.handles.pop(path)
                    handle[0].close()
                    if handle[2] == "auditd":
                        self.audit.active = False
                        HEALTH.source("auditd", "sampled")
                HEALTH.bump("parse_errors")
            if left <= 0:
                HEALTH.bump("throttled")
                break
        if self.audit:
            self.audit._flush_pending()

    def run(self):
        try:
            while not STOP_EVENT.is_set():
                try:
                    self._poll()
                except Exception:
                    HEALTH.bump("parse_errors")
                STOP_EVENT.wait(2 if self.handles else 10)
        finally:
            for handle in self.handles.values():
                handle[0].close()


class AuditExecCollector(threading.Thread):
    AUDITED = ("/usr/bin/passwd", "/usr/bin/crontab", "/usr/bin/curl", "/usr/bin/wget",
               "/usr/sbin/useradd", "/usr/sbin/usermod", "/usr/sbin/visudo", "/usr/sbin/insmod",
               "/usr/sbin/modprobe", "/usr/sbin/nft", "/usr/sbin/iptables")

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="audit-exec")
        self.proc_path = "/proc"
        self.proc_scan = self.seen = None
        self.pending = {}
        self.audited = set(self.AUDITED)
        self.requested = self.active = False
        try:
            with regular_file(os.path.join(BASE_DIR, "meta.env")) as fh:
                self.requested = b"auditd_mode=active" in fh.read(1024).splitlines()
        except OSError:
            pass
        HEALTH.source("auditd", "sampled")
        self.writer = writer
        self.cfg = cfg

    def _emit_exec(self, exe, cmdline, pid, uid, ppid, cwd, raw):
        if not cmdline and not exe:
            return
        if exe in NOISY_BINARIES and not check_suspicious_cmdline(cmdline):
            return
        if self.cfg.get("ignore_panel_ssh", True) and is_sirena_agent_process(exe, cmdline, pid, ppid):
            return
        susp = check_suspicious_cmdline(cmdline or exe or "")
        deleted_bin = "(deleted)" in (exe or "")
        if deleted_bin and not susp:
            susp = ("Запуск удалённого с диска бинарника (deleted)", "T1055", "critical")
        if susp:
            self.writer.emit({
                "category": "exec",
                "event_type": "suspicious_exec",
                "severity": susp[2],
                "title": susp[0],
                "summary": (cmdline or exe)[:260],
                "username": f"uid:{uid}" if uid is not None else None,
                "pid": pid,
                "process_name": os.path.basename(exe) if exe else None,
                "cmdline": cmdline or exe,
                "file_path": exe or None,
                "mitre_tactic": "Execution",
                "mitre_technique": susp[1],
                "details": {"uid": uid, "ppid": ppid, "cwd": cwd},
                "raw_log": raw[:1500],
            })
        else:
            interesting = (
                (exe and any(exe.endswith(x) for x in ("/bash", "/sh", "/dash", "/zsh", "/python3", "/perl", "/curl", "/wget", "/nc", "/ncat", "/ssh", "/scp", "/rsync", "/systemctl", "/iptables", "/nft", "/docker", "/crontab", "/useradd", "/usermod", "/passwd", "/visudo", "/insmod", "/modprobe")))
            )
            if interesting:
                self.writer.emit({
                    "category": "exec",
                    "event_type": "execve",
                    "severity": "info",
                    "title": f"Запуск процесса: {os.path.basename(exe or 'cmd')}",
                    "summary": (cmdline or exe)[:240],
                    "username": f"uid:{uid}" if uid is not None else None,
                    "pid": pid,
                    "process_name": os.path.basename(exe) if exe else None,
                    "cmdline": cmdline or exe,
                    "file_path": exe or None,
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1059",
                    "details": {"uid": uid, "ppid": ppid, "cwd": cwd},
                    "raw_log": raw[:1500],
                })

    def _flush_pending(self, force=False):
        now = time.monotonic()
        for key in list(self.pending):
            item = self.pending.get(key)
            if item and (force or now - item["t"] >= 1.5):
                if not self.pending.pop(key, None):
                    continue
                dispatch("auditd", self._emit_exec, item.get("exe"), item.get("cmdline"), item.get("pid"),
                         item.get("uid"), item.get("ppid"), item.get("cwd"), item.get("raw", ""),
                         ts=item.get("ts"), clock="audit")

    def _parse_audit(self, line):
        match = re.search(r"type=(\S+)\s+msg=audit\(([^)]+)\):\s*(.*)", line)
        if not match:
            return
        rtype, aid, body = match.groups()
        if rtype == "SYSCALL" and re.search(r'\bkey="?(?:sirena_exec|sirena_mod)"?(?:\s|$)', body):
            if len(self.pending) >= 128:
                self.pending.pop(next(iter(self.pending)))
                HEALTH.drop()
            exe = re.search(r'exe="([^"]+)"', body)
            fields = {k: int(v) for k, v in re.findall(r"\b(ppid|pid|uid)=(\d{1,12})\b", body)}
            self.pending[aid] = dict(fields, t=time.monotonic(), ts=source_time(aid.split(":")[0]),
                                     exe=exe.group(1) if exe else "", cmdline="", cwd="", raw=line[:512])
        elif aid in self.pending:
            item = self.pending[aid]
            if rtype == "EXECVE":
                args = re.findall(r'a\d+=("[^"]*"|\S+)', body[:MAX_PROC_BYTES])
                item["cmdline"] = " ".join(decode_audit_hex(a) for a in args)
            elif rtype == "PROCTITLE" and not item["cmdline"]:
                title = re.search(r"proctitle=(\S+)", body[:MAX_PROC_BYTES])
                if title:
                    item["cmdline"] = decode_audit_hex(title.group(1))
            elif rtype == "CWD":
                cwd = re.search(r'cwd="([^"]+)"', body)
                if cwd:
                    item["cwd"] = cwd.group(1)[:300]

    def _read_process(self, pid):
        try:
            base = os.path.join(self.proc_path, str(pid))
            with open(os.path.join(base, "cmdline"), "rb") as fh:
                cmd = fh.read(MAX_PROC_BYTES).replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            if not cmd:
                return
            try:
                exe = os.readlink(os.path.join(base, "exe"))
            except OSError:
                exe = ""
            if self.active and exe in self.audited:
                return
            uid, ppid = None, None
            try:
                with open(os.path.join(base, "status"), "rb") as fh:
                    status = fh.read(2048).decode("utf-8", "replace")
                for line in status.splitlines():
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                    if line.startswith("PPid:"):
                        ppid = int(line.split()[1])
            except (OSError, ValueError, IndexError):
                pass
            dispatch("proc", self._emit_exec, exe, cmd, pid, uid, ppid, "", f"proc pid={pid} exe={exe}")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass

    def _scan_processes(self):
        if self.proc_scan is None:
            self.proc_scan = os.scandir(self.proc_path)
            self.current = set()
        reads = 0
        for _ in range(MAX_PROC_ENTRIES):
            entry = next(self.proc_scan, None)
            if entry is None or len(self.current) >= MAX_PROC_TRACKED:
                self.proc_scan.close()
                self.proc_scan = None
                self.seen = self.current
                if entry is not None:
                    HEALTH.source("proc", "limited")
                    HEALTH.bump("throttled")
                else:
                    HEALTH.source("proc", "sampled")
                return
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            self.current.add(pid)
            if self.seen is not None and pid not in self.seen:
                self._read_process(pid)
                reads += 1
                if reads >= MAX_PROC_READS:
                    break
        HEALTH.source("proc", "sampled")

    def run(self):
        while not STOP_EVENT.is_set():
            try:
                self._scan_processes()
            except OSError:
                HEALTH.source("proc", "unavailable")
                if self.proc_scan is not None:
                    self.proc_scan.close()
                    self.proc_scan = None
            # At most 256 directory entries and 32 process samples per step, even on a busy host.
            STOP_EVENT.wait(5 if self.proc_scan else (30 if self.active else 15))


class NetworkCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="network")
        self._last_kernel_prune = 0
        self._drops, self._wg, self._segfaults = {}, {}, {}
        self._next_process_lookup = 0
        self.listeners = self.connected = None
        self.writer = writer
        self.cfg = cfg

    @staticmethod
    def _parse_addr_port(token):
        token = token.strip()
        if not token or token == "*:*":
            return None, None
        if token.startswith("["):
            m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", token)
            if m:
                return normalize_ip(m.group(1)), (int(m.group(2)) if m.group(2).isdigit() else None)
        idx = token.rfind(":")
        if idx > 0:
            ip = normalize_ip(token[:idx])
            p = token[idx + 1:]
            return ip, (int(p) if p.isdigit() else None)
        return None, None

    @staticmethod
    def _parse_proc(rest):
        m = re.search(r'\("([^"]+)",pid=(\d+)', rest or "")
        if m:
            return m.group(1), int(m.group(2))
        return None, None

    def _read_listeners(self, include_processes=False):
        out = {}
        # ss -p enumerates process descriptors. Reserve it for changes, never for a routine poll.
        for line in limited_command(["ss", "-tulnpH" if include_processes else "-tulnH"]).splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            local_ip, port = self._parse_addr_port(parts[4])
            if not port:
                continue
            proc, pid = self._parse_proc(" ".join(parts[6:]))
            out[(parts[0], local_ip or "*", port)] = (proc, pid, line[:240])
            if len(out) > MAX_CONNECTIONS:
                raise OverflowError()
        return out

    def _read_established(self):
        conns = {}
        for line in limited_command(["ss", "-tunH"]).splitlines():
            parts = line.split()
            if len(parts) < 6 or parts[1] != "ESTAB":
                continue
            lip, lport = self._parse_addr_port(parts[4])
            rip, rport = self._parse_addr_port(parts[5])
            if not rip or is_ignored_ip(rip, self.cfg):
                continue
            conns[(parts[0], rip, rport, lport)] = lip
            if len(conns) > MAX_CONNECTIONS:
                raise OverflowError()
        return conns

    def _parse_fail2ban(self, line):
        match = re.search(r"\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)", line)
        if not match:
            return
        jail, action, ip = match.group(1), match.group(2), normalize_ip(match.group(3))
        self.writer.emit({
            "category": "firewall", "event_type": "fail2ban_ban" if action == "Ban" else "fail2ban_unban",
            "severity": "medium" if action == "Ban" else "info", "title": f"Fail2ban {action}: {ip} ({jail})",
            "summary": f"Jail: {jail}, IP: {ip}", "src_ip": ip, "process_name": "fail2ban",
            "mitre_tactic": "Initial Access", "mitre_technique": "T1110",
            "details": {"jail": jail, "action": action}, "raw_log": line,
        })

    def _kernel(self, line):
        now = time.time()
        if now - self._last_kernel_prune > 60:
            self._last_kernel_prune = now
            for records in (self._drops, self._wg):
                for key in [key for key, row in records.items() if now - row["t"] >= 60]:
                    records.pop(key)
            self._segfaults = {key: t for key, t in self._segfaults.items() if now - t <= 300}
        self._parse_kernel_line(line, self._drops, self._wg, self._segfaults)

    def _parse_kernel_line(self, line, buckets, wg_buckets=None, segfault_seen=None):
        s = (line or "").strip()
        if not s:
            return
        s_l = s.lower()
        now = time.time()

        # Kernel OOM killer
        if "out of memory: killed process" in s_l or "oom-kill:constraint=" in s_l or "killed process" in s_l and "oom" in s_l:
            oom_m = re.search(r"killed process\s+(\d+)\s+\(([^)]+)\)", s, re.I)
            pid = int(oom_m.group(1)) if oom_m else None
            proc_name = oom_m.group(2) if oom_m else "kernel"
            self.writer.emit({
                "category": "kernel",
                "event_type": "kernel_oom_kill",
                "severity": "high",
                "title": f"OOM Killer завершил процесс {proc_name}" + (f" (PID {pid})" if pid else ""),
                "summary": s[:240],
                "pid": pid,
                "process_name": proc_name,
                "mitre_tactic": "Impact",
                "mitre_technique": "T1499",
                "raw_log": s[:1500],
            })
            return

        # Out-of-tree / unsigned kernel module load
        if "loading out-of-tree module taints kernel" in s_l or "module verification failed" in s_l:
            self.writer.emit({
                "category": "kernel",
                "event_type": "kernel_module_load",
                "severity": "high",
                "title": "Загружен неподписанный или сторонний модуль ядра",
                "summary": s[:240],
                "process_name": "kernel",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1547.006",
                "raw_log": s[:1500],
            })
            return

        # Kernel segfault / GPF / NULL dereference (rate-limited per process)
        if "segfault at" in s_l or "general protection fault" in s_l or "bug: kernel null pointer" in s_l:
            sf_m = re.search(r"([a-zA-Z0-9._-]+)\[(\d+)\]:\s*segfault", s)
            proc_name = sf_m.group(1) if sf_m else "kernel"
            pid = int(sf_m.group(2)) if sf_m else None
            seen = segfault_seen if segfault_seen is not None else {}
            if now - seen.get(proc_name, 0) >= 60 and make_room(seen, proc_name):
                seen[proc_name] = now
                self.writer.emit({
                    "category": "kernel",
                    "event_type": "kernel_segfault",
                    "severity": "medium",
                    "title": f"Аварийное завершение процесса ({proc_name})",
                    "summary": s[:240],
                    "pid": pid,
                    "process_name": proc_name,
                    "raw_log": s[:1500],
                })
            return

        # Kernel WireGuard / AmneziaWG invalid handshake / MAC / unallowed IP
        if ("wireguard:" in s_l or "amneziawg:" in s_l) and any(
            tok in s_l for tok in ("invalid handshake", "invalid mac", "handshake did not complete", "unallowed src ip")
        ):
            ip_m = re.search(r"(?:from\s+|peer\s+\d+\s+\()?(\[?[0-9a-fA-F.:]+\]?):\d+", s)
            src = normalize_ip(ip_m.group(1).strip("[]")) if ip_m else None
            if src and not is_ignored_ip(src, self.cfg):
                wb = wg_buckets if wg_buckets is not None else {}
                if not make_room(wb, src):
                    return
                b = wb.get(src)
                if not b or now - b["t"] > 60:
                    b = {"t": now, "count": 0, "emitted": False, "raw": s[:512]}
                    wb[src] = b
                if not b["emitted"]:
                    observe(b)
                b["count"] += 1
                if not b["emitted"] and b["count"] >= 5:
                    b["emitted"] = True
                    self.writer.emit({
                        "category": "vpn",
                        "event_type": "vpn_handshake_invalid",
                        "severity": "medium",
                        "title": f"Некорректные handshake WireGuard/AWG с {src} ({b['count']}x)",
                        "summary": s[:240],
                        "src_ip": src,
                        "process_name": "wireguard",
                        "mitre_tactic": "Reconnaissance",
                        "mitre_technique": "T1595",
                        "count": b["count"], "details": bucket_times(b),
                        "raw_log": b["raw"][:1500],
                    })
            return

        # UFW / nftables / iptables drops & rejects
        if not any(tag in s for tag in ("UFW BLOCK", "UFW AUDIT", "IPTABLES", "NFT_DROP", "NFT_REJECT", "DEMENTIA_DROP", "SIRENA_BLOCK", "DROP IN=", "REJECT IN=", "IN=")):
            return
        src_m = re.search(r"\bSRC=(\S+)", s)
        dpt_m = re.search(r"\bDPT=(\d+)", s)
        if not src_m:
            return
        src = normalize_ip(src_m.group(1))
        if not src or is_ignored_ip(src, self.cfg):
            return
        dpt = int(dpt_m.group(1)) if dpt_m else 0
        if not make_room(buckets, src):
            return
        b = buckets.get(src)
        if not b or now - b["t"] > 60:
            b = {"t": now, "ports": set(), "count": 0, "emitted_scan": False, "emitted_burst": False, "raw": s[:512]}
            buckets[src] = b
        b["count"] += 1
        if not b["emitted_scan"]:
            observe(b)
        if dpt and not b["emitted_scan"]:
            b["ports"].add(dpt)
        thresh = int(self.cfg.get("port_scan_threshold", 15))
        if not b["emitted_scan"] and len(b["ports"]) >= thresh:
            b["emitted_scan"] = True
            self.writer.emit({
                "category": "firewall",
                "event_type": "port_scan",
                "severity": "medium",
                "title": f"Сканирование портов с {src}",
                "summary": f"Отклонено пакетов: {b['count']}, уникальных портов: {len(b['ports'])}",
                "src_ip": src,
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046",
                "count": b["count"],
                "details": dict(bucket_times(b), ports=sorted(b["ports"])[:30]),
                "raw_log": b["raw"][:1500],
            })
        elif not b["emitted_scan"] and not b["emitted_burst"] and b["count"] >= max(30, thresh * 2):
            b["emitted_burst"] = True
            self.writer.emit({
                "category": "firewall",
                "event_type": "firewall_drop_burst",
                "severity": "high" if b["count"] >= max(60, thresh * 4) else "medium",
                "title": f"Всплеск блокировок Firewall с {src} ({b['count']}x)",
                "summary": f"Отклонено пакетов: {b['count']}, порты: {', '.join(str(p) for p in sorted(b['ports'])[:10]) or '—'}",
                "src_ip": src,
                "mitre_tactic": "Impact",
                "mitre_technique": "T1498",
                "count": b["count"],
                "details": dict(bucket_times(b), ports=sorted(b["ports"])[:30]),
                "raw_log": b["raw"][:1500],
            })

    def _poll_listeners(self):
        current = self._read_listeners()
        if self.listeners is None:
            self.listeners = current
            return
        added = current.keys() - self.listeners.keys()
        if added and time.monotonic() >= self._next_process_lookup:
            self._next_process_lookup = time.monotonic() + 120
            try:
                processes = self._read_listeners(True)
                for key in added:
                    if key in processes:
                        current[key] = processes[key]
            except (OSError, OverflowError, subprocess.SubprocessError):
                pass
        for key in self.listeners.keys() & current.keys():
            current[key] = self.listeners[key]
        for key in added:
            proc, pid, raw = current[key]
            proto, lip, lport = key
            external = lip not in ("127.0.0.1", "::1") and not lip.startswith("127.")
            self.writer.emit({
                "category": "network", "event_type": "listen_added", "severity": "high" if external else "low",
                "title": f"Открыт новый порт {proto.upper()}/{lport}",
                "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'} (PID {pid or '?'})",
                "dst_ip": lip, "dst_port": lport, "pid": pid, "process_name": proc,
                "mitre_tactic": "Command and Control", "mitre_technique": "T1571",
                "details": {"protocol": proto, "external": external}, "raw_log": raw,
            })
        for key in self.listeners.keys() - current.keys():
            proc, pid, raw = self.listeners[key]
            proto, lip, lport = key
            self.writer.emit({
                "category": "network", "event_type": "listen_removed", "severity": "info",
                "title": f"Закрыт порт {proto.upper()}/{lport}",
                "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'}",
                "dst_ip": lip, "dst_port": lport, "pid": pid, "process_name": proc, "raw_log": raw,
            })
        self.listeners = current

    def _poll_connections(self):
        current = self._read_established()
        if self.connected is not None:
            listening = {(proto, port) for proto, _, port in (self.listeners or {})}
            groups = {}
            for key, lip in current.items():
                if key in self.connected:
                    continue
                proto, rip, rport, lport = key
                inbound = (proto, lport) in listening
                group = (proto, rip, lport if inbound else rport, inbound)
                if group not in groups:
                    if len(groups) >= 32:
                        HEALTH.drop()
                        continue
                    groups[group] = [lip, lport, rport, 0]
                groups[group][3] += 1
            for (proto, rip, _, inbound), (lip, lport, rport, count) in groups.items():
                self.writer.emit({
                    "category": "network", "event_type": "net_connect", "severity": "info",
                    "title": f"Внешнее подключение ({'входящее' if inbound else 'исходящее'}): {rip}",
                    "summary": f"{proto.upper()} {lip or '*'}:{lport} ↔ {rip}:{rport}",
                    "src_ip": rip if inbound else lip, "dst_ip": lip if inbound else rip,
                    "src_port": rport if inbound else lport, "dst_port": lport if inbound else rport,
                    "count": count,
                    "details": {"direction": "in" if inbound else "out", "protocol": proto,
                                "remote_ip": rip, "remote_port": rport, "sampled": True},
                })
        self.connected = set(current)

    def run(self):
        delay = 30
        while not STOP_EVENT.is_set():
            state = "sampled"
            for poll in (self._poll_listeners, self._poll_connections):
                try:
                    poll()
                except OverflowError:
                    state = "limited"
                except (OSError, subprocess.SubprocessError):
                    state = "unavailable"
                except Exception:
                    HEALTH.bump("parse_errors")
                    state = "unavailable"
            HEALTH.source("network", state)
            delay = 30 if state == "sampled" else min(300, delay * 2)
            STOP_EVENT.wait(delay)


def paths_for(pattern):
    """Expand known absolute globs without materializing entire directories or following directory links."""
    def walk(directory, segments):
        if not segments:
            yield directory
            return
        segment = segments[0]
        if "*" not in segment:
            path = os.path.join(directory, segment)
            if not os.path.islink(path):
                yield from walk(path, segments[1:])
            return
        try:
            with os.scandir(directory) as entries:
                for index, entry in enumerate(entries):
                    if index >= 2048:
                        HEALTH.bump("throttled")
                        return
                    if entry.is_symlink() or entry.name.startswith(".") or not fnmatch.fnmatchcase(entry.name, segment):
                        continue
                    if len(segments) > 1 and not entry.is_dir(follow_symlinks=False):
                        continue
                    yield from walk(entry.path, segments[1:])
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError:
            HEALTH.bump("parse_errors")
    yield from walk("/", pattern.strip("/").split("/"))


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)


class FileHashes:
    def __init__(self):
        self.cache = {}

    def begin(self):
        self.left = 4 * 1024 * 1024
        self.limited = False

    def digest(self, path):
        previous = self.cache.get(path)
        try:
            st = os.stat(path, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                raise OSError("Untrusted file")
            key = metadata(st)
            if previous and key == previous[1]:
                return previous
            if st.st_size > min(MAX_FIM_BYTES, self.left) or (not previous and len(self.cache) >= MAX_FIM_FILES):
                self.limited = True
                HEALTH.bump("throttled")
                return previous
            h = hashlib.sha256()
            with regular_file(path) as fh:
                if key != metadata(os.fstat(fh.fileno())):
                    raise OSError("File changed before hash")
                left = st.st_size
                self.left -= left
                while left > 0:
                    chunk = fh.read(min(65536, left))
                    if not chunk:
                        raise OSError("Short read")
                    h.update(chunk)
                    left -= len(chunk)
                if key != metadata(os.fstat(fh.fileno())):
                    raise OSError("File changed while hashing")
            self.cache[path] = (h.hexdigest(), key, st.st_size)
            return self.cache[path]
        except FileNotFoundError:
            self.cache.pop(path, None)
            return None
        except OSError:
            self.limited = True
            return previous

    def finish(self, seen):
        # A partial directory scan, permission failure or exhausted read budget is not a deletion.
        for path in self.cache.keys() - seen:
            try:
                os.stat(path, follow_symlinks=False)
            except FileNotFoundError:
                self.cache.pop(path, None)
            except OSError:
                self.limited = True
        return dict(self.cache)


class FimCollector(threading.Thread):
    WATCH_PATTERNS = [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
        "/etc/ssh/sshd_config", "/etc/crontab", "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys", "/etc/cron.d/*", "/etc/systemd/system/*.service",
    ]
    CRITICAL_FILES = {"/etc/shadow", "/etc/sudoers", "/etc/passwd", "/etc/ssh/sshd_config"}

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="fim")
        self.hashes = FileHashes()
        self.writer = writer
        self.cfg = cfg

    def _snapshot(self):
        self.hashes.begin()
        seen = set()
        for pattern in self.WATCH_PATTERNS:
            for path in paths_for(pattern):
                if os.path.basename(path) in ("dementia-sirena.service", "velafall-sirena.service"):
                    continue
                if len(seen) >= MAX_FIM_FILES:
                    self.hashes.limited = True
                    break
                seen.add(path)
                self.hashes.digest(path)
        HEALTH.source("fim", "limited" if self.hashes.limited else "running")
        return self.hashes.finish(seen)

    def run(self):
        baseline = self._snapshot()
        while not STOP_EVENT.wait(45):
            current = self._snapshot()
            for path, meta in current.items():
                if path not in baseline:
                    sev = "critical" if ("authorized_keys" in path or path in self.CRITICAL_FILES) else "high"
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_created",
                        "severity": sev,
                        "title": f"Создан критичный файл: {path}",
                        "summary": f"SHA-256: {meta[0][:16]}…, размер: {meta[2]} Б",
                        "file_path": path,
                        "mitre_tactic": "Persistence",
                        "mitre_technique": "T1098" if "authorized_keys" in path else "T1543",
                        "details": {"sha256": meta[0], "size": meta[2]},
                        "raw_log": f"FIM CREATED {path} sha256={meta[0]}",
                    })
                elif baseline[path][0] != meta[0]:
                    sev = "critical" if ("authorized_keys" in path or path in self.CRITICAL_FILES) else "high"
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_modified",
                        "severity": sev,
                        "title": f"Изменён критичный файл: {path}",
                        "summary": f"Старый хэш: {baseline[path][0][:12]}… → Новый: {meta[0][:12]}…",
                        "file_path": path,
                        "mitre_tactic": "Persistence",
                        "mitre_technique": "T1098" if "authorized_keys" in path else "T1053",
                        "details": {"old_sha256": baseline[path][0], "new_sha256": meta[0], "size": meta[2]},
                        "raw_log": f"FIM MODIFIED {path} old={baseline[path][0]} new={meta[0]}",
                    })
            for path in baseline:
                if path not in current:
                    self.writer.emit({
                        "category": "fim",
                        "event_type": "fim_deleted",
                        "severity": "high",
                        "title": f"Удалён критичный файл: {path}",
                        "summary": f"Предыдущий SHA-256: {baseline[path][0][:16]}…",
                        "file_path": path,
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1070",
                        "raw_log": f"FIM DELETED {path}",
                    })
            baseline = current


class DockerCollector:
    INTERESTING = {"start", "stop", "die", "create", "destroy", "restart", "oom", "pause", "unpause",
                   "exec_create", "exec_start", "health_status", "update", "rename"}

    def __init__(self, writer, cfg):
        self.writer = writer
        self.cfg = cfg
        self._starts = collections.OrderedDict()
        self._names = collections.OrderedDict()
        self._access = collections.OrderedDict()

    def _policy(self, cid, item):
        # Only fixed allow-listed attributes leave this function. Never copy
        # environment variables, mount paths, labels or the inspect payload.
        name = str(item.get("Name") or cid[:12]).strip("/")[:96]
        host = item.get("HostConfig")
        if not name or not isinstance(host, dict):
            return
        opts = host.get("SecurityOpt") or []
        caps = host.get("CapAdd") or []
        if not isinstance(opts, list) or not isinstance(caps, list):
            return
        policy = {
            "privileged": host.get("Privileged") is True,
            "host_pid": host.get("PidMode") == "host",
            "host_network": host.get("NetworkMode") == "host",
            "read_only_root": host.get("ReadonlyRootfs") is True,
            "no_new_privileges": any(x in ("no-new-privileges", "no-new-privileges:true") for x in opts[:32]),
            "unconfined": any(x in ("seccomp=unconfined", "apparmor=unconfined") for x in opts[:32]),
            "cap_add": sorted(set(x for x in caps[:32] if isinstance(x, str) and re.fullmatch(r"[A-Z_0-9]{1,36}", x))),
        }
        previous = self._access.pop(name, None)
        self._access[name] = policy
        if len(self._access) > 256:
            self._access.popitem(last=False)
        if previous == policy:
            return
        changed = [k for k in policy if previous and previous[k] != policy[k]]
        expanded = bool(previous and (
            any(policy[k] and not previous[k] for k in ("privileged", "host_pid", "host_network", "unconfined"))
            or any(previous[k] and not policy[k] for k in ("read_only_root", "no_new_privileges"))
            or set(policy["cap_add"]) - set(previous["cap_add"])))
        self.writer.emit({
            "category": "docker", "event_type": "docker_access_changed" if previous else "docker_access",
            "severity": "high" if expanded else "medium" if previous or policy["privileged"] else "info",
            "title": ("Изменены права контейнера " if previous else "Снимок прав контейнера ") + name,
            "summary": ("Изменения: " + ", ".join(changed)) if previous else "Первое наблюдение в текущем запуске коллектора",
            "details": {"container": name, "container_id": cid[:12], "policy": policy, "previous": previous,
                        "changed": changed, "expanded": expanded, "sampled": True},
        })

    def _parse_event(self, ev):
        action = str(ev.get("Action") or ev.get("status") or "")
        base_action = action.split(":", 1)[0]
        actor = ev.get("Actor") or {}
        attrs = actor.get("Attributes") or {}
        cid = str(actor.get("ID") or ev.get("id") or "")[:12]
        name = str(attrs.get("name") or cid)[:96]
        if not name:
            return
        kind = ev.get("Type", "container")
        if kind == "network" and base_action in ("connect", "disconnect", "create", "destroy"):
            ref = str(attrs.get("container") or "")[:12]
            ref = ref if re.fullmatch("[a-f0-9]{12}", ref) else ""
            container = self._names.get(ref, ref)
            self.writer.emit({
                "category": "docker", "event_type": "docker_network", "severity": "info",
                "title": f"Сеть Docker {base_action}: {name}", "summary": container,
                "details": {"action": base_action, "network": name, "container_id": ref, "container": container},
            })
            return
        if kind == "image" and base_action in ("pull", "push", "tag", "untag", "delete", "load", "import"):
            self.writer.emit({
                "category": "docker", "event_type": "docker_image", "severity": "info",
                "title": f"Образ Docker {base_action}: {name}",
                "details": {"action": base_action, "image": name},
            })
            return
        if kind != "container" or base_action not in self.INTERESTING:
            return
        if cid:
            self._names[cid] = name
            if len(self._names) > 256:
                self._names.popitem(last=False)
        # Docker attributes may include labels, environment values and the full command line.
        details = {"container": name, "container_id": cid, "action": base_action,
                   "image": str(attrs.get("image") or "")[:160]}
        severity = "medium" if base_action in ("exec_create", "exec_start", "die") else "info"
        event_type = "docker_event"
        if base_action == "exec_start":
            event_type = "docker_exec"
            program = action.partition(":")[2].strip().split(" ", 1)[0]
            if re.fullmatch(r"[a-zA-Z0-9._/-]{1,160}", program):
                details["program"] = os.path.basename(program)
        if base_action == "oom" or action == "health_status: unhealthy":
            severity = "high" if base_action == "oom" else "medium"
            if base_action == "health_status":
                details["health"] = "unhealthy"
        if str(attrs.get("exitCode", "")).isdigit():
            details["exit_code"] = int(str(attrs["exitCode"])[:6])
        self.writer.emit({
            "category": "docker", "event_type": event_type, "severity": severity,
            "title": f"Docker {base_action}: {name}",
            "summary": " · ".join(v for v in (name, details.get("program"), details.get("image")) if v),
            "process_name": "dockerd", "mitre_tactic": "Execution" if "exec" in base_action else None,
            "mitre_technique": "T1609" if "exec" in base_action else None, "details": details,
        })
        key = cid or name
        if base_action == "destroy":
            self._starts.pop(key, None)
        elif base_action == "start":
            now = time.monotonic()
            events = [(t, ts) for t, ts in self._starts.pop(key, ()) if now - t <= 300]
            events.append((now, event_time()))
            if len(events) >= 3:
                self.writer.emit({
                    "category": "docker", "event_type": "docker_restart_burst", "severity": "high",
                    "title": f"Повторные запуски контейнера {name}",
                    "summary": "Три запуска одного контейнера за пять минут", "process_name": "dockerd",
                    "count": len(events),
                    "details": dict(details, first_ts=events[0][1], last_ts=events[-1][1]),
                })
                events = []
            self._starts[key] = events
            if len(self._starts) > 256:
                self._starts.popitem(last=False)


DOCKER_SOCKET = "/var/run/docker.sock"


@contextlib.contextmanager
def docker_read(path, streaming=False):
    """Fixed local, read-only Engine endpoints. Never use a host/URL from a container or the panel."""
    import http.client
    connection = http.client.HTTPConnection("localhost", timeout=5)
    endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        endpoint.settimeout(5)
        endpoint.connect(DOCKER_SOCKET)
        connection.sock = endpoint
        connection.request("GET", path)
        with connection.getresponse() as response:
            if response.status != 200:
                raise OSError("Docker reader unavailable")
            if streaming:
                endpoint.settimeout(None)
            yield response
    finally:
        connection.close()
        endpoint.close()


def docker_log_lines(response):
    # The Engine multiplexes stdout and stderr with an 8-byte header except for TTYs.
    fragments = {1: b"", 2: b""}
    oversize = set()
    started = time.monotonic()
    frames = count = volume = 0
    while not STOP_EVENT.is_set():
        header = response.read(8)
        if not header:
            return
        if len(header) != 8:
            raise OSError("Incomplete Docker frame")
        if header[0] not in fragments or header[1:4] != b"\0\0\0":
            # timestamps=1 means the first TTY line is longer than eight bytes.
            prefix = header + response.readline(MAX_LINE + 1)
            if len(prefix) <= MAX_LINE and prefix.endswith(b"\n"):
                yield prefix.decode("utf-8", "replace").rstrip("\n")
            else:
                raise OSError("Invalid Docker line")
            yield from stream_lines(response, 128)
            return
        frames += 1
        if frames >= 128 or volume >= MAX_BODY:
            delay = 1 - (time.monotonic() - started)
            if delay > 0:
                HEALTH.bump("throttled")
                if STOP_EVENT.wait(delay):
                    return
            started = time.monotonic()
            frames = count = volume = 0
        channel = header[0]
        size = int.from_bytes(header[4:8], "big")
        if size > 65536:
            HEALTH.drop()
            raise OSError("Large Docker frame")
        data = response.read(size)
        volume += size
        if len(data) != size:
            raise OSError("Incomplete Docker payload")
        lines = (fragments[channel] + data).split(b"\n")
        fragments[channel] = lines.pop()
        for line in lines:
            count += 1
            if count >= 128:
                delay = 1 - (time.monotonic() - started)
                if delay > 0:
                    HEALTH.bump("throttled")
                    if STOP_EVENT.wait(delay):
                        return
                started = time.monotonic()
                frames = count = volume = 0
            if channel in oversize:
                oversize.discard(channel)
            elif len(line) > MAX_LINE:
                HEALTH.drop()
            else:
                yield line.decode("utf-8", "replace")
        if len(fragments[channel]) > MAX_LINE:
            if channel not in oversize:
                HEALTH.drop()
            oversize.add(channel)
            fragments[channel] = b""


class DockerStreams(threading.Thread):
    EVENTS = "/events?filters=%7B%22type%22%3A%5B%22container%22,%22network%22,%22image%22%5D%7D"

    def __init__(self, docker, vpn, services):
        super().__init__(daemon=True, name="docker-streams")
        self.docker, self.vpn, self.services = docker, vpn, services
        self.workers = {}
        self.failed = threading.Event()
        self._checked = collections.OrderedDict()

    def _inspect(self, containers):
        from http.client import HTTPException
        now = time.monotonic()
        pending = []
        for item in containers[:128]:
            cid = str(item.get("Id") or "")
            if re.fullmatch("[a-f0-9]{12,64}", cid) and self._checked.get(cid, 0) <= now:
                pending.append(cid)
        limited = len(pending) > 4 or len(containers) >= 128
        for cid in pending[:4]:
            if STOP_EVENT.is_set():
                return
            try:
                with docker_read("/containers/" + cid + "/json") as source:
                    raw = source.read(MAX_BODY + 1)
                if len(raw) > MAX_BODY:
                    limited = True
                    HEALTH.bump("throttled")
                else:
                    self.docker._policy(cid, json.loads(raw))
                self._checked[cid] = now + 1800
            except (OSError, HTTPException, ValueError, TypeError, AttributeError, RecursionError):
                limited = True
                self._checked[cid] = now + 300
            self._checked.move_to_end(cid)
            if len(self._checked) > 256:
                self._checked.popitem(last=False)
        HEALTH.source("docker_access", "limited" if limited else "sampled")

    def _events(self):
        retry = 5
        while not STOP_EVENT.is_set():
            try:
                with docker_read(self.EVENTS, True) as source:
                    HEALTH.source("docker", "running")
                    for line in stream_lines(source, 64):
                        retry = 5
                        try:
                            entry = json.loads(line)
                            ts = source_time(entry.get("timeNano"), 1000000000) or source_time(entry.get("time"))
                            dispatch("docker", self.docker._parse_event, entry, ts=ts, clock="docker")
                        except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
                            HEALTH.bump("parse_errors")
            except Exception:
                pass
            HEALTH.source("docker", "unavailable")
            STOP_EVENT.wait(retry)
            retry = min(300, retry * 2)

    def _follow(self, cid, name, callbacks):
        try:
            path = "/containers/" + cid + "/logs?follow=1&stdout=1&stderr=1&timestamps=1&tail=0"
            with docker_read(path, True) as source:
                for line in docker_log_lines(source):
                    stamp, _, message = line.partition(" ")
                    ts = file_time(stamp)
                    for key, callback in callbacks:
                        dispatch(key, callback, name, message if ts else line, ts=ts, clock="docker")
        except Exception:
            self.failed.set()

    def _discover(self):
        self.workers = {cid: t for cid, t in self.workers.items() if t.is_alive()}
        with docker_read("/containers/json?all=0&limit=128") as source:
            raw = source.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            if self.vpn or self.services:
                HEALTH.source("docker_logs", "limited")
            if self.docker:
                HEALTH.source("docker_access", "limited")
            HEALTH.bump("throttled")
            return
        containers = json.loads(raw)
        if not isinstance(containers, list):
            raise ValueError("Unexpected Docker response")
        if self.docker:
            self._inspect(containers)
        if not (self.vpn or self.services):
            return
        limited = len(containers) >= 128
        for item in containers[:128]:
            if item.get("State", "running") != "running":
                continue
            cid = str(item.get("Id") or "")
            if not re.fullmatch(r"[a-f0-9]{12,64}", cid) or cid in self.workers:
                continue
            name = str((item.get("Names") or [cid[:12]])[0]).strip("/")[:90]
            service = name + " " + str(item.get("Image") or "")[:120]
            callbacks = []
            if self.vpn and self.vpn.CONTAINER_RE.search(service):
                callbacks.append(("vpn", self.vpn._parse_vpn_line))
            if self.services and self.services.CONTAINER_RE.search(service):
                callbacks.append(("docker_logs", self.services._parse_container_line))
            if not callbacks:
                continue
            if len(self.workers) >= MAX_FOLLOWERS:
                limited = True
                break
            worker = threading.Thread(target=self._follow, args=(cid, service, callbacks),
                                      daemon=True, name="logs-" + cid[:12])
            worker.start()
            self.workers[cid] = worker
        if limited:
            HEALTH.bump("throttled")
        state = "limited" if limited else ("running" if self.workers else "idle")
        HEALTH.source("docker_logs", "unavailable" if self.failed.is_set() else state)
        self.failed.clear()

    def run(self):
        events = None
        while not STOP_EVENT.is_set():
            if not os.path.exists(DOCKER_SOCKET):
                if self.docker:
                    HEALTH.source("docker", "unavailable")
                    HEALTH.source("docker_access", "unavailable")
                if self.vpn or self.services:
                    HEALTH.source("docker_logs", "unavailable")
            else:
                if self.docker and (not events or not events.is_alive()):
                    events = threading.Thread(target=self._events, daemon=True, name="docker-events")
                    events.start()
                try:
                    self._discover()
                except Exception:
                    if self.vpn or self.services:
                        HEALTH.source("docker_logs", "unavailable")
                    if self.docker:
                        HEALTH.source("docker_access", "unavailable")
            STOP_EVENT.wait(60)


class SystemdCollector:
    CLAMAV_FOUND_RE = re.compile(r"^(?:[A-Z][a-z]{2}\s+\w+\s+\d+\s+[\d:]+\s+\d+\s*->\s*)?(/\S+):\s+([^\s]+)\s+FOUND\b")

    def __init__(self, writer, cfg):
        self.writer = writer
        self.cfg = cfg

    def _parse_clamav_line(self, line):
        s = (line or "").strip()
        if not s or "FOUND" not in s:
            return
        m = self.CLAMAV_FOUND_RE.search(s)
        if not m:
            m = re.search(r"(\S+):\s+([^\s]+)\s+FOUND\b", s)
        if not m:
            return
        file_path, sig = m.group(1), m.group(2)
        self.writer.emit({
            "category": "malware",
            "event_type": "clamav_malware_found",
            "severity": "critical",
            "title": f"ClamAV обнаружил угрозу: {sig}",
            "summary": f"Файл: {file_path}, сигнатура: {sig}",
            "file_path": file_path,
            "process_name": "clamav",
            "mitre_tactic": "Execution",
            "mitre_technique": "T1204",
            "details": {"signature": sig, "file_path": file_path},
            "raw_log": s[:1500],
        })

    def _parse_systemd(self, line):
        s = line.strip()
        if "dementia-sirena" in s or "velafall-sirena" in s:
            return
        if any(k in s for k in ("Failed with result", "Entered failed state", "Started ", "Stopped ")):
            failed = "failed" in s.lower()
            self.writer.emit({
                "category": "systemd", "event_type": "systemd_event", "severity": "medium" if failed else "info",
                "title": "Сбой службы systemd" if failed else "Изменение состояния службы systemd",
                "summary": s[:240], "process_name": "systemd", "raw_log": s,
            })


class GroupedEvents:
    """Bounded aggregation for service, proxy, container and web parsers."""

    def __init__(self, writer, cfg):
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _group(self, key, category, event_type, ip, proc_name, title, raw, threshold, severity,
               tactic, technique, user=None, sample=None, extra=None):
        ip = normalize_ip(ip) if ip else None
        if ip and is_ignored_ip(ip, self.cfg):
            return
        key = tuple(part[:128] if isinstance(part, str) else part for part in key)
        with self._agg_lock:
            if not make_room(self._agg, key):
                return
            item = self._agg.get(key)
            if not item:
                item = {
                    "t": time.monotonic(), "category": category, "event_type": event_type, "ip": ip,
                    "title": title[:240], "proc": proc_name[:120], "count": 0, "threshold": threshold,
                    "severity": severity, "tactic": tactic, "technique": technique, "raw": raw[:512],
                    "extra": extra or {},
                }
                self._agg[key] = item
            observe(item)
            item["count"] += 1
            if user:
                users = item.setdefault("users", set())
                if len(users) < 8:
                    users.add(str(user)[:64])
            if sample:
                samples = item.setdefault("samples", set())
                if len(samples) < 6:
                    samples.add(str(sample)[:120])

    def _flush_buckets(self, force=False):
        now = time.monotonic()
        with self._agg_lock:
            keys = [k for k, item in self._agg.items() if force or now - item["t"] >= 18]
            ready = [self._agg.pop(k) for k in keys]
        for item in ready:
            if item["count"] < item["threshold"]:
                continue
            users = sorted(item.get("users", []))
            samples = sorted(item.get("samples", []))
            details = dict(bucket_times(item), **item["extra"])
            detail = ""
            if users:
                details["users"] = users
                detail = ", пользователи: " + ", ".join(users)
            if samples:
                details["samples"] = samples
                detail = " → " + ", ".join(samples)
            severity = item["severity"]
            if severity == "medium" and item["count"] >= item["threshold"] * 2 and item["proc"] != "web":
                severity = "high"
            self.writer.emit({
                "ts": item["last_ts"],
                "category": item["category"], "event_type": item["event_type"], "severity": severity,
                "title": f"{item['title']} ({item['count']}x)",
                "summary": f"IP: {item['ip'] or 'local'}{detail}",
                "src_ip": item["ip"], "username": users[0] if users else None, "process_name": item["proc"],
                "mitre_tactic": item["tactic"], "mitre_technique": item["technique"],
                "count": item["count"], "details": details, "raw_log": item["raw"],
            })


class WebWordPressCollector(GroupedEvents):
    LOG_GLOBS = [
        "/var/log/nginx/*access*.log",
        "/var/log/nginx/*error*.log",
        "/var/log/apache2/*access*.log",
        "/var/log/apache2/*error*.log",
        "/var/log/httpd/*access*.log",
        "/var/log/httpd/*error*.log",
        "/var/log/caddy/*.log",
        "/opt/dementia-caddy/data/*.log",
        "/var/log/traefik/*.log",
        "/var/log/haproxy*.log",
        "/var/log/php*-fpm*.log",
        "/var/log/php-fpm/*.log",
        "/var/log/modsec_audit.log",
        "/var/log/apache2/modsec_audit.log",
        "/var/log/nginx/modsec_audit.log",
    ]
    WP_ROOT_GLOBS = [
        "/var/www/*",
        "/var/www/*/public_html",
        "/var/www/*/html",
        "/srv/www/*",
        "/home/*/public_html",
    ]
    ACCESS_RE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^"\s]+)\s+[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?')
    HAPROXY_RE = re.compile(r'([0-9a-fA-F.:]+):\d+\s+\[[^\]]+\]\s+\S+\s+\S+\s+\S+\s+(\d{3})\s+\d+.*"([A-Z]+)\s+([^"\s]+)\s+HTTP/')
    MODSEC_RE = re.compile(r'ModSecurity:\s*(Access denied with code \d+|Warning\.)', re.I)
    SQLI_RE = re.compile(r"(?:union[\s+%20]+select|information_schema|sleep\(\d+\)|benchmark\(|'\s*or\s*'1'\s*=\s*'1|%27\s*or\s*%271)", re.I)
    TRAVERSAL_RE = re.compile(r"(?:\.\./\.\./|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|/proc/self/environ)", re.I)
    RCE_RE = re.compile(r"(?:\$\{jndi:|%24%7bjndi:|eval\(|system\(|passthru\(|shell_exec\(|php://input|expect://|cmd=|shell\.php|c99\.php|r57\.php)", re.I)
    XSS_RE = re.compile(r"(?:<script|%3cscript|javascript:|onerror=|onload=)", re.I)
    SENSITIVE_RE = re.compile(r"(?:wp-config\.php(?:\.bak|\.old|\.save|~)?|/\.env(?:\.|$)|/\.git/(?:config|HEAD)|/phpmyadmin|/adminer(?:\.php)?|/vendor/phpunit|/cgi-bin/)", re.I)
    SCANNER_UA_RE = re.compile(r"(?:sqlmap|nikto|wpscan|nuclei|masscan|nmap|zgrab|acunetix|dirbuster|gobuster|ffuf|hydra|wfuzz)", re.I)

    def _record_agg(self, key, category, event_type, ip, title, detail, raw, threshold, severity, tactic, technique):
        self._group(key, category, event_type, ip, "web", title, raw, threshold, severity, tactic, technique, sample=detail)

    def _analyze_http(self, ip, method, uri, status, ua, raw):
        ip = normalize_ip(ip)
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        uri_l = uri.lower()

        if "/wp-login.php" in uri_l and method == "POST":
            self._record_agg(("wp_login", ip), "wordpress", "wp_login_bruteforce", ip, "Перебор входа WordPress (wp-login.php)", uri[:120], raw, 5, "high", "Credential Access", "T1110")
            return
        if "/xmlrpc.php" in uri_l and method == "POST":
            self._record_agg(("wp_xmlrpc", ip), "wordpress", "wp_xmlrpc_abuse", ip, "Атака на WordPress xmlrpc.php", uri[:120], raw, 5, "high", "Credential Access", "T1110")
            return
        if "/wp-json/wp/v2/users" in uri_l or "?author=" in uri_l:
            self._record_agg(("wp_enum", ip), "wordpress", "wp_user_enum", ip, "Перечисление пользователей WordPress", uri[:120], raw, 1, "medium", "Discovery", "T1087")
            return
        if self.RCE_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_rce", "severity": "critical",
                "title": f"Попытка RCE / WebShell ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.SQLI_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_sqli", "severity": "high",
                "title": f"Попытка SQL-инъекции ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.TRAVERSAL_RE.search(uri):
            self.writer.emit({
                "category": "web", "event_type": "web_traversal", "severity": "high",
                "title": f"Попытка Path Traversal ({ip})", "summary": f"{method} {uri[:220]} (HTTP {status})",
                "src_ip": ip, "process_name": "web", "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
                "details": {"method": method, "uri": uri[:400], "status": status, "ua": ua[:200]}, "raw_log": raw[:1500],
            })
            return
        if self.SENSITIVE_RE.search(uri):
            cat = "wordpress" if "wp-config" in uri_l else "web"
            self._record_agg(("web_sens", ip), cat, "web_sensitive_probe", ip, "Поиск чувствительных файлов (.env/.git/wp-config)", uri[:120], raw, 2, "high", "Discovery", "T1083")
            return
        if ua and self.SCANNER_UA_RE.search(ua):
            self._record_agg(("web_scan_ua", ip), "web", "web_scanner", ip, "Активность веб-сканера уязвимостей", ua[:100], raw, 2, "medium", "Reconnaissance", "T1595")
            return
        if self.XSS_RE.search(uri):
            self._record_agg(("web_xss", ip), "web", "web_xss", ip, "Попытка XSS-инъекции", uri[:120], raw, 2, "medium", "Initial Access", "T1190")
            return
        if status in (403, 404) and ("/wp-" in uri_l or uri_l.endswith(".php")):
            self._record_agg(("web_404", ip), "wordpress" if "/wp-" in uri_l else "web", "web_dirbust", ip, "Массовое сканирование путей/плагинов (404/403)", uri[:120], raw, 15, "medium", "Reconnaissance", "T1595")

    def _parse_log_line(self, line):
        s = line.strip()
        if not s:
            return
        # ModSecurity / WAF
        if self.MODSEC_RE.search(s):
            ip_m = re.search(r'(?:\[client\s+|client:\s*)([0-9a-fA-F.:]+)', s)
            id_m = re.search(r'\[id\s+"([^"]+)"\]', s)
            msg_m = re.search(r'\[msg\s+"([^"]+)"\]', s)
            uri_m = re.search(r'\[uri\s+"([^"]+)"\]', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if not (ip and is_ignored_ip(ip, self.cfg)):
                rule_id = id_m.group(1) if id_m else ""
                rule_msg = msg_m.group(1) if msg_m else "WAF заблокировал запрос"
                uri = uri_m.group(1) if uri_m else ""
                self.writer.emit({
                    "category": "waf",
                    "event_type": "waf_blocked",
                    "severity": "high",
                    "title": f"ModSecurity WAF: {rule_msg}" + (f" (#{rule_id})" if rule_id else ""),
                    "summary": f"IP: {ip or '—'}, URI: {uri[:200] or '—'}",
                    "src_ip": ip,
                    "process_name": "modsecurity",
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "T1190",
                    "details": {"rule_id": rule_id, "rule_msg": rule_msg, "uri": uri[:400]},
                    "raw_log": s[:1500],
                })
            return
        # JSON logs: Caddy & Traefik
        if s.startswith("{"):
            try:
                j = json.loads(s)
                if "ClientHost" in j or "RequestPath" in j:
                    raw_client = j.get("ClientHost") or ""
                    if not raw_client:
                        ca = str(j.get("ClientAddr") or "")
                        if ca.startswith("[") and "]:" in ca:
                            raw_client = ca.rsplit("]:", 1)[0].lstrip("[")
                        elif ":" in ca:
                            raw_client = ca.rsplit(":", 1)[0]
                        else:
                            raw_client = ca
                    ip = raw_client
                    uri = j.get("RequestPath") or ""
                    method = j.get("RequestMethod") or "GET"
                    status = int(j.get("DownstreamStatus") or j.get("OriginStatus") or 0)
                    ua = str(j.get("request_User-Agent") or "")
                    if ip and uri:
                        self._analyze_http(ip, method, uri, status, ua, s)
                    return
                req = j.get("request") or {}
                ip = req.get("remote_ip") or req.get("client_ip") or j.get("remote_ip")
                uri = req.get("uri") or j.get("uri") or ""
                method = req.get("method") or "GET"
                status = int(j.get("status") or 0)
                hdrs = req.get("headers") or {}
                ua_list = hdrs.get("User-Agent") or hdrs.get("user-agent") or []
                ua = ua_list[0] if isinstance(ua_list, list) and ua_list else str(ua_list or "")
                if ip and uri:
                    self._analyze_http(ip, method, uri, status, ua, s)
            except Exception:
                pass
            return
        # Nginx / Apache CLF access log
        m = self.ACCESS_RE.match(s)
        if m:
            self._analyze_http(m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5) or "", s)
            return
        # HAProxy HTTP access log
        hm = self.HAPROXY_RE.search(s)
        if hm:
            self._analyze_http(hm.group(1), hm.group(3), hm.group(4), int(hm.group(2)), "", s)
            return
        # Nginx / Apache error.log & PHP-FPM
        s_l = s.lower()
        if "limiting requests, excess:" in s_l or "limiting connections" in s_l:
            ip_m = re.search(r'client:\s*([0-9a-fA-F.:]+)', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if ip:
                self._record_agg(("web_rl", ip), "web", "web_rate_limited", ip, "Срабатывание rate-limit веб-сервера", s[:120], s, 3, "medium", "Impact", "T1499")
            return
        if ("was not found in" in s_l or "password mismatch" in s_l or "authentication failure" in s_l) and ("client:" in s_l or "[client " in s_l):
            ip_m = re.search(r'(?:client:\s*|\[client\s+)([0-9a-fA-F.:]+)', s)
            ip = normalize_ip(ip_m.group(1)) if ip_m else None
            if ip:
                self._record_agg(("web_auth", ip), "web", "web_auth_failed", ip, "Перебор HTTP Basic Auth", s[:120], s, 3, "high", "Credential Access", "T1110")
            return
        if any(tok in s_l for tok in ("php fatal error:", "upstream prematurely closed", "connect() failed (111: connection refused)", "child ", "segfault")) and ("php" in s_l or "fpm" in s_l or "upstream" in s_l):
            if "child " in s_l and "exited on signal" not in s_l and "segfault" not in s_l:
                return
            self._record_agg(("web_err", "local"), "web", "web_upstream_crash", None, "Ошибки PHP-FPM / upstream веб-сервера", s[:120], s, 3, "medium", "Impact", "T1499")

    def _uploads(self, path, depth=0):
        if depth > 12:
            HEALTH.bump("throttled")
            return
        try:
            if os.path.islink(path):
                return
            with os.scandir(path) as entries:
                for item in entries:
                    self._scanned += 1
                    if self._scanned % 256 == 0:
                        HEALTH.bump("throttled")
                        if STOP_EVENT.wait(1):
                            return
                    if item.is_dir(follow_symlinks=False):
                        yield from self._uploads(item.path, depth + 1)
                    elif item.name.lower().endswith((".php", ".phtml", ".phar", ".php5")) and item.is_file(follow_symlinks=False):
                        yield item.path
                    if STOP_EVENT.is_set():
                        return
        except OSError:
            return

    def _wordpress_snapshot(self, hashes):
        self._scanned = 0
        hashes.begin()
        seen = set()
        uploads = set()
        roots = set()
        for pattern in self.WP_ROOT_GLOBS:
            for root in paths_for(pattern):
                if len(roots) >= 128:
                    hashes.limited = True
                    break
                cfg = os.path.join(root, "wp-config.php")
                if root in roots or not os.path.isfile(cfg):
                    continue
                roots.add(root)
                for path in itertools.chain((cfg, os.path.join(root, ".htaccess")),
                                            paths_for(os.path.join(root, "wp-content/themes/*/functions.php"))):
                    if len(seen) >= MAX_FIM_FILES:
                        hashes.limited = True
                        break
                    seen.add(path)
                    hashes.digest(path)
                if os.path.islink(os.path.join(root, "wp-content")):
                    continue
                for path in self._uploads(os.path.join(root, "wp-content", "uploads")):
                    if len(uploads) >= 512:
                        hashes.limited = True
                        break
                    uploads.add(path)
                if STOP_EVENT.is_set():
                    break
        HEALTH.source("wordpress", "limited" if hashes.limited else ("running" if roots else "idle"))
        return {p: d[0] for p, d in hashes.finish(seen).items()}, uploads

    def _wp_fim_loop(self):
        hashes = FileHashes()
        baseline_files, baseline_uploads = self._wordpress_snapshot(hashes)
        while not STOP_EVENT.wait(180):
            cur_files, cur_uploads = self._wordpress_snapshot(hashes)
            if STOP_EVENT.is_set():
                break
            for path, digest in cur_files.items():
                if path in baseline_files and digest != baseline_files[path]:
                    self.writer.emit({
                        "category": "wordpress", "event_type": "fim_modified", "severity": "critical",
                        "title": f"Изменён файл WordPress: {path}",
                        "summary": f"SHA-256 изменился ({baseline_files[path][:12]}… → {digest[:12]}…)",
                        "file_path": path, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                        "details": {"old_sha256": baseline_files[path], "new_sha256": digest},
                    })
            for path in cur_uploads - baseline_uploads:
                self.writer.emit({
                    "category": "wordpress", "event_type": "wp_php_in_uploads", "severity": "critical",
                    "title": f"Обнаружен PHP-файл в wp-content/uploads: {os.path.basename(path)}",
                    "summary": f"Возможный веб-шелл WordPress: {path}",
                    "file_path": path, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                })
            baseline_files, baseline_uploads = cur_files, cur_uploads


class ServiceAuthCollector(GroupedEvents):
    FILE_MAP = (
        ("/var/log/mongodb/mongod.log", "mongod"),
        ("/var/log/clickhouse-server/clickhouse-server.err.log", "clickhouse-server"),
        ("/var/log/vsftpd.log", "vsftpd"),
        ("/var/log/proftpd/proftpd.log", "proftpd"),
    )

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5):
        self._group(key, category, event_type, ip, proc_name, title, raw, threshold, "medium",
                    "Credential Access", "T1110", user=user)

    def _parse_service_line(self, unit, msg):
        if not msg:
            return
        u_l = (unit or "").lower()
        m_l = msg.lower()
        # MongoDB (JSON или текст)
        if "mongo" in u_l or ("scram-sha" in m_l and "authentication failed" in m_l) or ('"authentication failed"' in m_l and '"attr"' in m_l):
            if "authentication failed" in m_l or "unauthorized" in m_l:
                ip = None
                usr = None
                if msg.lstrip().startswith("{"):
                    try:
                        j = json.loads(msg)
                        attr = j.get("attr") or {}
                        remote = str(attr.get("remote") or attr.get("client") or "")
                        if remote:
                            ip = remote.rsplit(":", 1)[0].strip("[]")
                        usr = attr.get("principalName") or attr.get("user")
                    except Exception:
                        pass
                if not ip:
                    ip_m = re.search(r"(?:from|remote[=:\s]+)\s*([0-9a-fA-F.:]+)", msg)
                    ip = ip_m.group(1) if ip_m else None
                if not usr:
                    usr_m = re.search(r"(?:principalName|user)[=:\s\"']+([a-zA-Z0-9._-]+)", msg, re.I)
                    usr = usr_m.group(1) if usr_m else None
                self._record(("db_auth", "mongodb", ip or "local"), "database", "db_auth_failed", ip, usr, "mongodb", "Ошибки аутентификации mongodb", msg, threshold=3)
                return
        # ClickHouse
        if "clickhouse" in u_l or "authentication_failed" in m_l or "authentication failed: password is incorrect" in m_l:
            if any(tok in m_l for tok in ("authentication failed", "authentication_failed", "access_denied", "wrong password")):
                ip_m = re.search(r"(?:client|from|ip|address)[=:\s]+([0-9a-fA-F.:]+)", msg, re.I)
                usr_m = re.search(r"(?:user|for)\s+['\"]?([a-zA-Z0-9._-]+)['\"]?", msg, re.I)
                ip = ip_m.group(1) if ip_m else None
                usr = usr_m.group(1) if usr_m else None
                self._record(("db_auth", "clickhouse", ip or "local"), "database", "db_auth_failed", ip, usr, "clickhouse", "Ошибки аутентификации clickhouse", msg, threshold=3)
                return
        # PostgreSQL / MySQL / MariaDB / Redis
        if "password authentication failed for user" in m_l or "access denied for user" in m_l or "wrongpass" in m_l or "noauth authentication required" in m_l:
            ip_m = re.search(r"(?:from|@'|client=)\s*([0-9a-fA-F.:]+)", msg)
            usr_m = re.search(r"user\s+['\"]?([a-zA-Z0-9._-]+)['\"]?", msg, re.I)
            svc = "postgresql" if "postgres" in u_l else ("redis" if "redis" in u_l else "mysql")
            ip = ip_m.group(1) if ip_m else None
            usr = usr_m.group(1) if usr_m else None
            self._record(("db_auth", svc, ip or "local"), "database", "db_auth_failed", ip, usr, svc, f"Ошибки аутентификации {svc}", msg, threshold=3)
            return
        # FTP: vsftpd / ProFTPD / Pure-FTPd
        if any(tok in u_l for tok in ("vsftpd", "proftpd", "pure-ftpd")) or "fail login: client" in m_l:
            if any(tok in m_l for tok in ("fail login", "authentication failed", "login failed", "no such user", "incorrect password")):
                ip_m = re.search(r'Client\s+"([0-9a-fA-F.:]+)"', msg) or re.search(r'(?:\[|@|from\s+)(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)', msg)
                usr_m = re.search(r'(?:USER\s+|for user\s+\[?|\]\s+\[)([a-zA-Z0-9._-]+)', msg)
                ip = ip_m.group(1) if ip_m else None
                usr = usr_m.group(1) if usr_m else None
                svc = "vsftpd" if "vsftpd" in u_l or "fail login" in m_l else ("proftpd" if "proftpd" in u_l else "pure-ftpd")
                self._record(("ftp_auth", svc, ip or "local"), "ftp", "ftp_auth_failed", ip, usr, svc, f"Перебор FTP-аутентификации ({svc})", msg, threshold=5)
                return
        # Postfix / Dovecot / Stalwart Mail
        if "sasl" in m_l and "authentication failed" in m_l or ("dovecot" in u_l and "auth failed" in m_l) or ("stalwart" in u_l and "authentication failed" in m_l):
            ip_m = re.search(r"(?:rip=|\[|ip=)([0-9a-fA-F.:]+)", msg)
            usr_m = re.search(r"(?:user=|sasl_username=|account=)<?([^>,\s]+)", msg)
            ip = ip_m.group(1) if ip_m else None
            usr = usr_m.group(1) if usr_m else None
            svc = unit or "mail"
            self._record(("mail_auth", ip or "local"), "mail", "mail_auth_failed", ip, usr, svc, f"Перебор почтовой аутентификации ({svc})", msg, threshold=5)




def _extract_ip_from_text(text):
    m_v4 = re.search(r"(?:from\s+|remote[_a-z]*[=:\s\"']+|client[_a-z]*[=:\s\"']+|peer[=:\s\"']+|ip[=:\s\"']+|rip=|\[)(\d{1,3}(?:\.\d{1,3}){3})\b", text, re.I)
    if m_v4:
        return normalize_ip(m_v4.group(1))
    m_v6 = re.search(r"\[([0-9a-fA-F:]{3,})\]", text)
    if m_v6:
        return normalize_ip(m_v6.group(1))
    m2 = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    return normalize_ip(m2.group(1)) if m2 else None


class VpnProxyCollector(GroupedEvents):
    CONTAINER_RE = re.compile(r"(?:xray|vless|amnezia-?awg|wireguard|caddy|traefik|haproxy)", re.I)
    XRAY_LOG_GLOBS = ["/var/log/xray/*.log", "/opt/dementia-vless/*.log"]

    def __init__(self, writer, cfg, web_collector=None):
        super().__init__(writer, cfg)
        self.web_collector = web_collector
        self._peers = collections.OrderedDict()
        self._peer_lock = threading.Lock()
        self._salt = os.urandom(16)

    def _record(self, key, category, event_type, ip, proc_name, title, raw, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595"):
        self._group(key, category, event_type, ip, proc_name, title, raw, threshold, severity, tactic, technique)

    def _accepted(self, service, line):
        # Only authenticated Xray/VLESS inbound access records. A destination address alone is not a peer.
        match = re.search(
            r"(?:^|\s)from\s+(?:tcp:|udp:)?(\[[a-fA-F0-9:]+\]|[\d.]+):\d+\s+accepted\s+"
            r"\S+\s+\[[^]]{1,160}\]\s+email:\s*([^\s,]{1,160})\s*$", line, re.I)
        if not match:
            return
        ip = normalize_ip(match.group(1))
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return
        # Identifiers can contain account names or VLESS credentials. Salt changes on process restart.
        peer = hashlib.blake2s((service[:100] + "\0" + match.group(2)).encode(), key=self._salt, digest_size=12).hexdigest()
        now = time.monotonic()
        with self._peer_lock:
            sources = self._peers.pop(peer, {})
            sources = {k: v for k, v in sources.items() if now - v < 86400}
            changed = bool(sources) and ip not in sources
            if len(sources) >= 8 and ip not in sources:
                sources.pop(min(sources, key=sources.get))
            sources[ip] = now
            self._peers[peer] = sources
            if len(self._peers) > 512:
                self._peers.popitem(last=False)
        details = {"peer_ref": peer, "service": "xray", "scope": "collector_session"}
        if changed:
            self.writer.emit({
                "category": "vpn", "event_type": "vpn_new_source", "severity": "medium",
                "title": "Новый адрес клиента Xray/VLESS", "summary": f"Новый IP за период наблюдения: {ip}",
                "src_ip": ip, "process_name": "xray", "details": details,
            })
        self._group(("accepted", peer, ip), "vpn", "vpn_auth_success", ip, "xray",
                    "Подключение клиента Xray/VLESS", "", 1, "info", None, None, extra=details)

    def _parse_vpn_line(self, service, line):
        s = (line or "").strip()
        if not s:
            return
        svc_l = (service or "").lower()
        s_l = s.lower()

        # Xray / VLESS + Reality
        if "xray" in svc_l or "vless" in svc_l:
            if " accepted " in s_l:
                self._accepted(service, s)
                return
            if "failed to start" in s_l or "panic:" in s_l:
                self.writer.emit({
                    "category": "vpn",
                    "event_type": "xray_error",
                    "severity": "medium",
                    "title": f"Критическая ошибка Xray ({service})",
                    "summary": s[:240],
                    "process_name": "xray",
                    "raw_log": s[:1500],
                })
                return
            if any(tok in s_l for tok in ("invalid user", "rejected proxy", "authentication failed")):
                ip = _extract_ip_from_text(s)
                self._record(("xray_auth", ip or "local"), "vpn", "xray_auth_failed", ip, "xray", "Ошибки аутентификации Xray/VLESS", s, threshold=3, severity="high", tactic="Credential Access", technique="T1110")
                return
            if any(tok in s_l for tok in ("invalid request", "not a valid tls", "reality", "shortid", "failed to process outbound", "rejected")):
                ip = _extract_ip_from_text(s)
                if ip:
                    self._record(("xray_probe", ip), "vpn", "xray_reality_probe", ip, "xray", "Зондирование Xray/VLESS Reality", s, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595")
                return

        # AmneziaWG / WireGuard container logs
        if "awg" in svc_l or "wireguard" in svc_l:
            if any(tok in s_l for tok in ("invalid handshake", "handshake did not complete", "invalid mac", "unallowed src ip")):
                ip = _extract_ip_from_text(s)
                if ip:
                    self._record(("awg_hs", ip), "vpn", "vpn_handshake_invalid", ip, "amneziawg", "Некорректные handshake AmneziaWG/WireGuard", s, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595")
                return

        # Caddy / Traefik / HAProxy in Docker
        if any(tok in svc_l for tok in ("caddy", "traefik", "haproxy")):
            if self.web_collector is not None:
                self.web_collector._parse_log_line(s)
            if any(tok in s_l for tok in ("acme: error", "failed to obtain certificate", "tls handshake error", "certificate verify failed")):
                ip = _extract_ip_from_text(s)
                self._record(("proxy_tls", svc_l, ip or "local"), "vpn", "proxy_tls_error", ip, service, f"Ошибки TLS/ACME прокси ({service})", s, threshold=3, severity="medium", tactic="Reconnaissance", technique="T1595")

class DockerServiceLogsCollector(GroupedEvents):
    CONTAINER_RE = re.compile(r"(?:stalwart|adguard|rustdesk|hbbs|hbbr|midnight|postgres|mysql|mariadb|redis|mongo|clickhouse)", re.I)

    def __init__(self, writer, cfg, service_collector=None):
        super().__init__(writer, cfg)
        self.service_collector = service_collector

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5, severity="medium", tactic="Credential Access", technique="T1110"):
        self._group(key, category, event_type, ip, proc_name, title, raw, threshold, severity, tactic, technique, user=user)

    def _parse_container_line(self, service, line):
        s = (line or "").strip()
        if not s:
            return
        svc_l = (service or "").lower()
        s_l = s.lower()

        # Stalwart Mail (Docker)
        if "stalwart" in svc_l:
            ip = _extract_ip_from_text(s)
            usr_m = re.search(r'(?:account|user|username|login)[=:\s"\']+([^"\s,;>]+)', s, re.I)
            usr = usr_m.group(1) if usr_m else None
            if any(tok in s_l for tok in ("authentication failed", "invalid credentials", "auth-failed", "auth failed", "login failed")):
                self._record(("stalwart_auth", ip or "local"), "mail", "mail_auth_failed", ip, usr, "stalwart", "Перебор аутентификации Stalwart Mail", s, threshold=5, severity="high")
                return
            if "relay access denied" in s_l or "554 5.7.1" in s_l or "relaying denied" in s_l:
                self._record(("stalwart_relay", ip or "local"), "mail", "mail_relay_denied", ip, usr, "stalwart", "Попытки несанкционированного релея Stalwart Mail", s, threshold=5, severity="medium", tactic="Initial Access", technique="T1190")
                return

        # AdGuard Home (Docker)
        if "adguard" in svc_l:
            ip = _extract_ip_from_text(s)
            if any(tok in s_l for tok in ("wrong password", "authentication failed", "invalid credentials")) or ("/control/login" in s_l and ("401" in s_l or "403" in s_l)):
                self._record(("adguard_auth", ip or "local"), "dns", "dns_admin_auth_failed", ip, None, "adguard", "Перебор входа в веб-интерфейс AdGuard Home", s, threshold=3, severity="high")
                return
            if any(tok in s_l for tok in ("rate limit", "ratelimit", "exceeded", "refused")):
                if ip:
                    self._record(("adguard_flood", ip), "dns", "dns_blocked_burst", ip, None, "adguard", "Всплеск DNS-ограничений AdGuard Home", s, threshold=10, severity="medium", tactic="Impact", technique="T1498")
                return

        # RustDesk (hbbs / hbbr / rustdesk)
        if any(tok in svc_l for tok in ("rustdesk", "hbbs", "hbbr")):
            if any(tok in s_l for tok in ("invalid key", "unauthorized", "wrong password", "verification failed", "banned", "key mismatch")):
                ip = _extract_ip_from_text(s)
                self._record(("rustdesk_auth", ip or "local"), "vpn", "rustdesk_auth_failed", ip, None, "rustdesk", "Ошибки ключа/доступа RustDesk", s, threshold=5, severity="high")
                return

        # Midnight Protocol (Docker)
        if "midnight" in svc_l:
            if any(tok in s_l for tok in ("invalid token", "unauthorized", "forbidden", "too many requests", " 401 ", " 403 ", " 429 ")):
                ip = _extract_ip_from_text(s)
                self._record(("midnight_auth", ip or "local"), "web", "midnight_auth_failed", ip, None, "midnight-protocol", "Ошибки доступа к Midnight Protocol", s, threshold=5, severity="high")
                return

        # Docker БД (PostgreSQL / MySQL / MariaDB / Redis / MongoDB / ClickHouse)
        if self.service_collector is not None and any(tok in svc_l for tok in ("postgres", "mysql", "mariadb", "redis", "mongo", "clickhouse")):
            self.service_collector._parse_service_line(service, s)




class DriftCollector(threading.Thread):
    """Отслеживает дрейф критичных списков: SSH authorized_keys, пользователи с shell/UID 0, systemd-юниты, cron."""

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="drift")
        self.writer = writer
        self.cfg = cfg
        self.state_path = os.path.join(BASE_DIR, "drift_baseline.json")
        self._cache = {}
        self._limited = False

    def _read_rows(self, path, kind):
        previous = self._cache.get(path)
        try:
            st = os.stat(path, follow_symlinks=False)
            key = metadata(st)
            if previous and previous[0] == key:
                return previous[1]
            if not stat.S_ISREG(st.st_mode):
                raise OSError()
            if st.st_size > min(self._left, 524288) or (not previous and len(self._cache) >= 512):
                HEALTH.bump("throttled")
                self._limited = True
                return previous[1] if previous else {}
            self._left -= st.st_size
            rows = {}
            with regular_file(path) as stream:
                if key != metadata(os.fstat(stream.fileno())):
                    raise OSError()
                for index in range(4096):
                    raw = stream.readline(MAX_LINE + 1)
                    if not raw:
                        break
                    if len(raw) > MAX_LINE or len(rows) >= 512:
                        self._limited = True
                        break
                    line = raw.decode("utf-8", "ignore").strip()
                    if not line or line.startswith("#"):
                        continue
                    if kind == "ssh_keys":
                        match = re.search(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-\S+)\s+([A-Za-z0-9+/=]+)", line)
                        if match:
                            digest = hashlib.sha256(match.group(2).encode()).hexdigest()[:16]
                            rows[f"{path}:{digest}"] = match.group(1)[:48]
                    elif kind == "cron":
                        digest = hashlib.sha256(line.encode()).hexdigest()[:16]
                        rows[f"{path}:{digest}"] = "cron"
                    elif kind == "users":
                        parts = line.split(":")
                        if len(parts) >= 7 and parts[2].isdigit():
                            user, _, uid, _, _, home, shell = parts[:7]
                            if uid == "0" or (shell and os.path.basename(shell) not in ("nologin", "false", "sync")):
                                rows[user[:64]] = f"uid={uid} shell={shell} home={home}"[:160]
                if key != metadata(os.fstat(stream.fileno())):
                    raise OSError()
            self._cache[path] = (key, rows)
            return rows
        except FileNotFoundError:
            self._cache.pop(path, None)
            return {}
        except OSError:
            self._limited = True
            return previous[1] if previous else {}

    def _snapshot(self):
        self._left = 2 * 1024 * 1024
        self._limited = False
        snap = {name: {} for name in ("ssh_keys", "users", "systemd", "cron")}
        paths = {
            "ssh_keys": ["/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"],
            "users": ["/etc/passwd"],
            "cron": ["/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*"],
            "systemd": ["/etc/systemd/system/*.service", "/etc/systemd/system/*.timer"],
        }
        seen = set()
        for kind, patterns in paths.items():
            rows = snap[kind]
            for pattern in patterns:
                for path in paths_for(pattern):
                    if len(rows) >= 512:
                        self._limited = True
                        break
                    try:
                        if not os.path.isfile(path):
                            continue
                        if kind == "systemd":
                            rows[os.path.basename(path)] = f"size={os.stat(path).st_size}"
                            continue
                        seen.add(path)
                        for key, value in self._read_rows(path, kind).items():
                            if len(rows) >= 512:
                                self._limited = True
                                break
                            rows[key] = value
                    except OSError:
                        self._limited = True
        for path in self._cache.keys() - seen:
            self._cache.pop(path, None)
        HEALTH.source("drift", "limited" if self._limited else "running")
        return snap

    def _load_baseline(self):
        return read_object(self.state_path, 1048576) or None

    def _save_baseline(self, snap):
        try:
            save_object(self.state_path, snap)
        except OSError:
            HEALTH.bump("write_errors")

    def _diff_and_emit(self, prev, cur):
        specs = [
            ("ssh_keys", "ssh", "drift_ssh_key", "high", "Изменение SSH authorized_keys", "Persistence", "T1098.004"),
            ("users", "auth", "drift_user_account", "high", "Изменение привилегированных/shell-пользователей", "Persistence", "T1136.001"),
            ("systemd", "systemd", "drift_systemd_unit", "medium", "Изменение системных юнитов systemd", "Persistence", "T1543.002"),
            ("cron", "ssh", "drift_cron_job", "medium", "Изменение задач cron", "Persistence", "T1053.003"),
        ]
        for key, cat, ev_type, sev, title, tactic, tech in specs:
            old_map = prev.get(key) if isinstance(prev.get(key), dict) else {}
            new_map = cur.get(key) if isinstance(cur.get(key), dict) else {}
            if self._limited:
                # Missing rows are inconclusive after a failed or partial read. Retain the last baseline.
                for name in old_map.keys() - new_map.keys():
                    if len(new_map) >= 512:
                        break
                    new_map[name] = old_map[name] if key in ("users", "systemd") else "present"
            additions = sorted(new_map.keys() - old_map.keys())
            deletions = [] if self._limited else sorted(old_map.keys() - new_map.keys())
            changes = sorted(k for k in new_map.keys() & old_map.keys()
                             if key in ("users", "systemd") and old_map[k] != new_map[k])
            affected = additions + changes + deletions
            if not affected:
                continue
            added = [f"{k} ({new_map[k]})" for k in additions[:20]]
            removed = [k if key in ("ssh_keys", "cron") else f"{k} ({old_map[k]})" for k in deletions[:20]]
            modified = [f"{k} ({old_map[k]} → {new_map[k]})" for k in changes[:20]]
            parts = []
            for label, rows in (("добавлено", additions), ("изменено", changes), ("удалено", deletions)):
                if rows:
                    parts.append(f"{label} {len(rows)}")
            details = {"collector": "drift", "drift_kind": key, "added": added, "removed": removed,
                       "modified": modified, "affected_count": len(affected)}
            if key == "users":
                details["usernames"] = affected[:20]
            path = None
            if key in ("ssh_keys", "cron"):
                files = {name.rsplit(":", 1)[0] for name in affected}
                if len(files) == 1:
                    path = files.pop()
            elif key == "systemd" and len(affected) == 1:
                path = "/etc/systemd/system/" + affected[0]
            self.writer.emit({
                "category": cat, "event_type": ev_type, "severity": sev if added or modified else "low",
                "title": f"{title} ({', '.join(parts)})",
                "summary": ", ".join(added[:3] + modified[:3] + [f"-{x}" for x in removed[:2]])[:300],
                "username": affected[0] if key == "users" and len(affected) == 1 else None,
                "file_path": path, "mitre_tactic": tactic, "mitre_technique": tech, "details": details,
            })

    def run(self):
        prev = self._load_baseline()
        if prev is None:
            prev = self._snapshot()
            self._save_baseline(prev)
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(120)
            if STOP_EVENT.is_set():
                break
            try:
                cur = self._snapshot()
                self._diff_and_emit(prev, cur)
                if cur != prev:
                    self._save_baseline(cur)
                prev = cur
            except Exception:
                HEALTH.bump("parse_errors")


def handle_sig(signum, frame):
    STOP_EVENT.set()


def main():
    os.umask(0o077)
    os.makedirs(BASE_DIR, mode=0o700, exist_ok=True)
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)
    cfg = load_config()
    mods = cfg["modules"]
    writer = EventWriter()
    for name, enabled in mods.items():
        HEALTH.source(name, "idle" if enabled else "disabled")
    ssh = SshAuthCollector(writer, cfg) if mods["ssh"] else None
    web = WebWordPressCollector(writer, cfg) if mods["web"] else None
    services = ServiceAuthCollector(writer, cfg) if mods["services"] else None
    vpn = VpnProxyCollector(writer, cfg, web_collector=web) if mods["vpn"] else None
    container_logs = DockerServiceLogsCollector(writer, cfg, service_collector=services) if mods["docker_logs"] else None
    docker = DockerCollector(writer, cfg) if mods["docker"] else None
    audit = AuditExecCollector(writer, cfg) if mods["auditd"] else None
    net = NetworkCollector(writer, cfg) if mods["network"] else None
    sysd = SystemdCollector(writer, cfg) if mods["systemd"] else None
    journal = JournalCollector(ssh, net, sysd, services)
    workers = [worker for worker in (net, audit) if worker]
    if journal._matches():
        workers.append(journal)
    if journal._matches() or vpn or web or (audit and audit.requested):
        workers.append(FileTailer(journal, audit, web, vpn))
    if web:
        workers.append(threading.Thread(target=web._wp_fim_loop, name="wp-fim", daemon=True))
    if docker or vpn or container_logs:
        workers.append(DockerStreams(docker, vpn, container_logs))
    if mods["fim"]:
        workers.append(FimCollector(writer, cfg))
    if mods["fim"] or ssh:
        workers.append(DriftCollector(writer, cfg))
    for worker in workers:
        worker.start()
    writer.emit({
        "category": "systemd", "event_type": "agent_started", "severity": "info",
        "title": "Агент Сирена запущен",
        "summary": f"Хост: {socket.gethostname()}, активные модули: {', '.join(k for k, v in mods.items() if v)}",
        "process_name": "dementia-sirena",
    })
    writer.flush_state()
    groups = [reader for reader in (ssh, web, services, vpn, container_logs) if reader]
    while not STOP_EVENT.wait(5):
        for reader in groups:
            reader._flush_buckets()
        for worker in workers:
            if not worker.is_alive():
                HEALTH.source(worker.name, "unavailable")
        writer.checkpoint()

    for worker in workers:
        worker.join(timeout=0.15)
    for reader in groups:
        reader._flush_buckets(force=True)
    if audit:
        audit._flush_pending(force=True)
    writer.flush_state()


if __name__ == "__main__":
    main()
`;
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

const DEPLOY_SCRIPT = [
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


// SSH polls send only the fixed read path. The full deployment script stays in the pinned WSS worker.
const PULL_SCRIPT = DEPLOY_SCRIPT.slice(0, DEPLOY_SCRIPT.indexOf('case "$MODE" in')) +
  DEPLOY_SCRIPT.slice(DEPLOY_SCRIPT.indexOf('if [ "$MODE" = "pull" ]'), DEPLOY_SCRIPT.indexOf('block_one() {'));

function nowIso() {
  return new Date().toISOString();
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function parseJsonSafe(raw, fallback) {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function extractMarked(output, startMarker, endMarker) {
  const s = String(output || '');
  const i1 = s.indexOf(startMarker);
  if (i1 === -1) return null;
  const from = i1 + startMarker.length;
  const i2 = s.indexOf(endMarker, from);
  if (i2 === -1) return null;
  return s.slice(from, i2).trim();
}

function isNonPublicIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

function isProtectedIp(ip, allowlist = []) {
  const clean = String(ip || '').trim().toLowerCase();
  const ver = isIP(clean);
  if (!ver) return true;
  if (ver === 4) {
    if (isNonPublicIpv4(clean)) return true;
  } else {
    if (clean === '::' || clean === '::1') return true;
    const mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) {
      if (isNonPublicIpv4(mapped[1])) return true;
    } else {
      const hexMapped = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
      if (hexMapped) {
        const hi = parseInt(hexMapped[1], 16);
        const lo = parseInt(hexMapped[2], 16);
        const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        if (isNonPublicIpv4(v4)) return true;
      } else {
        const firstHextet = parseInt(clean.split(':')[0] || '0', 16);
        // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
        if ((firstHextet & 0xfe00) === 0xfc00) return true;
        if ((firstHextet & 0xffc0) === 0xfe80) return true;
        if ((firstHextet & 0xff00) === 0xff00) return true;
      }
    }
  }
  const canonical = ip => isIP(ip) === 6 && !ip.includes('%') ? new URL(`http://[${ip}]/`).hostname : ip;
  const normalized = canonical(clean);
  return allowlist.some(a => canonical(String(a).trim().toLowerCase()) === normalized);
}

function normalizeModules(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    ssh: src.ssh !== false,
    auditd: src.auditd !== false,
    network: src.network !== false,
    fim: src.fim !== false,
    docker: src.docker !== false,
    systemd: src.systemd !== false,
    web: src.web !== false,
    services: src.services !== false,
    vpn: src.vpn !== false,
    docker_logs: src.docker_logs !== false,
  };
}

function sanitizeSingleLine(value, maxLen = 260) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
}

function normalizeEventTimestamp(rawTs) {
  const fallback = nowIso();
  if (!rawTs) return fallback;
  const parsed = Date.parse(String(rawTs));
  if (!Number.isFinite(parsed)) return fallback;
  const now = Date.now();
  if (parsed > now + 5 * 60 * 1000 || parsed < now - 365 * 86400 * 1000) return fallback;
  return new Date(parsed).toISOString();
}

function normalizeEventIp(rawIp) {
  if (!rawIp) return null;
  const clean = String(rawIp).trim().slice(0, 64);
  return isIP(clean) ? clean : null;
}

function normalizeEventPort(rawPort) {
  return Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : null;
}

function serializeEventDetails(rawDetails) {
  const obj = rawDetails && typeof rawDetails === 'object' ? rawDetails : {};
  let serialized = '{}';
  try {
    serialized = JSON.stringify(obj);
  } catch {
    serialized = '{}';
  }
  if (serialized.length <= 16384) return serialized;
  return JSON.stringify({ truncated: true, preview: serialized.slice(0, 4096) });
}

function csvEscape(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function register(ctx) {
  const { db, transaction, router, asyncHandler, HttpError, parseId, ssh, events, live, migration, telegram } = ctx;
  // Та же буквальная проверка для текущего события, истории и фильтров списка.
  const contains = (text, needle) => String(text ?? '').toLowerCase().includes(needle);
  db.function('plg_sirena_contains', { deterministic: true }, (text, needle) => Number(contains(text, needle)));
  const ruleFields = ['title', 'summary', 'cmdline', 'file_path', 'raw_log'];
  const searchFields = [...ruleFields, 'src_ip', 'dst_ip', 'username', 'process_name', 'event_type', 'category',
    'mitre_technique', 'mitre_tactic', 'incident_tags', 'details_json'];
  function literalFilter(fields, text, params) {
    const needle = text.toLowerCase();
    params.push(...fields.map(() => needle));
    return '(' + fields.map(field => `plg_sirena_contains(${field}, ?)`).join(' OR ') + ')';
  }


  const importLastAudit = !db.prepare("PRAGMA table_info(plg_sirena_audit_history)").all().length;
  db.exec(`
    CREATE TABLE IF NOT EXISTS plg_sirena_windows_policy (
      host_id INTEGER PRIMARY KEY,threshold INTEGER NOT NULL,expected_rdp INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_transitions (
      id INTEGER PRIMARY KEY, target TEXT NOT NULL, ts TEXT NOT NULL, warning INTEGER NOT NULL, title TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_transitions_target ON plg_sirena_transitions(target,id);
    CREATE TABLE IF NOT EXISTS plg_sirena_health (issue TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS plg_sirena_nodes (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      agent_version TEXT NOT NULL DEFAULT '',
      auditd_mode TEXT NOT NULL DEFAULT 'unknown',
      firewall_backend TEXT NOT NULL DEFAULT 'none',
      modules_json TEXT NOT NULL DEFAULT '{}',
      last_cursor INTEGER NOT NULL DEFAULT 0,
      last_sync_at TEXT,
      last_error TEXT,
      status TEXT NOT NULL DEFAULT 'not_installed',
      installed_at TEXT,
      events_total INTEGER NOT NULL DEFAULT 0,
      open_alerts INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      node_event_id INTEGER NOT NULL DEFAULT 0,
      ts TEXT NOT NULL,
      category TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      dst_ip TEXT,
      src_port INTEGER,
      dst_port INTEGER,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      cmdline TEXT,
      file_path TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      count INTEGER NOT NULL DEFAULT 1,
      details_json TEXT NOT NULL DEFAULT '{}',
      raw_log TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ts ON plg_sirena_events(ts,id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_srv_ts ON plg_sirena_events(server_id, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_sev_ts ON plg_sirena_events(severity, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_cat_ts ON plg_sirena_events(category, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_events_ip_ts ON plg_sirena_events(src_ip, ts DESC);

    CREATE TABLE IF NOT EXISTS plg_sirena_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      src_ip TEXT,
      username TEXT,
      pid INTEGER,
      process_name TEXT,
      mitre_tactic TEXT,
      mitre_technique TEXT,
      event_count INTEGER NOT NULL DEFAULT 1,
      sample_event_id INTEGER,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      notified_tg INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_status ON plg_sirena_alerts(status, last_seen_at DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_srv ON plg_sirena_alerts(server_id, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_fp ON plg_sirena_alerts(fingerprint, status);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_source ON plg_sirena_alerts(server_id,src_ip,rule_id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alerts_first_seen ON plg_sirena_alerts(first_seen_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_responses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_responses_alert ON plg_sirena_responses(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_actions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_ts ON plg_sirena_audit_actions(created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_audit_actions_alert ON plg_sirena_audit_actions(alert_id, id);

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_events (
      alert_id INTEGER NOT NULL,
      event_id INTEGER NOT NULL,
      PRIMARY KEY (alert_id, event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_alert_events_ev ON plg_sirena_alert_events(event_id);

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_node_source ON plg_sirena_events(server_id,src_ip,severity);
    CREATE TABLE IF NOT EXISTS plg_sirena_sources (
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, country TEXT, asn INTEGER, provider TEXT,
      PRIMARY KEY(server_id, ip)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_automation (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL UNIQUE,
      name TEXT NOT NULL, threshold INTEGER NOT NULL, window_min INTEGER NOT NULL,
      min_nodes INTEGER NOT NULL, duration_min INTEGER NOT NULL, repeat_min INTEGER NOT NULL,
      limit_hour INTEGER NOT NULL, mode TEXT NOT NULL DEFAULT 'off', started_at TEXT NOT NULL, revision TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_decisions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL, name TEXT NOT NULL,
      server_id INTEGER NOT NULL, ip TEXT NOT NULL, alert_id INTEGER NOT NULL, hits INTEGER NOT NULL,
      minutes INTEGER NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ts ON plg_sirena_decisions(ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_rule ON plg_sirena_decisions(rule_id,ip,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_node ON plg_sirena_decisions(server_id,ts);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_decisions_ip ON plg_sirena_decisions(server_id,ip,ts);
    CREATE TABLE IF NOT EXISTS plg_sirena_blocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      ip TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      backend TEXT NOT NULL DEFAULT 'iptables',
      expires_at TEXT,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'manual',
      active INTEGER NOT NULL DEFAULT 1,
      UNIQUE(server_id, ip)
    );

    CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_ip ON plg_sirena_blocks(active, ip, created_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_block_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, ip TEXT NOT NULL,
      action TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, expires_at TEXT, ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ip ON plg_sirena_block_history(ip, id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_ts ON plg_sirena_block_history(ts);

    CREATE TABLE IF NOT EXISTS plg_sirena_exclusions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'suppress_alerts',
      server_id INTEGER,
      rule_id TEXT,
      category TEXT,
      event_type TEXT,
      src_ip TEXT,
      username TEXT,
      process_name TEXT,
      cmdline_contains TEXT,
      file_path_contains TEXT,
      title_contains TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_alert_notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES plg_sirena_alerts(id) ON DELETE CASCADE,
      actor TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'note',
      title TEXT NOT NULL DEFAULT '',
      content TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_alert_notes_alert ON plg_sirena_alert_notes(alert_id, created_at);

    CREATE TABLE IF NOT EXISTS plg_sirena_node_ports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      bind_addr TEXT NOT NULL,
      port INTEGER NOT NULL,
      pid INTEGER,
      process_name TEXT NOT NULL DEFAULT '',
      cmdline TEXT NOT NULL DEFAULT '',
      docker_container TEXT NOT NULL DEFAULT '',
      external INTEGER NOT NULL DEFAULT 0,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, bind_addr, port)
    );
    CREATE INDEX IF NOT EXISTS idx_sirena_node_ports_srv ON plg_sirena_node_ports(server_id, port);

    CREATE TABLE IF NOT EXISTS plg_sirena_port_baselines (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      port INTEGER NOT NULL,
      process_name TEXT NOT NULL DEFAULT '',
      comment TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL,
      UNIQUE(server_id, protocol, port)
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_node_fail2ban (
      server_id INTEGER PRIMARY KEY,
      installed INTEGER NOT NULL DEFAULT 0,
      running INTEGER NOT NULL DEFAULT 0,
      version TEXT NOT NULL DEFAULT '',
      config_json TEXT NOT NULL DEFAULT '{}',
      jails_json TEXT NOT NULL DEFAULT '[]',
      last_checked_at TEXT,
      last_error TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_reports (
      kind TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0, hour INTEGER NOT NULL DEFAULT 9,
      slot TEXT, attempts INTEGER NOT NULL DEFAULT 0, tried_at TEXT, sent_at TEXT
    );
    INSERT OR IGNORE INTO plg_sirena_reports(kind) VALUES ('daily'), ('weekly');

    CREATE TABLE IF NOT EXISTS plg_sirena_audit_policy (
      server_id INTEGER PRIMARY KEY, hours INTEGER NOT NULL, drop_points INTEGER NOT NULL,
      next_at TEXT, error INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_collector_baseline (
      server_id INTEGER PRIMARY KEY, collector TEXT, unit TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_baseline (
      server_id INTEGER PRIMARY KEY, ssh TEXT, firewall TEXT, users_json TEXT
    );
    CREATE TABLE IF NOT EXISTS plg_sirena_audit_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,server_id INTEGER NOT NULL,score INTEGER NOT NULL,
      checked_at TEXT NOT NULL,delta INTEGER,changes_json TEXT NOT NULL,source TEXT NOT NULL,delivery TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_node ON plg_sirena_audit_history(server_id,id);
    CREATE INDEX IF NOT EXISTS idx_plg_sirena_history_checked ON plg_sirena_audit_history(checked_at);
    CREATE TABLE IF NOT EXISTS plg_sirena_node_hygiene (
      server_id INTEGER PRIMARY KEY,
      score INTEGER NOT NULL DEFAULT 0,
      max_score INTEGER NOT NULL DEFAULT 100,
      checks_json TEXT NOT NULL DEFAULT '[]',
      checked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS plg_sirena_custom_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      server_id INTEGER,
      category TEXT,
      event_type TEXT,
      match_text TEXT NOT NULL DEFAULT '',
      threshold INTEGER NOT NULL DEFAULT 1,
      window_sec INTEGER NOT NULL DEFAULT 300,
      severity TEXT NOT NULL DEFAULT 'medium',
      mitre_tactic TEXT,
      mitre_technique TEXT,
      notify_tg INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at TEXT,
      created_at TEXT NOT NULL
    );
  `);

  function addColumn(table, column, def) {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === column)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${def}`);
    }
  }

  if (!db.prepare('PRAGMA table_info(plg_sirena_blocks)').all().some(c => c.name === 'country')) {
    transaction(() => {
      db.exec(`ALTER TABLE plg_sirena_blocks ADD COLUMN country TEXT;
        INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Блокировка до 1.5', created_by, reason, expires_at, created_at FROM plg_sirena_blocks;`);
    });
  }
  addColumn('plg_sirena_alerts', 'is_manual', 'INTEGER NOT NULL DEFAULT 0');
  addColumn('plg_sirena_alerts', 'hypothesis', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alerts', 'resolution_note', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alerts', 'tags_json', "TEXT NOT NULL DEFAULT '[]'");
  addColumn('plg_sirena_alert_events', 'link_source', "TEXT NOT NULL DEFAULT 'auto'");
  addColumn('plg_sirena_alert_events', 'linked_at', "TEXT NOT NULL DEFAULT ''");
  addColumn('plg_sirena_alert_events', 'note', "TEXT NOT NULL DEFAULT ''");
  if (importLastAudit) db.exec(`INSERT INTO plg_sirena_audit_history(server_id, score, checked_at, delta, changes_json, source)
    SELECT h.server_id, CAST(ROUND(h.score*100.0/h.max_score) AS INTEGER), h.checked_at, NULL, '[]', 'import'
    FROM plg_sirena_node_hygiene h WHERE h.max_score>0 AND h.checked_at IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_history a WHERE a.server_id=h.server_id)
    AND NOT EXISTS (SELECT 1 FROM plg_sirena_audit_baseline b WHERE b.server_id=h.server_id)
    AND h.checked_at >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-90 days')`);
  addColumn('plg_sirena_exclusions', 'expires_at', 'TEXT');
  addColumn('plg_sirena_events', 'auto_since', 'TEXT');
  addColumn('plg_sirena_events', 'incident_tags', "TEXT NOT NULL DEFAULT ''");

  // Backfill incident_tags для уже связанных событий
  try {
    db.exec(`
      UPDATE plg_sirena_events
      SET incident_tags = COALESCE((
        SELECT GROUP_CONCAT('inc:' || alert_id, ',')
        FROM (SELECT DISTINCT alert_id FROM plg_sirena_alert_events ae WHERE ae.event_id = plg_sirena_events.id ORDER BY alert_id ASC)
      ), '')
      WHERE incident_tags = '' AND id IN (SELECT DISTINCT event_id FROM plg_sirena_alert_events)
    `);
  } catch { /* ignore on older sqlite builds */ }

  const codec = createSirenaEvents({isIP});
  const packages = createSirenaPackage({createHash,gzipSync,gunzipSync});
  const detection = createSirenaDetection({db,imports:true});
  const hunt = createSirenaHunt({codec,detection});
  const store = createSirenaStore({db,transaction,codec});
  const jobs = createSirenaJobs({db,Worker,HttpError});
  const behavior = createSirenaBehavior({db,store});
  const retention = createSirenaRetention({db,store,transaction,gzipSync});
  const exclusionMatches=sirenaExclusionMatches;
  const fail2ban = createSirenaFail2ban({db,store,now:nowIso});
  const alertEngine = createSirenaAlerts({db,store,detection,transaction,HttpError,recordAuditAction,
    jobs,createHash,notifyLive,loadEnabledExclusions,
    now:nowIso,findMatchingExclusion,shouldNotifyTg,telegram,formatTelegram,
    settings:getSettings,paused:()=>migration.isBackgroundPaused(),cleanText:packages.clean,fail2ban});
  const sources = createSirenaSources({db,store,codec,alerts:alertEngine,behavior,transaction,now:nowIso,getSettings,
    exclusions:loadEnabledExclusions,findMatchingExclusion,getPanelKnownPorts,isIpBannedByFail2ban,publicText:packages.clean});
  const studio = registerSirenaApi({ctx,requireAdmin,requireOperator,operatorActor,recordAuditAction,buildCasePayload,notifyLive,
    getSettings,codec,packages,store,jobs,alerts:alertEngine,sources,detection,hunt,now:nowIso});

  function loadEnabledExclusions() {
    return db.prepare('SELECT * FROM plg_sirena_exclusions WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?) ORDER BY id ASC').all(nowIso());
  }

  function findMatchingExclusion(exclusions, actionFilter, serverId, item, ruleId = null) {
    for (const ex of exclusions) {
      if (actionFilter && ex.action !== actionFilter) continue;
      if (exclusionMatches(ex, serverId, item, ruleId)) {
        db.prepare('UPDATE plg_sirena_exclusions SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?').run(nowIso(), ex.id);
        return ex;
      }
    }
    return null;
  }

  function requireAdmin(req) {
    if (req.user?.role !== 'admin') {
      throw new HttpError(403, 'Недостаточно прав (требуется администратор)');
    }
  }

  function requireOperator(req) {
    if (req.user?.role !== 'admin' && req.user?.role !== 'operator') {
      throw new HttpError(403, 'Недостаточно прав (гостевой режим)');
    }
  }

  function operatorActor(req) {
    return sanitizeSingleLine(req?.user?.username || 'admin', 80) || 'admin';
  }

  function recordAuditAction(alertId, actor, action, detail, createdAt = nowIso()) {
    const normalizedAlertId = Number.isInteger(Number(alertId)) && Number(alertId) > 0 ? Number(alertId) : null;
    db.prepare(`
      INSERT INTO plg_sirena_audit_actions (alert_id, actor, action, detail, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      normalizedAlertId,
      sanitizeSingleLine(actor || 'system', 80) || 'system',
      sanitizeSingleLine(action || 'action', 64) || 'action',
      sanitizeSingleLine(detail || '', 600),
      createdAt,
    );
  }

  function incidentAuditDetail(alert, fromStatus, toStatus, extra = '') {
    const ip = alert.src_ip ? `, IP ${alert.src_ip}` : '';
    const base = `Инцидент #${alert.id} «${alert.title}» (нода #${alert.server_id}${ip}): статус ${fromStatus} → ${toStatus}`;
    return sanitizeSingleLine(`${base}${extra ? `. ${extra}` : ''}`, 600);
  }

  function getSettings() {
    const stored = parseJsonSafe(ctx.getSetting(SETTINGS_KEY) || '{}', {});
    const allowlist = Array.isArray(stored.allowlist_ips)
      ? stored.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : [];
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(stored.telegram_min_severity)
      ? stored.telegram_min_severity
      : DEFAULT_SETTINGS.telegram_min_severity;
    return {
      poll_interval_sec: clampInt(stored.poll_interval_sec, 10, 300, DEFAULT_SETTINGS.poll_interval_sec),
      retention_days: clampInt(stored.retention_days, 1, 90, DEFAULT_SETTINGS.retention_days),
      max_events: clampInt(stored.max_events, 5000, 500000, DEFAULT_SETTINGS.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(stored.ssh_bruteforce_threshold, 3, 200, DEFAULT_SETTINGS.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(stored.port_scan_threshold, 5, 500, DEFAULT_SETTINGS.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: stored.ignore_panel_ssh !== false,
      fail2ban_autoclose: stored.fail2ban_autoclose !== false,
    };
  }

  function saveSettings(patch) {
    const cur = getSettings();
    const allowlist = Array.isArray(patch.allowlist_ips)
      ? patch.allowlist_ips.map((x) => String(x || '').trim()).filter((x) => isIP(x))
      : cur.allowlist_ips;
    const tgSev = ['off', 'critical', 'high', 'medium'].includes(patch.telegram_min_severity)
      ? patch.telegram_min_severity
      : cur.telegram_min_severity;
    const next = {
      poll_interval_sec: clampInt(patch.poll_interval_sec, 10, 300, cur.poll_interval_sec),
      retention_days: clampInt(patch.retention_days, 1, 90, cur.retention_days),
      max_events: clampInt(patch.max_events, 5000, 500000, cur.max_events),
      telegram_min_severity: tgSev,
      ssh_bruteforce_threshold: clampInt(patch.ssh_bruteforce_threshold, 3, 200, cur.ssh_bruteforce_threshold),
      port_scan_threshold: clampInt(patch.port_scan_threshold, 5, 500, cur.port_scan_threshold),
      allowlist_ips: [...new Set(allowlist)],
      ignore_panel_ssh: patch.ignore_panel_ssh !== undefined ? Boolean(patch.ignore_panel_ssh) : cur.ignore_panel_ssh,
      fail2ban_autoclose: patch.fail2ban_autoclose !== undefined ? Boolean(patch.fail2ban_autoclose) : cur.fail2ban_autoclose,
    };
    ctx.setSetting(SETTINGS_KEY, JSON.stringify(next));
    return next;
  }

  function loadLocalServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, 'Сервер не найден');
    if (server.remote_panel_id) {
      throw new HttpError(400, 'Партнёрские ноды не поддерживают установку Сирены');
    }
    return server;
  }

  function logEvent(level, message, serverId) {
    try {
      events.log(level, 'sirena', String(message || ''), serverId ? { kind: 'server', id: serverId } : undefined);
    } catch {
      // не ломаем операцию из-за журнала событий
    }
  }

  function notifyLive() {
    try {
      live.notify(['servers']);
    } catch {
      // noop
    }
  }

  async function runNodeScript(server, envVars, timeoutMs = 90000, payloadObj = null, isUpgrade = false) {
    if (ctx.agent) {
      // Only data fields cross WSS. The collector and deployment scripts are local to the pinned worker.
      const mode = envVars.SIRENA_MODE;
      const operation = mode === 'install' ? (isUpgrade ? 'update' : 'install') : mode === 'remove' ? 'remove'
        : ['pull', 'status', 'ports', 'logs', 'hygiene', 'inventory', 'triage', 'fail2ban-status'].includes(mode) ? 'inspect' : 'apply';
      const payload = {
        mode,
        config: payloadObj?.config,
        version: mode === 'install' ? AGENT_VERSION : undefined,
        fail2ban: mode === 'fail2ban-install' ? payloadObj : undefined,
        cursor: envVars.SIRENA_CURSOR, limit: envVars.SIRENA_LIMIT, lookup: envVars.SIRENA_LOOKUP,
        lines: envVars.SIRENA_LOG_LINES, ip: envVars.SIRENA_TARGET_IP, user: envVars.SIRENA_TARGET_USER,
        pid: envVars.SIRENA_TARGET_PID, backend: envVars.SIRENA_BACKEND, automatic: envVars.SIRENA_AUTOMATIC,
        jail: envVars.SIRENA_F2B_JAIL, stop: envVars.SIRENA_F2B_STOP,
      };
      const result = await ctx.agent.run(server, operation, payload);
      if (result !== null) {
        if (result.code !== 0) throw new HttpError(502, 'Агент не выполнил операцию Сирены. Проверьте версию исполнителя и состояние службы.');
        return result.stdout || '';
      }
    }
    const creds = ssh.getCredentials(server);
    const exports = Object.entries(envVars)
      .filter(([, v]) => v !== undefined && v !== null)
      .map(([k, v]) => `${k}=${ssh.shellQuote(String(v))}`)
      .join(' ');
    const sudoPrefix = ssh.sudo(creds);
    let cmd;
    let stdinData = envVars.SIRENA_MODE === 'pull' ? PULL_SCRIPT : DEPLOY_SCRIPT;
    if (payloadObj !== null) {
      const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64');
      stdinData = `${DEPLOY_SCRIPT}\n@@DEMENTIA_SIRENA_PAYLOAD@@\n${payloadB64}\n`;
      // Большой payload (AGENT_SCRIPT + config > 128 КБ) нельзя передавать через переменную окружения:
      // Linux ограничивает один элемент argv/envp лимитом MAX_ARG_STRLEN (128 КБ → "Argument list too long").
      // Разделяем поток stdin во временные файлы (umask 077) и передаём путь через SIRENA_PAYLOAD_FILE.
      const wrapper = [
        'set -e',
        'umask 077',
        'd=$(mktemp -d /tmp/.sirena-run.XXXXXX)',
        'trap \'rm -rf "$d"\' EXIT',
        'awk -v s="$d/script.sh" -v p="$d/payload.b64" \'/^@@DEMENTIA_SIRENA_PAYLOAD@@$/{f=1;next}{print > (f?p:s)}\'',
        'SIRENA_PAYLOAD_FILE="$d/payload.b64" bash "$d/script.sh"',
      ].join('; ');
      cmd = `${sudoPrefix}env ${exports} bash -c ${ssh.shellQuote(wrapper)}`;
    } else {
      cmd = `${sudoPrefix}env ${exports} bash -s`;
    }
    const res = await ssh.executeCommand(creds, cmd, { input: stdinData, timeoutMs });
    if (res.code !== 0) {
      const msg = (res.stderr || res.stdout || `exit code ${res.code}`).trim().slice(0, 400);
      throw new HttpError(502, `Ошибка выполнения на ноде «${server.name}»: ${msg}`);
    }
    return res.stdout || '';
  }

  async function detectPanelClientIp(server) {
    if (ctx.agent?.enabled(server)) {
      // An ambiguous address cannot be safely excluded from automatic blocks.
      const url = ctx.agent.panelUrl(server);
      if (!url) return null;
      try {
        const name = new URL(url).hostname.replace(/^\[|\]$/g, '');
        if (isIP(name)) return name;
        const addresses = new Set((await lookup(name, { all: true })).map(entry => entry.address));
        return addresses.size === 1 ? [...addresses][0] : null;
      } catch {
        return null;
      }
    }
    try {
      const creds = ssh.getCredentials(server);
      const res = await ssh.executeCommand(creds, 'printf "%s" "${SSH_CLIENT%% *}"', { timeoutMs: 10000 });
      const ip = String(res.stdout || '').trim();
      return isIP(ip) ? ip : null;
    } catch {
      return null;
    }
  }

  async function agentConfig(server, modules) {
    const panelIp = await detectPanelClientIp(server);
    const settings = getSettings();
    return {
      modules,
      allowlist_ips: [...new Set([...settings.allowlist_ips, ...(panelIp && settings.ignore_panel_ssh ? [panelIp] : [])])],
      ssh_bruteforce_threshold: settings.ssh_bruteforce_threshold,
      port_scan_threshold: settings.port_scan_threshold,
      ignore_panel_ssh: settings.ignore_panel_ssh,
    };
  }

  function readAgentReply(stdout, cursor = null) {
    const raw = cursor === null
      ? extractMarked(stdout, STATUS_START, STATUS_END)
      : extractMarked(stdout, PULL_START, PULL_END);
    const data = parseJsonSafe(raw, null);
    const invalid = () => new HttpError(502, 'Некорректный ответ агента Сирены');
    if (typeof data?.running !== 'boolean' || typeof data.auditd_mode !== 'string') throw invalid();
    if (cursor === null) {
      if (typeof data.agent_version !== 'string' || !data.agent_version ||
          typeof data.firewall_backend !== 'string') throw invalid();
    } else {
      if (!Array.isArray(data.events) || data.events.length > 500) throw invalid();
      if (data.generation != null && (typeof data.generation !== 'string' || !/^[a-f0-9]{32}$/.test(data.generation))) throw invalid();
      for (const key of ['oldest_id','latest_id','gap_count']) {
        if (data[key] != null && (!Number.isSafeInteger(data[key]) || data[key] < 0)) throw invalid();
      }
      if (data.partial != null && typeof data.partial !== 'boolean') throw invalid();
      let maxId = cursor;
      for (const event of data.events) {
        if (!Number.isSafeInteger(event?.id) || event.id <= maxId) throw invalid();
        maxId = Math.max(maxId, event.id);
      }
      if (data.cursor !== maxId) throw invalid();
    }
    return data;
  }

  function refreshNodeCounters(serverId) {
    const evRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE server_id = ?').get(serverId);
    const alRow = db.prepare("SELECT COUNT(*) AS c FROM plg_sirena_alerts WHERE server_id = ? AND status = 'open'").get(serverId);
    db.prepare('UPDATE plg_sirena_nodes SET events_total = ?, open_alerts = ? WHERE server_id = ?')
      .run(Number(evRow?.c || 0), Number(alRow?.c || 0), serverId);
  }

  function shouldNotifyTg(severity, settings) {
    if (settings.telegram_min_severity === 'off') return false;
    return (SEVERITY_ORDER[severity] ?? 0) >= (SEVERITY_ORDER[settings.telegram_min_severity] ?? 3);
  }

  function parseEventAlertIds(incidentTags) {
    const raw = String(incidentTags || '');
    if (!raw) return [];
    const out = [];
    for (const part of raw.split(',')) {
      const m = part.trim().match(/^inc:(\d+)$/);
      if (m) out.push(Number(m[1]));
    }
    return out;
  }

  function syncEventIncidentTags(eventId) {
    const eid = Number(eventId);
    if (!Number.isInteger(eid) || eid <= 0) return;
    const rows = db.prepare('SELECT DISTINCT alert_id FROM plg_sirena_alert_events WHERE event_id = ? ORDER BY alert_id ASC').all(eid);
    const tags = rows.map((r) => `inc:${Number(r.alert_id)}`).join(',');
    db.prepare('UPDATE plg_sirena_events SET incident_tags = ? WHERE id = ?').run(tags, eid);
  }

  function syncAlertIncidentTags(alertId) {
    const aid = Number(alertId);
    if (!Number.isInteger(aid) || aid <= 0) return;
    const rows = db.prepare('SELECT DISTINCT event_id FROM plg_sirena_alert_events WHERE alert_id = ?').all(aid);
    for (const r of rows) syncEventIncidentTags(r.event_id);
  }

  function linkAlertEvent(alertId, eventId) {
    const aid = Number(alertId);
    const eid = Number(eventId);
    if (!Number.isInteger(aid) || aid <= 0 || !Number.isInteger(eid) || eid <= 0) return;
    db.prepare('INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id) VALUES (?, ?)').run(aid, eid);
    syncEventIncidentTags(eid);
  }

  function formatTelegram(server, alert) {
      const lines = [
        `🚨 Сирена SIEM [${sanitizeSingleLine(alert.severity, 16).toUpperCase()}]`,
        `Нода: ${sanitizeSingleLine(server.name, 80)} (${sanitizeSingleLine(server.host, 80)})`,
        `Инцидент: ${sanitizeSingleLine(alert.title, 180)}`,
      ];
      if (alert.src_ip) lines.push(`IP: ${sanitizeSingleLine(alert.src_ip, 64)}`);
      if (alert.username) lines.push(`Пользователь: ${sanitizeSingleLine(alert.username, 64)}`);
      if (alert.process_name) lines.push(`Процесс: ${sanitizeSingleLine(alert.process_name, 80)}${alert.pid ? ` (PID ${Number(alert.pid)})` : ''}`);
      if (alert.mitre_technique) lines.push(`MITRE: ${sanitizeSingleLine(alert.mitre_technique, 32)}`);
      if (alert.description) lines.push(sanitizeSingleLine(alert.description, 260));
      return lines.join('\n');
  }

  function isIpBannedByFail2ban(serverId, ip, batchFail2banState = null) {
    return fail2ban.ban(serverId, ip, batchFail2banState) === 'banned';
  }

  function correlateEvent(server, ev, insertedId, settings, exclusions) {
    let created = 0;
    const upsertAlert = (target, hit, cfg) => alertEngine.emit(target, hit, cfg, exclusions);
    if (ev.event_type==='docker_access_changed' && ev.category==='docker' && ev.severity==='high') {
      if (upsertAlert(server, {
        rule_id:'docker_access_changed',fingerprint:'docker_access:'+server.id+':'+(ev.entity_id||insertedId),
        severity:'high',title:ev.title,description:ev.summary,count:1,sample_event_id:insertedId,
      }, settings).created) created++;
    }
    if (ev.event_type === 'ssh_overflow' && ev.category === 'ssh') {
      if (upsertAlert(server, {
        rule_id:'ssh_overflow',fingerprint:'ssh_overflow:'+server.id,severity:'high',
        title:'Неполная детализация ошибок SSH',description:'Всплеск ошибок входа. Часть адресов и пользователей неизвестна.',
        count:ev.count,sample_event_id:insertedId,evidence_truncated:true,
      }, settings).created) created++;
    }
    if (ev.event_type === 'suspicious_exec') {
      const cmdBin = String(ev.cmdline || '').trim().split(/\s+/)[0] || '';
      const fpBin = (ev.process_name || cmdBin || 'exec').slice(0, 64);
      if (upsertAlert(server, {
        rule_id: 'suspicious_exec',
        fingerprint: `susp_exec:${server.id}:${fpBin}:${(ev.username || '').slice(0, 32)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительное выполнение команды',
        description: ev.process_name || ev.title || '',
        username: ev.username,
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: ev.mitre_tactic || 'Execution',
        mitre_technique: ev.mitre_technique || 'T1059',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'fim_modified' || ev.event_type === 'fim_created' || ev.event_type === 'fim_deleted') {
      const isCrit = ev.severity === 'critical';
      const fimKey = String(ev.file_path || ev.title || '').slice(0, 120);
      if (upsertAlert(server, {
        rule_id: 'fim_critical',
        fingerprint: `fim:${server.id}:${fimKey}`,
        severity: isCrit ? 'critical' : 'high',
        title: ev.title,
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'listen_added' && ev.severity === 'high') {
      if (upsertAlert(server, {
        rule_id: 'new_listen_port',
        fingerprint: `listen:${server.id}:${ev.dst_port || ''}:${ev.process_name || ''}`,
        severity: 'high',
        title: ev.title,
        description: ev.summary || '',
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: 'Command and Control',
        mitre_technique: 'T1571',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'port_scan' && ev.src_ip) {
      if (upsertAlert(server, {
        rule_id: 'port_scan',
        fingerprint: `pscan:${server.id}:${ev.src_ip}`,
        severity: 'medium',
        title: ev.title || `Сканирование портов с ${ev.src_ip}`,
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Discovery',
        mitre_technique: 'T1046',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'user_change') {
      if (upsertAlert(server, {
        rule_id: 'user_privilege_change',
        fingerprint: `uchg:${server.id}:${(ev.summary || '').slice(0, 80)}`,
        severity: 'high',
        title: ev.title || 'Изменение учётных записей',
        description: ev.summary || '',
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1136',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'docker_restart_burst') {
      if (upsertAlert(server,{
        rule_id:'docker_restart_burst', fingerprint:'docker_restarts:'+server.id+':'+ev.entity_id,
        severity:'high', title:ev.title, description:ev.summary, count:ev.count, sample_event_id:insertedId,
      },settings).created)created++;
    }
    if (ev.event_type === 'docker_exec' || (ev.event_type === 'docker_event' && (ev.summary || '').includes('exec'))) {
      if (upsertAlert(server, {
        rule_id: 'docker_exec_alert',
        fingerprint: `dexec:${server.id}:${(ev.title || '').slice(0, 80)}`,
        severity: 'medium',
        title: ev.title || 'Выполнение команды в Docker-контейнере',
        description: ev.summary || '',
        process_name: 'dockerd',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1609',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'wp_login_bruteforce' || ev.event_type === 'wp_xmlrpc_abuse') {
      if (upsertAlert(server, {
        rule_id: 'wp_bruteforce',
        fingerprint: `wp_bf:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: 'high',
        title: ev.title || 'Атака на WordPress',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'web',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'wp_php_in_uploads') {
      if (upsertAlert(server, {
        rule_id: 'wp_webshell_upload',
        fingerprint: `wp_sh:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'Подозрительный PHP-файл в wp-content/uploads',
        description: ev.summary || '',
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1505.003',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited', 'midnight_auth_failed'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: ev.event_type === 'midnight_auth_failed' ? 'midnight_bruteforce' : 'web_attack',
        fingerprint: `web:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: ev.severity === 'critical' ? 'critical' : (ev.severity === 'high' ? 'high' : 'medium'),
        title: ev.title || 'Веб-атака',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'web',
        mitre_tactic: ev.mitre_tactic || 'Initial Access',
        mitre_technique: ev.mitre_technique || 'T1190',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'waf_blocked') {
      if (upsertAlert(server, {
        rule_id: 'waf_attack',
        fingerprint: `waf:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: 'high',
        title: ev.title || 'Срабатывание ModSecurity WAF',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'modsecurity',
        mitre_tactic: 'Initial Access',
        mitre_technique: 'T1190',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['xray_reality_probe', 'xray_auth_failed', 'vpn_handshake_invalid', 'rustdesk_auth_failed'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: 'vpn_probe_or_bruteforce',
        fingerprint: `vpn:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Подозрительная активность на VPN/прокси',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'vpn',
        mitre_tactic: ev.mitre_tactic || 'Reconnaissance',
        mitre_technique: ev.mitre_technique || 'T1595',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'ftp_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'ftp_bruteforce',
        fingerprint: `ftp_bf:${server.id}:${ev.process_name || 'ftp'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор FTP-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'ftp',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'dns_admin_auth_failed' || ev.event_type === 'dns_blocked_burst') {
      if (upsertAlert(server, {
        rule_id: 'dns_security',
        fingerprint: `dns:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.event_type === 'dns_admin_auth_failed' ? 'high' : 'medium',
        title: ev.title || 'Инцидент безопасности DNS (AdGuard Home)',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'adguard',
        mitre_tactic: ev.mitre_tactic || 'Credential Access',
        mitre_technique: ev.mitre_technique || 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'pam_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'pam_bruteforce',
        fingerprint: `pam:${server.id}:${ev.src_ip || ev.username || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Ошибка PAM-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'pam',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'cron_suspicious') {
      if (upsertAlert(server, {
        rule_id: 'cron_suspicious_exec',
        fingerprint: `cron:${server.id}:${ev.username || 'root'}:${String(ev.cmdline || '').slice(0, 80)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительная задача cron',
        description: ev.summary || '',
        username: ev.username,
        process_name: 'cron',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1053.003',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'kernel_oom_kill' || ev.event_type === 'kernel_module_load') {
      if (upsertAlert(server, {
        rule_id: 'kernel_critical',
        fingerprint: `kernel:${server.id}:${ev.event_type}:${ev.process_name || 'kernel'}`,
        severity: 'high',
        title: ev.title || 'Критическое событие ядра Linux',
        description: ev.summary || '',
        process_name: ev.process_name || 'kernel',
        mitre_tactic: ev.mitre_tactic || 'Impact',
        mitre_technique: ev.mitre_technique || 'T1499',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'clamav_malware_found') {
      if (upsertAlert(server, {
        rule_id: 'malware_detected',
        fingerprint: `clamav:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'ClamAV обнаружил вредоносный файл',
        description: ev.summary || '',
        process_name: 'clamav',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1204',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'firewall_drop_burst') {
      if (upsertAlert(server, {
        rule_id: 'firewall_flood',
        fingerprint: `fw_burst:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Всплеск блокировок Firewall',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Impact',
        mitre_technique: 'T1498',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'db_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'db_bruteforce',
        fingerprint: `db_bf:${server.id}:${ev.process_name || 'db'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор доступа к БД',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (ev.event_type === 'mail_auth_failed') {
      if (upsertAlert(server, {
        rule_id: 'mail_bruteforce',
        fingerprint: `mail_bf:${server.id}:${ev.src_ip || 'local'}`,
        severity: 'medium',
        title: ev.title || 'Перебор почтовой аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    if (['drift_ssh_key', 'drift_user_account', 'drift_systemd_unit', 'drift_cron_job'].includes(ev.event_type)) {
      if (upsertAlert(server, {
        rule_id: `drift_${ev.event_type.replace('drift_', '')}`,
        fingerprint: `drift:${server.id}:${ev.event_type}`,
        severity: ev.severity === 'low' ? 'low' : (ev.event_type === 'drift_ssh_key' || ev.event_type === 'drift_user_account' ? 'high' : 'medium'),
        title: ev.title || 'Обнаружен дрейф конфигурации ноды',
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
        sample_event_id: insertedId,
      }, settings).created) created++;
    }

    return created;
  }

  // Walk existing sources in small batches on their original node, including after a DB update.
  const lookupCursor = new Map();
  const priorSources = db.prepare(`SELECT DISTINCT src_ip FROM plg_sirena_events
    WHERE server_id = ? AND src_ip > ? AND severity IN ('medium','high','critical')
    ORDER BY src_ip LIMIT 128`);
  const saveProfile = db.prepare(`INSERT INTO plg_sirena_sources(server_id,ip,country,asn,provider)
    VALUES(?,?,?,?,?) ON CONFLICT(server_id,ip) DO UPDATE SET
    country=COALESCE(excluded.country,country), asn=COALESCE(excluded.asn,asn),
    provider=COALESCE(excluded.provider,provider)`);
  function storeProfiles(serverId, profiles, allowed) {
    if (!profiles || typeof profiles !== 'object') return;
    for (const ip of allowed) {
      const row = profiles[ip];
      if (!row || typeof row !== 'object') continue;
      const code = typeof row.country === 'string' && /^[A-Z]{2}$/.test(row.country) ? row.country : null;
      const asn = Number.isInteger(row.asn) && row.asn > 0 && row.asn <= 4294967295 ? row.asn : null;
      if (code || asn) saveProfile.run(serverId, ip, code, asn, asn ? sanitizeSingleLine(row.provider || '', 120) : null);
    }
  }

  async function pullNodeEvents(server,{catchup=false}={}) {
    return ssh.runExclusive(server.id, async () => {
      const node=db.prepare('SELECT * FROM plg_sirena_nodes WHERE server_id=?').get(server.id);
      if(!node?.installed)return {pulled:0,alerts_created:0};
      const settings=getSettings(),scanCursor=lookupCursor.get(server.id);
      const scan=!scanCursor?.resume||scanCursor.resume<=Date.now();
      const batch=!scan?[]:priorSources.all(server.id,scanCursor?.ip||'');
      const lookup=new Set(batch.map(row=>normalizeEventIp(row.src_ip)).filter(Boolean));
      let pulled=0,created=0,gaps=0,partial=false;
      const start=Date.now();
      const read=async cursor=>readAgentReply(await runNodeScript(server,{
        SIRENA_MODE:'pull',SIRENA_LOOKUP:[...lookup].slice(0,128).join(' '),
        SIRENA_CURSOR:String(cursor),SIRENA_LIMIT:'500'
      },45000),cursor);
      // One normal page. If the node explicitly reports a backlog, a scheduler
      // round can fetch one more page, yielding to other panel requests first.
      for(let page=0;page<(catchup?2:1);page++) {
        if(stopped || store.paused())break;
        const previous=sources.previous(server.id);
        let cursor=node.last_cursor||0,payload,reset=false;
        try {
          payload=await read(cursor);
          // First contact after the legacy collector may have an explicitly
          // empty journal. Never attach that generation to an older cursor.
          const changed=previous?.generation ? payload.generation!==previous.generation
            : Number.isSafeInteger(payload.latest_id) && payload.latest_id<cursor;
          if(payload.generation && changed) {
            const generation=payload.generation;
            reset=true;
            if(cursor) {
              cursor=0;
              payload=await read(0);
              if(payload.generation!==generation)throw new HttpError(502,'Сменился журнал агента во время чтения');
            }
          }
        } catch(error) {
          db.prepare("UPDATE plg_sirena_nodes SET status='error',last_error=? WHERE server_id=?")
            .run(sanitizeSingleLine(error.message,400),server.id);
          throw error;
        }
        const incoming=payload.events;
        const excluded=loadEnabledExclusions();
        const samples=new Map(),logins=new Set(),banState=new Map(),rows=[];
        const received=nowIso(),gen=payload.generation||'';
        let quality;
        transaction(()=>{
          const cache={};
          quality=sources.diagnostics(server.id,previous,payload,cursor,reset);
          partial=quality.more;
          gaps+=quality.lost;
          const legacyRepeat=!gen && previous && cursor<previous.last_cursor ? db.prepare(
            'SELECT 1 FROM plg_sirena_events WHERE server_id=? AND ts=? AND node_event_id=? LIMIT 1'
          ) : null;
          for(const input of incoming) {
            // Keep the high-water mark even when an older page has already been archived.
            if(gen && !reset && gen===previous?.generation && input.id<=previous.last_cursor)continue;
            const ip=normalizeEventIp(input.src_ip);
            if(input.event_type==='ssh_login'&&ip)logins.add(ip);
            if(ip && ['fail2ban_ban','fail2ban_unban'].includes(input.event_type) && fail2ban.relevant(input.details?.jail))banState.set(ip,input.event_type==='fail2ban_ban'?'ban':'unban');
            const ev=sources.contextualize(codec.normalize(input,{server,received,generation:gen,profile:ip?payload.profiles?.[ip]:null}),cache);
            if(legacyRepeat && input.id<=previous.last_cursor && legacyRepeat.get(server.id,ev.ts,input.id)) continue;
            if(findMatchingExclusion(excluded,'drop_event',server.id,ev,null))continue;
            if(ip)lookup.add(ip);
            ev.suppressed=Number(!!findMatchingExclusion(excluded,'suppress_alerts',server.id,ev,null));
            const row=store.add(ev);
            if(!row)continue;
            rows.push(row);
            if(row.suppressed)continue;
            created+=correlateEvent(server,row,row.id,settings,excluded);
            // Only confirmed, timely samples from a complete, healthy Linux
            // page can feed an explicitly enabled SSH automation.
            if(!quality.degraded&&!partial && incoming.length<500 && payload.running &&
              ev.category==='ssh' && ev.event_type==='ssh_failed' && ip && ev.process_name==='sshd' &&
              Number.isSafeInteger(input.count) && input.count>0 && input.count<=1000000 &&
              Date.parse(input.ts)===Date.parse(ev.end_ts) && !excluded.some(ex=>exclusionMatches(ex,server.id,row,'ssh_bruteforce'))) {
              const first=Date.parse(input.details?.first_ts||input.ts);
              if(first===Date.parse(ev.ts)&&first<=Date.parse(ev.end_ts)&&first>=Date.now()-600000&&Date.parse(ev.end_ts)<=Date.now()){
                db.prepare('UPDATE plg_sirena_events SET auto_since=? WHERE id=?').run(ev.ts,row.id);
                samples.set(ip,row.id);
              }
            }
          }
          created+=sources.evaluate(rows,settings,excluded,server,banState);
          db.prepare(`UPDATE plg_sirena_nodes SET last_cursor=?,last_sync_at=?,last_error=NULL,status=?,auditd_mode=?,
            events_total=events_total+? WHERE server_id=?`)
            .run(payload.cursor,received,payload.running?'running':'stopped',payload.auditd_mode||node.auditd_mode||'unknown',rows.length,server.id);
          storeProfiles(server.id,payload.profiles,lookup);
          if(created)db.prepare(`UPDATE plg_sirena_nodes SET open_alerts=(SELECT COUNT(*) FROM plg_sirena_alerts
            WHERE server_id=? AND status='open') WHERE server_id=?`).run(server.id,server.id);
        });
        pulled+=rows.length;
        node.last_cursor=payload.cursor;
        if([...banState.values()].includes('ban'))autoCloseFail2ban(server.id);
        try {
          const settled=await settleFail2banPending(server);
          created+=settled.created;
        } catch(error) {
          logEvent('warn','Сирена · ошибка проверки Fail2ban · '+sanitizeSingleLine(error?.message,200),server.id);
        }
        if(samples.size&&!store.get('detection',{})?.truncated&&page===0){
          try {await runAutomation(server,samples,logins);}
          catch(error){logEvent('warn','Сирена · ошибка автоматизации · '+sanitizeSingleLine(error?.message,200),server.id);}
        }
        if(!partial||!payload.running||!incoming.length||Date.now()-start>3000||migration.isBackgroundPaused())break;
        if(catchup)await new Promise(resolve=>setImmediate(resolve));
      }
      if(scan)lookupCursor.set(server.id,batch.length===128?{ip:batch.at(-1).src_ip}:{resume:Date.now()+3600000});
      if(created)alertEngine.flush();
      if(pulled||created)notifyLive();
      return {pulled,alerts_created:created,partial,gaps};
    });
  }

  function runRetentionCleanup() {
    const settings = getSettings();
    const cutoff = new Date(Date.now() - settings.retention_days * 86400 * 1000).toISOString();
    // Срок и лимит относятся только к закрытым инцидентам.
    const closedPlaceholders = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    db.prepare(`DELETE FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders}) AND last_seen_at < ?`).run(...CLOSED_ALERT_STATUSES, cutoff);
    db.prepare(`
      DELETE FROM plg_sirena_alerts WHERE id IN (
        SELECT id FROM (
          SELECT id, ROW_NUMBER() OVER (PARTITION BY server_id ORDER BY last_seen_at DESC, id DESC) AS position
          FROM plg_sirena_alerts WHERE status IN (${closedPlaceholders})
        ) WHERE position > ?
      )
    `).run(...CLOSED_ALERT_STATUSES, MAX_ALERTS_PER_SERVER);
    const removed = retention.batch(settings,true);
    retentionPending = removed.more;
    behavior.cleanup();
    retention.orphanCleanup();
    db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id NOT IN (SELECT id FROM plg_sirena_events) OR alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts)').run();
    db.exec(`DELETE FROM plg_sirena_sources WHERE NOT EXISTS (SELECT 1 FROM plg_sirena_events e
      WHERE e.server_id = plg_sirena_sources.server_id AND e.src_ip = plg_sirena_sources.ip)`);
    db.prepare('DELETE FROM plg_sirena_transitions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_history WHERE checked_at < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_decisions WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_block_history WHERE ts < ?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_audit_actions WHERE created_at < ?').run(cutoff);
    const auditTotal = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_audit_actions').get()?.c || 0);
    if (auditTotal > MAX_AUDIT_ACTIONS) {
      db.prepare(`
        DELETE FROM plg_sirena_audit_actions WHERE id IN (
          SELECT id FROM plg_sirena_audit_actions ORDER BY id ASC LIMIT ?
        )
      `).run(auditTotal - MAX_AUDIT_ACTIONS);
    }
    for (const n of db.prepare('SELECT server_id FROM plg_sirena_nodes WHERE installed = 1').all()) {
      refreshNodeCounters(n.server_id);
    }
  }

  async function expireOldBlocks() {
    const expired = db.prepare("SELECT * FROM plg_sirena_blocks WHERE active = 1 AND expires_at IS NOT NULL AND expires_at <= ?").all(nowIso());
    for (const blk of expired) {
      const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(blk.server_id);
      if (server && !server.remote_panel_id) {
        try {
          await ssh.runExclusive(server.id, async () => {
            if (!db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE id = ? AND active = 1 AND expires_at = ?').get(blk.id, blk.expires_at)) return;
            await releaseBlock(server, blk, 'system', 'Истекла');
          });
        } catch {
          // Retry on the next poll.
        }
      } else {
        db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(blk.id);
      }
    }
  }

  // Host IDs and server IDs are separate namespaces. Never feed Windows host IDs into Linux response handlers.
  function recentTransitions(target) {
    return db.prepare('SELECT ts,warning,title FROM plg_sirena_transitions WHERE target=? ORDER BY id DESC LIMIT 10').all(target);
  }

  function windowsFleet(now = Date.now(), details = false) {
    if (!ctx.agent?.windowsHosts) return [];
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_windows_policy').all().map(row => [row.host_id,row]));
    return ctx.agent.windowsHosts().map(host => {
      const policy = policies.get(host.id);
      const threshold = policy?.threshold ?? 10;
      const expectedRdp = !!policy?.expected_rdp;
      const m = host.sirena;
      const fresh = m?.enabled === true && m.windowMinutes === 15 && Number.isSafeInteger(m.sampledAt)
        && m.sampledAt <= now + 60000 && m.sampledAt >= now - 240000;
      const status = !host.enabled ? 'off' : !host.online ? 'offline' : !m?.enabled ? 'pending' : !fresh ? 'stale' : 'active';
      const checks = [];
      if (status === 'active') {
        const flag = (key,title,problem,fix) => {
          const value = m[key];
          checks.push({key,title,value:typeof value === 'boolean' ? value : null,
            level:typeof value !== 'boolean' ? 'unknown' : value === problem ? (key === 'rdp' ? 'warn' : 'high') : 'ok',fix});
        };
        flag('defender','Защита Defender в реальном времени',false,'Проверьте антивирус и политику защиты в реальном времени.');
        flag('firewall','Брандмауэр Windows',false,'Проверьте защиту всех сетевых профилей.');
        flag('rdp','Удалённый рабочий стол',true,'Если RDP необходим, ограничьте доступ доверенными адресами.');
        if (expectedRdp && m.rdp === true) checks.at(-1).level = 'ok';
        for (const [key,title,limit,fix] of [
          ['threats','Обнаружения Defender',1,'Проверьте журнал защиты Defender и результат обработки угроз.'],
          ['failedLogons','Неудачные входы',threshold,'Изучите события 4625 в журнале «Безопасность». Проверьте источники входов.'],
        ]) {
          const count = Number.isInteger(m[key]) && m[key] >= 0 && m[key] <= 1000 ? m[key] : null;
          checks.push({key,title,value:count,level:count === null ? 'unknown' : count >= limit ? 'high' : 'ok',fix});
        }
        if ('response' in m || 'signatureAgeDays' in m) {
          flag('tamperProtection','Защита Defender от изменений',false,'Проверьте политику защиты от изменений.');
          flag('uac','Контроль учётных записей',false,'Проверьте настройки UAC.');
          flag('secureBoot','Безопасная загрузка',false,'Проверьте совместимость оборудования и параметры UEFI.');
          if (m.rdp !== false) flag('nla','Проверка подлинности на уровне сети',false,'Проверьте политику NLA для RDP.');
          else checks.push({key:'nla',title:'NLA при отключённом RDP',level:'ok',value:'Не требуется'});
          for (const [key,title,limit,fix,days] of [
            ['signatureAgeDays','Возраст сигнатур, дней',3,'Обновите сигнатуры Defender.',true],
            ['lastQuickScanDays','После быстрой проверки, дней',8,'Запустите быструю проверку.',true],
            ['lastFullScanDays','После полной проверки, дней',31,'Согласуйте полную проверку в период низкой нагрузки.',true],
            ['lockouts','Блокировки учётных записей',1,'Проверьте события 4740 за 15 минут.',false],
            ['logClears','Очистки журнала безопасности',1,'Проверьте события 1102 за 15 минут и учётную запись инициатора.',false],
          ]) {
            const value = Number.isSafeInteger(m[key]) && m[key] >= 0 ? m[key] : null;
            checks.push({key,title,value,level:value === null ? 'unknown' : value < limit ? 'ok' : days ? 'warn' : 'high',fix});
          }
        }
      }
      return {response:m?.response === true && !!ctx.agent.enqueueWindows,
        auditAvailable:typeof m?.response === 'boolean' && !!ctx.agent.enqueueWindows,
        ...(details ? {history:recentTransitions('win/'+host.id),jobs:ctx.agent.windowsJobs?.(host.id)?.slice(0,10) || []} : {}),
        id:host.id,name:host.name,hostname:host.hostname,supported:!!m,enabled:host.enabled,lastSeen:host.lastSeen,
        sampledAt:status === 'active' ? new Date(m.sampledAt).toISOString() : null,
        status,threshold,expectedRdp,checks};
    });
  }

  // Write transitions, never one alert per poll. Unknown data cannot close a finding.
  function monitorFleet(now) {
    const current = new Map();
    const changes = [];
    const add = (key,title,state,host,check) => current.set(key,{title,state,host,check});
    for (const host of windowsFleet(now)) {
      if (!host.enabled) continue;
      const prefix = 'win/' + host.id + '/';
      const label = 'Windows · ' + sanitizeSingleLine(host.name,80) + ' · ';
      add(prefix+'connection',label+'связь с агентом',host.status !== 'active');
      for (const key of ['defender','firewall','rdp','threats','failedLogons','tamperProtection','uac','secureBoot','nla',
        'signatureAgeDays','lastQuickScanDays','lastFullScanDays','lockouts','logClears']) {
        const check = host.checks.find(c => c.key === key);
        add(prefix+key,label+(check?.title || key),!check || check.level === 'unknown' ? null : check.level !== 'ok',host,check);
      }
    }
    const grace = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    for (const node of getNodesList()) {
      if (!node.installed) continue;
      const synced = Date.parse(node.last_sync_at);
      add('linux/'+node.server_id+'/collector','Linux · '+sanitizeSingleLine(node.name,80)+' · состояние коллектора',
        node.status !== 'running' || !!node.last_error || !Number.isFinite(synced) || now - synced > grace);
    }
    const messages=[];
    transaction(()=>{
      const saved = new Set(db.prepare('SELECT issue FROM plg_sirena_health').all().map(r => r.issue));
      for (const [key,{state,title,host,check}] of current) {
        if (state === null || state === saved.has(key)) continue;
        if (host && check) changes.push({host,check,state,title});
        if (state) db.prepare('INSERT INTO plg_sirena_health(issue) VALUES (?)').run(key);
        else db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
        db.prepare('INSERT INTO plg_sirena_transitions(target,ts,warning,title) VALUES(?,?,?,?)')
          .run(key.split('/').slice(0,2).join('/'),new Date(now).toISOString(),Number(state),title);
        messages.push([state ? 'warn' : 'info', (state ? 'Сирена · предупреждение · ' : 'Сирена · восстановлено · ') + title]);
      }
      sources.windows(changes);
      for (const key of saved) if (!current.has(key)) db.prepare('DELETE FROM plg_sirena_health WHERE issue=?').run(key);
    });
    for (const args of messages) logEvent(...args);
  }

  function responseApproval(req) {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (migration.isBackgroundPaused()) throw new HttpError(409,'Панель переносится');
    if (req.body?.confirm !== true || !['action','confirm'].every(k => Object.hasOwn(req.body,k)) ||
        Object.keys(req.body).length !== 2) throw new HttpError(400,'Подтвердите выбранное действие');
  }

  router.post('/windows/:id/response', asyncHandler(async (req,res) => {
    responseApproval(req);
    const id = parseId(req.params.id);
    const action = req.body.action;
    if (!['audit','signatures','quick','full'].includes(action)) throw new HttpError(400,'Неизвестная операция');
    const host = windowsFleet().find(h => h.id === id);
    if (!host || !(action === 'audit' ? host.auditAvailable : host.response) || host.status !== 'active' || !ctx.agent?.enqueueWindows) {
      throw new HttpError(409,'Проверьте разрешение на реагирование и свежесть данных Windows');
    }
    const job = await ctx.agent.enqueueWindows(id,action);
    logEvent('info','Сирена · Windows №'+id+' · '+action+' · '+operatorActor(req));
    res.json({ok:true,job});
  }));

  router.post('/nodes/:id/protect', asyncHandler(async (req,res) => {
    responseApproval(req);
    if (req.body.action !== 'protect') throw new HttpError(400,'Неизвестная операция');
    const server = loadLocalServer(parseId(req.params.id));
    try {
      await ssh.runExclusive(server.id, async () => {
        if (!db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id=?').get(server.id)?.installed) {
          throw new HttpError(409,'Коллектор не установлен');
        }
        const reply = await runNodeScript(server,{SIRENA_MODE:'protect'},30000);
        if (reply.trim() !== 'protected') throw new HttpError(502,'Проверьте версию исполнителя и владельца файлов');
      });
    } catch (err) {
      logEvent('warn','Сирена · не удалось ограничить права файлов · '+operatorActor(req),server.id);
      throw err;
    }
    logEvent('info','Сирена · доступ к данным ограничен владельцем · '+operatorActor(req),server.id);
    res.json({ok:true});
  }));

  router.put('/windows/:id', asyncHandler(async (req,res) => {
    requireAdmin(req);
    if (!req.secure || req.apiKey) throw new HttpError(403,'Требуется сеанс администратора по HTTPS');
    if (!ctx.agent?.setWindowsEnabled || !ctx.agent.windowsHosts) throw new HttpError(409,'Обновите панель для управления Windows');
    const id = parseId(req.params.id);
    const {enabled,threshold,expectedRdp} = req.body || {};
    if (typeof enabled !== 'boolean' || typeof expectedRdp !== 'boolean' || !Number.isInteger(threshold) ||
        threshold < 1 || threshold > 1000) throw new HttpError(400,'Укажите порог от 1 до 1000 и параметры защиты');
    if (!ctx.agent.windowsHosts().some(h => h.id === id)) throw new HttpError(404,'Хост Windows не найден');
    ctx.agent.setWindowsEnabled(id,enabled);
    db.prepare(`INSERT INTO plg_sirena_windows_policy(host_id,threshold,expected_rdp) VALUES(?,?,?)
      ON CONFLICT(host_id) DO UPDATE SET threshold=excluded.threshold,expected_rdp=excluded.expected_rdp`)
      .run(id,threshold,Number(expectedRdp));
    logEvent('info', 'Сирена · Windows №'+id+' · '+(enabled ? 'мониторинг включён' : 'мониторинг отключён')+' · '+operatorActor(req));
    notifyLive();
    res.json({ok:true});
  }));

  function getNodesList() {
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const staleMs = Math.max(90, 3 * getSettings().poll_interval_sec) * 1000;
    const states = new Map(
      db.prepare('SELECT * FROM plg_sirena_nodes').all().map((r) => [r.server_id, r])
    );
    const blockCounts = new Map(
      db.prepare('SELECT server_id, COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1 GROUP BY server_id').all().map((r) => [r.server_id, Number(r.c || 0)])
    );
    return servers.map((s) => {
      const st = states.get(s.id);
      return {
        server_id: s.id,
        name: s.name,
        host: s.host,
        server_status: s.server_status,
        sync_stale: !!st?.installed && (!Number.isFinite(Date.parse(st.last_sync_at)) || Date.now() - Date.parse(st.last_sync_at) > staleMs),
        installed: Boolean(st?.installed),
        status: st?.installed ? (st.status || 'stopped') : 'not_installed',
        agent_version: st?.agent_version || '',
        auditd_mode: st?.auditd_mode || 'unknown',
        firewall_backend: st?.firewall_backend || 'none',
        modules: st?.installed ? normalizeModules(parseJsonSafe(st.modules_json || '{}', DEFAULT_MODULES)) : {...INITIAL_MODULES},
        last_sync_at: st?.last_sync_at || null,
        last_error: st?.last_error || null,
        installed_at: st?.installed_at || null,
        events_total: Number(st?.events_total || 0),
        open_alerts: Number(st?.open_alerts || 0),
        active_blocks: blockCounts.get(s.id) || 0,
      };
    });
  }

  const dayMs = 86400000;
  const reportTypes = ['daily', 'weekly'];
  const readSchedules = db.prepare('SELECT * FROM plg_sirena_reports ORDER BY kind');
  function securitySnapshot(now) {
    const { poll_interval_sec, retention_days } = getSettings();
    const staleSeconds = Math.max(90, 3 * poll_interval_sec);
    const audits = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map(row => [row.server_id, row]));
    const active = new Map(db.prepare(`SELECT server_id, COUNT(*) AS incidents,
      SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) AS critical
      FROM plg_sirena_alerts WHERE status NOT IN (?,?,?) GROUP BY server_id`)
      .all(...CLOSED_ALERT_STATUSES).map(row => [row.server_id, row]));
    const nodes = getNodesList().map(n => {
      const audit = audits.get(n.server_id);
      const sync = Date.parse(n.last_sync_at);
      const agent = !n.installed ? 'missing' : n.status === 'error' || n.last_error ? 'error'
        : n.status !== 'running' ? 'stopped' : !Number.isFinite(sync) || sync > now || now - sync > staleSeconds * 1000 ? 'stale' : 'running';
      const checked = Date.parse(audit?.checked_at);
      const checks = parseJsonSafe(audit?.checks_json, []);
      const known = Number.isFinite(checked) && checked <= now && audit.max_score > 0 &&
        Array.isArray(checks) && checks.length > 0 && checks.every(c => c && typeof c.title === 'string');
      const score = known ? clampInt(audit.score * 100 / audit.max_score, 0, 100, 0) : null;
      const risk = active.get(n.server_id);
      return {
        ...n, agent, incidents: risk?.incidents || 0, critical: risk?.critical || 0,
        score, audit_stale: known && now - checked > 7 * dayMs, checked_at: audit?.checked_at || null,
        findings: known ? checks.filter(c => c && c.status !== 'pass').sort((a,b) => b.weight - a.weight)
          .slice(0, 3).map(c => sanitizeSingleLine(c.detail || c.title, 120)) : [],
      };
    });
    nodes.sort((a,b) => b.critical - a.critical || Number(a.agent === 'running') - Number(b.agent === 'running')
      || b.incidents - a.incidents || (a.score ?? -1) - (b.score ?? -1) || a.server_id - b.server_id);
    return {
      nodes, staleSeconds, retention_days,
      healthy: nodes.filter(n => n.agent === 'running').length,
      fresh: nodes.filter(n => n.score !== null && !n.audit_stale).length,
      incidents: nodes.reduce((sum,n) => sum + n.incidents, 0),
      critical: nodes.reduce((sum,n) => sum + n.critical, 0),
    };
  }

  function securityReport(kind, now, snapshot) {
    const weekly = kind === 'weekly';
    const date = new Date(now);
    const midnight = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
    const end = midnight - (weekly ? (date.getUTCDay() + 6) % 7 : 0) * dayMs;
    const start = end - (weekly ? 7 : 1) * dayMs;
    const iso = ms => new Date(ms).toISOString();
    const range = [iso(start), iso(end)];
    const events = db.prepare(`SELECT COALESCE(SUM(count),0) AS hits, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events WHERE ts >= ? AND ts < ?`).get(...range);
    const incidents = db.prepare(`SELECT COUNT(*) AS total, COUNT(*) FILTER(WHERE severity='critical') AS critical
      FROM plg_sirena_alerts WHERE first_seen_at >= ? AND first_seen_at < ?`).get(...range);
    const blocks = db.prepare(`SELECT COUNT(*) AS total FROM plg_sirena_block_history
      WHERE ts >= ? AND ts < ? AND action = 'Заблокирован'`).get(...range).total;
    const period = iso(start).slice(0,10) + (weekly ? ' — ' + iso(end - 1).slice(0,10) : '');
    const lines = [
      'Сирена · ' + (weekly ? 'Отчёт за неделю' : 'Сводка за сутки'),
      period + ' UTC', '',
      `Событий — ${events.hits} · нод с событиями — ${events.nodes}`,
      `Новых инцидентов — ${incidents.total}, из них критических — ${incidents.critical}`,
      `Новых блокировок — ${blocks}`, '',
      'Состояние на момент формирования',
      `Агенты на связи — ${snapshot.healthy} из ${snapshot.nodes.length}`,
      `Свежие проверки — ${snapshot.fresh} из ${snapshot.nodes.length}`,
      `Незакрытые инциденты — ${snapshot.incidents}, критические — ${snapshot.critical}`,
    ];
    const issues = snapshot.nodes.filter(n => n.agent !== 'running' || n.incidents || n.score === null || n.score < 80 || n.audit_stale);
    if (issues.length) lines.push('', 'Требуют внимания · ' + issues.length);
    for (const n of issues.slice(0, 8)) {
      const status = { running: 'на связи', missing: 'нет агента', stale: 'нет синхронизации', stopped: 'остановлен', error: 'ошибка' };
      const audit = n.score == null ? 'нет проверки' : n.audit_stale ? 'проверка устарела' : n.score + '/100';
      lines.push(`• ${sanitizeSingleLine(n.name, 60) || '#' + n.server_id} · ${status[n.agent]} · ${audit} · инцидентов ${n.incidents}`);
    }
    if (issues.length > 8) lines.push(`Ещё нод — ${issues.length - 8}`);
    if (now - start > snapshot.retention_days * dayMs) lines.push('Срок хранения короче отчётного периода. Данные могут быть неполными.');
    return { period, text: lines.join('\n'), events: events.hits, incidents: incidents.total, blocks };
  }

  async function sendScheduledReports(now) {
    const date = new Date(now);
    for (const kind of reportTypes) {
      if (migration.isBackgroundPaused()) return;
      const r = readSchedules.all().find(item => item.kind === kind);
      if (!r.enabled || date.getUTCHours() < r.hour || (kind === 'weekly' && date.getUTCDay() !== 1)) continue;
      const slot = date.toISOString().slice(0,10);
      if (r.slot === slot && (r.sent_at || r.attempts >= 3 || now - Date.parse(r.tried_at) < 3600000)) continue;
      const text = securityReport(kind, now, securitySnapshot(now)).text;
      const stamp = new Date(now).toISOString();
      // Persist the attempt before awaiting Telegram so a restart cannot repeat it on the next poll.
      const claim = db.prepare(`UPDATE plg_sirena_reports SET attempts=CASE WHEN slot=? THEN attempts+1 ELSE 1 END,
        slot=?, tried_at=?, sent_at=NULL WHERE kind=? AND enabled=1 AND tried_at IS ? AND sent_at IS ?`)
        .run(slot, slot, stamp, kind, r.tried_at, r.sent_at);
      if (!claim.changes) continue;
      let sent = false;
      try { sent = await telegram.notify(text) === true; } catch { /* Retry later without storing credentials or transport errors. */ }
      if (sent) db.prepare('UPDATE plg_sirena_reports SET sent_at=? WHERE kind=? AND tried_at=?').run(nowIso(), kind, stamp);
      recordAuditAction(null, 'sirena', sent ? 'report_sent' : 'report_failed',
        `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${sent ? 'отправлено' : 'нет подтверждения'}`);
    }
  }

  function auditOverview(snapshot, since, until, node) {
    const policies = new Map(db.prepare('SELECT * FROM plg_sirena_audit_policy').all().map(p => [p.server_id, p]));
    const checks = new Map(db.prepare('SELECT server_id, checks_json FROM plg_sirena_node_hygiene').all()
      .map(h => [h.server_id, parseJsonSafe(h.checks_json, [])]));
    const history = db.prepare(`SELECT score, checked_at, delta, changes_json, source, delivery
      FROM plg_sirena_audit_history WHERE server_id=? ORDER BY id DESC LIMIT 20`);
    const recommendations = [];
    for (const n of snapshot.nodes) {
      n.audit_policy = policies.get(n.server_id) || { hours: 0, drop_points: 0 };
      n.history = history.all(n.server_id).map(({ changes_json, ...row }) =>
        ({ ...row, changes: parseJsonSafe(changes_json, []) }));
      const add = (priority, title, fix) => recommendations.push({ server_id: n.server_id, priority, title, fix });
      if (n.agent !== 'running') add(1, 'Нет актуальной телеметрии', n.installed ? 'Проверьте агент и синхронизацию' : 'Проверьте необходимость установки агента');
      if (n.audit_policy.error) add(1, 'Сбой аудита по расписанию', 'Проверьте подключение и повторите аудит вручную');
      if (n.score === null || n.audit_stale) add(2, n.score === null ? 'Нет проверки' : 'Проверка устарела', 'Запустите аудит конфигурации');
      else for (const c of checks.get(n.server_id) || []) {
        if (c.status === 'pass') continue;
        add(c.status === 'fail' ? 1 : c.weight >= 15 ? 2 : 3, sanitizeSingleLine(c.title, 120),
          sanitizeSingleLine(c.fix || c.detail || 'Проверьте настройки', 260));
      }
    }
    recommendations.sort((a,b) => a.priority - b.priority);
    const changes = db.prepare(`SELECT * FROM (
      SELECT server_id, checked_at AS ts, changes_json, NULL AS event_id, NULL AS title, NULL AS event_type
      FROM plg_sirena_audit_history WHERE changes_json <> '[]' AND checked_at BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
      UNION ALL
      SELECT server_id, ts, details_json, id, title, event_type FROM plg_sirena_events
      WHERE event_type IN ('drift_ssh_key','drift_user_account') AND ts BETWEEN ? AND ?
        AND (? IS NULL OR server_id=?)
    ) ORDER BY ts DESC LIMIT 50`).all(since,until,node,node,since,until,node,node)
      .map(({ changes_json, ...row }) => {
        if (!row.event_id) return { ...row, changes: parseJsonSafe(changes_json, []) };
        const details = parseJsonSafe(changes_json, {});
        const changes = [];
        for (const [field,label] of [['added','Добавлено'],['removed','Удалено']]) {
          if (!Array.isArray(details[field])) continue;
          for (const value of details[field].slice(0, 20)) {
            const match = row.event_type === 'drift_ssh_key'
              ? String(value).match(/^(\/(?:root|home\/[^/\s]+)\/\.ssh\/authorized_keys:[a-f0-9]{16}) /)
              : String(value).match(/^([a-z0-9_.@$-]{1,64}) /i);
            if (match) changes.push(label + ' · ' + match[1]);
          }
        }
        return { ...row, changes };
      });
    return { recommendations, changes };
  }

  router.put('/security/audit', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { server_id, hours, drop_points } = req.body || {};
    if (!Number.isSafeInteger(server_id) || ![0,6,12,24,168].includes(hours) || ![0,1,5,10,20].includes(drop_points)) {
      throw new HttpError(400, 'Проверьте ноду, период аудита и порог уведомления');
    }
    const server = loadLocalServer(server_id);
    if ((hours || drop_points) && !db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id=? AND installed=1').get(server_id)) {
      throw new HttpError(400, 'Сначала установите агента Сирены');
    }
    const next = hours ? new Date(Date.now() + hours * 3600000).toISOString() : null;
    db.prepare(`INSERT INTO plg_sirena_audit_policy(server_id,hours,drop_points,next_at) VALUES(?,?,?,?)
      ON CONFLICT(server_id) DO UPDATE SET hours=excluded.hours,drop_points=excluded.drop_points,
        next_at=CASE WHEN hours=excluded.hours THEN next_at ELSE excluded.next_at END,
        error=CASE WHEN excluded.hours=0 THEN 0 ELSE error END`).run(server_id,hours,drop_points,next);
    recordAuditAction(null, operatorActor(req), 'audit_schedule', `${server.name} · аудит через ${hours} ч · порог Telegram ${drop_points}`);
    res.json({ ok: true });
  }));

  async function runScheduledAudit() {
    if (migration.isBackgroundPaused()) return;
    // At most one node per poll so slow SSH cannot hold up the whole fleet.
    const due = db.prepare(`SELECT p.server_id, p.hours, p.next_at FROM plg_sirena_audit_policy p
      JOIN servers s ON s.id=p.server_id JOIN plg_sirena_nodes n ON n.server_id=p.server_id
      WHERE n.installed=1 AND s.remote_panel_id IS NULL AND p.hours>0 AND p.next_at<=?
      ORDER BY p.next_at, p.server_id LIMIT 1`).get(nowIso());
    if (!due) return;
    const server = loadLocalServer(due.server_id);
    const next = new Date(Date.now() + due.hours * 3600000).toISOString();
    try {
      await scanNodeHygiene(server, { due: due.next_at, next, hours: due.hours });
    } catch {
      const retry = new Date(Date.now() + 3600000).toISOString();
      db.prepare('UPDATE plg_sirena_audit_policy SET error=1,next_at=? WHERE server_id=? AND next_at=?')
        .run(retry,server.id,next);
      logEvent('warn', 'Сирена · сбой аудита по расписанию', server.id);
    }
  }

  router.get('/security', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const kind = req.query.kind ?? 'daily';
    if (!reportTypes.includes(kind)) throw new HttpError(400, 'Неизвестный период');
    const now = Date.now();
    const snapshot = securitySnapshot(now);
    const node = req.query.node ? parseId(req.query.node) : null;
    const since = new Date(now - (kind === 'weekly' ? 7 : 1) * dayMs).toISOString();
    const until = new Date(now).toISOString();
    const timeline = db.prepare(`SELECT * FROM (
      SELECT a.id, a.server_id, a.title, a.severity, a.status, a.first_seen_at AS ts, 'created' AS action, '' AS detail
      FROM plg_sirena_alerts a WHERE a.first_seen_at BETWEEN ? AND ? AND (? IS NULL OR a.server_id = ?)
      UNION ALL
      SELECT a.id, a.server_id, a.title, a.severity, a.status, x.created_at, x.action, x.detail
      FROM plg_sirena_audit_actions x JOIN plg_sirena_alerts a ON a.id=x.alert_id
      WHERE x.created_at BETWEEN ? AND ? AND x.action <> 'case_created' AND (? IS NULL OR a.server_id = ?)
    ) ORDER BY ts DESC, id DESC LIMIT 50`).all(since, until, node, node, since, until, node, node);
    const reports = Object.fromEntries(reportTypes.map(type => [type, securityReport(type, now, snapshot)]));
    const audit = auditOverview(snapshot, since, until, node);
    res.json({ ...snapshot, ...audit, timeline, reports, schedules: readSchedules.all() });
  }));

  router.put('/security/reports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { kind, enabled, hour } = req.body || {};
    if (!reportTypes.includes(kind) || typeof enabled !== 'boolean' || !Number.isInteger(hour) || hour < 0 || hour > 23) {
      throw new HttpError(400, 'Проверьте тип отчёта, режим и час UTC');
    }
    db.prepare('UPDATE plg_sirena_reports SET enabled=?, hour=? WHERE kind=?').run(Number(enabled), hour, kind);
    recordAuditAction(null, operatorActor(req), 'report_schedule',
      `${kind === 'daily' ? 'Сводка за сутки' : 'Отчёт за неделю'} · Telegram · ${enabled ? hour + ' ч UTC' : 'отключено'}`);
    res.json({ schedules: readSchedules.all() });
  }));

  function parseAnalyticsDays(raw) {
    const days = raw === undefined ? 7 : Number(raw);
    if (!ANALYTICS_ALLOWED_DAYS.has(days)) {
      throw new HttpError(400, 'Параметр days должен быть одним из: 1, 7, 30');
    }
    return days;
  }

  function openIncidentsWidgetData() {
    const row = db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high_count,
        SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) AS medium_count
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const total = Number(row?.total || 0);
    const critical = Number(row?.critical_count || 0);
    const high = Number(row?.high_count || 0);
    const medium = Number(row?.medium_count || 0);
    const tone = total === 0 ? 'ok' : critical > 0 ? 'bad' : (high > 0 || medium > 0) ? 'warn' : 'info';
    return {
      value: String(total),
      detail: total === 0
        ? 'Открытых инцидентов нет'
        : `Критичных: ${critical}, высоких: ${high}, средних: ${medium}`,
      tone,
    };
  }

  // ---- Menu & Lifecycle Hooks ----
  if (typeof ctx.registerMenu === 'function') {
    ctx.registerMenu([
      { id: 'overview', label: 'Сводка', icon: 'activity', guestAllowed: false },
      { id: 'alerts', label: 'Инциденты', icon: 'shield', guestAllowed: false },
      { id: 'events', label: 'Поиск', icon: 'scan-search', guestAllowed: false },
      { id: 'entities', label: 'Объекты', icon: 'waypoints', parent: 'events', guestAllowed: false },
      { id: 'rules', label: 'Правила обнаружения', icon: 'settings', parent: 'manage', guestAllowed: false },
      { id: 'response', label: 'Блокировки и исключения', icon: 'zap', parent: 'manage', guestAllowed: false },
      { id: 'sources', label: 'Инфраструктура и источники', icon: 'database', parent: 'manage', guestAllowed: false },
      { id: 'security', label: 'Отчёты и аудит', icon: 'shield', parent: 'overview', guestAllowed: false },
      // Keep URLs of the nested pages for existing links and bookmarks.
      { id: 'analytics', label: 'Аналитика', icon: 'activity', parent: 'overview', guestAllowed: false },
      { id: 'nodes', label: 'Серверы и агенты', icon: 'server', parent: 'manage', guestAllowed: false },
      { id: 'ports', label: 'Порты', icon: 'globe', parent: 'manage', guestAllowed: false },
      { id: 'fail2ban', label: 'Fail2ban', icon: 'shield', parent: 'manage', guestAllowed: false },
      // Панели до 0.3.63 читают только первые 12 маршрутов и игнорируют parent.
      { id: 'manage', label: 'Управление', icon: 'settings', guestAllowed: false },
    ]);
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'sirena-open-incidents',
      title: 'Сирена: открытые инциденты',
      load: async () => openIncidentsWidgetData(),
    });
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(serverId);
    return row?.installed ? ['velafall-sirena.service'] : [];
  });

  ctx.registerNodeBadges((server) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(server.id);
    return row?.installed ? ['Сирена SIEM'] : [];
  });

  ctx.registerUninstallBlocker(() => {
    return db.prepare(`
      SELECT n.server_id AS serverId, s.name AS name
      FROM plg_sirena_nodes n
      JOIN servers s ON s.id = n.server_id
      WHERE n.installed = 1
    `).all();
  });

  ctx.registerNodeTeardown(async (server) => {
    const row = db.prepare('SELECT installed FROM plg_sirena_nodes WHERE server_id = ?').get(server.id);
    if (row?.installed) await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 45000);
    });
    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_responses WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_nodes WHERE server_id = ?').run(server.id);
      for(const table of ['diagnostics','profiles','daily','signals']) {
        db.prepare('DELETE FROM plg_sirena_'+table+' WHERE server_id=?').run(server.id);
      }
      db.prepare(`UPDATE plg_sirena_alerts SET evidence_lost=evidence_lost+1 WHERE id IN
        (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id IN
          (SELECT id FROM plg_sirena_events WHERE server_id=?))`).run(server.id);
      db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id IN (SELECT id FROM plg_sirena_events WHERE server_id=?)').run(server.id);
      db.prepare('DELETE FROM plg_sirena_alert_notes WHERE alert_id IN (SELECT id FROM plg_sirena_alerts WHERE server_id = ?)').run(server.id);
      if(db.prepare('DELETE FROM plg_sirena_events WHERE server_id = ?').run(server.id).changes)store.noteRemoval();
      db.prepare('DELETE FROM plg_sirena_alerts WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_automation WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_decisions WHERE server_id = ?').run(server.id);
      lookupCursor.delete(server.id);
      db.prepare('DELETE FROM plg_sirena_sources WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_block_history WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_blocks WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_node_ports WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_port_baselines WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_node_fail2ban WHERE server_id = ?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_policy WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_history WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_audit_baseline WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_collector_baseline WHERE server_id=?').run(server.id);
      db.prepare('DELETE FROM plg_sirena_transitions WHERE target=?').run('linux/'+server.id);
      db.prepare('DELETE FROM plg_sirena_node_hygiene WHERE server_id = ?').run(server.id);
      retention.orphanCleanup();
    });
  });

  // ---- Background Scheduler & Auto-Upgrade ----
  const UPGRADE_RETRY_COOLDOWN_MS = 10 * 60 * 1000;
  const upgradeRetryAfter = new Map();
  let lastPollAt = 0;
  let lastCleanupAt = 0;
  let pollRunning = false;
  let retentionPending = false;
  let retentionTimer = null;
  let stopped = false;

  function ingestionPaused() {
    const state=store.paused();
    if(state!==store.get('ingestion_paused',false)){
      store.set('ingestion_paused',state);
      logEvent(state?'warn':'info',state
        ?'Сирена · приём событий приостановлен до освобождения места. Проверьте защищённые дела и лимит хранения.'
        :'Сирена · приём событий возобновлён. Проверьте разрывы в источниках.');
    }
    return state;
  }

  function retentionError() {
    retentionPending=false;
    // A full disk may also prevent writing diagnostics in this database.
    try { store.set('archive_errors',store.get('archive_errors',0)+1); } catch { /* separate WAL */ }
    logEvent('warn','Сирена · не удалось обработать архив и сроки хранения. Проверьте доступное место.');
  }
  function continueRetention() {
    if (stopped || !retentionPending || retentionTimer || migration.isBackgroundPaused()) return;
    // One 512 KiB slice per 200 ms while catching up. It never opens a
    // connection to a monitored node. Stop when a full pass finds no work.
    retentionTimer=setTimeout(()=>{
      retentionTimer=null;
      if(stopped || !retentionPending || migration.isBackgroundPaused())return;
      try {
        retentionPending=retention.batch(getSettings()).more;
        continueRetention();
      } catch { retentionError(); }
    },200);
    retentionTimer.unref?.();
  }

  async function installNodeAgent(server, modules, { isUpgrade = false, previousVersion = '' } = {}) {
    const result = await ssh.runExclusive(server.id, async () => {
      const agentCfg = await agentConfig(server, modules);
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'install',
        SIRENA_MOD_AUDITD: modules.auditd ? '1' : '0',
      }, 150000, { agent: AGENT_SCRIPT, config: agentCfg }, isUpgrade);

      const st = readAgentReply(stdout);
      const now = nowIso();
      db.prepare(`
        INSERT INTO plg_sirena_nodes
          (server_id, installed, agent_version, auditd_mode, firewall_backend, modules_json, last_sync_at, last_error, status, installed_at)
        VALUES (?, 1, ?, ?, ?, ?, ?, NULL, ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET
          last_cursor = CASE WHEN installed = 0 THEN 0 ELSE last_cursor END,
          installed_at = CASE WHEN installed = 0 THEN excluded.installed_at ELSE installed_at END,
          installed = 1,
          agent_version = excluded.agent_version,
          auditd_mode = excluded.auditd_mode,
          firewall_backend = excluded.firewall_backend,
          modules_json = excluded.modules_json,
          last_sync_at = excluded.last_sync_at,
          last_error = NULL,
          status = excluded.status
      `).run(
        server.id,
        st.agent_version || AGENT_VERSION,
        st.auditd_mode || 'unknown',
        st.firewall_backend || 'none',
        JSON.stringify(modules),
        now,
        st.running ? 'running' : 'stopped',
        now
      );
      return st;
    });

    upgradeRetryAfter.delete(server.id);
    const nextVersion = result.agent_version || AGENT_VERSION;
    if (isUpgrade) {
      const fromLabel = previousVersion ? `v${previousVersion} → ` : '';
      logEvent('info', `Автообновление агента Сирена SIEM на ноде «${server.name}» (${fromLabel}v${nextVersion}, auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    } else {
      logEvent('info', `Установлен агент Сирена SIEM на ноду «${server.name}» (auditd: ${result.auditd_mode || 'unknown'})`, server.id);
    }
    notifyLive();
    return result;
  }

  ctx.scheduleInterval(async () => {
    if (stopped || migration.isBackgroundPaused() || pollRunning) return;
    const settings = getSettings();
    const now = Date.now();
    if (now - lastPollAt < settings.poll_interval_sec * 1000) return;

    pollRunning = true;
    lastPollAt = now;
    try {
      if(!ingestionPaused()) {
        try {sources.readJournal();}
        catch {logEvent('warn','Сирена · журнал панели временно недоступен');}
        store.backfill();
      }
      const installed = db.prepare(`
        SELECT s.*, n.agent_version AS sirena_agent_version, n.modules_json AS sirena_modules_json
        FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();

      for (const srv of installed) {
        if (stopped || migration.isBackgroundPaused() || store.paused()) break;
        const currentVer = String(srv.sirena_agent_version || '').trim();
        if (currentVer !== AGENT_VERSION && Date.now() >= (upgradeRetryAfter.get(srv.id) || 0)) {
          const savedModules = normalizeModules(parseJsonSafe(srv.sirena_modules_json || '{}', DEFAULT_MODULES));
          try {
            await installNodeAgent(srv, savedModules, { isUpgrade: true, previousVersion: currentVer });
          } catch (err) {
            upgradeRetryAfter.set(srv.id, Date.now() + UPGRADE_RETRY_COOLDOWN_MS);
            const msg = String(err?.message || err || 'Ошибка автообновления агента').slice(0, 400);
            db.prepare('UPDATE plg_sirena_nodes SET last_error = ? WHERE server_id = ?').run(msg, srv.id);
          }
        }
        if (stopped || migration.isBackgroundPaused()) break;
        try {
          await pullNodeEvents(srv,{catchup:true});
        } catch {
          // error already recorded on node row
        }
      }

      if(!stopped && !migration.isBackgroundPaused() && !store.paused()) {
        try {settleOfflineFail2ban();}
        catch {logEvent('warn','Сирена · не удалось завершить ожидающие проверки Fail2ban');}
        try {await refreshStaleFail2ban();}
        catch {logEvent('warn','Сирена · не удалось обновить состояние Fail2ban');}
      }
      if(stopped || migration.isBackgroundPaused())return;
      const paused=ingestionPaused();
      try { if(!paused)monitorFleet(Date.now()); }
      catch { logEvent('warn','Сирена · не удалось проверить состояние агентов'); }
      alertEngine.flush();
      await expireOldBlocks();
      try { if(!paused && !stopped)await runScheduledAudit(); }
      catch { logEvent('warn', 'Сирена · ошибка планировщика аудита'); }
      try { await sendScheduledReports(Date.now()); }
      catch { logEvent('warn', 'Сирена · не удалось сформировать отчёт'); }

      try {
        if (now - lastCleanupAt >= 15 * 60 * 1000) {
          runRetentionCleanup();
          lastCleanupAt = now;
        } else {
          retentionPending=retention.batch(settings).more;
        }
        continueRetention();
      } catch {retentionError();}
    } finally {
      pollRunning = false;
    }
  }, 15_000);

  // ---- HTTP Routes ----

  router.get('/analytics', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const names=db.prepare('SELECT id,name FROM servers').all().map(row=>[row.id,row.name]);
    res.json(await jobs.run('analytics',{days:parseAnalyticsDays(req.query?.days),names}));
  }));

  router.get('/analytics/mitre', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const days = parseAnalyticsDays(req.query?.days);
    res.json(await jobs.run('mitre',{days}));
  }));

  router.get('/overview', asyncHandler(async (req, res) => {
    requireOperator(req);
    const nodes = getNodesList();
    const info = await jobs.run('overview', { names: nodes.map(({server_id,name})=>[server_id,name]) });
    res.json(studio.scoped(req,{
      ...info, sirena:studio.overview(),
      summary:{...info.summary,total_nodes:nodes.length,installed_nodes:nodes.filter(n=>n.installed).length,
        running_nodes:nodes.filter(n=>n.installed&&n.status==='running').length},
      windows:req.user.role==='admin'?windowsFleet():[],
      nodes:req.user.role==='admin'?nodes:nodes.map(({server_id,name,status,installed})=>({server_id,name,status,installed})),
    }));
  }));

  router.get('/nodes', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json({ nodes: getNodesList().map(n=>({...n,history:recentTransitions('linux/'+n.server_id)})),
      windows: windowsFleet(Date.now(),true) });
  }));

  router.post('/nodes/:id/install', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const previous=db.prepare('SELECT modules_json FROM plg_sirena_nodes WHERE server_id=? AND installed=1').get(serverId);
    const baseline=previous?normalizeModules(parseJsonSafe(previous.modules_json||'{}',DEFAULT_MODULES)):INITIAL_MODULES;
    const requested=req.body?.modules??{};
    if (typeof requested!=='object' || Array.isArray(requested) ||
      Object.entries(requested).some(([k,v])=>!Object.hasOwn(DEFAULT_MODULES,k)||typeof v!=='boolean')) {
      throw new HttpError(400,'Проверьте выбранные модули сбора');
    }
    const modules = normalizeModules({...baseline,...requested});
    if(!Object.values(modules).some(Boolean))throw new HttpError(400,'Выберите хотя бы один модуль сбора');
    await installNodeAgent(server, modules, { isUpgrade: false });
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, node });
  }));

  router.post('/nodes/:id/sync', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    if(ingestionPaused())throw new HttpError(507,'Приём событий приостановлен. Проверьте объём базы Сирены и защищённые дела.');
    sources.readJournal();
    const pullRes = await pullNodeEvents(server);
    const node = getNodesList().find((n) => n.server_id === server.id);
    res.json({ ok: true, ...pullRes, node });
  }));

  router.post('/nodes/:id/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      await runNodeScript(server, { SIRENA_MODE: 'remove' }, 60000);
    });

    transaction(() => {
      db.prepare('DELETE FROM plg_sirena_audit_policy WHERE server_id=?').run(server.id);
      db.prepare("UPDATE plg_sirena_automation SET mode = 'off', revision = ? WHERE server_id = ?").run(randomUUID(), server.id);
      db.prepare("UPDATE plg_sirena_nodes SET installed = 0, last_cursor = 0, status = 'not_installed', last_error = NULL WHERE server_id = ?").run(server.id);
      db.prepare(`INSERT INTO plg_sirena_block_history(server_id, ip, action, actor, reason, expires_at, ts)
        SELECT server_id, ip, 'Агент удалён', ?, reason, expires_at, ? FROM plg_sirena_blocks
        WHERE server_id = ? AND active = 1`).run(operatorActor(req), nowIso(), server.id);
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE server_id = ?').run(server.id);
    });

    logEvent('info', `Агент Сирена SIEM удалён с ноды «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.get('/nodes/:id/logs', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.params.id);
    const server = loadLocalServer(serverId);
    const lines = clampInt(req.query.lines, 10, 1000, 120);
    const stdout = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'logs', SIRENA_LOG_LINES: String(lines) }, 25000)
    );
    const logs = extractMarked(stdout, LOGS_START, LOGS_END) ?? stdout;
    res.json({ logs });
  }));

  function buildAlertEventsClause(alert) {
    const orParts = [
      'e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id = ?)',
      "(',' || COALESCE(e.incident_tags, '') || ',') LIKE ?",
    ];
    const orParams = [Number(alert.id), `%,inc:${Number(alert.id)},%`];

    if (alert.sample_event_id) {
      orParts.push('e.id = ?');
      orParams.push(Number(alert.sample_event_id));
    }

    const ruleConds = ['e.server_id = ?'];
    const ruleParams = [Number(alert.server_id)];
    const firstMs = Date.parse(alert.first_seen_at || '');
    const lastMs = Date.parse(alert.last_seen_at || '');
    if (Number.isFinite(firstMs)) {
      ruleConds.push('e.ts >= ?');
      ruleParams.push(new Date(firstMs - 45 * 60 * 1000).toISOString());
    }
    if (Number.isFinite(lastMs)) {
      ruleConds.push('e.ts <= ?');
      ruleParams.push(new Date(lastMs + 10 * 60 * 1000).toISOString());
    }

    const fp = String(alert.fingerprint || '');
    const sliceAfter = (prefix) => (fp.startsWith(prefix) ? fp.slice(prefix.length) : '');
    let matchedRule = true;

    switch (alert.rule_id) {
      case 'ssh_bruteforce':
        ruleConds.push("e.event_type = 'ssh_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'ssh_compromise_suspected':
        ruleConds.push("e.event_type IN ('ssh_failed', 'ssh_login')");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'suspicious_exec':
        ruleConds.push("e.event_type = 'suspicious_exec'");
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        if (alert.description) {
          ruleConds.push('(e.cmdline = ? OR e.summary = ? OR e.title = ?)');
          ruleParams.push(alert.description, alert.description, alert.title || '');
        }
        break;
      case 'fim_critical': {
        ruleConds.push("e.event_type IN ('fim_modified', 'fim_created', 'fim_deleted')");
        const tail = sliceAfter(`fim:${alert.server_id}:`);
        if (tail) {
          ruleConds.push('(e.file_path = ? OR e.title = ?)');
          ruleParams.push(tail, alert.title || tail);
        } else if (alert.title) {
          ruleConds.push('e.title = ?');
          ruleParams.push(alert.title);
        }
        break;
      }
      case 'new_listen_port': {
        ruleConds.push("e.event_type = 'listen_added'");
        const tail = sliceAfter(`listen:${alert.server_id}:`);
        const sep = tail.indexOf(':');
        const portStr = sep >= 0 ? tail.slice(0, sep) : tail;
        const portNum = Number(portStr);
        if (Number.isInteger(portNum) && portNum > 0) {
          ruleConds.push('e.dst_port = ?');
          ruleParams.push(portNum);
        }
        if (alert.process_name) {
          ruleConds.push('e.process_name = ?');
          ruleParams.push(alert.process_name);
        } else if (!(Number.isInteger(portNum) && portNum > 0) && alert.title) {
          ruleConds.push('e.title = ?');
          ruleParams.push(alert.title);
        }
        break;
      }
      case 'port_scan':
        ruleConds.push("e.event_type = 'port_scan'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      case 'user_privilege_change':
        ruleConds.push("e.event_type = 'user_change'");
        if (alert.description) {
          ruleConds.push('(e.summary = ? OR e.title = ?)');
          ruleParams.push(alert.description, alert.title || '');
        }
        break;
      case 'docker_exec_alert':
        ruleConds.push("e.event_type = 'docker_event' AND e.summary LIKE '%exec%'");
        if (alert.title) { ruleConds.push('e.title = ?'); ruleParams.push(alert.title); }
        break;
      case 'wp_bruteforce': {
        const tail = sliceAfter(`wp_bf:${alert.server_id}:`);
        const evType = tail.split(':')[0];
        if (evType === 'wp_login_bruteforce' || evType === 'wp_xmlrpc_abuse') {
          ruleConds.push('e.event_type = ?');
          ruleParams.push(evType);
        } else {
          ruleConds.push("e.event_type IN ('wp_login_bruteforce', 'wp_xmlrpc_abuse')");
        }
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      }
      case 'wp_webshell_upload': {
        ruleConds.push("e.event_type = 'wp_php_in_uploads'");
        const tail = sliceAfter(`wp_sh:${alert.server_id}:`);
        if (tail) {
          ruleConds.push('(e.file_path = ? OR e.title = ?)');
          ruleParams.push(tail, alert.title || tail);
        }
        break;
      }
      case 'web_attack': {
        const tail = sliceAfter(`web:${alert.server_id}:`);
        const evType = tail.split(':')[0];
        if (['web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited'].includes(evType)) {
          ruleConds.push('e.event_type = ?');
          ruleParams.push(evType);
        } else {
          ruleConds.push("e.event_type IN ('web_rce', 'web_sqli', 'web_traversal', 'web_sensitive_probe', 'web_scanner', 'web_auth_failed', 'web_rate_limited')");
        }
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        break;
      }
      case 'db_bruteforce':
        ruleConds.push("e.event_type = 'db_auth_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        break;
      case 'mail_bruteforce':
        ruleConds.push("e.event_type = 'mail_auth_failed'");
        if (alert.src_ip) { ruleConds.push('e.src_ip = ?'); ruleParams.push(alert.src_ip); }
        if (alert.process_name) { ruleConds.push('e.process_name = ?'); ruleParams.push(alert.process_name); }
        break;
      default:
        if (alert.src_ip) {
          ruleConds.push('e.src_ip = ?');
          ruleParams.push(alert.src_ip);
        } else if (alert.process_name) {
          ruleConds.push('e.process_name = ?');
          ruleParams.push(alert.process_name);
        } else {
          matchedRule = false;
        }
        break;
    }

    if (matchedRule) {
      orParts.push(`(${ruleConds.join(' AND ')})`);
      orParams.push(...ruleParams);
    }

    return { sql: `(${orParts.join(' OR ')})`, params: orParams };
  }

  function buildEventFilters(query, restricted=false) {
    const where = [];
    const params = [];
    let alertMeta = null;

    if(query.case_id && !query.alert_id){
      const base = db.prepare('SELECT server_id,src_ip,last_seen_at FROM plg_sirena_alerts WHERE id=?').get(parseId(query.case_id));
      if(!base)throw new HttpError(404,'Инцидент не найден');
      const ms=Date.parse(base.last_seen_at);
      where.push('e.ts BETWEEN ? AND ? AND (e.server_id=? OR e.src_ip=?)');
      params.push(new Date(ms-3600000).toISOString(),new Date(ms+3600000).toISOString(),base.server_id,base.src_ip);
    }
    if (query.alert_id !== undefined && String(query.alert_id).trim() !== '') {
      const aid = Number(query.alert_id);
      if (!Number.isInteger(aid) || aid <= 0) {
        where.push('1 = 0');
      } else {
        const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(aid);
        if (!alert) {
          where.push('1 = 0');
        } else {
          alertMeta = {
            id: Number(alert.id),
            server_id: Number(alert.server_id),
            rule_id: alert.rule_id,
            severity: alert.severity,
            status: alert.status,
            title: alert.title,
            src_ip: alert.src_ip || null,
            event_count: Number(alert.event_count || 0),
          };
          const clause = restricted || String(query.linked)==='1'
            ? {sql:'(e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=?) OR e.id=?)',
              params:[aid,alert.sample_event_id]}
            : buildAlertEventsClause(alert);
          where.push(clause.sql);
          params.push(...clause.params);
        }
      }
    }
    if (query.server_id) {
      const sid = Number(query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('e.server_id = ?');
        params.push(sid);
      }
    }
    if (query.category && VALID_CATEGORIES.has(String(query.category))) {
      where.push('e.category = ?');
      params.push(String(query.category));
    }
    if (query.severity && VALID_SEVERITIES.has(String(query.severity))) {
      where.push('e.severity = ?');
      params.push(String(query.severity));
    }
    if (query.src_ip && String(query.src_ip).trim()) {
      where.push('e.src_ip = ?');
      params.push(String(query.src_ip).trim());
    }
    if (query.username && String(query.username).trim()) {
      where.push(literalFilter(['e.username'], String(query.username).trim(), params));
    }
    if (query.q && String(query.q).trim()) {
      const qRaw = String(query.q).trim();
      const tagMatch = qRaw.match(/^(?:#|inc:|incident:|alert:)(\d+)$/i);
      if (tagMatch) {
        const tagAid = Number(tagMatch[1]);
        const tagAlert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(tagAid);
        if (tagAlert) {
          const clause = buildAlertEventsClause(tagAlert);
          where.push(clause.sql);
          params.push(...clause.params);
        } else {
          where.push("(e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id = ?) OR (',' || COALESCE(e.incident_tags, '') || ',') LIKE ?)");
          params.push(tagAid, `%,inc:${tagAid},%`);
        }
      } else {
        if(qRaw.length>512||qRaw.includes('\u001e'))throw new HttpError(400,'Проверьте текст поиска');
        if(restricted)where.push(literalFilter(['e.username','e.process_name','e.src_ip','e.dst_ip','e.event_type','e.category','e.file_path'],qRaw,params));
        else {
          const term=qRaw.toLowerCase();
          params.push(term);
          const old=literalFilter(searchFields.map(field=>'e.'+field),qRaw,params);
          params.push(term);
          where.push(`(coalesce((SELECT instr(d.doc,?) FROM plg_sirena_search d WHERE d.id=e.id),${old})>0
            OR instr(e.incident_tags,?)>0)`);
        }
      }
    }
    if (query.from && String(query.from).trim()) {
      where.push('e.ts >= ?');
      params.push(String(query.from).trim());
    }
    if (query.to && String(query.to).trim()) {
      where.push('e.ts <= ?');
      params.push(String(query.to).trim());
    }
    return { sql: where.length ? `WHERE ${where.join(' AND ')}` : '', params, alert: alertMeta };
  }

  router.get('/events', asyncHandler(async (req, res) => {
    requireOperator(req);
    const restricted=req.user.role!=='admin';
    if(restricted && !String(req.query.alert_id??'').trim() && !String(req.query.case_id??'').trim()) {
      throw new HttpError(403,'Для поиска вне инцидента откройте «Поиск → Запрос»');
    }
    const limit=clampInt(req.query.limit,1,restricted?200:2000,50);
    const offset=clampInt(req.query.offset,0,1000000,0);
    const {sql,params,alert}=buildEventFilters(req.query,restricted);
    const data=await jobs.run('legacy',{sql,params,limit,offset});
    const rows=studio.decorate(data.events).map(e=>({...e,alert_ids:parseEventAlertIds(e.incident_tags)}));
    res.json(studio.scoped(req,{events:rows,total:data.total,...(alert?{alert}:{})}));
  }));

  router.get('/events/export', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const format = String(req.query.format || 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
    const { sql, params } = buildEventFilters(req.query);
    const data=await jobs.run('legacy',{sql,params,limit:5000,offset:0,onlyRows:true});
    const rows=studio.decorate(data.events);

    if (format === 'csv') {
      const headers = ['id', 'ts', 'server_name', 'severity', 'category', 'event_type', 'title', 'summary', 'src_ip', 'username', 'pid', 'process_name', 'cmdline', 'file_path', 'mitre_technique', 'count'];
      const lines = [headers.join(',')];
      for (const r of rows) {
        lines.push(headers.map((h) => csvEscape(r[h])).join(','));
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.csv"');
      res.send(lines.join('\n'));
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.json"');
    res.send(JSON.stringify(rows, null, 2));
  }));

  function likeContains(value) {
    return '%' + String(value).replace(/[\\%_]/g, ch => '\\' + ch) + '%';
  }

  function alertsFilterWhere(input, { strict = false } = {}) {
    const source = input || {};
    const keys = ['status', 'severity', 'server_id', 'rule_id', 'q', 'idle_hours', 'max_id'];
    if (strict) {
      if (!Object.keys(source).every(key => keys.includes(key))) throw new HttpError(400, 'Неизвестное поле фильтра инцидентов');
      if (!Number.isSafeInteger(source.max_id) || source.max_id < 1) throw new HttpError(400, 'Фильтр требует max_id');
    }
    const where = [];
    const params = [];
    if (source.status !== undefined && source.status !== '') {
      const status = String(source.status);
      if (!VALID_ALERT_STATUSES.has(status)) throw new HttpError(400, 'Недопустимый статус фильтра');
      where.push('a.status = ?');
      params.push(status);
    }
    if (source.severity !== undefined && source.severity !== '') {
      const severity = String(source.severity);
      if (!VALID_SEVERITIES.has(severity)) throw new HttpError(400, 'Недопустимая критичность фильтра');
      where.push('a.severity = ?');
      params.push(severity);
    }
    if (source.server_id !== undefined && source.server_id !== '') {
      const sid = Number(source.server_id);
      if (!Number.isSafeInteger(sid) || sid <= 0) throw new HttpError(400, 'Некорректная нода фильтра');
      where.push('a.server_id = ?');
      params.push(sid);
    }
    if (source.rule_id !== undefined && source.rule_id !== '') {
      const ruleId = String(source.rule_id);
      if (ruleId.length > 80) throw new HttpError(400, 'Слишком длинный идентификатор правила');
      where.push('a.rule_id = ?');
      params.push(ruleId);
    }
    if (source.q !== undefined && source.q !== '') {
      const q = String(source.q).trim();
      if (q.length > 200) throw new HttpError(400, 'Слишком длинный поисковый запрос');
      const needle = likeContains(q);
      where.push(`(a.title LIKE ? ESCAPE '\\' OR a.src_ip LIKE ? ESCAPE '\\' OR a.username LIKE ? ESCAPE '\\'
        OR COALESCE((SELECT name FROM servers WHERE id = a.server_id), a.server_label, '') LIKE ? ESCAPE '\\')`);
      params.push(needle, needle, needle, needle);
    }
    if (source.idle_hours !== undefined && source.idle_hours !== '') {
      const hours = Number(source.idle_hours);
      if (!Number.isFinite(hours) || hours < 1 || hours > 8760) throw new HttpError(400, 'Некорректный срок без новых событий');
      where.push('a.last_seen_at < ?');
      params.push(new Date(Date.now() - hours * 3600000).toISOString());
    }
    if (source.max_id !== undefined && source.max_id !== '') {
      const maxId = Number(source.max_id);
      if (!Number.isSafeInteger(maxId) || maxId <= 0) throw new HttpError(400, 'Некорректный max_id');
      where.push('a.id <= ?');
      params.push(maxId);
    }
    return { where, params, whereSql: where.length ? `WHERE ${where.join(' AND ')}` : '' };
  }

  router.get('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const limit = clampInt(req.query.limit, 1, 500, 50);
    const offset = clampInt(req.query.offset, 0, 100000, 0);
    const { whereSql, params, where } = alertsFilterWhere(req.query || {});

    const totalRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_alerts a ${whereSql}`).get(...params);

    const cntRows = db.prepare('SELECT status, COUNT(*) AS c FROM plg_sirena_alerts GROUP BY status').all();
    const counts = { open: 0, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 };
    for (const r of cntRows) {
      if (r.status in counts) counts[r.status] = Number(r.c || 0);
    }

    const activeBlock = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND server_id = ? AND ip = ?');

    const rows = db.prepare(`
      SELECT a.*, coalesce(s.name,a.server_label) AS server_name,
        (SELECT COUNT(*) FROM plg_sirena_alert_events ae WHERE ae.alert_id = a.id) AS linked_events_count,
        (SELECT COUNT(*) FROM plg_sirena_alert_notes an WHERE an.alert_id = a.id) AS notes_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      ${whereSql}
      ORDER BY a.last_seen_at DESC, a.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset).map((a) => ({
      ...a,
      is_manual: Boolean(a.is_manual),
      tags: parseJsonSafe(a.tags_json || '[]', []),
      linked_events_count: Number(a.linked_events_count || 0),
      notes_count: Number(a.notes_count || 0),
      responses: db.prepare('SELECT actor, action, created_at FROM plg_sirena_responses WHERE alert_id = ? ORDER BY id DESC').all(a.id),
      is_blocked: Boolean(a.src_ip && activeBlock.get(a.server_id, a.src_ip)),
      fail2ban: a.rule_id === 'ssh_bruteforce' && a.src_ip ? fail2ban.ban(a.server_id, a.src_ip) : null,
    }));

    const sshSummary = db.prepare(`
      SELECT COUNT(*) AS alerts, COUNT(DISTINCT src_ip) AS ips, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_alerts WHERE status = 'open' AND rule_id = 'ssh_bruteforce'
    `).get();
    const maxId = Number(db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM plg_sirena_alerts').get()?.id || 0);
    let groups;
    if (req.query.groups === '1' || req.query.groups === 'true') {
      const groupWhere = [...where];
      const groupParams = [...params];
      const ruleIndex = groupWhere.indexOf('a.rule_id = ?');
      if (ruleIndex >= 0) {
        groupWhere.splice(ruleIndex, 1);
        groupParams.splice(ruleIndex, 1);
      }
      const groupSql = groupWhere.length ? `WHERE ${groupWhere.join(' AND ')}` : '';
      const closedIn = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
      groups = db.prepare(`
        SELECT a.rule_id, MAX(a.title) AS label, MAX(a.title) AS title, COUNT(*) AS count,
          SUM(CASE WHEN a.severity='critical' AND a.status NOT IN (${closedIn}) THEN 1 ELSE 0 END) AS critical,
          SUM(CASE WHEN a.status NOT IN (${closedIn}) THEN 1 ELSE 0 END) AS closable,
          COUNT(DISTINCT a.src_ip) AS ips, COUNT(DISTINCT a.server_id) AS servers,
          MAX(a.last_seen_at) AS last_seen_at
        FROM plg_sirena_alerts a ${groupSql}
        GROUP BY a.rule_id ORDER BY count DESC, a.rule_id LIMIT 50
      `).all(...CLOSED_ALERT_STATUSES, ...CLOSED_ALERT_STATUSES, ...groupParams).map(row => ({
        rule_id: row.rule_id, label: row.label, title: row.title,
        count: Number(row.count || 0), critical: Number(row.critical || 0), closable: Number(row.closable || 0),
        ips: Number(row.ips || 0), servers: Number(row.servers || 0), last_seen_at: row.last_seen_at,
      }));
    }
    const closedPh = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    const closableRow = db.prepare(`SELECT COUNT(*) AS c FROM plg_sirena_alerts a
      ${whereSql ? whereSql + ` AND a.status NOT IN (${closedPh})` : `WHERE a.status NOT IN (${closedPh})`}`)
      .get(...params, ...CLOSED_ALERT_STATUSES);
    const fleet = req.user?.role === 'admin' ? fail2banFleet().totals : null;
    res.json(studio.scoped(req,{ alerts: rows, total: Number(totalRow?.c || 0), counts, ssh_summary: sshSummary,
      max_id: maxId, closable: Number(closableRow?.c || 0), ...(groups ? { groups } : {}),
      ...(fleet ? { fail2ban_summary: { inactive: fleet.nodes - fleet.active, nodes: fleet.nodes, prevented: fleet.prevented } } : {}) }));
  }));

  router.patch('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const b = req.body || {};
    const existing = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Инцидент не найден');

    const status = b.status !== undefined ? String(b.status) : existing.status;
    if (!VALID_ALERT_STATUSES.has(status)) {
      throw new HttpError(400, 'Недопустимый статус инцидента');
    }
    const severity = b.severity !== undefined ? String(b.severity) : existing.severity;
    if (!VALID_SEVERITIES.has(severity)) {
      throw new HttpError(400, 'Недопустимая критичность инцидента');
    }
    const title = b.title !== undefined ? sanitizeSingleLine(b.title, 200) || existing.title : existing.title;
    const description = b.description !== undefined ? String(b.description || '').slice(0, 2000) : existing.description;
    const hypothesis = b.hypothesis !== undefined ? String(b.hypothesis || '').slice(0, 2000) : (existing.hypothesis || '');
    const resolutionNote = b.resolution_note !== undefined ? String(b.resolution_note || '').slice(0, 2000) : (existing.resolution_note || '');
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : parseJsonSafe(existing.tags_json || '[]', []);

    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        UPDATE plg_sirena_alerts
        SET status = ?, severity = ?, title = ?, description = ?, hypothesis = ?, resolution_note = ?, tags_json = ?, updated_at = ?
        WHERE id = ?
      `).run(status, severity, title, description, hypothesis, resolutionNote, JSON.stringify(tags), now, id);
      if (existing.status !== status) {
        recordAuditAction(id, actor, 'status_change', incidentAuditDetail(existing, existing.status, status), now);
      }
      if (b.title !== undefined || b.hypothesis !== undefined || b.resolution_note !== undefined || b.tags !== undefined) {
        recordAuditAction(id, actor, 'case_update', `Обновлена карточка инцидента #${id} «${title}»`, now);
      }
    });
    refreshNodeCounters(existing.server_id);
    notifyLive();
    const updated = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(id);
    res.json(studio.scoped(req,{ alert: { ...updated, is_manual: Boolean(updated.is_manual), tags: parseJsonSafe(updated.tags_json || '[]', []) } }));
  }));

  router.post('/alerts/bulk-status', asyncHandler(async (req, res) => {
    requireOperator(req);
    const nextStatus = String(req.body?.status || '');
    if (!['ack', 'resolved', 'false_positive'].includes(nextStatus)) {
      throw new HttpError(400, 'Недопустимый целевой статус');
    }
    const noteRaw = req.body?.note;
    if (noteRaw !== undefined && typeof noteRaw !== 'string') throw new HttpError(400, 'Комментарий должен быть строкой');
    const note = String(noteRaw || '').trim().slice(0, 1000);
    if (noteRaw !== undefined && noteRaw.length > 1000) throw new HttpError(400, 'Комментарий не должен превышать 1000 символов');
    const now = nowIso();
    const actor = operatorActor(req);
    let updated = 0;
    transaction(() => {
      const closeRows = rows => {
        const affected = new Set();
        for (const row of rows) {
          if (row.status === nextStatus || CLOSED_ALERT_STATUSES.includes(row.status)) continue;
          const changed = note
            ? db.prepare('UPDATE plg_sirena_alerts SET status=?, resolution_note=?, updated_at=? WHERE id=? AND status=?')
              .run(nextStatus, note, now, row.id, row.status).changes
            : db.prepare('UPDATE plg_sirena_alerts SET status=?, updated_at=? WHERE id=? AND status=?')
              .run(nextStatus, now, row.id, row.status).changes;
          if (!changed) continue;
          updated++;
          affected.add(row.server_id);
          recordAuditAction(row.id, actor, 'status_change',
            incidentAuditDetail(row, row.status, nextStatus, note ? `Комментарий: ${note}` : ''), now);
        }
        return affected;
      };
      let affected = new Set();
      if (req.body?.filter !== undefined) {
        if (!req.body.filter || typeof req.body.filter !== 'object' || Array.isArray(req.body.filter)) {
          throw new HttpError(400, 'Некорректный фильтр инцидентов');
        }
        const built = alertsFilterWhere(req.body.filter, { strict: true });
        const rows = db.prepare(`SELECT * FROM plg_sirena_alerts a ${built.whereSql}`).all(...built.params);
        affected = closeRows(rows);
      } else if (req.body?.ids !== undefined) {
        const ids = selectedIds(req.body.ids);
        const rows = ids.length
          ? db.prepare('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT value FROM json_each(?))').all(JSON.stringify(ids))
          : [];
        affected = closeRows(rows);
      } else {
        const cur = VALID_ALERT_STATUSES.has(String(req.body?.current_status || 'open')) ? String(req.body?.current_status || 'open') : 'open';
        const rows = db.prepare('SELECT * FROM plg_sirena_alerts WHERE status = ?').all(cur);
        affected = closeRows(rows);
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    notifyLive();
    res.json({ ok: true, updated });
  }));

  function blockEvent(row, action, actor) {
    db.prepare(`INSERT INTO plg_sirena_block_history
      (server_id, ip, action, actor, reason, expires_at, ts) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(row.server_id, row.ip, action, actor, row.reason, row.expires_at, nowIso());
  }

  async function releaseBlock(server, row, actor, action) {
    const out = await runNodeScript(server, {
      SIRENA_MODE: 'unblock', SIRENA_TARGET_IP: row.ip, SIRENA_BACKEND: row.backend,
    }, 30000);
    if (!out.split(/\r?\n/).includes(`UNBLOCKED:${row.ip}`)) {
      throw new HttpError(502, 'Нет подтверждения снятия блокировки');
    }
    transaction(() => {
      db.prepare('UPDATE plg_sirena_blocks SET active = 0 WHERE id = ?').run(row.id);
      blockEvent(row, action, actor);
      recordAuditAction(null, actor, 'unblock_ip', `${row.ip} · ${server.name} · ${action}`);
    });
  }

  router.get('/blocks/page', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const q = req.query;
    const where = ['b.active = 1'];
    const args = [];
    if (q.node) {
      where.push('b.server_id = ?');
      args.push(parseId(q.node));
    }
    if (q.country) {
      where.push("COALESCE(b.country, '') = ?");
      args.push(q.country === '?' ? '' : String(q.country));
    }
    if (q.term === 'permanent') where.push('b.expires_at IS NULL');
    if (q.term === 'temporary') where.push('b.expires_at IS NOT NULL');
    if (q.term === 'soon') {
      where.push('b.expires_at <= ?');
      args.push(new Date(Date.now() + 86400000).toISOString());
    }
    // SQLite NOCASE handles ASCII only. Escape GLOB syntax and match both cases.
    const search = String(q.search || '').trim().slice(0, 200);
    if (search) {
      const pattern = '*' + Array.from(search, c => {
        if (c === ']') return '[]]';
        if ('[*?'.includes(c)) return '[' + c + ']';
        const lower = c.toLowerCase(), upper = c.toUpperCase();
        return lower === upper ? c : '[' + lower + upper + ']';
      }).join('') + '*';
      where.push('(b.ip GLOB ? OR s.name GLOB ? OR b.reason GLOB ?)');
      args.push(pattern, pattern, pattern);
    }
    const from = `FROM plg_sirena_blocks b LEFT JOIN servers s ON s.id = b.server_id WHERE ${where.join(' AND ')}`;
    const grouped = q.group !== '0';
    const pageSize = 5;
    const page = clampInt(q.page, 0, 10000000, 0);
    const key = grouped ? 'b.ip' : 'b.id';
    const total = db.prepare(`SELECT COUNT(DISTINCT ${key}) AS n ${from}`).get(...args).n;
    const current = Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1));
    const keys = db.prepare(`SELECT ${key} AS k ${from} GROUP BY ${key}
      ORDER BY MAX(b.created_at) DESC, ${key} DESC LIMIT ? OFFSET ?`).all(...args, pageSize, current * pageSize);
    const rows = keys.length ? db.prepare(`SELECT b.*, s.name AS server_name ${from}
      AND ${key} IN (${keys.map(() => '?').join(',')}) ORDER BY b.created_at DESC, ${key} DESC, b.id DESC`)
      .all(...args, ...keys.map(r => r.k)) : [];
    const countries = db.prepare('SELECT DISTINCT country FROM plg_sirena_blocks WHERE active = 1 AND country IS NOT NULL ORDER BY country').all();
    const active = db.prepare('SELECT COUNT(*) AS n FROM plg_sirena_blocks WHERE active = 1').get().n;
    res.json({ blocks: rows, total, page: current, active, countries: countries.map(r => r.country) });
  }));

  router.get('/blocks/history', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.query.ip || '');
    if (!isIP(ip)) throw new HttpError(400, 'Укажите IP');
    const history = db.prepare(`SELECT h.*, s.name AS server_name FROM plg_sirena_block_history h
      LEFT JOIN servers s ON s.id = h.server_id WHERE h.ip = ? ORDER BY h.id DESC LIMIT 100`).all(ip);
    res.json({ history });
  }));

  router.post('/blocks/check', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.body?.server_id));
    const data = await ssh.runExclusive(server.id, async () => {
      const out = await runNodeScript(server, { SIRENA_MODE: 'inventory' }, 45000);
      let report;
      try { report = JSON.parse(out); } catch { /* fail closed below */ }
      const chains = report?.chains;
      const backends = ['nftables', 'iptables', 'ip6tables'];
      const available = backends.filter(k => chains?.[k] && typeof chains[k] === 'object' && !Array.isArray(chains[k]));
      if (!available.length) throw new HttpError(502, 'Не удалось прочитать цепочки Сирены');
      const rules = new Map();
      for (const fw of available) {
        for (const [ip, country] of Object.entries(chains[fw])) {
          if (!isIP(ip)) throw new HttpError(502, 'Некорректный ответ ноды');
          rules.set(`${fw} ${ip}`, /^[A-Z]{2}$/.test(country) ? country : null);
        }
      }
      const missing = [], unknown = [];
      let matched = 0;
      const update = db.prepare('UPDATE plg_sirena_blocks SET country = ? WHERE id = ?');
      transaction(() => {
        for (const b of db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND active = 1').all(server.id)) {
          const fw = b.backend === 'iptables' && isIP(b.ip) === 6 ? 'ip6tables' : b.backend;
          const address = isIP(b.ip) === 6 && !b.ip.includes('%') ? new URL(`http://[${b.ip}]/`).hostname.slice(1, -1) : b.ip;
          const key = `${fw} ${address}`;
          if (!available.includes(fw)) unknown.push(key);
          else if (!rules.has(key)) missing.push(key);
          else {
            matched++;
            if (report.geo) update.run(rules.get(key), b.id);
            rules.delete(key);
          }
        }
      });
      const summary = list => ({ count: list.length, items: list.slice(0, 100) });
      return { matched, geo: !!report.geo, available, missing: summary(missing), unknown: summary(unknown), extra: summary([...rules.keys()]) };
    });
    res.json(data);
  }));

  // Each confirmed item is independent so a slow node cannot roll back other successes.
  router.post('/blocks/change', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { id, action, minutes, ip, server_id, created_at, expires_at } = req.body || {};
    if (!Number.isSafeInteger(id) || !['release', 'set', 'extend'].includes(action) ||
        (action !== 'release' && (!Number.isInteger(minutes) || minutes < (action === 'extend' ? 1 : 0) || minutes > 525600))) {
      throw new HttpError(400, 'Некорректная операция или срок');
    }
    const server = loadLocalServer(parseId(server_id));
    const actor = operatorActor(req);
    await ssh.runExclusive(server.id, async () => {
      const b = db.prepare('SELECT * FROM plg_sirena_blocks WHERE id = ? AND active = 1').get(id);
      if (!b || b.server_id !== server.id || b.ip !== ip || b.created_at !== created_at || b.expires_at !== expires_at) {
        throw new HttpError(409, 'Блокировка изменилась. Обновите список');
      }
      if (action === 'release') return releaseBlock(server, b, actor, 'Снята');
      if (action === 'extend' && !b.expires_at) throw new HttpError(400, 'Блокировка уже бессрочная');
      const base = action === 'extend' ? Math.max(Date.now(), Date.parse(b.expires_at)) : Date.now();
      const until = minutes ? new Date(base + minutes * 60000).toISOString() : null;
      if (b.expires_at && (!until || until > b.expires_at)) {
        const panelIp = await detectPanelClientIp(server);
        if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
        if (isProtectedIp(ip, [...getSettings().allowlist_ips, panelIp])) throw new HttpError(400, 'Защищённый адрес');
      }
      transaction(() => {
        db.prepare('UPDATE plg_sirena_blocks SET expires_at = ? WHERE id = ?').run(until, id);
        blockEvent({ ...b, expires_at: until }, 'Изменён срок', actor);
        recordAuditAction(null, actor, 'block_expiry', `${ip} · ${server.name} · ${until || 'навсегда'}`);
      });
    });
    notifyLive();
    res.json({ ok: true });
  }));

  router.get('/blocks', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const where = [];
    const params = [];
    if (req.query.active_only === '1' || req.query.active_only === 'true') {
      where.push('b.active = 1');
    }
    if (req.query.server_id) {
      const sid = Number(req.query.server_id);
      if (Number.isInteger(sid) && sid > 0) {
        where.push('b.server_id = ?');
        params.push(sid);
      }
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      ${whereSql}
      ORDER BY b.created_at DESC
    `).all(...params);
    res.json({ blocks: rows });
  }));

  function selectedIds(ids) {
    if (!Array.isArray(ids) || !ids.length || ids.some(id => !Number.isSafeInteger(id) || id <= 0)) {
      throw new HttpError(400, 'Выберите инциденты');
    }
    return [...new Set(ids)];
  }

  const currentBlock = db.prepare(`SELECT * FROM plg_sirena_blocks
    WHERE server_id = ? AND ip = ? AND active = 1 AND (expires_at IS NULL OR expires_at > ?)`);

  // Called under the node lock. Only exact, individually verified receipts count.
  async function blockTargets(server, ips, duration, reason, actor, stillAllowed = null) {
    const panelIp = await detectPanelClientIp(server);
    if (!panelIp) throw new HttpError(502, 'Не удалось проверить адрес панели');
    const allowlist = [...getSettings().allowlist_ips, panelIp];
    if (stillAllowed && !stillAllowed()) throw new HttpError(409, 'Условия изменились до применения');
    const allowed = ips.filter(ip => !isProtectedIp(ip, allowlist));
    const out = allowed.length ? await runNodeScript(server, {
      SIRENA_MODE: 'block', SIRENA_TARGET_IP: allowed.join(' '), SIRENA_AUTOMATIC: stillAllowed ? '1' : undefined,
    }, 30000) : '';
    const receipts = new Set(out.split(/\r?\n/));
    const now = nowIso();
    const requested = duration ? new Date(Date.now() + duration * 60000).toISOString() : null;
    const save = db.prepare(`
      INSERT INTO plg_sirena_blocks (server_id, ip, reason, backend, expires_at, created_at, created_by, active)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1)
      ON CONFLICT(server_id, ip) DO UPDATE SET reason = excluded.reason, backend = excluded.backend,
        expires_at = excluded.expires_at, created_at = excluded.created_at, created_by = excluded.created_by, active = 1
    `);
    const outcomes = new Map();
    for (const ip of ips) {
      if (!allowed.includes(ip)) {
        outcomes.set(ip, { state: 'skipped', error: 'Защищённый адрес или адрес панели' });
        continue;
      }
      const backend = ['nftables', 'iptables'].find(fw => receipts.has(`BLOCKED:${fw}:${ip}`));
      if (!backend) {
        outcomes.set(ip, { state: 'failed', error: 'Нода не подтвердила блокировку' });
        continue;
      }
      const old = currentBlock.get(server.id, ip, now);
      const expires = old && (!old.expires_at || (requested && old.expires_at >= requested)) ? old.expires_at : requested;
      if (!old || old.expires_at !== expires || old.backend !== backend) {
        transaction(() => {
          save.run(server.id, ip, reason, backend, expires, now, actor);
          blockEvent({ server_id: server.id, ip, reason, expires_at: expires }, old ? 'Обновлена' : 'Заблокирован', actor);
        });
      }
      outcomes.set(ip, { state: old ? 'existing' : 'blocked' });
    }
    return outcomes;
  }

  const plans = new Map();
  const eligibleAlert = db.prepare(`
    SELECT * FROM plg_sirena_alerts WHERE id = ? AND rule_id = 'ssh_bruteforce' AND status IN ('open','ack')
  `);
  const linkedLogin = db.prepare(`
    SELECT 1 FROM plg_sirena_events WHERE server_id = ? AND src_ip = ?
      AND event_type = 'ssh_login' AND ts >= ?
    UNION ALL SELECT 1 FROM plg_sirena_alerts WHERE server_id = ? AND src_ip = ?
      AND rule_id = 'ssh_compromise_suspected' AND status NOT IN ('resolved', 'false_positive') LIMIT 1
  `);
  const fail2banResolved = db.prepare("SELECT 1 FROM plg_sirena_audit_actions WHERE alert_id = ? AND action = 'fail2ban_resolve' LIMIT 1");
  function autoCloseFail2ban(serverId = null) {
    if (!getSettings().fail2ban_autoclose) return 0;
    const rows = serverId == null
      ? db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id='ssh_bruteforce' AND status='open' AND is_manual=0 AND src_ip IS NOT NULL").all()
      : db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id='ssh_bruteforce' AND status='open' AND is_manual=0 AND src_ip IS NOT NULL AND server_id=?").all(serverId);
    if (!rows.length) return 0;
    const stamp = nowIso();
    const affected = new Set();
    let closed = 0;
    transaction(() => {
      for (const alert of rows) {
        if (fail2ban.ban(alert.server_id, alert.src_ip) !== 'banned') continue;
        const since = new Date(Date.parse(alert.first_seen_at) - 600000).toISOString();
        if (linkedLogin.get(alert.server_id, alert.src_ip, since, alert.server_id, alert.src_ip)) continue;
        if (fail2banResolved.get(alert.id)) continue;
        const note = 'Закрыт автоматически: Fail2ban заблокировал адрес.';
        const changed = db.prepare("UPDATE plg_sirena_alerts SET status='resolved', resolution_note=?, updated_at=? WHERE id=? AND status='open'")
          .run(note, stamp, alert.id).changes;
        if (!changed) continue;
        recordAuditAction(alert.id, 'sirena-auto', 'fail2ban_resolve',
          incidentAuditDetail(alert, alert.status, 'resolved', note), stamp);
        affected.add(alert.server_id);
        closed++;
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    if (closed) notifyLive();
    return closed;
  }

  function fail2banSentence(state, checkFailed = false, serverId = null) {
    return fail2ban.sentence(state, { checkFailed, cause: serverId != null ? fail2ban.absentCause(serverId) : 'absent' });
  }

  function openDeferredBrute(item, server, sentence) {
    const hit = { ...item.hit };
    // The deferred window may have grown while waiting. Count the real
    // attempts again over the merged window before publishing.
    const threshold = alertEngine.measureBrute(hit, getSettings());
    if (hit.count < threshold) return { created: false };
    if (sentence && !String(hit.description || '').includes(sentence)) {
      hit.description = `${hit.description || ''} ${sentence}`.trim();
    }
    const target = server || db.prepare('SELECT id,name,host FROM servers WHERE id=?').get(item.server_id)
      || { id: item.server_id, name: '#' + item.server_id, host: '' };
    return alertEngine.emit(target, hit, getSettings(), loadEnabledExclusions());
  }

  async function settleFail2banPending(server, { offline = false } = {}) {
    let items = fail2ban.pending(server.id);
    if (!items.length) return { created: 0, changed: false };
    const before = fail2ban.snapshot(server.id);
    const age = before?.last_checked_at ? Date.now() - Date.parse(before.last_checked_at) : Infinity;
    let checked = false, checkFailed = false, throttled = false;
    if (!offline) {
      if (age > 60000) {
        checked = true;
        try {
          const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
          saveFail2banSnapshot(server.id, parseFail2banReply(stdout, server.name));
        } catch (err) {
          checkFailed = true;
          saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        }
      } else throttled = true;
    }
    let created = 0, changed = false;
    const settings = getSettings();
    const excluded = loadEnabledExclusions();
    const affected = new Set();
    transaction(() => {
      for (const item of fail2ban.pending(server.id)) {
        const state = fail2ban.ban(server.id, item.src_ip);
        if (state === 'banned') {
          fail2ban.remove(item);
          fail2ban.prevented(item.server_id, item.src_ip);
          changed = true;
          continue;
        }
        if (!offline && !checked && throttled) continue;
        const sentence = fail2banSentence(state, checkFailed, server.id);
        const saved = openDeferredBrute(item, server, sentence);
        fail2ban.remove(item);
        changed = true;
        if (saved.created) {
          created++;
          if (server.id > 0) affected.add(server.id);
        }
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    return { created, changed };
  }

  function settleOfflineFail2ban() {
    const expired = fail2ban.expired(600000);
    if (!expired.length) return 0;
    let created = 0, changed = false;
    const affected = new Set();
    transaction(() => {
      for (const item of expired) {
        const state = fail2ban.ban(item.server_id, item.src_ip);
        if (state === 'banned') {
          fail2ban.remove(item);
          fail2ban.prevented(item.server_id, item.src_ip);
          changed = true;
          continue;
        }
        const saved = openDeferredBrute(item, null, fail2banSentence(state, state === 'unknown', item.server_id));
        fail2ban.remove(item);
        changed = true;
        if (saved.created) {
          created++;
          if (item.server_id > 0) affected.add(item.server_id);
        }
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    if (changed) notifyLive();
    if (created) alertEngine.flush();
    return created;
  }

  function reviewReason(alert, targetIds, allowlist) {
    if (isProtectedIp(alert.src_ip, allowlist)) return 'Защищённый адрес или белый список';
    const since = new Date(Date.parse(alert.first_seen_at) - 600000).toISOString();
    if (targetIds.some(id => linkedLogin.get(id, alert.src_ip, since, id, alert.src_ip))) {
      return 'Обнаружен успешный вход SSH — нужна ручная проверка';
    }
    return '';
  }

  // Only an open SSH incident with a new agent sample can trigger a live decision.
  const automationById = db.prepare('SELECT * FROM plg_sirena_automation WHERE id = ?');
  const automationNode = db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1');
  const automationAlert = db.prepare(`SELECT a.* FROM plg_sirena_alerts a
    WHERE a.server_id = ? AND a.rule_id = 'ssh_bruteforce' AND a.status = 'open'
      AND a.is_manual = 0 AND a.sample_event_id = ? AND a.src_ip = ?`);
  const automationCounts = db.prepare(`SELECT server_id, SUM(count) AS hits
    FROM plg_sirena_events WHERE src_ip = ? AND event_type = 'ssh_failed' AND category = 'ssh'
      AND server_id IN (SELECT server_id FROM plg_sirena_nodes WHERE installed = 1)
      AND ts >= ? AND ts <= ? AND (auto_since >= ? OR ? = 1)
    GROUP BY server_id HAVING SUM(count) >= ?`);
  const recentAutomation = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND ip = ? AND outcome = 'blocked' AND ts >= ?`);
  const automationLimit = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
    WHERE server_id = ? AND outcome IN ('pending','blocked','failed') AND ts >= ?`);
  const automationLog = db.prepare(`INSERT INTO plg_sirena_decisions
    (rule_id, name, server_id, ip, alert_id, hits, minutes, outcome, detail, ts)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString();

  function automationRule(input) {
    const { server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour } = input || {};
    const name = typeof input?.name === 'string' ? sanitizeSingleLine(input.name, 80) : '';
    if (!name || !Number.isSafeInteger(server_id) || server_id < 1 ||
        !Number.isInteger(threshold) || threshold < 5 || threshold > 1000 ||
        ![1, 5, 10].includes(window_min) || ![1, 2, 3].includes(min_nodes) ||
        ![15, 60, 360, 1440].includes(duration_min) ||
        ![15, 60, 360, 1440, 4320, 10080].includes(repeat_min) || repeat_min < duration_min ||
        !Number.isInteger(limit_hour) || limit_hour < 1 || limit_hour > 5) {
      throw new HttpError(400, 'Проверьте ноду, порог, окно, сроки и лимит правила');
    }
    loadLocalServer(server_id);
    if (!automationNode.get(server_id)) throw new HttpError(400, 'Выберите ноду с установленной Сиреной');
    return { name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour };
  }

  function excludedFromAutomation(sid, alert) {
    const sample = db.prepare('SELECT * FROM plg_sirena_events WHERE id = ?').get(alert.sample_event_id);
    return !sample || loadEnabledExclusions().some(ex => exclusionMatches(ex, sid, sample, alert.rule_id) ||
      exclusionMatches(ex, sid, alert, alert.rule_id));
  }

  function automationDecision(rule, alert, preview = false) {
    const ip = alert.src_ip;
    const sid = rule.server_id;
    const windowStart = ago(rule.window_min);
    const since = !preview && rule.started_at > windowStart ? rule.started_at : windowStart;
    const counts = automationCounts.all(ip, since, nowIso(), since, Number(preview), rule.threshold);
    const hits = counts.find(c => c.server_id === sid)?.hits;
    if (!hits || counts.length < rule.min_nodes) return null;
    const minutes = recentAutomation.get(sid, ip, ago(7 * 1440)).n ? rule.repeat_min : rule.duration_min;
    const decision = { ip, alert_id: alert.id, hits, minutes };
    const skip = detail => ({ ...decision, detail });
    if (isProtectedIp(ip, getSettings().allowlist_ips) || ip.includes('%') ||
        (isIP(ip) === 6 && (!/^[23]/i.test(ip) || ip !== new URL(`http://[${ip}]/`).hostname.slice(1, -1)))) {
      return skip('Защищённый адрес или нестандартная запись IP');
    }
    if (db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(sid, ip)) {
      return skip('Действующая блокировка');
    }
    if (isIpBannedByFail2ban(sid, ip)) return skip('Уже заблокирован Fail2ban');
    if (linkedLogin.get(sid, ip, ago(1440), sid, ip)) return skip('Успешный вход SSH или подозрение на компрометацию');
    if (excludedFromAutomation(sid, alert)) return skip('Исключение или нет исходного события');
    if (db.prepare(`SELECT 1 FROM plg_sirena_block_history WHERE server_id = ? AND ip = ?
        AND action = 'Снята' AND ts >= ?`).get(sid, ip, ago(1440))) return skip('Ручное снятие за последние сутки');
    if (automationLimit.get(sid, ago(60)).n >= rule.limit_hour) return skip('Достигнут часовой лимит ноды');
    return decision;
  }

  function logDecision(rule, d, outcome, detail) {
    return automationLog.run(rule.id, rule.name, rule.server_id, d.ip, d.alert_id, d.hits, d.minutes,
      outcome, detail || '', nowIso()).lastInsertRowid;
  }

  // pullNodeEvents owns the node lock. Run after committing the complete batch, including successful logins.
  async function runAutomation(server, samples, logins) {
    if (!samples.size || migration.isBackgroundPaused()) return;
    const rule = db.prepare("SELECT * FROM plg_sirena_automation WHERE server_id = ? AND mode IN ('simulate','live')").get(server.id);
    if (!rule) return;
    automationRule(rule);
    const first = rule.revision;
    let simulated = db.prepare(`SELECT COUNT(*) AS n FROM plg_sirena_decisions
      WHERE rule_id = ? AND outcome = 'simulated' AND ts >= ? AND ts >= ?`).get(rule.id, rule.started_at, ago(60)).n;
    for (const [ip, sampleId] of samples) {
      if (automationById.get(rule.id)?.revision !== first || migration.isBackgroundPaused()) return;
      const alert = automationAlert.get(server.id, sampleId, ip);
      if (!alert) continue;
      const d = automationDecision(rule, alert);
      if (!d) continue;
      if (logins.has(ip)) d.detail = 'Успешный вход SSH в текущем пакете';
      if (!d.detail && rule.mode === 'simulate' && simulated + automationLimit.get(server.id, ago(60)).n >= rule.limit_hour) {
        d.detail = 'Достигнут часовой лимит ноды';
      }
      if (d.detail || rule.mode === 'simulate') {
        const outcome = d.detail ? 'skipped' : 'simulated';
        if (!db.prepare(`SELECT 1 FROM plg_sirena_decisions WHERE rule_id = ? AND ip = ?
            AND outcome = ? AND detail = ? AND ts >= ?`).get(rule.id, ip, outcome, d.detail || '', ago(rule.window_min))) {
          logDecision(rule, d, outcome, d.detail);
          if (outcome === 'simulated') simulated++;
        }
        continue;
      }
      const decisionId = logDecision(rule, d, 'pending', 'Проверка ноды');
      let outcome = 'failed', detail = '';
      try {
        const result = await blockTargets(server, [ip], d.minutes, `Авто · ${rule.name}`, `sirena-auto:${decisionId}`, () => {
          if (migration.isBackgroundPaused() || automationById.get(rule.id)?.revision !== first ||
              !automationAlert.get(server.id, sampleId, ip) || !automationNode.get(server.id)) return false;
          return !excludedFromAutomation(server.id, alert) && !linkedLogin.get(server.id, ip, ago(1440), server.id, ip);
        });
        const r = result.get(ip);
        outcome = r.state;
        detail = r.error || '';
      } catch (err) {
        detail = sanitizeSingleLine(err?.message || 'Нет подтверждения ноды', 240);
      }
      db.prepare('UPDATE plg_sirena_decisions SET outcome = ?, detail = ? WHERE id = ?').run(outcome, detail, decisionId);
      recordAuditAction(alert.id, 'sirena-auto', 'auto_block', `${rule.name} · ${ip} · ${outcome} · ${d.minutes} мин. ${detail}`);
      if (outcome === 'failed') break;
    }
  }

  router.get('/automation', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rules = db.prepare('SELECT * FROM plg_sirena_automation ORDER BY id DESC').all();
    const decisions = db.prepare(`SELECT d.*, b.id AS block_id, b.created_at, b.expires_at
      FROM plg_sirena_decisions d LEFT JOIN plg_sirena_blocks b
        ON b.server_id = d.server_id AND b.ip = d.ip AND b.active = 1 AND b.created_by = 'sirena-auto:' || d.id
      ORDER BY d.id DESC LIMIT 50`).all();
    res.json({ rules, decisions });
  }));

  router.post('/automation/preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rule = automationRule(req.body);
    const rows = db.prepare(`SELECT * FROM plg_sirena_alerts WHERE server_id = ? AND rule_id = 'ssh_bruteforce'
      AND status = 'open' AND is_manual = 0 AND src_ip IS NOT NULL AND last_seen_at >= ?
      ORDER BY last_seen_at DESC, id DESC LIMIT 101`).all(rule.server_id, ago(rule.window_min));
    const decisions = rows.slice(0, 100).map(row => automationDecision(rule, row, true)).filter(Boolean);
    let remaining = rule.limit_hour - automationLimit.get(rule.server_id, ago(60)).n;
    for (const d of decisions) {
      if (!d.detail && remaining-- <= 0) d.detail = 'Достигнут часовой лимит ноды';
    }
    res.json({ decisions, truncated: rows.length > 100 });
  }));

  router.post('/automation', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const r = automationRule(req.body);
    if (req.body.id !== undefined) {
      const { id, revision } = req.body;
      const old = Number.isSafeInteger(id) && automationById.get(id);
      if (!old || old.revision !== revision || old.server_id !== r.server_id) {
        throw new HttpError(409, 'Правило изменилось. Обновите список');
      }
      db.prepare(`UPDATE plg_sirena_automation SET name=?, threshold=?, window_min=?, min_nodes=?,
        duration_min=?, repeat_min=?, limit_hour=?, mode='simulate', started_at=?, revision=? WHERE id=?`)
        .run(r.name, r.threshold, r.window_min, r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID(), id);
      recordAuditAction(null, operatorActor(req), 'automation_edit', `${r.name} · нода #${r.server_id} · симуляция`);
      return res.json({ ok: true, id });
    }
    if (db.prepare('SELECT 1 FROM plg_sirena_automation WHERE server_id = ?').get(r.server_id)) {
      throw new HttpError(409, 'Для этой ноды уже есть правило. Удалите его перед заменой');
    }
    const result = db.prepare(`INSERT INTO plg_sirena_automation
      (name, server_id, threshold, window_min, min_nodes, duration_min, repeat_min, limit_hour, mode, started_at, revision)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'simulate', ?, ?)`).run(r.name, r.server_id, r.threshold, r.window_min,
        r.min_nodes, r.duration_min, r.repeat_min, r.limit_hour, nowIso(), randomUUID());
    recordAuditAction(null, operatorActor(req), 'automation_create', `${r.name} · нода #${r.server_id} · симуляция`);
    res.json({ ok: true, id: result.lastInsertRowid });
  }));

  router.post('/automation/mode', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const { id, revision, mode, confirm } = req.body || {};
    if (!Number.isSafeInteger(id) || !['off', 'simulate', 'live', 'delete'].includes(mode)) throw new HttpError(400, 'Неверный режим');
    const r = automationById.get(id);
    if (!r || r.revision !== revision) throw new HttpError(409, 'Правило изменилось. Обновите список');
    if (mode === 'live') {
      if (r.mode !== 'simulate' || confirm !== true) throw new HttpError(400, 'Требуется подтверждение после симуляции');
      automationRule(r);
    }
    if (mode === 'delete') db.prepare('DELETE FROM plg_sirena_automation WHERE id = ?').run(id);
    else db.prepare('UPDATE plg_sirena_automation SET mode = ?, started_at = ?, revision = ? WHERE id = ?')
      .run(mode, nowIso(), randomUUID(), id);
    recordAuditAction(null, operatorActor(req), 'automation_mode', `${r.name} · нода #${r.server_id} · ${mode}`);
    res.json({ ok: true });
  }));

  router.post('/response/ssh-preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    if (plans.get(actor)?.busy) throw new HttpError(409, 'Дождитесь завершения текущей операции');
    const all = req.body?.all_nodes === true;
    const rows = req.body?.all_open === true
      ? db.prepare("SELECT * FROM plg_sirena_alerts WHERE rule_id = 'ssh_bruteforce' AND status = 'open'").all()
      : selectedIds(req.body?.ids).map(id => eligibleAlert.get(id)).filter(Boolean);
    if (!rows.length) throw new HttpError(409, 'Нет подходящих инцидентов перебора SSH');
    const nodes = db.prepare(`SELECT s.id, s.name FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE s.remote_panel_id IS NULL AND n.installed = 1`).all();
    const names = new Map(nodes.map(n => [n.id, n.name]));
    const allowlist = getSettings().allowlist_ips;
    const pairs = new Map();
    const alerts = [];
    const now = nowIso();
    for (const row of rows) {
      const ids = all ? [...names.keys()] : [row.server_id];
      const skip = !names.has(row.server_id) ? 'Агент не установлен' : reviewReason(row, ids, allowlist);
      const targets = [];
      if (!skip) {
        for (const id of ids) {
          const key = `${id}:${row.src_ip}`;
          if (!pairs.has(key)) {
            pairs.set(key, { id, name: names.get(id), ip: row.src_ip, state: 'pending',
              existing: Boolean(currentBlock.get(id, row.src_ip, now)), sources: [] });
          }
          const target = pairs.get(key);
          target.sources.push(row);
          targets.push(target);
        }
      }
      alerts.push({ row, skip, targets });
    }
    const tasks = [...pairs.values()].sort((a, b) => a.id - b.id);
    const token = randomUUID();
    for (const [key, old] of plans) {
      if (old.expires < Date.now() && !old.busy) plans.delete(key);
    }
    plans.set(actor, { token, alerts, tasks, all, expires: Date.now() + 600000 });
    res.json({ token, alerts: alerts.length, ips: new Set(rows.map(a => a.src_ip)).size,
      nodes: new Set(tasks.map(t => t.id)).size, total: tasks.length, existing: tasks.filter(t => t.existing).length,
      skipped: alerts.filter(a => a.skip).map(a => ({ id: a.row.id, ip: a.row.src_ip, reason: a.skip })),
      ids: rows.map(row => row.id) });
  }));

  function finishResponse(plan, actor) {
    const review = [];
    if (!plan.resolve) return review;
    const affected = new Set();
    const allowlist = getSettings().allowlist_ips;
    const now = nowIso();
    transaction(() => {
      for (const item of plan.alerts) {
        const { row, targets } = item;
        if (item.closed) continue;
        const alert = eligibleAlert.get(row.id);
        let reason = item.skip || targets.find(t => t.error)?.error;
        if (!alert) reason = 'Инцидент уже закрыт или удалён';
        if (!reason) reason = reviewReason(row, targets.map(t => t.id), allowlist);
        if (!reason && !targets.every(t => currentBlock.get(t.id, t.ip, now))) reason = 'Блокировка уже снята';
        if (!reason && !plan.resolveExisting && targets.every(t => t.state === 'existing')) {
          reason = 'IP уже был заблокирован ранее — решение оставлено оператору';
        }
        if (reason) {
          review.push({ id: row.id, ip: row.src_ip, reason });
          continue;
        }
        db.prepare("UPDATE plg_sirena_alerts SET status = 'resolved', updated_at = ? WHERE id = ?").run(now, row.id);
        const action = `Блокировка ${row.src_ip} подтверждена на нодах: ${targets.map(t => t.name).join(', ')}. Инцидент закрыт.`;
        db.prepare('INSERT INTO plg_sirena_responses (alert_id, actor, action, created_at) VALUES (?, ?, ?, ?)').run(row.id, actor, action, now);
        recordAuditAction(row.id, actor, 'ssh_response_resolve', action, now);
        affected.add(row.server_id);
        item.closed = true;
      }
      for (const id of affected) refreshNodeCounters(id);
    });
    notifyLive();
    return review;
  }

  // One short request per node batch: progress survives a lost HTTP reply, and
  // a retry never replays successful node/IP pairs.
  router.post('/response/ssh-step', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const actor = req.user?.username || 'admin';
    const plan = plans.get(actor);
    if (!plan || plan.token !== req.body?.token || plan.expires < Date.now()) {
      throw new HttpError(409, 'Предпросмотр устарел. Откройте его заново.');
    }
    if (plan.busy || migration.isBackgroundPaused()) throw new HttpError(409, 'Операция временно недоступна');
    if (plan.duration === undefined) {
      if (![0, 60, 1440, 10080].includes(req.body.duration_min)) throw new HttpError(400, 'Выберите срок блокировки');
      plan.duration = req.body.duration_min;
      plan.resolve = req.body.resolve !== false;
      plan.resolveExisting = req.body.resolve_existing !== false;
    }
    if (req.body.retry === true && plan.review) {
      for (const t of plan.tasks) {
        if (t.state === 'failed') { t.state = 'pending'; delete t.error; }
      }
      plan.review = null;
    }
    plan.busy = true;
    try {
      const pending = plan.tasks.filter(t => t.state === 'pending');
      if (pending.length) {
        const id = pending[0].id;
        const batch = pending.filter(t => t.id === id).slice(0, 32);
        try {
          await ssh.runExclusive(id, async () => {
            const server = loadLocalServer(id);
            if (!db.prepare('SELECT 1 FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(id)) {
              throw new HttpError(409, 'Агент не установлен');
            }
            const allowlist = getSettings().allowlist_ips;
            const ready = batch.filter(t => {
              for (const row of t.sources) {
                if (!eligibleAlert.get(row.id)) t.error = 'Инцидент уже закрыт';
                else t.error ||= reviewReason(row, [row.server_id, id], allowlist);
              }
              if (t.error) t.state = 'skipped';
              return !t.error;
            });
            if (!ready.length) return;
            const result = await blockTargets(server, ready.map(t => t.ip), plan.duration, 'Перебор SSH', actor);
            for (const t of ready) Object.assign(t, result.get(t.ip));
            logEvent('info', `Сирена: ${actor}, подтверждено блокировок: ${ready.filter(t => !t.error).length} из ${ready.length}`, id);
          });
        } catch (err) {
          for (const t of pending) {
            if (t.id === id && t.state === 'pending') {
              t.state = 'failed';
              t.error = sanitizeSingleLine(err.message || 'Нода недоступна');
            }
          }
        }
      }
      plan.expires = Date.now() + 600000;
      const count = state => plan.tasks.filter(t => t.state === state).length;
      const remaining = count('pending');
      if (!remaining && !plan.review) plan.review = finishResponse(plan, actor);
      res.json({ remaining, total: plan.tasks.length, blocked: count('blocked'), existing: count('existing'),
        failed: count('failed'), resolved: plan.alerts.filter(a => a.closed).length, review: plan.review,
        errors: remaining ? [] : plan.tasks.filter(t => t.error).map(t => ({ name: t.name, ip: t.ip, reason: t.error })) });
    } finally {
      plan.busy = false;
    }
  }));

  router.post('/response/block-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IPv4 или IPv6 адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Нельзя заблокировать непубличный/инфраструктурный IP или адрес из белого списка панели');
    }

    const reason = String(req.body?.reason || 'Ручная блокировка из Сирены').trim().slice(0, 240);
    const durationMin = req.body?.duration_min ? clampInt(req.body.duration_min, 1, 525600, 0) : 0;

    let targets = [];
    if (req.body?.all_nodes) {
      targets = db.prepare(`
        SELECT s.* FROM servers s
        JOIN plg_sirena_nodes n ON n.server_id = s.id
        WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      `).all();
      if (targets.length === 0) throw new HttpError(400, 'Нет нод с установленным агентом Сирена');
    } else {
      const serverId = parseId(req.body?.server_id);
      targets = [loadLocalServer(serverId)];
    }

    const actor = operatorActor(req);
    let blockedNodes = 0;
    const errors = [];
    for (const srv of targets) {
      try {
        const result = await ssh.runExclusive(srv.id, () =>
          blockTargets(srv, [ip], durationMin, reason, actor));
        if (result.get(ip).error) throw new Error(result.get(ip).error);
        blockedNodes++;
        recordAuditAction(null, actor, 'block_ip', `Заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`);
        logEvent('warn', `Сирена: заблокирован IP ${ip} на ноде «${srv.name}» (${reason})`, srv.id);
      } catch (err) {
        errors.push({ server_id: srv.id, name: srv.name, error: err instanceof Error ? err.message : String(err) });
      }
    }

    if (blockedNodes === 0 && errors.length > 0) {
      throw new HttpError(502, errors[0].error);
    }
    notifyLive();
    res.json({ ok: true, blocked_nodes: blockedNodes, errors });
  }));

  router.post('/response/unblock-ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Укажите корректный IP-адрес');
    const serverId = parseId(req.body?.server_id);
    const server = loadLocalServer(serverId);

    await ssh.runExclusive(server.id, async () => {
      const row = db.prepare('SELECT * FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
      if (!row) throw new HttpError(409, 'Активная блокировка не найдена');
      await releaseBlock(server, row, operatorActor(req), 'Снята');
    });
    logEvent('info', `Сирена: разблокирован IP ${ip} на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true });
  }));

  router.post('/response/kill-pid', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const pid = Number(req.body?.pid);
    if (!Number.isInteger(pid) || pid <= 1) {
      throw new HttpError(400, 'Некорректный PID процесса');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-pid', SIRENA_TARGET_PID: String(pid) }, 20000)
    );
    const trimmedOut = output.trim();
    const procMatch = trimmedOut.match(/KILLED_PID:\d+:([^:\r\n]*):([^\r\n]*)/);
    const procMeta = procMatch ? ` (${procMatch[1]}, ${procMatch[2]})` : '';
    recordAuditAction(null, operatorActor(req), 'kill_pid', `Завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершён процесс PID ${pid}${procMeta} на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: trimmedOut });
  }));

  router.post('/response/kill-ssh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = parseId(req.body?.server_id);
    const srcIp = req.body?.src_ip ? String(req.body.src_ip).trim() : '';
    const username = req.body?.username ? String(req.body.username).trim() : '';
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    if (username && !/^[a-zA-Z0-9._-]{1,64}$/.test(username)) {
      throw new HttpError(400, 'Некорректное имя пользователя');
    }
    if (!srcIp && !username) {
      throw new HttpError(400, 'Укажите IP или имя пользователя для завершения SSH-сессий');
    }
    const server = loadLocalServer(serverId);
    const output = await ssh.runExclusive(server.id, async () =>
      runNodeScript(server, { SIRENA_MODE: 'kill-ssh', SIRENA_TARGET_IP: srcIp, SIRENA_TARGET_USER: username }, 20000)
    );
    recordAuditAction(null, operatorActor(req), 'kill_ssh', `Завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`);
    logEvent('warn', `Сирена: завершены SSH-сессии (${srcIp || username}) на ноде «${server.name}»`, server.id);
    res.json({ ok: true, output: output.trim() });
  }));

  router.get('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(getSettings());
  }));

  router.put('/settings', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const updated = saveSettings(req.body || {});
    const servers = db.prepare(`
      SELECT s.* FROM servers s JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
    `).all();
    const failed = [];
    for (const server of servers) {
      try {
        await ssh.runExclusive(server.id, async () => {
          const node = db.prepare('SELECT modules_json FROM plg_sirena_nodes WHERE server_id = ? AND installed = 1').get(server.id);
          if (!node) return;
          const config = await agentConfig(server, normalizeModules(parseJsonSafe(node.modules_json, {})));
          const stdout = await runNodeScript(server, { SIRENA_MODE: 'configure' }, 30000, { config });
          if (!readAgentReply(stdout).running) throw new HttpError(502, 'Агент Сирены не запущен');
        });
      } catch (err) {
        failed.push(server.name);
        logEvent('error', `Не удалось применить настройки Сирены на ноде «${server.name}»: ${err.message}`, server.id);
      }
    }
    notifyLive();
    res.json({ ...updated, failed_nodes: failed });
  }));

  router.get('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT e.*, s.name AS server_name
      FROM plg_sirena_exclusions e
      LEFT JOIN servers s ON s.id = e.server_id
      ORDER BY e.id DESC
    `).all();
    res.json({ exclusions: rows });
  }));

  function validateExclusionInput(input, existing = null) {
    const b = input || {};
    const has = key => Object.hasOwn(b, key);
    const pick = (key, fallback) => has(key) ? b[key] : fallback;
    const text = (key, max) => {
      const value = pick(key, existing?.[key] ?? null);
      return value ? String(value).trim().slice(0, max) : null;
    };
    const nameValue = pick('name', existing?.name ?? 'Правило исключения');
    const name = String(nameValue || '').trim().slice(0, 120) || 'Правило исключения';
    const actionValue = pick('action', existing?.action ?? 'suppress_alerts');
    if (!['suppress_alerts', 'drop_event'].includes(actionValue)) throw new HttpError(400, 'Недопустимое действие исключения');
    const serverValue = pick('server_id', existing?.server_id ?? null);
    let serverId = null;
    if (serverValue !== null && serverValue !== undefined && serverValue !== '') {
      serverId = parseId(serverValue);
      if (!Number.isSafeInteger(serverId) || serverId <= 0) throw new HttpError(400, 'Некорректная нода исключения');
    }
    const categoryValue = text('category', 64);
    if (categoryValue && !VALID_CATEGORIES.has(categoryValue)) throw new HttpError(400, 'Некорректная категория исключения');
    const srcIpValue = text('src_ip', 80);
    const srcIp = srcIpValue ? sirenaNormalizeIpOrCidr(srcIpValue) : null;
    if (srcIpValue && !srcIp) throw new HttpError(400, 'Некорректный IP или подсеть в правиле исключения');
    const result = {
      name,
      action: actionValue,
      server_id: serverId,
      rule_id: text('rule_id', 64),
      category: categoryValue,
      event_type: text('event_type', 64),
      src_ip: srcIp,
      username: text('username', 64),
      process_name: text('process_name', 120),
      cmdline_contains: text('cmdline_contains', 240),
      file_path_contains: text('file_path_contains', 240),
      title_contains: text('title_contains', 240),
      enabled: has('enabled') ? (b.enabled ? 1 : 0) : (existing?.enabled ?? 1),
    };
    if (has('expires_days')) {
      if (b.expires_days === null) result.expires_at = null;
      else {
        const days = Number(b.expires_days);
        if (!Number.isInteger(days) || days < 1 || days > 365) throw new HttpError(400, 'Срок исключения — от 1 до 365 дней');
        result.expires_at = new Date(Date.now() + days * 86400000).toISOString();
      }
    } else result.expires_at = existing?.expires_at ?? null;
    if (!result.rule_id && !result.category && !result.event_type && !result.src_ip && !result.username && !result.process_name
      && !result.cmdline_contains && !result.file_path_contains && !result.title_contains) {
      throw new HttpError(400, 'Укажите хотя бы один критерий исключения (правило, IP, процесс, путь, команда или текст)');
    }
    return result;
  }

  const incidentEvents = db.prepare(`SELECT e.* FROM plg_sirena_alert_events ae
    JOIN plg_sirena_events e ON e.id = ae.event_id WHERE ae.alert_id = ? ORDER BY e.id`);
  function exclusionMatchesIncident(ex, alert) {
    if (exclusionMatches(ex, alert.server_id, alert, alert.rule_id)) return true;
    const rows = incidentEvents.all(alert.id);
    return rows.length > 0 && rows.every(ev => exclusionMatches(ex, ev.server_id, ev, alert.rule_id));
  }

  function openIncidents() {
    const closed = CLOSED_ALERT_STATUSES.map(() => '?').join(',');
    return db.prepare(`SELECT * FROM plg_sirena_alerts WHERE status NOT IN (${closed})`).all(...CLOSED_ALERT_STATUSES);
  }

  function closeIncidentsByExclusion(ex, actor, stamp) {
    let resolvedAlerts = 0;
    const affectedServers = new Set();
    for (const alert of openIncidents()) {
      if (!exclusionMatchesIncident(ex, alert)) continue;
      const note = `Закрыт правилом исключения «${ex.name}».`;
      const changed = db.prepare("UPDATE plg_sirena_alerts SET status='resolved', resolution_note=?, updated_at=? WHERE id=?")
        .run(note, stamp, alert.id).changes;
      if (!changed) continue;
      recordAuditAction(alert.id, actor, 'exclusion_resolve',
        incidentAuditDetail(alert, alert.status, 'resolved', `Применено правило исключения «${ex.name}»`), stamp);
      affectedServers.add(alert.server_id);
      resolvedAlerts++;
    }
    for (const sid of affectedServers) refreshNodeCounters(sid);
    return resolvedAlerts;
  }

  router.post('/exclusions/preview', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const candidate = validateExclusionInput({ ...(req.body || {}), name: req.body?.name || 'Предварительная проверка' });
    const rows = openIncidents().filter(alert => exclusionMatchesIncident(candidate, alert));
    res.json({
      matches: rows.length,
      critical: rows.filter(alert => alert.severity === 'critical').length,
      samples: rows.slice(0, 5).map(alert => ({
        id: alert.id, title: alert.title, severity: alert.severity, status: alert.status,
        server_id: alert.server_id, src_ip: alert.src_ip, rule_id: alert.rule_id,
      })),
    });
  }));

  router.post('/exclusions', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const data = validateExclusionInput(req.body || {});
    const now = nowIso();
    const actor = operatorActor(req);
    let created, resolvedAlerts = 0;
    transaction(() => {
      const ins = db.prepare(`
        INSERT INTO plg_sirena_exclusions
          (name, action, server_id, rule_id, category, event_type, src_ip, username, process_name, cmdline_contains, file_path_contains, title_contains, enabled, hit_count, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
      `).run(data.name, data.action, data.server_id, data.rule_id, data.category, data.event_type, data.src_ip,
        data.username, data.process_name, data.cmdline_contains, data.file_path_contains, data.title_contains,
        data.enabled, data.expires_at, now);
      created = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(ins.lastInsertRowid);
      if (req.body?.resolve_matching !== false) resolvedAlerts = closeIncidentsByExclusion(created, actor, now);
    });

    logEvent('info', `Сирена: добавлено исключение «${data.name}» (закрыто инцидентов: ${resolvedAlerts})`, data.server_id || undefined);
    notifyLive();
    res.json({ ok: true, exclusion: created, resolved_alerts: resolvedAlerts });
  }));

  router.patch('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const ex = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id);
    if (!ex) throw new HttpError(404, 'Правило исключения не найдено');
    const data = validateExclusionInput(req.body || {}, ex);
    const now = nowIso();
    let updated, resolvedAlerts = 0;
    transaction(() => {
      db.prepare(`UPDATE plg_sirena_exclusions SET name=?, action=?, server_id=?, rule_id=?, category=?, event_type=?, src_ip=?,
        username=?, process_name=?, cmdline_contains=?, file_path_contains=?, title_contains=?, enabled=?, expires_at=? WHERE id=?`)
        .run(data.name, data.action, data.server_id, data.rule_id, data.category, data.event_type, data.src_ip,
          data.username, data.process_name, data.cmdline_contains, data.file_path_contains, data.title_contains,
          data.enabled, data.expires_at, id);
      updated = db.prepare('SELECT * FROM plg_sirena_exclusions WHERE id = ?').get(id);
      if (req.body?.resolve_matching === true) resolvedAlerts = closeIncidentsByExclusion(updated, operatorActor(req), now);
    });
    notifyLive();
    res.json({ ok: true, exclusion: updated, resolved_alerts: resolvedAlerts });
  }));

  router.delete('/exclusions/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const info = db.prepare('DELETE FROM plg_sirena_exclusions WHERE id = ?').run(id);
    if (!info.changes) throw new HttpError(404, 'Правило исключения не найдено');
    notifyLive();
    res.json({ ok: true });
  }));

  // ---- Порты нод (v1.4.0) ----

  function getPanelKnownPorts(serverId) {
    const known = new Set();
    const srv = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    try {
      if (typeof ctx.getUsedPorts === 'function') {
        const used = ctx.getUsedPorts(srv || { id: serverId });
        if (used instanceof Set) {
          for (const p of used) {
            const numPort = Number(p);
            if (Number.isInteger(numPort) && numPort > 0) {
              known.add(`tcp:${numPort}`);
              known.add(`udp:${numPort}`);
            }
          }
        } else if (Array.isArray(used)) {
          for (const item of used) {
            if (typeof item === 'number') {
              known.add(`tcp:${item}`);
              known.add(`udp:${item}`);
            } else if (item && typeof item === 'object' && item.port) {
              const p = Number(item.port);
              const proto = String(item.protocol || '').toLowerCase();
              if (proto === 'tcp' || proto === 'udp') known.add(`${proto}:${p}`);
              else { known.add(`tcp:${p}`); known.add(`udp:${p}`); }
            }
          }
        } else if (used && typeof used === 'object') {
          for (const proto of ['tcp', 'udp']) {
            if (Array.isArray(used[proto])) {
              for (const p of used[proto]) known.add(`${proto}:${Number(p)}`);
            }
          }
        }
      }
    } catch {
      // не ломаем список портов, если lifecycle API недоступен
    }
    if (srv?.ssh_port) known.add(`tcp:${Number(srv.ssh_port)}`);
    else known.add('tcp:22');
    return known;
  }

  async function scanNodePorts(server) {
    return ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'ports' }, 30000);
      const raw = extractMarked(stdout, PORTS_START, PORTS_END);
      const data = parseJsonSafe(raw, null);
      if (!data || !Array.isArray(data.ports)) {
        throw new HttpError(502, `Некорректный ответ сканирования портов от ноды «${server.name}»`);
      }
      const now = nowIso();
      transaction(() => {
        const existing = new Map(
          db.prepare('SELECT protocol, bind_addr, port, first_seen_at FROM plg_sirena_node_ports WHERE server_id = ?')
            .all(server.id)
            .map((r) => [`${r.protocol}:${r.bind_addr}:${r.port}`, r.first_seen_at])
        );
        db.prepare('DELETE FROM plg_sirena_node_ports WHERE server_id = ?').run(server.id);
        const ins = db.prepare(`
          INSERT INTO plg_sirena_node_ports
            (server_id, protocol, bind_addr, port, pid, process_name, cmdline, docker_container, external, first_seen_at, last_seen_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        const seen = new Set();
        for (const p of data.ports) {
          const proto = p?.protocol === 'udp' ? 'udp' : 'tcp';
          const port = Number(p?.port);
          if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
          const bindAddr = sanitizeSingleLine(p?.bind_addr || '*', 80) || '*';
          const key = `${proto}:${bindAddr}:${port}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const pid = Number.isInteger(Number(p?.pid)) && Number(p.pid) > 0 ? Number(p.pid) : null;
          ins.run(
            server.id,
            proto,
            bindAddr,
            port,
            pid,
            sanitizeSingleLine(p?.process_name || '', 120),
            sanitizeSingleLine(p?.cmdline || '', 260),
            sanitizeSingleLine(p?.docker_container || '', 120),
            p?.external ? 1 : 0,
            existing.get(key) || now,
            now,
          );
        }
      });
      return { server_id: server.id, count: data.ports.length, scanned_at: now };
    });
  }

  router.get('/ports', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const serverId = req.query.server_id ? Number(req.query.server_id) : null;
    const protocol = ['tcp', 'udp'].includes(String(req.query.protocol || '')) ? String(req.query.protocol) : null;
    const classificationFilter = String(req.query.classification || '');
    const q = String(req.query.q || '').trim().toLowerCase();

    const where = [];
    const params = [];
    if (serverId && Number.isInteger(serverId) && serverId > 0) {
      where.push('p.server_id = ?');
      params.push(serverId);
    }
    if (protocol) {
      where.push('p.protocol = ?');
      params.push(protocol);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`
      SELECT p.*, s.name AS server_name, s.host AS server_host
      FROM plg_sirena_node_ports p
      LEFT JOIN servers s ON s.id = p.server_id
      ${whereSql}
      ORDER BY p.external DESC, p.port ASC, p.server_id ASC
    `).all(...params);

    const baselines = db.prepare('SELECT * FROM plg_sirena_port_baselines').all();
    const baselineMap = new Map(baselines.map((b) => [`${b.server_id}:${b.protocol}:${b.port}`, b]));
    const knownByServer = new Map();

    const enriched = rows.map((r) => {
      if (!knownByServer.has(r.server_id)) knownByServer.set(r.server_id, getPanelKnownPorts(r.server_id));
      const known = knownByServer.get(r.server_id);
      const bKey = `${r.server_id}:${r.protocol}:${r.port}`;
      const baseline = baselineMap.get(bKey) || null;
      let classification = 'local';
      if (baseline) classification = 'baseline';
      else if (known.has(`${r.protocol}:${r.port}`)) classification = 'panel';
      else if (r.external) classification = 'unexpected';
      return {
        ...r,
        external: Boolean(r.external),
        classification,
        baseline_id: baseline?.id || null,
        baseline_comment: baseline?.comment || '',
      };
    });

    const summary = {
      total: enriched.length,
      external: enriched.filter((r) => r.external).length,
      unexpected: enriched.filter((r) => r.classification === 'unexpected').length,
      panel: enriched.filter((r) => r.classification === 'panel').length,
      baseline: enriched.filter((r) => r.classification === 'baseline').length,
    };

    const filtered = enriched.filter((r) => {
      if (classificationFilter && r.classification !== classificationFilter) return false;
      if (q) {
        const hay = `${r.port} ${r.protocol} ${r.bind_addr} ${r.process_name} ${r.cmdline} ${r.docker_container} ${r.server_name || ''} ${r.baseline_comment}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    res.json({ ports: filtered, summary, baselines });
  }));

  router.post('/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodePorts(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, scanned: results.length, results, errors });
  }));

  router.post('/nodes/:id/ports/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodePorts(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/ports/baseline', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    loadLocalServer(serverId);
    const protocol = b.protocol === 'udp' ? 'udp' : 'tcp';
    const port = Number(b.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HttpError(400, 'Некорректный номер порта');
    }
    const processName = sanitizeSingleLine(b.process_name || '', 120);
    const comment = sanitizeSingleLine(b.comment || '', 240);
    const now = nowIso();
    const actor = operatorActor(req);
    db.prepare(`
      INSERT INTO plg_sirena_port_baselines (server_id, protocol, port, process_name, comment, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(server_id, protocol, port) DO UPDATE SET
        process_name = excluded.process_name,
        comment = excluded.comment,
        created_by = excluded.created_by
    `).run(serverId, protocol, port, processName, comment, actor, now);
    const row = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE server_id = ? AND protocol = ? AND port = ?').get(serverId, protocol, port);
    recordAuditAction(null, actor, 'port_baseline_add', `Одобрен порт ${protocol.toUpperCase()}/${port} на ноде #${serverId}${comment ? `: ${comment}` : ''}`, now);
    notifyLive();
    res.json({ ok: true, baseline: row });
  }));

  router.delete('/ports/baseline/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_port_baselines WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Запись baseline не найдена');
    db.prepare('DELETE FROM plg_sirena_port_baselines WHERE id = ?').run(id);
    recordAuditAction(null, operatorActor(req), 'port_baseline_remove', `Снято одобрение порта ${existing.protocol.toUpperCase()}/${existing.port} на ноде #${existing.server_id}`);
    notifyLive();
    res.json({ ok: true });
  }));

  // ---- Опциональный Fail2ban на нодах (v1.4.0) ----

  async function refreshStaleFail2ban() {
    if (stopped || migration.isBackgroundPaused() || store.paused()) return null;
    const nodes = db.prepare(`SELECT s.* FROM servers s JOIN plg_sirena_nodes n ON n.server_id=s.id
      WHERE n.installed=1 AND s.remote_panel_id IS NULL ORDER BY s.id`).all();
    const nowMs = Date.now();
    const candidates = [];
    for (const server of nodes) {
      const snap = fail2ban.snapshot(server.id);
      const checked = Date.parse(snap?.last_checked_at || 0) || 0;
      const slow = !snap || !snap.installed || snap.last_error;
      const due = nowMs - checked >= (slow ? 30 * 60000 : 10 * 60000);
      if (due) candidates.push({ server, checked });
    }
    candidates.sort((a, b) => a.checked - b.checked || a.server.id - b.server.id);
    const item = candidates[0];
    if (!item) return null;
    const server = item.server;
    return ssh.runExclusive(server.id, async () => {
      try {
        const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
        const parsed = parseFail2banReply(stdout, server.name);
        saveFail2banSnapshot(server.id, parsed);
        return parsed;
      } catch (err) {
        saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        return null;
      }
    });
  }

  function saveFail2banSnapshot(serverId, data, error = null) {
    const now = nowIso();
    if (error) {
      db.prepare(`
        INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
        VALUES (?, 0, 0, '', '{}', '[]', ?, ?)
        ON CONFLICT(server_id) DO UPDATE SET last_checked_at = excluded.last_checked_at, last_error = excluded.last_error
      `).run(serverId, now, sanitizeSingleLine(error, 300));
      return;
    }
    db.prepare(`
      INSERT INTO plg_sirena_node_fail2ban (server_id, installed, running, version, config_json, jails_json, last_checked_at, last_error)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(server_id) DO UPDATE SET
        installed = excluded.installed,
        running = excluded.running,
        version = excluded.version,
        config_json = excluded.config_json,
        jails_json = excluded.jails_json,
        last_checked_at = excluded.last_checked_at,
        last_error = NULL
    `).run(
      serverId,
      data.installed ? 1 : 0,
      data.running ? 1 : 0,
      sanitizeSingleLine(data.version || '', 80),
      JSON.stringify(data.config || {}),
      JSON.stringify(Array.isArray(data.jails) ? data.jails : []),
      now,
    );
    autoCloseFail2ban(serverId);
  }

  function parseFail2banReply(stdout, serverName) {
    const raw = extractMarked(stdout, FAIL2BAN_START, FAIL2BAN_END);
    const data = parseJsonSafe(raw, null);
    if (!data || typeof data.installed !== 'boolean') {
      throw new HttpError(502, `Некорректный ответ Fail2ban от ноды «${serverName}»`);
    }
    return data;
  }

  function fail2banNodeView(server, st) {
    const row = st ? { ...st, jails: parseJsonSafe(st.jails_json || '[]', []), config: parseJsonSafe(st.config_json || '{}', {}) } : null;
    const jails = Array.isArray(row?.jails) ? row.jails : [];
    const sshJails = row ? fail2ban.sshJails(row) : [];
    let state = 'not_checked';
    if (row) {
      if (!row.installed) state = 'not_installed';
      else if (!row.running) state = 'stopped';
      else if (!sshJails.length) state = 'no_ssh_jail';
      else state = 'active';
    }
    const checkedMs = Date.parse(row?.last_checked_at || 0) || 0;
    const ageSec = checkedMs ? Math.max(0, Math.floor((Date.now() - checkedMs) / 1000)) : null;
    const fresh = fail2ban.fresh(row);
    const partialJails = jails.filter(j => Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0));
    const partial = partialJails.length > 0;
    let reason = '';
    if (row?.last_error) reason = 'Последняя проверка Fail2ban завершилась ошибкой';
    else if (state === 'not_checked') reason = 'Состояние Fail2ban ещё не проверялось';
    else if (state === 'not_installed') reason = 'Fail2ban не установлен';
    else if (state === 'stopped') reason = 'Служба Fail2ban остановлена';
    else if (state === 'no_ssh_jail') reason = 'Нет активного SSH jail';
    else if (!fresh) reason = 'Данные Fail2ban устарели';
    const config = row?.config || {};
    const bannedNow = jails.reduce((acc, j) => acc + Number(j?.currently_banned || 0), 0);
    const bannedTotal = jails.reduce((acc, j) => acc + Number(j?.total_banned || 0), 0);
    const bans = jails.flatMap(j => (Array.isArray(j?.banned_ips) ? j.banned_ips : []).map(ip => ({
      ip, jail: j?.name || '', server_id: server.id, server_name: server.name,
      partial: Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0),
    })));
    return {
      server_id: server.id,
      name: server.name,
      host: server.host,
      server_status: server.server_status,
      installed: Boolean(row?.installed),
      running: Boolean(row?.running),
      version: row?.version || '',
      config,
      jails: jails.map(j => ({ ...j, partial: Number(j?.currently_banned || 0) > (Array.isArray(j?.banned_ips) ? j.banned_ips.length : 0) })),
      state,
      reason,
      ssh_jail: sshJails.length > 0,
      blocking: state === 'active',
      managed: Boolean(config.managed),
      maxretry: config.maxretry ?? null,
      findtime: config.findtime ?? null,
      bantime: config.bantime ?? null,
      banned_now: bannedNow,
      banned_total: bannedTotal,
      banned_listed: bans.length,
      partial,
      partial_jails: partialJails.map(j => j?.name || ''),
      bans,
      fresh,
      stale: !fresh,
      age_sec: ageSec,
      last_checked_at: row?.last_checked_at || null,
      last_error: row?.last_error || null,
    };
  }

  function fail2banFleet() {
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const states = new Map(db.prepare('SELECT * FROM plg_sirena_node_fail2ban').all().map((r) => [r.server_id, r]));
    const items = servers.map(server => fail2banNodeView(server, states.get(server.id)));
    const totals = {
      active: 0, not_installed: 0, stopped: 0, no_ssh_jail: 0, not_checked: 0,
      banned_now: 0, prevented: fail2ban.stats().prevented, errors: 0, nodes: items.length,
    };
    for (const item of items) {
      if (item.last_error) {
        totals.not_checked++;
        totals.errors++;
      } else if (item.state in totals) totals[item.state]++;
      totals.banned_now += item.banned_now;
    }
    return { nodes: items, totals };
  }

  router.get('/fail2ban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    res.json(fail2banFleet());
  }));

  router.post('/nodes/:id/fail2ban/refresh', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const data = await ssh.runExclusive(server.id, async () => {
      try {
        const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-status' }, 30000);
        const parsed = parseFail2banReply(stdout, server.name);
        saveFail2banSnapshot(server.id, parsed);
        return parsed;
      } catch (err) {
        saveFail2banSnapshot(server.id, null, err instanceof Error ? err.message : String(err));
        throw err;
      }
    });
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/configure', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const b = req.body || {};
    const settings = getSettings();
    const panelIp = await detectPanelClientIp(server);
    const extraIgnore = Array.isArray(b.ignoreip) ? b.ignoreip.map((x) => String(x || '').trim()).filter((x) => isIP(x)) : [];
    const ignoreip = [...new Set([...settings.allowlist_ips, ...(panelIp ? [panelIp] : []), ...extraIgnore])];
    const banaction = ['nftables-multiport', 'iptables-multiport', 'ufw'].includes(String(b.banaction || ''))
      ? String(b.banaction)
      : '';
    const sshPort = Number.isInteger(Number(server.ssh_port)) && Number(server.ssh_port) > 0 ? Number(server.ssh_port) : 22;
    const payload = {
      bantime: clampInt(b.bantime, 60, 2592000, 3600),
      findtime: clampInt(b.findtime, 60, 86400, 600),
      maxretry: clampInt(b.maxretry, 2, 50, 5),
      bantime_increment: b.bantime_increment !== false,
      banaction,
      ignoreip,
      sshd_enabled: b.sshd_enabled !== false,
      sshd_port: clampInt(b.sshd_port, 1, 65535, sshPort),
      recidive_enabled: Boolean(b.recidive_enabled),
      nginx_enabled: Boolean(b.nginx_enabled),
    };
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'fail2ban-install' }, 180000, payload);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_configure', `Настроен Fail2ban на ноде «${server.name}» (maxretry=${payload.maxretry}, bantime=${payload.bantime}s)`);
    logEvent('info', `Сирена: настроен Fail2ban на ноде «${server.name}»`, server.id);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/unban', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const jail = String(req.body?.jail || '').trim();
    const ip = String(req.body?.ip || '').trim();
    if (!/^[a-z0-9_-]{1,40}$/i.test(jail)) throw new HttpError(400, 'Некорректное имя jail');
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-unban',
        SIRENA_F2B_JAIL: jail,
        SIRENA_TARGET_IP: ip,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_unban', `Снят бан Fail2ban для ${ip} в jail ${jail} на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  router.post('/nodes/:id/fail2ban/remove', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const stopService = req.body?.stop_service ? '1' : '0';
    const data = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'fail2ban-remove',
        SIRENA_F2B_STOP: stopService,
      }, 30000);
      const parsed = parseFail2banReply(stdout, server.name);
      saveFail2banSnapshot(server.id, parsed);
      return parsed;
    });
    recordAuditAction(null, operatorActor(req), 'fail2ban_remove', `Удалён конфиг Fail2ban Сирены на ноде «${server.name}»`);
    notifyLive();
    res.json({ ok: true, fail2ban: data });
  }));

  // ---- Аудит гигиены безопасности нод (Hardening Score) ----

  async function scanNodeHygiene(server, schedule = null) {
    const result = await ssh.runExclusive(server.id, async () => {
      // До выхода из очереди перенос может приостановить опрос, а оператор — изменить расписание.
      if (schedule && (migration.isBackgroundPaused() ||
          !db.prepare('UPDATE plg_sirena_audit_policy SET next_at=? WHERE server_id=? AND next_at=? AND hours=?')
            .run(schedule.next, server.id, schedule.due, schedule.hours).changes)) return null;
      const stdout = await runNodeScript(server, { SIRENA_MODE: 'hygiene' }, 45000);
      const data = parseJsonSafe(extractMarked(stdout, HYGIENE_START, HYGIENE_END), null);
      if (!Number.isInteger(data?.score) || !Number.isInteger(data.max_score) || data.score < 0 ||
          data.score > data.max_score || data.max_score < 1 || data.max_score > 1000 ||
          !Array.isArray(data.checks) || !data.checks.length || data.checks.length > 100 ||
          !data.checks.every(c => c && typeof c.title === 'string' && ['pass','warn','fail'].includes(c.status))) {
        throw new HttpError(502, `Некорректный ответ аудита безопасности от ноды «${server.name}»`);
      }
      const now = nowIso();
      const { score, max_score, checks } = data;
      const normalized = Math.round(score * 100 / max_score);
      const previous = db.prepare('SELECT * FROM plg_sirena_node_hygiene WHERE server_id=?').get(server.id);
      const baseline = {
        ...db.prepare('SELECT * FROM plg_sirena_audit_baseline WHERE server_id=?').get(server.id),
        ...db.prepare('SELECT * FROM plg_sirena_collector_baseline WHERE server_id=?').get(server.id),
      };
      const policy = db.prepare('SELECT * FROM plg_sirena_audit_policy WHERE server_id=?').get(server.id);
      const delta = previous?.max_score > 0 ? normalized - Math.round(previous.score * 100 / previous.max_score) : null;
      const changes = [];
      const hashes = {};
      for (const [key,label] of [['ssh','SSH'],['firewall','Firewall'],['collector','Настройки Сирены'],['unit','Служба Сирены']]) {
        const value = data.snapshots?.[key];
        hashes[key] = typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
        if (baseline?.[key] && hashes[key] && baseline[key] !== hashes[key]) changes.push(label + ' · изменена конфигурация');
      }
      const users = data.snapshots?.users;
      const validUsers = Array.isArray(users) && users.length > 0 && users.length <= 8192 &&
        users.every(u => typeof u === 'string' && u.length > 0 && u.length <= 128);
      if (validUsers && baseline?.users_json) {
        const old = new Set(parseJsonSafe(baseline.users_json, []));
        const added = users.filter(u => !old.has(u));
        if (added.length) changes.push('Новые локальные учётные записи · ' + added.slice(0, 10).join(', ') +
          (added.length > 10 ? ' и ещё ' + (added.length - 10) : ''));
      }
      const priorChecks = parseJsonSafe(previous?.checks_json,[]);
      for (const item of checks.filter(c => ['sirena_permissions','sirena_service','sirena_integrity','auditd_service','privileged_accounts','protected_hardlinks','protected_symlinks'].includes(c.id))) {
        const last = Array.isArray(priorChecks) && priorChecks.find(c => c?.id === item.id);
        if (last?.status !== item.status && (last || item.status !== 'pass')) {
          changes.push(sanitizeSingleLine(item.title,80) + ' · ' + (item.status === 'pass' ? 'восстановлено' : 'требуется проверка'));
        }
      }
      const source = schedule ? 'scheduled' : 'manual';
      const shouldNotify = policy?.drop_points > 0 && delta !== null && -delta >= policy.drop_points;
      let id;
      transaction(() => {
        db.prepare(`INSERT INTO plg_sirena_node_hygiene(server_id,score,max_score,checks_json,checked_at)
          VALUES(?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET score=excluded.score,max_score=excluded.max_score,
          checks_json=excluded.checks_json,checked_at=excluded.checked_at`).run(server.id,score,max_score,JSON.stringify(checks),now);
        db.prepare(`INSERT INTO plg_sirena_audit_baseline(server_id,ssh,firewall,users_json) VALUES(?,?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET ssh=COALESCE(excluded.ssh,ssh),firewall=COALESCE(excluded.firewall,firewall),
            users_json=COALESCE(excluded.users_json,users_json)`)
          .run(server.id,hashes.ssh,hashes.firewall,validUsers ? JSON.stringify(users) : null);
        db.prepare(`INSERT INTO plg_sirena_collector_baseline(server_id,collector,unit) VALUES(?,?,?)
          ON CONFLICT(server_id) DO UPDATE SET collector=COALESCE(excluded.collector,collector),unit=COALESCE(excluded.unit,unit)`)
          .run(server.id,hashes.collector,hashes.unit);
        id = db.prepare(`INSERT INTO plg_sirena_audit_history
          (server_id,score,checked_at,delta,changes_json,source,delivery) VALUES(?,?,?,?,?,?,?)`)
          .run(server.id,normalized,now,delta,JSON.stringify(changes),source,shouldNotify ? 'pending' : null).lastInsertRowid;
        db.prepare('UPDATE plg_sirena_audit_policy SET error=0 WHERE server_id=?').run(server.id);
        if (delta < 0 || changes.length) recordAuditAction(null, 'sirena', 'audit_change',
          `${server.name} · ${normalized}/100 · ${changes.join(', ')}`);
      });
      return { id, shouldNotify, server_id: server.id, score, max_score, checks, checked_at: now, changes, delta, normalized };
    });
    if (result?.shouldNotify) {
      let sent = false;
      try {
        sent = !migration.isBackgroundPaused() && await telegram.notify(
          `Сирена · снижение оценки\n${sanitizeSingleLine(server.name,80)} · ${result.normalized - result.delta} → ${result.normalized} из 100`) === true;
      } catch { /* Delivery status is recorded below. */ }
      db.prepare('UPDATE plg_sirena_audit_history SET delivery=? WHERE id=?').run(sent ? 'sent' : 'failed',result.id);
    }
    return result;
  }

  router.get('/hygiene', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT id, name, host, status AS server_status FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const rows = new Map(db.prepare('SELECT * FROM plg_sirena_node_hygiene').all().map((r) => [r.server_id, r]));
    res.json({
      nodes: servers.map((s) => {
        const h = rows.get(s.id);
        return {
          server_id: s.id,
          name: s.name,
          host: s.host,
          server_status: s.server_status,
          score: h ? Number(h.score) : null,
          max_score: h ? Number(h.max_score) : 100,
          checks: h ? parseJsonSafe(h.checks_json, []) : [],
          checked_at: h?.checked_at || null,
        };
      }),
    });
  }));

  router.post('/nodes/:id/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const server = loadLocalServer(parseId(req.params.id));
    const result = await scanNodeHygiene(server);
    notifyLive();
    res.json({ ok: true, ...result });
  }));

  router.post('/hygiene/scan', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const servers = db.prepare('SELECT * FROM servers WHERE remote_panel_id IS NULL ORDER BY id ASC').all();
    const results = [];
    const errors = [];
    for (const s of servers) {
      try {
        results.push(await scanNodeHygiene(s));
      } catch (err) {
        errors.push({ server_id: s.id, name: s.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    notifyLive();
    res.json({ ok: true, results, errors });
  }));

  // ---- Активное расследование инцидентов (Case Management, v1.4.0) ----

  function buildCasePayload(alertId) {
    const alert = db.prepare(`
      SELECT a.*, coalesce(s.name,a.server_label) AS server_name, s.host AS server_host
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.id = ?
    `).get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');

    const linkedEvents = studio.decorate(db.prepare(`
      SELECT e.*, s.name AS server_name, ae.link_source, ae.linked_at, ae.note AS link_note
      FROM plg_sirena_alert_events ae
      JOIN plg_sirena_events e ON e.id = ae.event_id
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE ae.alert_id = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 300
    `).all(alertId)).map((e) => ({
      ...e,
      details: parseJsonSafe(e.details_json || '{}', {}),
    }));

    // Если sample_event_id есть, но не попал в alert_events (старые данные) — подтянем
    if (alert.sample_event_id && !linkedEvents.some((e) => e.id === alert.sample_event_id)) {
      const sample = db.prepare(`
        SELECT e.*, s.name AS server_name
        FROM plg_sirena_events e
        LEFT JOIN servers s ON s.id = e.server_id
        WHERE e.id = ?
      `).get(alert.sample_event_id);
      if (sample) {
        linkedEvents.push({
          ...sample,
          details: parseJsonSafe(sample.details_json || '{}', {}),
          link_source: 'auto',
          linked_at: alert.first_seen_at,
          link_note: '',
        });
      }
    }

    const notes = db.prepare('SELECT * FROM plg_sirena_alert_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const responses = db.prepare('SELECT * FROM plg_sirena_responses WHERE alert_id = ? ORDER BY created_at DESC, id DESC').all(alertId);
    const audit = db.prepare('SELECT * FROM plg_sirena_audit_actions WHERE alert_id = ? ORDER BY created_at DESC, id DESC LIMIT 100').all(alertId);

    const activeBlock = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND server_id = ? AND ip = ?');

    // Агрегация IOC из карточки и всех привязанных событий
    const ips = new Set();
    const users = new Set();
    const processes = new Set();
    const files = new Set();
    const nodeMap = new Map();
    if (alert.server_id) nodeMap.set(alert.server_id, alert.server_name || `#${alert.server_id}`);
    if (alert.src_ip) ips.add(alert.src_ip);
    if (alert.username) users.add(alert.username);
    if (alert.process_name) processes.add(alert.process_name);
    for (const ev of linkedEvents) {
      if (ev.server_id) nodeMap.set(ev.server_id, ev.server_name || `#${ev.server_id}`);
      if (ev.src_ip) ips.add(ev.src_ip);
      if (ev.username) users.add(ev.username);
      if (ev.process_name) processes.add(ev.process_name);
      if (ev.file_path) files.add(ev.file_path);
    }

    const iocs = {
      ips: [...ips].map((ip) => ({ ip, blocked_on_node: Boolean(activeBlock.get(alert.server_id, ip)) })),
      nodes: [...nodeMap.entries()].map(([server_id, name]) => ({ server_id, name })),
      users: [...users],
      processes: [...processes],
      files: [...files].slice(0, 30),
    };

    // Единая хронология (события + заметки/triage + реагирование + аудит)
    const timeline = [
      ...linkedEvents.map((e) => ({
        ts: e.ts, end_ts:e.end_ts, ingested_at:e.ingested_at, context_note:e.context_note, origin:e.origin,
        kind: 'event',
        id: e.id,
        title: e.title,
        summary: e.summary,
        severity: e.severity,
        category: e.category,
        server_name: e.server_name,
        src_ip: e.src_ip,
        link_source: e.link_source,
      })),
      ...notes.map((n) => ({
        ts: n.created_at,
        kind: n.kind === 'triage' ? 'triage' : 'note',
        id: n.id,
        actor: n.actor,
        title: n.title || (n.kind === 'triage' ? 'Снапшот Triage' : 'Заметка аналитика'),
        summary: n.content,
      })),
      ...responses.map((r) => ({
        ts: r.created_at,
        kind: 'response',
        id: r.id,
        actor: r.actor,
        title: r.action,
        summary: '',
      })),
      ...audit.map((a) => ({
        ts: a.created_at,
        kind: 'audit',
        id: a.id,
        actor: a.actor,
        title: a.action,
        summary: a.detail,
      })),
    ].sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));

    // Умные подсказки связанных событий (не привязаны ещё, совпадают по IP/пользователю/ноде ±1ч)
    const linkedIds = new Set(linkedEvents.map((e) => e.id));
    const sugConds = [];
    const sugParams = [];
    if (alert.src_ip) {
      sugConds.push('e.src_ip = ?');
      sugParams.push(alert.src_ip);
    }
    if (alert.username) {
      sugConds.push('(e.server_id = ? AND e.username = ?)');
      sugParams.push(alert.server_id, alert.username);
    }
    const baseTime = Date.parse(alert.last_seen_at || alert.first_seen_at || nowIso()) || Date.now();
    const fromIso = new Date(baseTime - 3600 * 1000).toISOString();
    const toIso = new Date(baseTime + 3600 * 1000).toISOString();
    sugConds.push('(e.server_id = ? AND e.ts >= ? AND e.ts <= ?)');
    sugParams.push(alert.server_id, fromIso, toIso);

    const suggestedEvents = db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.src_ip, e.username, e.process_name
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE (${sugConds.join(' OR ')}) AND e.ts BETWEEN ? AND ?
        AND NOT EXISTS(SELECT 1 FROM plg_sirena_alert_events ae WHERE ae.alert_id=? AND ae.event_id=e.id)
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 40
    `).all(...sugParams,fromIso,toIso,alertId).filter((e) => !linkedIds.has(e.id)).slice(0, 20);

    const metadata=studio.evidence(alert);
    metadata.evidence.event_ids=alert.is_manual?[]:linkedEvents.filter(e=>e.link_source!=='manual').map(e=>e.id);
    metadata.evidence.complete &&= metadata.total_events===linkedEvents.length && (!alert.sample_event_id||linkedIds.has(alert.sample_event_id));
    return {
      ...metadata,
      alert: {
        ...alert,
        is_manual: Boolean(alert.is_manual),
        tags: parseJsonSafe(alert.tags_json || '[]', []),
        is_blocked: Boolean(alert.src_ip && activeBlock.get(alert.server_id, alert.src_ip)),
      },
      iocs,
      events: linkedEvents,
      notes,
      responses,
      audit,
      timeline,
      suggested_events: suggestedEvents,
    };
  }

  router.post('/alerts', asyncHandler(async (req, res) => {
    requireOperator(req);
    const b = req.body || {};
    const serverId = parseId(b.server_id);
    const server = loadLocalServer(serverId);
    const title = sanitizeSingleLine(b.title || '', 200);
    if (!title) throw new HttpError(400, 'Укажите заголовок инцидента');
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const status = VALID_ALERT_STATUSES.has(String(b.status || '')) ? String(b.status) : 'investigating';
    const srcIp = b.src_ip ? String(b.src_ip).trim() : null;
    if (srcIp && !isIP(srcIp)) throw new HttpError(400, 'Некорректный IP-адрес');
    const description = String(b.description || '').slice(0, 2000);
    const hypothesis = String(b.hypothesis || '').slice(0, 2000);
    const username = b.username ? sanitizeSingleLine(b.username, 64) : null;
    const processName = b.process_name ? sanitizeSingleLine(b.process_name, 120) : null;
    const pid = Number.isInteger(Number(b.pid)) && Number(b.pid) > 0 ? Number(b.pid) : null;
    const tags = Array.isArray(b.tags)
      ? [...new Set(b.tags.map((t) => sanitizeSingleLine(t, 32)).filter(Boolean))].slice(0, 12)
      : [];
    const eventIds = Array.isArray(b.event_ids)
      ? [...new Set(b.event_ids.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0))].slice(0, 100)
      : [];

    const now = nowIso();
    const actor = operatorActor(req);
    let alertId;
    transaction(() => {
      const ins = db.prepare(`
        INSERT INTO plg_sirena_alerts
          (server_id, rule_id, fingerprint, severity, status, title, description, src_ip, username, pid, process_name, event_count, sample_event_id, first_seen_at, last_seen_at, updated_at, is_manual, hypothesis, resolution_note, tags_json)
        VALUES (?, 'manual_case', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, '', ?)
      `).run(
        server.id,
        `manual:${randomUUID()}`,
        severity,
        status,
        title,
        description,
        srcIp,
        username,
        pid,
        processName,
        Math.max(1, eventIds.length),
        eventIds[0] || null,
        now,
        now,
        now,
        hypothesis,
        JSON.stringify(tags),
      );
      alertId = Number(ins.lastInsertRowid);
      const linkStmt = db.prepare(`
        INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id, link_source, linked_at, note)
        VALUES (?, ?, 'manual', ?, '')
      `);
      for (const eid of eventIds) {
        if (db.prepare('SELECT 1 FROM plg_sirena_events WHERE id = ?').get(eid)) {
          linkStmt.run(alertId, eid, now);
          syncEventIncidentTags(eid);
        }
      }
      recordAuditAction(alertId, actor, 'case_created', `Создано расследование #${alertId} «${title}» на ноде «${server.name}»`, now);
    });
    refreshNodeCounters(server.id);
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...buildCasePayload(alertId) }));
  }));

  router.get('/alerts/:id', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    res.json(studio.scoped(req,buildCasePayload(id)));
  }));

  router.post('/alerts/:id/events', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const ids = Array.isArray(req.body?.event_ids)
      ? [...new Set(req.body.event_ids.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0))].slice(0, 100)
      : [];
    if (!ids.length) throw new HttpError(400, 'Укажите хотя бы одно событие для привязки');
    const note = sanitizeSingleLine(req.body?.note || '', 240);
    const now = nowIso();
    let linked = 0;
    transaction(() => {
      const stmt = db.prepare(`
        INSERT OR IGNORE INTO plg_sirena_alert_events (alert_id, event_id, link_source, linked_at, note)
        VALUES (?, ?, 'manual', ?, ?)
      `);
      for (const eid of ids) {
        if (!db.prepare('SELECT 1 FROM plg_sirena_events WHERE id = ?').get(eid)) continue;
        const info = stmt.run(alertId, eid, now, note);
        if (info.changes) {
          linked++;
          syncEventIncidentTags(eid);
        }
      }
      const totalLinked = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events WHERE alert_id = ?').get(alertId)?.c || 0);
      db.prepare('UPDATE plg_sirena_alerts SET event_count = MAX(event_count, ?), updated_at = ? WHERE id = ?').run(totalLinked, now, alertId);
      if (linked > 0) {
        recordAuditAction(alertId, operatorActor(req), 'events_linked', `Привязано событий к инциденту #${alertId}: ${linked}`, now);
      }
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, linked, ...buildCasePayload(alertId) }));
  }));

  router.delete('/alerts/:id/events/:eventId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const eventId = parseId(req.params.eventId);
    const info = db.prepare('DELETE FROM plg_sirena_alert_events WHERE alert_id = ? AND event_id = ?').run(alertId, eventId);
    if (!info.changes) throw new HttpError(404, 'Связь события с инцидентом не найдена');
    syncEventIncidentTags(eventId);
    recordAuditAction(alertId, operatorActor(req), 'event_unlinked', `Отвязано событие #${eventId} от инцидента #${alertId}`);
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...buildCasePayload(alertId) }));
  }));

  router.post('/alerts/:id/notes', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const content = String(req.body?.content || '').trim().slice(0, 8000);
    if (!content) throw new HttpError(400, 'Текст заметки не может быть пустым');
    const title = sanitizeSingleLine(req.body?.title || '', 140);
    const now = nowIso();
    const actor = operatorActor(req);
    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'note', ?, ?, ?)
      `).run(alertId, actor, title, content, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'note_added', `Добавлена заметка в инцидент #${alertId}`, now);
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...buildCasePayload(alertId) }));
  }));

  router.delete('/alerts/:id/notes/:noteId', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const noteId = parseId(req.params.noteId);
    const info = db.prepare('DELETE FROM plg_sirena_alert_notes WHERE id = ? AND alert_id = ?').run(noteId, alertId);
    if (!info.changes) throw new HttpError(404, 'Заметка не найдена');
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, ...buildCasePayload(alertId) }));
  }));

  router.post('/alerts/:id/triage', asyncHandler(async (req, res) => {
    requireOperator(req);
    const alertId = parseId(req.params.id);
    const alert = db.prepare('SELECT * FROM plg_sirena_alerts WHERE id = ?').get(alertId);
    if (!alert) throw new HttpError(404, 'Инцидент не найден');
    const server = loadLocalServer(alert.server_id);
    const snapshot = await ssh.runExclusive(server.id, async () => {
      const stdout = await runNodeScript(server, {
        SIRENA_MODE: 'triage',
        SIRENA_TARGET_PID: alert.pid ? String(alert.pid) : '',
        SIRENA_TARGET_IP: alert.src_ip || '',
        SIRENA_TARGET_USER: alert.username || '',
      }, 35000);
      const raw = extractMarked(stdout, TRIAGE_START, TRIAGE_END);
      const parsed = parseJsonSafe(raw, null);
      if (!parsed || typeof parsed !== 'object') {
        throw new HttpError(502, `Некорректный ответ Triage от ноды «${server.name}»`);
      }
      return parsed;
    });
    const now = nowIso();
    const actor = operatorActor(req);
    const summaryLines = [
      `Хост: ${snapshot.hostname || server.name} | ${snapshot.uptime || ''}`,
      snapshot.target_process ? `\n--- Целевой процесс ---\n${snapshot.target_process}` : '',
      snapshot.target_ip_sockets ? `\n--- Сокеты с ${alert.src_ip} ---\n${snapshot.target_ip_sockets}` : '',
      snapshot.who ? `\n--- Активные сессии (who) ---\n${snapshot.who}` : '',
      snapshot.top_processes ? `\n--- Топ процессов ---\n${snapshot.top_processes}` : '',
      snapshot.sockets ? `\n--- Сокеты (ss -tunapH) ---\n${snapshot.sockets}` : '',
      snapshot.last ? `\n--- Последние входы (last) ---\n${snapshot.last}` : '',
      snapshot.timers ? `\n--- Таймеры systemd ---\n${snapshot.timers}` : '',
    ].filter(Boolean).join('\n').slice(0, 16000);

    transaction(() => {
      db.prepare(`
        INSERT INTO plg_sirena_alert_notes (alert_id, actor, kind, title, content, created_at)
        VALUES (?, ?, 'triage', ?, ?, ?)
      `).run(alertId, actor, `On-Demand Triage: ${server.name}`, summaryLines, now);
      db.prepare('UPDATE plg_sirena_alerts SET updated_at = ? WHERE id = ?').run(now, alertId);
      recordAuditAction(alertId, actor, 'triage_collected', `Снят live-снапшот диагностики с ноды «${server.name}»`, now);
    });
    notifyLive();
    res.json(studio.scoped(req,{ ok: true, triage: snapshot, ...buildCasePayload(alertId) }));
  }));

  router.get('/alerts/:id/export', asyncHandler(async (req, res) => {
    requireOperator(req);
    const id = parseId(req.params.id);
    const format = String(req.query.format || 'md').toLowerCase();
    const data = studio.scoped(req,buildCasePayload(id));
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.json"`);
      res.send(JSON.stringify(data, null, 2));
      return;
    }
    const a = data.alert;
    const md = [
      `# Отчёт по инциденту #${a.id}: ${a.title}`,
      '',
      `- **Статус:** ${a.status}`,
      `- **Критичность:** ${a.severity}`,
      `- **Нода:** ${a.server_name || `#${a.server_id}`}`,
      `- **Первое обнаружение:** ${a.first_seen_at}`,
      `- **Последняя активность:** ${a.last_seen_at}`,
      a.mitre_technique ? `- **MITRE ATT&CK:** ${a.mitre_tactic || ''} / ${a.mitre_technique}` : null,
      a.tags?.length ? `- **Теги:** ${a.tags.join(', ')}` : null,
      '',
      a.description ? `## Описание\n\n${a.description}\n` : null,
      a.hypothesis ? `## Гипотеза расследования\n\n${a.hypothesis}\n` : null,
      a.resolution_note ? `## Итог и выводы\n\n${a.resolution_note}\n` : null,
      '## Индикаторы (IOC)',
      `- **IP-адреса:** ${data.iocs.ips.map((x) => x.ip).join(', ') || '—'}`,
      `- **Ноды:** ${data.iocs.nodes.map((x) => x.name).join(', ') || '—'}`,
      `- **Пользователи:** ${data.iocs.users.join(', ') || '—'}`,
      `- **Процессы:** ${data.iocs.processes.join(', ') || '—'}`,
      `- **Файлы:** ${data.iocs.files.join(', ') || '—'}`,
      '',
      `## Связанные события (${data.events.length})`,
      ...data.events.slice(0, 100).map((e) => `- \`${e.ts}\` [${e.severity}] (${e.server_name || `#${e.server_id}`}) **${e.title}** — ${e.summary || ''}`),
      '',
      `## Заметки и артефакты (${data.notes.length})`,
      ...data.notes.map((n) => `### ${n.title || 'Заметка'} (${n.actor}, ${n.created_at})\n\n${n.kind === 'triage' ? `\`\`\`\n${n.content}\n\`\`\`` : n.content}\n`),
      `## Принятые меры (${data.responses.length})`,
      ...data.responses.map((r) => `- \`${r.created_at}\` (${r.actor}): ${r.action}`),
    ].filter((x) => x !== null).join('\n');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="sirena-case-${id}.md"`);
    res.send(md);
  }));

  // ---- Кросс-нодовый Pivot по IP и Глобальный бан (v1.4.0) ----

  router.get('/pivot/ip/:ip', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.params.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    const eventsRows = db.prepare(`
      SELECT e.id, e.server_id, s.name AS server_name, e.ts, e.category, e.event_type, e.severity, e.title, e.summary, e.dst_port, e.username, e.count
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      ORDER BY e.ts DESC, e.id DESC
      LIMIT 100
    `).all(ip);
    const alertsRows = db.prepare(`
      SELECT a.id, a.server_id, s.name AS server_name, a.severity, a.status, a.title, a.first_seen_at, a.last_seen_at, a.event_count
      FROM plg_sirena_alerts a
      LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.src_ip = ?
      ORDER BY a.last_seen_at DESC
      LIMIT 50
    `).all(ip);
    const blocksRows = db.prepare(`
      SELECT b.*, s.name AS server_name
      FROM plg_sirena_blocks b
      LEFT JOIN servers s ON s.id = b.server_id
      WHERE b.ip = ? AND b.active = 1
    `).all(ip);
    const nodeSummary = db.prepare(`
      SELECT e.server_id, COALESCE(s.name, '#' || e.server_id) AS server_name,
        COALESCE(SUM(e.count), 0) AS events, MIN(e.ts) AS first_seen, MAX(e.ts) AS last_seen
      FROM plg_sirena_events e
      LEFT JOIN servers s ON s.id = e.server_id
      WHERE e.src_ip = ?
      GROUP BY e.server_id
      ORDER BY events DESC
    `).all(ip);
    res.json({
      ip,
      is_protected: isProtectedIp(ip, settings.allowlist_ips),
      nodes: nodeSummary,
      events: eventsRows,
      alerts: alertsRows,
      active_blocks: blocksRows,
    });
  }));

  router.post('/response/block-ip-global', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const ip = String(req.body?.ip || '').trim();
    if (!isIP(ip)) throw new HttpError(400, 'Некорректный IP-адрес');
    const settings = getSettings();
    if (isProtectedIp(ip, settings.allowlist_ips)) {
      throw new HttpError(400, 'Этот IP защищён (локальный, служебный или в белом списке)');
    }
    const ttlMinutes = req.body?.ttl_minutes ? clampInt(req.body.ttl_minutes, 1, 525600, 1440) : 0;
    const reason = sanitizeSingleLine(req.body?.reason || 'Глобальная блокировка Сирены', 240);
    const actor = operatorActor(req);
    const servers = db.prepare(`
      SELECT s.* FROM servers s
      JOIN plg_sirena_nodes n ON n.server_id = s.id
      WHERE n.installed = 1 AND s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    const blocked = [];
    const failed = [];
    for (const server of servers) {
      try {
        const outcome = await ssh.runExclusive(server.id, async () => {
          const result = await blockTargets(server, [ip], ttlMinutes, reason, actor);
          const item = result.get(ip);
          if (!item || item.error) {
            throw new HttpError(502, item?.error || 'Нода не подтвердила блокировку');
          }
          const saved = db.prepare('SELECT backend FROM plg_sirena_blocks WHERE server_id = ? AND ip = ? AND active = 1').get(server.id, ip);
          return saved?.backend || 'nftables';
        });
        blocked.push({ server_id: server.id, name: server.name, backend: outcome });
        logEvent('warn', `Сирена: глобально заблокирован IP ${ip} на ноде «${server.name}» (${reason})`, server.id);
      } catch (err) {
        failed.push({ server_id: server.id, name: server.name, error: err instanceof Error ? err.message : String(err) });
      }
    }
    recordAuditAction(null, actor, 'global_block_ip', `Глобальный бан ${ip}: заблокировано на ${blocked.length} нод(ах), ошибок: ${failed.length}`);
    notifyLive();
    res.json({ ok: true, ip, blocked, failed });
  }));

  // ---- Пользовательские правила корреляции (v1.4.0) ----

  router.get('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const rows = db.prepare(`
      SELECT r.*, s.name AS server_name
      FROM plg_sirena_custom_rules r
      LEFT JOIN servers s ON s.id = r.server_id
      ORDER BY r.id DESC
    `).all();
    res.json({ rules: rows });
  }));

  router.post('/rules', asyncHandler(async (req, res) => {
    requireAdmin(req);
    if (db.prepare('SELECT count(*) n FROM plg_sirena_custom_rules').get().n>=125) throw new HttpError(409,'Достигнут лимит в 125 правил');
    const b = req.body || {};
    const name = sanitizeSingleLine(b.name || '', 120);
    if (!name) throw new HttpError(400, 'Укажите название правила');
    const serverId = b.server_id ? parseId(b.server_id) : null;
    const category = b.category && VALID_CATEGORIES.has(String(b.category)) ? String(b.category) : null;
    const eventType = b.event_type ? sanitizeSingleLine(b.event_type, 64) : null;
    const matchText = sanitizeSingleLine(b.match_text || '', 240);
    if (!category && !eventType && !matchText) {
      throw new HttpError(400, 'Укажите хотя бы одно условие (категория, тип события или текст)');
    }
    const threshold = clampInt(b.threshold, 1, 1000, 1);
    const windowSec = clampInt(b.window_sec, 10, 86400, 300);
    const severity = VALID_SEVERITIES.has(String(b.severity || '')) ? String(b.severity) : 'medium';
    const mitreTactic = b.mitre_tactic ? sanitizeSingleLine(b.mitre_tactic, 64) : null;
    const mitreTechnique = b.mitre_technique ? sanitizeSingleLine(b.mitre_technique, 32) : null;
    const notifyTg = b.notify_tg === false ? 0 : 1;
    const now = nowIso();
    const ins = db.prepare(`
      INSERT INTO plg_sirena_custom_rules
        (name, enabled, server_id, category, event_type, match_text, threshold, window_sec, severity, mitre_tactic, mitre_technique, notify_tg, hit_count, created_at)
      VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(name, serverId, category, eventType, matchText, threshold, windowSec, severity, mitreTactic, mitreTechnique, notifyTg, now);
    const rule = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(ins.lastInsertRowid);
    alertEngine.remember(rule,operatorActor(req),now);
    recordAuditAction(null, operatorActor(req), 'custom_rule_created', `Создано правило корреляции «${name}»`, now);
    notifyLive();
    res.json({ ok: true, rule });
  }));

  router.patch('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const existing = db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id);
    if (!existing) throw new HttpError(404, 'Правило не найдено');
    if(existing.v2_json)throw new HttpError(409,'Откройте редактор версий правил');
    alertEngine.remember(existing,'migration',existing.created_at);
    const b = req.body || {};
    const name = b.name !== undefined ? (sanitizeSingleLine(b.name, 120) || existing.name) : existing.name;
    const enabled = b.enabled !== undefined ? (b.enabled ? 1 : 0) : existing.enabled;
    const severity = b.severity && VALID_SEVERITIES.has(String(b.severity)) ? String(b.severity) : existing.severity;
    const threshold = b.threshold !== undefined ? clampInt(b.threshold, 1, 1000, existing.threshold) : existing.threshold;
    const windowSec = b.window_sec !== undefined ? clampInt(b.window_sec, 10, 86400, existing.window_sec) : existing.window_sec;
    const notifyTg = b.notify_tg !== undefined ? (b.notify_tg ? 1 : 0) : existing.notify_tg;
    db.prepare(`
      UPDATE plg_sirena_custom_rules
      SET version = version+1, name = ?, enabled = ?, severity = ?, threshold = ?, window_sec = ?, notify_tg = ?
      WHERE id = ?
    `).run(name, enabled, severity, threshold, windowSec, notifyTg, id);
    notifyLive();
    const next=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id = ?').get(id);
    alertEngine.remember(next,operatorActor(req));
    recordAuditAction(null,operatorActor(req),'custom_rule_updated','Правило №'+id+' · v'+next.version);
    res.json({ok:true,rule:next});
  }));

  router.delete('/rules/:id', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const id = parseId(req.params.id);
    const prior=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id=?').get(id);
    if(prior)alertEngine.remember(prior,'migration',prior.created_at);
    const info = db.prepare('DELETE FROM plg_sirena_custom_rules WHERE id = ?').run(id);
    if(info.changes)recordAuditAction(null,operatorActor(req),'custom_rule_deleted','Удалено правило №'+id);
    if (!info.changes) throw new HttpError(404, 'Правило не найдено');
    notifyLive();
    res.json({ ok: true });
  }));

  return () => {
    stopped=true;
    clearTimeout(retentionTimer);
    jobs.dispose();
    alertEngine.dispose();
    pollRunning = false;
  };
}

// Used by scripts/build-sirena-midnight.mjs at release time.
export { DEPLOY_SCRIPT, AGENT_SCRIPT, AGENT_VERSION };

// BEGIN GENERATED SIRENA CORE · node scripts/build-sirena.mjs
// core/events.mjs
// Shared by the signed bundle and the offline tool. No filesystem or network access.
export function createSirenaEvents({ isIP }) {
  const definition = {
    server_id:'INTEGER', node_event_id:'INTEGER', ts:'TEXT', end_ts:'TEXT', ingested_at:'TEXT',
    origin:'TEXT', source_origin:'TEXT', generation:'TEXT', category:'TEXT', event_type:'TEXT', severity:'TEXT', title:'TEXT',
    summary:'TEXT', src_ip:'TEXT', dst_ip:'TEXT', src_port:'INTEGER', dst_port:'INTEGER',
    username:'TEXT', pid:'INTEGER', process_name:'TEXT', cmdline:'TEXT', file_path:'TEXT', mitre_tactic:'TEXT',
    mitre_technique:'TEXT', count:'INTEGER', details_json:'TEXT', raw_log:'TEXT',
    actor_key:'TEXT', entity_id:'TEXT', country:'TEXT', asn:'INTEGER', suppressed:'INTEGER', context_note:'TEXT',
    incident_tags:'TEXT', server_label:'TEXT',
  };
  const columns = Object.keys(definition);
  const fields = columns.map(k => k + ' ' + definition[k]).join(',');
  const aliases = { 'event.type':'event_type', user:'username', 'source.country':'country', 'source.ip':'src_ip',
    'source.port':'src_port','source.asn':'asn','destination.ip':'dst_ip','destination.port':'dst_port',
    host:'server_id', process:'process_name', file:'file_path', container:'entity_id', actor:'actor_key' };
  const allowed = new Set(columns.concat(['id']));
  const name = key => Object.hasOwn(aliases,key) ? aliases[key] : allowed.has(key) ? key : null;
  const severities = new Set(['info','low','medium','high','critical']);
  const categories = new Set(['ssh','auth','exec','network','fim','docker','systemd','firewall','anomaly','web',
    'wordpress','database','mail','vpn','dns','ftp','waf','malware','kernel','panel','windows','syslog']);
  const cut = (v, max) => (v == null || typeof v === 'object' ? '' : String(v).replaceAll('\0','').slice(0,max));
  const int = (v, min=1, max=Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(v) && v >= min && v <= max ? v : null;
  const ip = v => typeof v === 'string' && isIP(v.trim()) ? v.trim() : null;
  const date = v => typeof v === 'string' && v.length <= 60 ? Date.parse(v) : NaN;
  const obj = v => v && typeof v === 'object' && !Array.isArray(v);
  const encoded = d => {
    const s = JSON.stringify(obj(d) ? d : {});
    return s.length <= 16384 ? s : JSON.stringify({truncated:true,preview:s.slice(0,4096)});
  };
  const clean = (v, max) => cut(v,max).replace(/[\u0000-\u001f\u007f]/g,' ').trim();
  function normalize(ev, { server, origin='live', generation='', received=new Date().toISOString(), profile }={}) {
    const d = obj(ev.details) ? ev.details : {};
    const historical = origin === 'import' || origin === 'archive';
    const now = date(received);
    const valid = n => Number.isFinite(n) && (historical || (n <= now + 300000 && n >= now - 31536000000));
    const nominal = date(ev.ts);
    const explicitEnd = date(d.last_ts ?? ev.end_ts);
    const end = valid(explicitEnd) && valid(nominal) && Math.abs(explicitEnd - nominal) <= 86400000
      ? explicitEnd : valid(nominal) ? nominal : now;
    const start = date(d.first_ts ?? ev.ts);
    const first = valid(start) && start <= end && end-start <= 86400000 ? start : end;
    const src = ip(ev.src_ip);
    const eventType = clean(ev.event_type,64) || 'generic';
    const category = categories.has(ev.category) ? ev.category : 'anomaly';
    const mixed=eventType==='ssh_failed'&&((Array.isArray(d.usernames)&&d.usernames.length>1)
      || (obj(d.user_counts)&&Object.keys(d.user_counts).length>1)||d.unattributed_count>0);
    const username = mixed ? null : clean(ev.username,64) || null;
    const entity = category === 'docker' ? d.container_name || d.container || d.name || d.container_id : null;
    const country = profile?.country ?? ev.country;
    const clockNote = !valid(nominal) ? 'Исходное время неизвестно, использовано время получения.' :
      origin === 'live' && !generation && d.first_ts && !d.last_ts ? 'Старый агент, время окончания агрегата приблизительное.' : '';
    return {
      server_id: server.id, node_event_id:int(ev.id) ?? 0, server_label:clean(server.name,120), generation,
      ts:new Date(first).toISOString(), end_ts:new Date(end).toISOString(), ingested_at:received, origin,
      source_origin:historical ? (['live','panel','windows'].includes(ev.source_origin||ev.origin) ? ev.source_origin||ev.origin : null) : origin,
      category, event_type:eventType, severity:severities.has(ev.severity) ? ev.severity : 'info',
      title:cut(ev.title || 'Событие',240), summary:cut(ev.summary,600),
      src_ip:src, dst_ip:ip(ev.dst_ip), src_port:int(ev.src_port,1,65535), dst_port:int(ev.dst_port,1,65535),
      username, pid:int(ev.pid,0), process_name:clean(ev.process_name,120) || null,
      cmdline:cut(ev.cmdline,1000) || null, file_path:cut(ev.file_path,300) || null,
      mitre_tactic:clean(ev.mitre_tactic,80) || null, mitre_technique:clean(ev.mitre_technique,32) || null,
      count:Math.min(1000000,int(ev.count) || 1), details_json:encoded(d), raw_log:cut(ev.raw_log,2000),
      actor_key:clean(ev.actor_key,120) || username || src, entity_id:clean(ev.entity_id || entity,160) || null,
      country:typeof country === 'string' && /^[a-z]{2}$/i.test(country) ? country.toUpperCase() : null,
      asn:int(profile?.asn ?? ev.asn,1,4294967295), suppressed:0, incident_tags:'',
      context_note:[clockNote, clean(ev.context_note,300)].filter(Boolean).join(' '),
    };
  }
  function writer(db, table, { keepId=false, batch=false }={}) {
    if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) throw new Error('Неизвестный журнал');
    const keys = [...(keepId ? ['id'] : []), ...(batch ? ['batch_id'] : []), ...columns];
    const insert = db.prepare('INSERT INTO ' + table + '(' + keys.join(',') + ') VALUES ('
      + keys.map(() => '?').join(',') + ') ON CONFLICT DO NOTHING');
    return ev => {
      const row = insert.run(...keys.map(k => ev[k] ?? null));
      return row.changes ? Number(row.lastInsertRowid) : null;
    };
  }
  const docFields = ['title','summary','cmdline','file_path','raw_log','src_ip','dst_ip','username','process_name',
    'event_type','category','mitre_technique','mitre_tactic','details_json'];
  const document = row => docFields.map(k => row[k] || '').join('\u001e').toLowerCase();
  const invalid = s => { throw new Error(s); };
  const month = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  function syslog(s, received) {
    const modern = /^(?:<\d{1,3}>)?(?:1 )?(\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+(\S+?)[: ]\s*(.*)$/.exec(s);
    const old = /^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([^: ]+):\s*(.*)$/.exec(s);
    if (!modern && !old) invalid('неизвестный формат syslog');
    let ts = modern?.[1];
    if (old) {
      const year = new Date(received).getUTCFullYear(), m = month.indexOf(old[1])+1;
      const base = '-' + String(m).padStart(2,'0') + '-' + old[2].padStart(2,'0') + 'T' + old[3] + 'Z';
      ts = (date(year+base) > date(received)+86400000 ? year-1 : year) + base;
    }
    const host = modern ? modern[2] : old[4], process = (modern ? modern[3] : old[5]).split('[')[0];
    const message = modern ? modern[4] : old[6];
    const ssh = process === 'sshd' && /(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)/.exec(message);
    return { ts, server_label:host, category:ssh ? 'ssh':'syslog', event_type:ssh ? ssh[1] === 'Accepted' ? 'ssh_login':'ssh_failed' : 'syslog',
      title:process, process_name:process, summary:message, src_ip:ssh ? ssh[3] : null, username:ssh ? ssh[2] : null,
      context_note:old ? 'Год определён по дате импорта, часовой пояс принят за UTC.' : '' };
  }
  function web(s) {
    const match = /^(\S+) \S+ (\S+) \[(\d\d)\/(\w{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\] "([^"]*)" (\d{3}) (\d+|-)(?: |$)/.exec(s);
    if (!match) invalid('ожидается Common или Combined Log Format');
    const [,address,user,d,m,y,t,zone,request,status,size] = match;
    const route = request.split(' ')[1]?.split('?')[0] || '/';
    return { ts:y+'-'+String(month.indexOf(m)+1).padStart(2,'0')+'-'+d+'T'+t+zone, src_ip:address,
      category:'web',event_type:'web_access', username:user === '-' ? null : user, title:'HTTP ' + status,
      summary:request.split(' ')[0] + ' ' + route, details:{status:Number(status),bytes:Number(size)||0} };
  }
  function parse({format='jsonl',text,mapping={},name:label='Журнал',received=new Date().toISOString()}, limits={}) {
    if (!['jsonl','syslog','web','vpn'].includes(format)) invalid('Выберите jsonl, syslog, web или vpn');
    if (typeof text !== 'string' || Buffer.byteLength(text) > (limits.bytes ?? 262144)) invalid('Превышен размер загрузки');
    if (!obj(mapping) || Object.keys(mapping).length > columns.length) invalid('Проверьте сопоставление полей');
    const attrs = Object.entries(mapping).map(([field,path]) => {
      const k = name(field);
      if (!k || ['id','generation','origin','node_event_id','ingested_at','suppressed','incident_tags','details_json','context_note'].includes(k)
        || typeof path !== 'string' || !/^[a-zA-Z0-9_@-]{1,60}(\.[a-zA-Z0-9_@-]{1,60}){0,6}$/.test(path)) invalid('Неизвестное поле или путь в сопоставлении');
      return [k,path.split('.')];
    });
    const lines = text.replace(/^\uFEFF/,'').split(/\r?\n/).filter(s => s.trim());
    if (!lines.length || lines.length > (limits.lines ?? 1000)) invalid('Проверьте число строк в загрузке');
    const rows = [], errors = [];
    let skipped=0;
    for (const [pos,s] of lines.entries()) {
      try {
        if (Buffer.byteLength(s)>32768) invalid('строка больше 32 КиБ');
        const row = format === 'web' ? web(s) : format === 'syslog' ? syslog(s,received) : JSON.parse(s);
        if (!obj(row)) invalid('ожидается объект');
        const ev = { ...row };
        if (typeof ev.details_json==='string' && !ev.details) ev.details=JSON.parse(ev.details_json);
        if (format==='syslog' && ev.category==='ssh')ev.source_origin='live';
        for (const [k,path] of attrs) ev[k] = path.reduce((v,p) => obj(v) && Object.hasOwn(v,p) ? v[p] : undefined, row);
        if (format==='vpn') { ev.category='vpn'; ev.event_type ||= 'vpn_event'; }
        ev.ts ??= ev['@timestamp'] ?? ev.timestamp;
        if (typeof ev.ts === 'number' && Number.isSafeInteger(ev.ts)) ev.ts = new Date(ev.ts < 1e12 ? ev.ts * 1000 : ev.ts).toISOString();
        if (!Number.isFinite(date(ev.ts)) || !/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(ev.ts)) invalid('укажите время ts в формате ISO 8601');
        if (!/(Z|[+-]\d\d:?\d\d)$/i.test(ev.ts)) ev.ts = ev.ts.replace(' ','T') + 'Z';
        if (!Number.isFinite(date(ev.ts))) invalid('неверное время');
        if ((ev.src_ip && !ip(ev.src_ip)) || (ev.dst_ip && !ip(ev.dst_ip))) invalid('неверный IP');
        for (const k of ['server_id','pid','src_port','dst_port','asn','count']) {
          if (ev[k]!=null && ev[k] !== '') {
            if (typeof ev[k]==='string' && /^-?\d{1,15}$/.test(ev[k])) ev[k] = Number(ev[k]);
            if (int(ev[k],k==='server_id'?-Number.MAX_SAFE_INTEGER:k==='pid'?0:1,k.endsWith('port')?65535:Number.MAX_SAFE_INTEGER)===null) invalid('проверьте числовое поле '+k);
          }
        }
        ev.title ||= ev.event_type || ev.message || 'Импорт';
        ev.summary ||= ev.message;
        ev.raw_log ||= format === 'web' ? '' : s;
        const server = {id:ev.server_id ?? 0,name:ev.server_label || label};
        rows.push(normalize(ev,{server,origin:'import',received}));
      } catch (e) {
        skipped++;
        if (errors.length<20) errors.push('Строка '+(pos+1)+' — '+(e instanceof SyntaxError ? 'некорректный JSON' : cut(e.message,120)));
      }
    }
    return {rows,skipped,errors,format,name:clean(label,100)||'Журнал'};
  }
  return { definition, columns, fields, name, normalize, writer, document, parse };
}

// core/detection.mjs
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

// core/hunt.mjs
// Deliberately small grammar. All operands become SQLite parameters. A field
// can only come from the schema allowlist and boolean expressions have a budget.
export function createSirenaHunt({ codec, detection }) {
  const fail = s => { throw new Error(s); };
  const time = (v, fallback) => {
    if (v == null || v === '') return fallback;
    if (typeof v !== 'string' || v.length > 40 || !/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(v) || !Number.isFinite(Date.parse(v))) fail('Укажите границы в формате ISO 8601');
    return Date.parse(v);
  };
  const bound = (n,min,max,defaultValue) => Number.isSafeInteger(n) ? Math.min(max,Math.max(min,n)) : defaultValue;
  function compile(input={}, restricted=false, now=Date.now()) {
    const {q='',origin='live'}=input;
    if (!['live','import','archive','all'].includes(origin)) fail('Проверьте источник');
    if (typeof q !== 'string' || q.length>2048 || /[\u0000-\u0008\u000b-\u001f]/.test(q)) fail('Проверьте текст запроса, максимум 2048 символов');
    const tokens = [];
    let i=0;
    while (i<q.length) {
      if (/\s/.test(q[i])) {i++; continue;}
      if (tokens.length>=160) fail('Слишком много частей запроса');
      const c=q[i];
      if (c==='"' || c==="'") {
        let v='';
        i++;
        while (i<q.length && q[i]!==c) {
          if (q[i]==='\\' && [c,'\\'].includes(q[i+1])) i++;
          v+=q[i++];
        }
        if (q[i++]!==c) fail('Закройте кавычки');
        tokens.push({value:v,quoted:true});
      } else {
        const part = /^(?:!=|\^=|\$=|[()=~]|[^\s()=!~^$"']+)/.exec(q.slice(i))?.[0];
        if (!part) fail('Неизвестный символ на позиции '+(i+1));
        tokens.push({value:part,quoted:false});
        i+=part.length;
      }
    }
    let at=0, duration=null, possible=true, depth=0, terms=0;
    const step={}, params=[];
    const peek = w => tokens[at] && !tokens[at].quoted && tokens[at].value.toUpperCase()===w;
    const take = word => peek(word) && ++at;
    function term() {
      if (take('(')) {
        if (++depth>8) fail('Допускается до 8 уровней скобок');
        const result = or();
        if (!take(')')) fail('Закройте скобку');
        depth--;
        return '('+result+')';
      }
      if (++terms>32) fail('Допускается до 32 условий');
      const field = tokens[at++], op=tokens[at++], val=tokens[at++];
      const k = field&&!field.quoted ? codec.name(field.value.toLowerCase()) : null;
      if (!k || ['generation','suppressed','node_event_id','context_note','ingested_at','incident_tags','end_ts','ts'].includes(k)
        || restricted && ['cmdline','raw_log','summary','details_json'].includes(k)) fail('Неизвестное или недоступное поле');
      if (!op || op.quoted || !['=','!=','~','^=','$='].includes(op.value)) fail('Поддерживаются =, !=, ~, ^= и $=');
      if (!val?.value || val.value.length>300 || !val.quoted && ['(',')','=','!=','~','^=','$=','AND','OR','LAST'].includes(val.value.toUpperCase())) fail('Укажите значение, сложный текст заключите в кавычки');
      const numeric=k==='id'||codec.definition[k]==='INTEGER';
      const text=val.value, value=numeric ? Number(text) : text.toLowerCase();
      const eq=op.value==='='||op.value==='!=';
      if (numeric && (!eq||!/^-?\d+$/.test(text)||!Number.isSafeInteger(value))) fail('Для '+k+' используйте = или != и целое число');
      const key=k+({'=':'','!=':'|neq','~':'|contains','^=':'|startswith','$=':'|endswith'})[op.value];
      if (Object.hasOwn(step,key)) possible=false;
      step[key]=numeric ? value:text;
      const col='e.'+k;
      const simple=['src_ip','dst_ip','event_type','category','severity','origin','country','mitre_technique'].includes(k)
        && /^[\x20-\x7e]*$/.test(value);
      if (eq && (numeric || simple)) {
        params.push(value);
        const binary=numeric||(['src_ip','dst_ip'].includes(k)&&/^[0-9.]+$/.test(value));
        return '('+col+(binary ? '':' COLLATE NOCASE')+(op.value==='='?' = ?':' != ? AND '+col+" <> ''") + ')';
      }
      const folded='sirena_fold('+col+')';
      if (op.value==='$=') {
        params.push(value,value);
        return 'substr('+folded+', -length(?)) = ?';
      }
      params.push(value);
      if (eq) return '('+folded+(op.value==='='?' = ?':' != ? AND '+col+" <> ''") + ')';
      return 'instr('+folded+', ?) '+(op.value==='~'?'> 0':'= 1');
    }
    function and() {
      const parts=[term()];
      while (take('AND')) parts.push(term());
      return parts.join(' AND ');
    }
    function or() {
      const parts=[and()];
      while (take('OR')) { possible=false; parts.push(and()); }
      return parts.join(' OR ');
    }
    const sql=tokens.length && !peek('LAST') && !peek('FIRST') && !peek('ACROSS') ? or() : '1';
    let firstProcess=false,hosts=0;
    if (take('FIRST')) {
      if (!take('PROCESS')) fail('Используйте FIRST process для первого наблюдения запуска на каждой ноде');
      firstProcess=true;
    } else if (take('ACROSS')) {
      const n=tokens[at++];
      if (n?.quoted || !/^\d{1,4}$/.test(n?.value||'') || Number(n.value)<2 || !take('HOSTS')) fail('Укажите от 2 до 9999 узлов, например ACROSS 2 HOSTS');
      hosts=Number(n.value);
    }
    if (firstProcess || hosts) {
      possible=false;
      if (!['live','import'].includes(origin)) fail('Для FIRST и ACROSS выберите основной журнал или импорт');
    }
    if (take('LAST')) {
      const token=tokens[at++];
      const match=!token?.quoted && /^([1-9]\d{0,5})(m|h|d)$/i.exec(token?.value||'');
      if (!match) fail('Укажите интервал, например LAST 24h');
      duration=Number(match[1])*({m:60000,h:3600000,d:86400000})[match[2].toLowerCase()];
      if (duration>366*86400000) fail('Интервал LAST больше года');
    }
    if (at!==tokens.length) fail('Ожидается AND, OR, FIRST process, ACROSS N HOSTS или LAST');
    const to=time(input.to,now);
    const from=time(input.from,to-(duration||86400000));
    if (from>to) fail('Начало интервала позже конца');
    let rule=null;
    if (terms && possible && !restricted) {
      try { rule=detection.normalize({name:'Из поиска',steps:[step],group_by:['server_id'],notify_tg:false}); } catch { /* not a lossless conversion */ }
    }
    const importId=input.import_id;
    if (importId!=null && (origin!=='import'||!Number.isSafeInteger(importId)||importId<=0)) fail('Проверьте номер загрузки');
    return {origin, rule, importId, firstProcess, hosts, from:new Date(from).toISOString(),to:new Date(to).toISOString(),
      where:'e.ts >= ? AND e.ts <= ? AND ('+sql+')', params,offset:bound(input.offset,0,100000,0),limit:bound(input.limit,1,100,50)};
  }

  function run(plan,sources) {
    // Fetch keys before fetching log bodies. Even at offset 100k we need only
    // a page of raw log text. Archived data is mounted in a separate scratch DB.
    const lists=[];
    let total=0;
    for (const [index,source] of sources.entries()) {
      const {db,table='plg_sirena_events'}=source;
      if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) fail('Недопустимый источник');
      db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());
      let where=plan.where+(plan.importId!=null ? ' AND e.batch_id=?' : '');
      const args=[plan.from,plan.to,...plan.params,...(plan.importId!=null?[plan.importId]:[])];
      // Rank *before* applying the operator's time and text filters. Otherwise
      // a familiar process starting today would also look new. Labelled log
      // files without host IDs can still scope FIRST, but never count as
      // separate hosts for ACROSS (the label might be just a filename).
      if (plan.firstProcess) {
        const labels=plan.origin==='import'?',CASE WHEN server_id=0 THEN server_label END':'';
        where+=' AND e.id IN (SELECT id FROM (SELECT id,row_number() OVER (PARTITION BY server_id'+labels+
          ',process_name ORDER BY ts,id) pos FROM '+table+
          " WHERE event_type IN ('execve','suspicious_exec') AND process_name<>''"+
          (plan.importId!=null?' AND batch_id=?':'')+') WHERE pos=1)';
        if(plan.importId!=null) args.push(plan.importId);
      } else if (plan.hosts) {
        const contacts=where+' AND e.server_id<>0 AND e.src_ip IS NOT NULL';
        where=contacts+' AND e.src_ip IN (SELECT e.src_ip FROM '+table+' e WHERE '+contacts+
          ' GROUP BY e.src_ip HAVING count(DISTINCT e.server_id)>=?)';
        args.push(...args,plan.hosts);
      }
      const tail=' FROM '+table+' e WHERE '+where;
      total+=Number(db.prepare('SELECT count(*) n'+tail).get(...args).n);
      lists.push({db,table,index,rows:db.prepare('SELECT e.id,e.ts'+tail+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?')
        .all(...args,plan.limit+(sources.length>1 ? plan.offset : 0),sources.length>1?0:plan.offset)});
    }
    const all=lists.flatMap(l=>l.rows.map(row=>({id:row.id,ts:row.ts,index:l.index})));
    if (lists.length>1) all.sort((a,b)=>a.ts>b.ts?-1:a.ts<b.ts?1:b.id-a.id||a.index-b.index);
    const skip=lists.length===1 ? 0:plan.offset;
    const fetch=lists.map(l=>l.db.prepare('SELECT * FROM '+l.table+' WHERE id=?'));
    const events=all.slice(skip,skip+plan.limit).map(row=>fetch[row.index].get(row.id)).filter(Boolean);
    return {events,total,from:plan.from,to:plan.to,rule:plan.rule,truncated:sources.some(s=>s.truncated===true)};
  }
  return {compile,run};
}

// core/package.mjs
// A .sirena file is data only. The checksum detects corruption, not provenance.
// No tar entries, paths, active markup, programs or extension code are loaded.
export function createSirenaPackage({ createHash, gzipSync, gunzipSync }) {
  const magic='SIRENA/1\n';
  const hidden='[скрыто]';
  const digest=b=>createHash('sha256').update(b).digest('hex');
  const obj=v=>v && typeof v==='object' && !Array.isArray(v);
  const omit=new Set(['raw_log','cmdline','details','details_json','target_process','top_processes','fingerprint','server_host','generation']);
  const secret=/(?:password|passwd|passphrase|api[._-]?key["']?\s*[:=]|credential|secret|private[._-]?key|token|authorization|cookie|session_id|recovery_code|пароль|токен)/i;
  const protectedField=/^(?:api[._-]?key|password|token|authorization|cookie|private[._-]?key)$/i;
  function clean(s) {
    // Drop a whole suspect line, including quoted, nested or multiline values.
    if (/-----BEGIN [\w ]{0,80}PRIVATE KEY|(?:^|\s)(?:ssh-rsa|ssh-ed25519)\s|(?:[a-z][\w+.-]{0,20}:\/\/)[^/\s@]+@/i.test(s)) return hidden;
    return s.split('\n').map(line=>secret.test(line)||/\b(?:bearer|basic)\s+\S+|\beyJ[\w-]+\.[\w-]+\.[\w-]+|\b(?:gh[pousr]_|sk-)[a-z0-9_-]{12}/i.test(line) ? hidden : line).join('\n');
  }
  function mask(value,depth=0) {
    if (depth>16) return hidden;
    if (Array.isArray(value)) return value.map(v=>mask(v,depth+1));
    if (typeof value==='string') return clean(value);
    if (!obj(value)) return value;
    const out={};
    for (const [k,v] of Object.entries(value)) {
      if (['__proto__','prototype','constructor'].includes(k) || omit.has(k) || omit.has(k.split('|')[0])) continue;
      if (k==='triage' && obj(v)) {out[k]={hostname:clean(String(v.hostname||''))};continue;}
      if ((k==='actor_key'||k==='actor') && typeof v==='string' && /^apikey:\d+$/.test(v)) {out[k]=v;continue;}
      const command=value.category==='exec'||['suspicious_exec','execve','sudo_exec','cron_suspicious','cron_suspicious_exec'].includes(value.event_type||value.rule_id);
      if (protectedField.test(k) || secret.test(k) || (value.kind==='triage' && ['content','summary'].includes(k))
        || (command && ['summary','description','reason'].includes(k))) out[k]=hidden;
      else out[k]=mask(v,depth+1);
    }
    return out;
  }
  function pack(payload,redact=true) {
    if (!obj(payload.alert)||!Array.isArray(payload.events)) throw new Error('В деле отсутствуют данные');
    const data=redact ? mask(payload) : payload;
    const manifest={format:'sirena',version:1,created_at:new Date().toISOString(),redacted:redact,events:data.events.length,
      complete:data.evidence?.complete!==false,alert_id:data.alert.id,checksum:'sha256',plugin_version:'2.2.0'};
    const json=JSON.stringify({...data,manifest});
    if (Buffer.byteLength(json)>24*1024**2) throw new Error('Дело превышает 24 МиБ. Выгрузка прервана, частичная копия не создана.');
    const compressed=gzipSync(json,{level:3});
    return Buffer.concat([Buffer.from(magic+digest(compressed)+'\n'),compressed]);
  }
  function unpack(bytes,maxBytes=32*1024**2) {
    const invalid=()=>{throw new Error('Повреждённый или неподдерживаемый пакет Sirena');};
    const offset=magic.length+65;
    if (!Buffer.isBuffer(bytes)||bytes.length<=offset||bytes.length>maxBytes||bytes.subarray(0,magic.length).toString()!==magic||bytes[offset-1]!==10) invalid();
    const zipped=bytes.subarray(offset);
    if (bytes.subarray(magic.length,offset-1).toString()!==digest(zipped)) throw new Error('Контрольная сумма пакета не совпадает');
    let payload;
    try {
      payload=JSON.parse(gunzipSync(zipped,{maxOutputLength:24*1024**2}).toString('utf8'));
    } catch { invalid(); }
    const m=payload?.manifest;
    if (!obj(m) || m.format!=='sirena' || m.version!==1 || typeof m.redacted!=='boolean'||m.checksum!=='sha256'
      || !Number.isFinite(Date.parse(m.created_at)) || !obj(payload.alert) || !Number.isSafeInteger(payload.alert.id)
      || m.alert_id!==payload.alert.id || !Array.isArray(payload.events) || payload.events.length!==m.events || m.events>20000
      || !payload.events.every(e=>obj(e)&&Number.isSafeInteger(e.id)&&typeof e.ts==='string'&&Number.isFinite(Date.parse(e.ts)))) invalid();
    for (const k of ['notes','audit','responses','related_alerts','timeline']) if(!Array.isArray(payload[k])||!payload[k].every(obj)) invalid();
    let budget=1200000;
    function check(v,n) {
      if (--budget<0 || n>20) invalid();
      if (v && typeof v==='object') for(const [k,item] of Object.entries(v)) {
        if (k==='__proto__'||k==='prototype'||k==='constructor') invalid();
        check(item,n+1);
      }
    }
    check(payload,0);
    return payload;
  }
  function assemble({alert,events,notes=[],responses=[],audit=[],related_alerts=[],evidence={},...extra}) {
    const ips=new Set(),users=new Set(),processes=new Set(),files=new Set(),nodes=new Map();
    for (const ev of [alert,...events]) {
      if(ev.src_ip)ips.add(ev.src_ip);
      if(ev.dst_ip)ips.add(ev.dst_ip);
      if(ev.username)users.add(ev.username);
      if(ev.process_name)processes.add(ev.process_name);
      if(ev.file_path)files.add(ev.file_path);
      nodes.set(ev.server_id,ev.server_name||ev.server_label||nodes.get(ev.server_id)||'#'+ev.server_id);
    }
    const iocs={ips:[...ips],users:[...users],processes:[...processes],files:[...files],
      nodes:[...nodes].map(([server_id,name])=>({server_id,name}))};
    const timeline=[
      ...events.map(e=>({ts:e.ts,end_ts:e.end_ts,ingested_at:e.ingested_at,kind:'event',id:e.id,title:e.title,severity:e.severity})),
      ...notes.map(n=>({ts:n.created_at,kind:n.kind,id:n.id,title:n.title,actor:n.actor})),
      ...responses.map(r=>({ts:r.created_at,kind:'response',id:r.id,title:r.action,actor:r.actor})),
      ...audit.map(a=>({ts:a.created_at,kind:'audit',id:a.id,title:a.action,actor:a.actor})),
    ].sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:0);
    return {alert,events,notes,responses,audit,related_alerts,evidence,iocs,timeline,...extra};
  }
  function html(data) {
    const esc=v=>String(v??'').replace(/[<>&"']/g,k=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'})[k]);
    const sections=[['Индикаторы',data.iocs],['Обоснование',data.evidence],['Правило',data.rule],['Связанные дела',data.related_alerts],
      ['Заметки и диагностика',data.notes],['Реагирование',data.responses],['Журнал действий',data.audit],['События',data.events],['Манифест',data.manifest]];
    return '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      + '<meta http-equiv="Content-Security-Policy" content="default-src \x27none\x27; style-src \x27unsafe-inline\x27; base-uri \x27none\x27; form-action \x27none\x27">'
      + '<title>Sirena · '+esc(data.alert.title)+'</title><style>body{margin:auto;max-width:980px;padding:4vw;color:#e3edf3;background:#111b23;font:16px/1.5 system-ui}h1{font-size:clamp(22px,4vw,36px)}small,time{color:#8fdbca}dt{font-weight:bold}article,details{padding:14px 0;border-top:1px solid #334754}summary{cursor:pointer;font-weight:600}pre,body{overflow-wrap:anywhere;white-space:normal}pre{white-space:pre-wrap;color:#b9cddd}time{font-variant-numeric:tabular-nums}strong{color:#ffc86a}</style>'
      + '<small>SIRENA · ДЕЛО № '+esc(data.alert.id)+' · UTC</small><h1>'+esc(data.alert.title)+'</h1><p>'+esc(data.alert.description)+'</p>'
      + '<strong>'+esc(data.alert.severity)+' · '+esc(data.alert.status)+' · Событий '+esc(data.manifest.events)
      + (data.manifest.complete?'':' · Неполные данные')+(data.manifest.redacted?' · Данные очищены':' · Содержит исходные данные')+'</strong><h2>Хронология</h2>'
      + data.timeline.map(row=>'<article><time>'+esc(row.ts)+'</time> · '+esc(row.kind)+' № '+esc(row.id)+'<br>'+esc(row.title)+'</article>').join('')
      + sections.map(([title,value])=>'<details><summary>'+title+'</summary><pre>'+esc(JSON.stringify(value??null,null,2))+'</pre></details>').join('')+'</html>';
  }
  return {pack,unpack,mask,clean,assemble,html};
}

// core/store.mjs
export function createSirenaStore({db,transaction,codec}) {
  const columns = (name,defs) => {
    const current=new Set(db.prepare('PRAGMA table_info('+name+')').all().map(row=>row.name));
    for (const [k,d] of Object.entries(defs)) if (!current.has(k)) db.exec('ALTER TABLE '+name+' ADD COLUMN '+k+' '+d);
  };
  transaction(() => {
    columns('plg_sirena_events',{...codec.definition, origin:"TEXT NOT NULL DEFAULT 'live'", generation:"TEXT NOT NULL DEFAULT ''",
      suppressed:"INTEGER NOT NULL DEFAULT 0", context_note:"TEXT NOT NULL DEFAULT ''",server_label:"TEXT NOT NULL DEFAULT ''"});
    columns('plg_sirena_custom_rules',{v2_json:'TEXT',version:'INTEGER NOT NULL DEFAULT 1'});
    columns('plg_sirena_alerts',{server_label:'TEXT',evidence_lost:'INTEGER NOT NULL DEFAULT 0'});
    // SQLite can reverse a (ts,id) range for both retention and newest-first
    // pages. Old DESC-only indexes sort every tie in a burst separately.
    if(/ts DESC/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_events_ts'").get()?.sql||'')){
      db.exec('DROP INDEX idx_plg_sirena_events_ts; CREATE INDEX idx_plg_sirena_events_ts ON plg_sirena_events(ts,id)');
    }
    if(!/severity/i.test(db.prepare("SELECT sql FROM sqlite_master WHERE name='idx_plg_sirena_node_source'").get()?.sql||'')){
      db.exec('DROP INDEX IF EXISTS idx_plg_sirena_node_source; CREATE INDEX idx_plg_sirena_node_source ON plg_sirena_events(server_id,src_ip,severity)');
    }
    db.exec(`
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ban_state ON plg_sirena_events(server_id,src_ip,id DESC)
        WHERE event_type IN ('fail2ban_ban','fail2ban_unban');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_ip_time ON plg_sirena_events(server_id,src_ip,ts)
        WHERE event_type='ssh_failed' AND suppressed=0;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_type_time ON plg_sirena_events(event_type COLLATE NOCASE, ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_exec_first ON plg_sirena_events(server_id,process_name,ts,id)
        WHERE event_type IN ('execve','suspicious_exec') AND process_name<>'';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_origin_ts ON plg_sirena_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_admin_time ON plg_sirena_events(server_id,ts) WHERE origin='panel';
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_active_fp ON plg_sirena_alerts(fingerprint,id)
        WHERE status NOT IN ('resolved','false_positive','dismissed');
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_sample ON plg_sirena_alerts(sample_event_id) WHERE sample_event_id IS NOT NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS idx_plg_sirena_dedup ON plg_sirena_events(server_id,generation,node_event_id)
        WHERE generation <> '' AND node_event_id > 0;
      CREATE TABLE IF NOT EXISTS plg_sirena_state (key TEXT PRIMARY KEY, body TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_search (id INTEGER PRIMARY KEY, doc TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_diagnostics (
        server_id INTEGER PRIMARY KEY, generation TEXT NOT NULL, oldest_id INTEGER, latest_id INTEGER,
        gap_count INTEGER NOT NULL, body TEXT NOT NULL, last_data_at TEXT, partial INTEGER NOT NULL, last_cursor INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_rule_versions (
        rule_id INTEGER NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, actor TEXT NOT NULL,
        rule_json TEXT NOT NULL, PRIMARY KEY(rule_id,version));
      CREATE TABLE IF NOT EXISTS plg_sirena_evidence (
        alert_id INTEGER PRIMARY KEY, rule_version INTEGER NOT NULL, reason TEXT NOT NULL, group_json TEXT NOT NULL,
        first_ts TEXT NOT NULL,last_ts TEXT NOT NULL, complete INTEGER NOT NULL, sample_id INTEGER);
      CREATE TABLE IF NOT EXISTS plg_sirena_relations (
        a INTEGER NOT NULL, b INTEGER NOT NULL, actor TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(a,b),CHECK(a<b));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_related_b ON plg_sirena_relations(b);
      CREATE TABLE IF NOT EXISTS plg_sirena_outbox (
        alert_id INTEGER PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        due TEXT NOT NULL, body TEXT NOT NULL, sent_at TEXT);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_outbox_due ON plg_sirena_outbox(status,due);
      CREATE TABLE IF NOT EXISTS plg_sirena_saved (
        id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT NOT NULL,
        q TEXT NOT NULL, origin TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS plg_sirena_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, format TEXT NOT NULL,
        count INTEGER NOT NULL, created_at TEXT NOT NULL, first_ts TEXT, last_ts TEXT);
      CREATE TABLE IF NOT EXISTS plg_sirena_import_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id INTEGER NOT NULL, ${codec.fields});
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_ts ON plg_sirena_import_events(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_origin_ts ON plg_sirena_import_events(origin,ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_import_batch ON plg_sirena_import_events(batch_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_archives (
        id INTEGER PRIMARY KEY AUTOINCREMENT, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL, count INTEGER NOT NULL,
        bytes INTEGER NOT NULL, body BLOB NOT NULL, created_at TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_ts ON plg_sirena_archives(last_ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_archive_size ON plg_sirena_archives(bytes,count);
      CREATE TABLE IF NOT EXISTS plg_sirena_profiles (
        server_id INTEGER NOT NULL, dimension TEXT NOT NULL, scope TEXT NOT NULL, value TEXT NOT NULL,
        day TEXT NOT NULL, hits INTEGER NOT NULL, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL,
        PRIMARY KEY(server_id,dimension,scope,value,day)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_day ON plg_sirena_profiles(day);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_prof_quota ON plg_sirena_profiles(server_id,dimension,day) WHERE value<>'';
      CREATE TABLE IF NOT EXISTS plg_sirena_signals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, event_id INTEGER NOT NULL, alert_id INTEGER,
        kind TEXT NOT NULL,value TEXT NOT NULL, signal TEXT NOT NULL,reason TEXT NOT NULL,risk INTEGER NOT NULL,ts TEXT NOT NULL,
        UNIQUE(event_id,signal));
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_ts ON plg_sirena_signals(ts);
      CREATE INDEX IF NOT EXISTS idx_plg_sirena_signals_object ON plg_sirena_signals(kind,value,server_id,ts);
      CREATE TABLE IF NOT EXISTS plg_sirena_daily (
        server_id INTEGER NOT NULL, day TEXT NOT NULL, category TEXT NOT NULL, events INTEGER NOT NULL, high INTEGER NOT NULL,
        PRIMARY KEY(day,server_id,category)) WITHOUT ROWID;
    `);
  });
  const reader=db.prepare('SELECT body FROM plg_sirena_state WHERE key=?');
  const writer=db.prepare('INSERT OR REPLACE INTO plg_sirena_state(key,body) VALUES(?,?)');
  function get(key,fallback) {
    const row=reader.get(key);
    return row?JSON.parse(row.body):fallback;
  }
  const set=(key,v)=>writer.run(key,JSON.stringify(v));
  // Retention can remove an earlier step even while the current batch
  // survives. Mark intersecting windows in the deletion transaction.
  function noteRemoval(rows) {
    const state=get('correlation_recheck',null);
    if(!state?.items.length)return;
    let changed=false;
    for(const item of state.items){
      if(item.history_changed)continue;
      if(!rows||rows.some(row=>row.id<=item.ids.at(-1)&&row.ts>=item.from&&row.ts<=item.to)){
        changed=true;
        item.history_changed=true;
      }
    }
    if(changed)set('correlation_recheck',state);
  }
  const index=db.prepare('INSERT OR REPLACE INTO plg_sirena_search(id,doc) VALUES(?,?)');
  const plus=db.prepare(`INSERT INTO plg_sirena_daily(server_id,day,category,events,high) VALUES(?,?,?,1,?)
    ON CONFLICT(day,server_id,category) DO UPDATE SET events=events+1,high=high+excluded.high`);
  function project(row) {
    index.run(row.id,codec.document(row));
    plus.run(row.server_id,row.ts.slice(0,10),row.category,Number(['high','critical'].includes(row.severity)));
  }
  // Old rows remain searchable during the incremental backfill. The cursor is
  // local to Sirena, including in an SDK harness with a single settings slot.
  function backfill(limit=300) {
    const cursor=get('indexed',0);
    if(cursor===-1) return;
    transaction(()=>{
      const old=db.prepare(`SELECT e.* FROM plg_sirena_events e LEFT JOIN plg_sirena_search d ON d.id=e.id
        WHERE e.id>? AND d.id IS NULL ORDER BY e.id LIMIT ?`).all(cursor,limit);
      for(const row of old) project(row);
      set('indexed', old.length<limit?-1:old.at(-1).id);
    });
  }
  const insert=codec.writer(db,'plg_sirena_events');
  function add(event) {
    const id=insert(event);
    if (!id) return null;
    const row={...event,id};
    project(row);
    return row;
  }
  const policy=()=>get('policy',{max_gb:0.125,archive_gb:0.05,archive_days:30,category_days:{}});
  function savePolicy(v) {
    if (![v?.max_gb,v?.archive_gb].every(Number.isFinite)||v.max_gb<0.05||v.max_gb>64||v.archive_gb<0||v.archive_gb>64
      ||!Number.isInteger(v.archive_days)||v.archive_days<1||v.archive_days>365) throw new Error('Проверьте размер базы, архивов и срок хранения');
    const days=v.category_days ?? {};
    if (typeof days!=='object'||Array.isArray(days)||Object.keys(days).length>32
      ||Object.entries(days).some(([k,n])=>!(/^[a-z][a-z0-9_]{0,31}$/.test(k))||!Number.isInteger(n)||n<1||n>90)) throw new Error('Проверьте срок по категориям, от 1 до 90 дней');
    const next={max_gb:v.max_gb,archive_gb:v.archive_gb,archive_days:v.archive_days,category_days:days};
    set('policy',next);
    return next;
  }
  const behavior=()=>get('behavior',{enabled:true,days:14,threshold:65});
  const archiveStats=db.prepare('SELECT COALESCE(SUM(count),0) archived,COALESCE(SUM(bytes),0) archive_bytes FROM plg_sirena_archives');
  const pageStats=db.prepare('SELECT (page_count-freelist_count)*page_size bytes FROM pragma_page_count,pragma_freelist_count,pragma_page_size');
  const embedded=!db.prepare('PRAGMA database_list').all().some(s=>s.name==='panel');
  const total=db.prepare('SELECT COUNT(*) n FROM plg_sirena_events');
  // Soft eviction starts at the configured size. A separate admission guard
  // leaves 16 MiB of headroom for short bursts. If protected evidence alone
  // exhausts the budget, do not grow the DB indefinitely or advance cursors.
  const headroom=16*1024**2;
  function paused() {
    if(embedded)return false;
    const bytes=Number(pageStats.get().bytes),limit=policy().max_gb*1024**3+headroom;
    return bytes>limit && bytes-archiveStats.get().archive_bytes>limit;
  }
  function size() {
    const stats=archiveStats.get(),bytes=Number(pageStats.get().bytes);
    const used=bytes-stats.archive_bytes,limit=policy().max_gb*1024**3;
    return {...stats,bytes,events:Number(total.get().n),database:embedded?'embedded':'dedicated',
      over_budget:!embedded && used>limit,paused:!embedded && used>limit+headroom};
  }
  const protectedIds=`SELECT ae.event_id AS id FROM plg_sirena_alert_events ae JOIN plg_sirena_alerts a ON a.id=ae.alert_id
    WHERE a.status NOT IN ('resolved','false_positive','dismissed')
    UNION SELECT sample_event_id AS id FROM plg_sirena_alerts WHERE sample_event_id IS NOT NULL AND status NOT IN ('resolved','false_positive','dismissed')`;
  function storage() {
    return {...size(),policy:policy(),oldest_ts:db.prepare('SELECT min(ts) t FROM plg_sirena_events').get().t,
      daily:db.prepare('SELECT day,sum(events) events,sum(high) high FROM plg_sirena_daily GROUP BY day ORDER BY day DESC LIMIT 90').all(),
      indexing:get('indexed',0)!==-1,
      protected:db.prepare('SELECT count(*) n FROM ('+protectedIds+')').get().n,
      discarded:get('discarded',0),skipped_evidence:getsLost(),archive_errors:get('archive_errors',0)};
  }
  function getsLost() {return Number(db.prepare('SELECT sum(evidence_lost) n FROM plg_sirena_alerts').get().n||0);}
  return { get,set,add,policy,savePolicy,behavior,size,storage,backfill,embedded,protectedIds,paused,noteRemoval };
}

// core/behavior.mjs
// Incremental UTC-day profiles. Only positive observations are compared.
// No task on the managed machine, no model download and no automatic response.
export function createSirenaBehavior({db,store}) {
  const write=db.prepare(`INSERT INTO plg_sirena_profiles(server_id,dimension,scope,value,day,hits,first_ts,last_ts)
    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(server_id,dimension,scope,value,day) DO UPDATE SET
    first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),hits=hits+excluded.hits RETURNING hits`);
  const known=db.prepare(`SELECT 1 FROM plg_sirena_profiles WHERE server_id=? AND dimension=? AND scope=? AND value=?
    AND day>=? AND day<=? AND first_ts<=? LIMIT 1`);
  const baseline=db.prepare(`SELECT COUNT(*) days, SUM(hits) n, AVG(hits) avg, MAX(hits) peak FROM plg_sirena_profiles
    WHERE server_id=? AND dimension=? AND scope=? AND value='' AND day>=? AND day<?`);
  const today=db.prepare(`SELECT hits FROM plg_sirena_profiles WHERE server_id=? AND dimension=? AND scope=? AND value='' AND day=?`);
  const profiled=db.prepare(`SELECT count(*) n FROM plg_sirena_profiles
    WHERE server_id=? AND dimension=? AND day=? AND value<>''`);
  const record=db.prepare(`INSERT OR IGNORE INTO plg_sirena_signals(server_id,event_id,kind,value,signal,reason,risk,ts)
    VALUES(?,?,?,?,?,?,?,?)`);
  const active=db.prepare(`SELECT id,event_id,signal,risk,reason,ts FROM plg_sirena_signals
    WHERE kind=? AND value=? AND server_id=? AND ts BETWEEN ? AND ? ORDER BY ts DESC,id DESC LIMIT ?`);
  const claim=db.prepare('UPDATE plg_sirena_signals SET alert_id=? WHERE id IN (SELECT value FROM json_each(?)) AND alert_id IS NULL');
  const stamp=ts=>new Date(ts).toISOString();
  const maxRows=150000;
  let capacity=-1;
  const remaining=()=>Math.max(0,maxRows-db.prepare('SELECT count(*) n FROM plg_sirena_profiles').get().n);
  function increment(group,value,day,hits,ts) {
    // SQLite counts a conflict UPDATE as a change too. Only a new row has
    // a total equal to this positive increment. Updating a known profile
    // must remain possible even at the row limit.
    if(write.get(...group,value,day,hits,ts,ts).hits===hits)capacity--;
  }
  function observe(events,emit) {
    const policy=store.behavior();
    if (!policy.enabled || !events.length) return 0;
    let created=0;
    const earliest=stamp(Date.now()-(policy.days+1)*86400000);
    if(capacity<0) capacity=remaining();
    const fresh=events.filter(e=>!e.suppressed && e.origin==='live' && e.ts>=earliest);
    const volume=new Map();
    const touched=new Map();
    const used=new Map();
    let limited=false;
    function signal(e,kind,value,key,reason,risk) {
      if (!value) return;
      const result=record.run(e.server_id,e.id,kind,value,key,reason,risk,e.ts);
      if (!result.changes) return;
      const id=JSON.stringify([kind,value,e.server_id]);
      if(!touched.has(id))touched.set(id,{kind,value,server:e.server_id,ids:new Set(),times:[]});
      const group=touched.get(id);
      group.ids.add(Number(result.lastInsertRowid));
      group.times.push(Date.parse(e.ts));
    }
    function feature(e,key,scope,v,kind,value,risk,reason,min=3) {
      if (!v || !value) return;
      const day=e.ts.slice(0,10),since=stamp(Date.parse(e.ts)-policy.days*86400000).slice(0,10);
      const group=[e.server_id,key,String(scope||'').slice(0,128)], item=String(v).slice(0,192);
      // High-cardinality activity on one host cannot fill the entire profile
      // table. The raw event and ordinary matching are independent of this cap.
      const quota=e.server_id+'/'+key+'/'+day;
      if(!used.has(quota))used.set(quota,profiled.get(e.server_id,key,day).n);
      if(!known.get(...group,item,day,day,day+'T23:59:59.999Z')){
        if(used.get(quota)>=256){limited=true;return;}
        if(capacity<2 && (!capacity || !today.get(...group,day))){limited=true;return;}
        used.set(quota,used.get(quota)+1);
      }
      const prior=baseline.get(...group,since,day);
      if (prior.days>=2 && prior.n>=min && !known.get(...group,item,since,day,e.ts)) {
        signal(e,kind,value,key,reason+' За '+policy.days+' дн. в профиле '+prior.n+' наблюдений.',risk);
      }
      increment(group,'',day,e.count,e.ts);
      increment(group,item,day,e.count,e.ts);
    }
    for (const e of fresh.sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:a.id-b.id)) {
      const d=JSON.parse(e.details_json);
      if (e.event_type==='ssh_login' && e.username) {
        const u=e.username, hour=e.ts.slice(11,13);
        feature(e,'ssh_key',u,d.fingerprint,'user',u,45,'У пользователя новый отпечаток ключа SSH.',2);
        feature(e,'login_hour',u,hour,'user',u,25,'Вход в необычный час, '+hour+':00 UTC.',5);
        feature(e,'login_source',u,e.src_ip,'user',u,20,'Первый вход с адреса '+e.src_ip+'.');
        feature(e,'login_country',u,e.country,'user',u,20,'Новая страна входа '+e.country+'.');
      }
      if (e.process_name && ['execve','suspicious_exec','listen_added'].includes(e.event_type)) {
        feature(e,'program','',e.process_name,'process',e.process_name,30,'Впервые замечен процесс '+e.process_name+'.');
      }
      if (e.event_type==='net_connect' && e.dst_ip && d.direction!=='in') {
        const endpoint=JSON.stringify([d.protocol||'',e.dst_ip,e.dst_port]);
        const addr=e.dst_ip+' порт '+(e.dst_port||'неизвестен')+'.';
        if(e.process_name)feature(e,'endpoint',e.process_name,endpoint,'process',e.process_name,35,'Новое назначение процесса, '+addr);
        else if(d.direction==='out')feature(e,'host_endpoint','',endpoint,'host',String(e.server_id),20,
          'Новое исходящее подключение ноды, '+addr+' Процесс неизвестен.');
      }
      if (e.category==='docker' && e.entity_id) {
        feature(e,'image',e.entity_id,d.image,'container',e.entity_id,25,'Изменился образ контейнера.',2);
        feature(e,'action',e.entity_id,d.action,'container',e.entity_id,20,'Новый тип действия с контейнером.');
        if (e.event_type==='docker_restart_burst') signal(e,'container',e.entity_id,'restarts','Повторные запуски контейнера.',40);
        if (e.event_type==='docker_exec') signal(e,'container',e.entity_id,'interactive','Запуск программы в работающем контейнере.',25);
      }
      if (e.event_type==='vpn_new_source' && e.src_ip) signal(e,'ip',e.src_ip,'vpn_source','Новый источник VPN.',20);
      const k=e.server_id+'/'+e.category+'/'+e.ts.slice(0,10);
      const item=volume.get(k)||{n:0};
      volume.set(k,{n:item.n+e.count,e});
    }
    for(const {n,e} of volume.values()) {
      const day=e.ts.slice(0,10),since=stamp(Date.parse(e.ts)-policy.days*86400000).slice(0,10);
      const group=[e.server_id,'volume',e.category];
      const prior=baseline.get(...group,since,day);
      const previous=today.get(...group,day)?.hits||0;
      if(!previous && !capacity){limited=true;continue;}
      const limit=Math.ceil(Math.max(30,prior.peak*2,prior.avg*4));
      if(prior.days>=3 && previous<limit && previous+n>=limit) {
        signal(e,'host',String(e.server_id),'volume','Всплеск '+e.category+' за день, '+(previous+n)+' при среднем '+Math.round(prior.avg)+'.',45);
      }
      increment(group,'',day,n,e.ts);
    }
    if(limited)store.set('profile_sampled',Date.now());
    if (!capacity && !store.get('profile_full',false))store.set('profile_full',true);
    // One ordered pass per affected object. Include the following hour for
    // late arrivals. Each kind contributes once, with one representative
    // event as evidence. A burst of repeated signals cannot increase risk.
    const hour=3600000,deadline=performance.now()+60;
    let remainingRows=12000,incomplete=false;
    for(const {kind,value,server,ids:changed,times} of touched.values()) {
      const spans=[];
      for(const ms of times.sort((a,b)=>a-b)) {
        if(spans.length && ms-hour<=spans.at(-1)[1])spans.at(-1)[1]=ms+hour;
        else spans.push([ms-hour,ms+hour]);
      }
      for(const [start,end] of spans) {
        if(!remainingRows || performance.now()>deadline){incomplete=true;remainingRows=0;break;}
        const limit=Math.min(4096,remainingRows);
        const rows=active.all(kind,value,server,stamp(start),stamp(end),limit+1);
        const truncated=rows.length>limit;
        if(truncated){incomplete=true;rows.pop();}
        remainingRows-=rows.length;
        const latest=new Map();
        let best=null,until=0;
        function finish() {
          const {risk,proof}=best;
          const reason=proof.map(r=>r.reason+' (+'+r.risk+')').join(' ');
          const ids=[...new Set(proof.map(r=>r.event_id))];
          const hit=emit({server_id:server,rule_id:'behavior',version:1,fingerprint:'behavior:'+JSON.stringify([server,kind,value]),
            severity:risk>=85?'high':'medium',title:'Изменение поведения · '+value,description:'Риск '+risk+' из 100. '+reason,
            reason,group:{kind,value,risk},count:ids.length,first_ts:proof.at(-1).ts,last_ts:proof[0].ts,
            event_ids:ids,sample_event_id:ids[0],evidence_truncated:truncated,
            username:kind==='user'?value:null,src_ip:kind==='ip'?value:null,process_name:kind==='process'?value:null});
          if(hit?.id)claim.run(hit.id,JSON.stringify(proof.map(r=>r.id)));
          if(hit?.created) created++;
          best=null;
        }
        for(const row of rows.reverse()){
          const at=Date.parse(row.ts);
          if(best && at>until)finish();
          latest.delete(row.signal);
          latest.set(row.signal,{...row,at});
          let risk=0,fresh=false;
          for(const [key,item] of latest){
            if(item.at<at-hour){latest.delete(key);continue;}
            risk+=item.risk;
            fresh ||= changed.has(item.id);
          }
          if(!fresh || risk<policy.threshold || (best && risk<best.risk))continue;
          if(!best)until=at+hour;
          best={risk:Math.min(100,risk),proof:[...latest.values()].reverse()};
        }
        if(best)finish();
      }
      if(!remainingRows)break;
    }
    if(incomplete || !remainingRows)store.set('behavior_incomplete',Date.now());
    return created;
  }
  function cleanup() {
    const cutoff=new Date(Date.now()-31*86400000).toISOString();
    db.prepare('DELETE FROM plg_sirena_profiles WHERE day<?').run(cutoff.slice(0,10));
    db.prepare('DELETE FROM plg_sirena_signals WHERE ts<?').run(cutoff);
    db.prepare('DELETE FROM plg_sirena_daily WHERE day<?').run(new Date(Date.now()-90*86400000).toISOString().slice(0,10));
    capacity=remaining();
    store.set('profile_full',!capacity);
  }
  return {observe,cleanup};
}

// core/retention.mjs
export function createSirenaRetention({db,store,transaction,gzipSync}) {
  const cutoff=d=>new Date(Date.now()-d*86400000).toISOString();
  const archive=db.prepare('INSERT INTO plg_sirena_archives(first_ts,last_ts,count,bytes,body,created_at) VALUES(?,?,?,?,?,?)');
  const purge=`NOT EXISTS(SELECT 1 FROM plg_sirena_alert_events l JOIN plg_sirena_alerts a ON a.id=l.alert_id
    WHERE l.event_id=e.id AND a.status NOT IN ('resolved','false_positive','dismissed'))
    AND NOT EXISTS(SELECT 1 FROM plg_sirena_alerts a WHERE a.sample_event_id=e.id AND a.status NOT IN ('resolved','false_positive','dismissed'))`;
  const remove=db.prepare('DELETE FROM plg_sirena_events WHERE id IN (SELECT value FROM json_each(?))');
  const mark=db.prepare(`UPDATE plg_sirena_alerts SET evidence_lost=evidence_lost+1
    WHERE id IN (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id=? UNION SELECT id FROM plg_sirena_alerts WHERE sample_event_id=?)`);
  const links=db.prepare('DELETE FROM plg_sirena_alert_events WHERE event_id IN (SELECT value FROM json_each(?))');
  const unindex=db.prepare('DELETE FROM plg_sirena_search WHERE id IN (SELECT value FROM json_each(?))');
  const dropSignal=db.prepare('DELETE FROM plg_sirena_signals WHERE event_id IN (SELECT value FROM json_each(?))');
  const decrement=db.prepare('UPDATE plg_sirena_nodes SET events_total=max(0,events_total-?) WHERE server_id=?');
  function limitArchives(policy,full) {
    if(full) db.prepare('DELETE FROM plg_sirena_archives WHERE id IN (SELECT id FROM plg_sirena_archives WHERE created_at<? LIMIT 1000)').run(cutoff(policy.archive_days));
    let bytes=store.size().archive_bytes;
    const cap=Math.floor(policy.archive_gb*1024**3);
    if(bytes<=cap) return;
    const del=db.prepare('DELETE FROM plg_sirena_archives WHERE id=?');
    const oldest=db.prepare('SELECT id,bytes FROM plg_sirena_archives ORDER BY id LIMIT 1000').all();
    for(const row of oldest) {
      if(bytes<=cap)break;
      del.run(row.id);
      bytes-=row.bytes;
    }
  }
  const select=`SELECT e.ts,e.id,e.category, (${purge}) AS eligible
    FROM plg_sirena_events e INDEXED BY idx_plg_sirena_events_ts WHERE `;
  // With many identical timestamps SQLite can seek only the first field
  // of (ts,id)>(?,?). Split the tie and strictly newer ranges explicitly.
  const tied=db.prepare(select+'e.ts=? AND e.id>? ORDER BY e.id LIMIT ?');
  const newer=db.prepare(select+'e.ts>? AND e.ts<? ORDER BY e.ts,e.id LIMIT ?');
  const body=db.prepare('SELECT * FROM plg_sirena_events WHERE id=?');
  let cursor=null;
  function batch(settings,full=false) {
    const policy=store.policy(),stats=store.size();
    const excess=Math.max(0,stats.events-settings.max_events);
    if (!full && !cursor && !stats.over_budget && !excess) return {more:false,removed:0,scanned:0};
    const target=Math.min(500,stats.over_budget?500:excess);
    const signature=JSON.stringify([settings.retention_days,settings.max_events,policy]);
    const last=cursor?.signature===signature?cursor:null;
    const phase=last?.phase||(full?'age':'pressure');
    const cutoffs=new Map(Object.entries(policy.category_days).map(([name,days])=>[name,cutoff(days)]));
    const defaultCutoff=cutoff(settings.retention_days);
    const oldestBound=[...cutoffs.values(),defaultCutoff].sort().at(-1);
    const rows=[],lines=[],perNode=new Map();
    let bytes=0,scanned=0,next=null;
    // Limit keys inspected, not just rows ultimately removed. An active case
    // can protect the oldest 100k records. Resume after that prefix instead of
    // repeatedly looking at the same linked events for every 500 deletions.
    function visit(mode,limit,position) {
      if(!limit)return;
      const end=mode==='age'?oldestBound:'9999-12-31T23:59:59.999Z';
      const size=1025-scanned;
      const items=position?.id && position.ts<end?tied.all(position.ts,position.id,size):[];
      if(items.length<size)items.push(...newer.all(position?.ts||'',end,size-items.length));
      let saved=position;
      for(const row of items){
        if(scanned>=1024 || rows.length>=limit){next=saved;break;}
        scanned++;
        if(row.eligible && (mode==='pressure' || row.ts<(cutoffs.get(row.category)??defaultCutoff))){
          const event=body.get(row.id);
          const line=JSON.stringify(event)+'\n';
          const len=Buffer.byteLength(line);
          if(bytes+len>512*1024 && rows.length){next=saved;break;}
          bytes+=len;
          lines.push(line);
          rows.push(event);
          perNode.set(event.server_id,(perNode.get(event.server_id)||0)+1);
        }
        saved={signature,phase:mode,ts:row.ts,id:row.id};
      }
      if(mode==='pressure' && !stats.over_budget && rows.length>=excess)next=null;
    }
    if(phase==='age')visit('age',500,last);
    if(!next && target>rows.length) {
      if(phase==='age' && (rows.length || scanned>=1024))next={signature,phase:'pressure',ts:'',id:0};
      else visit('pressure',target,phase==='pressure'?last:null);
    }
    // All selection and deletion take place in one synchronous slice of the
    // sole writer. Publish the cursor only after a successful transaction.
    transaction(()=>{
      if(rows.length && policy.archive_gb>0) {
        const data=gzipSync(lines.join(''),{level:1});
        archive.run(rows[0].ts,rows.at(-1).ts,rows.length,data.length,data,new Date().toISOString());
      } else if(rows.length)store.set('discarded',store.get('discarded',0)+rows.length);
      if(rows.length) {
        store.noteRemoval(rows);
        const ids=JSON.stringify(rows.map(r=>r.id));
        for(const row of rows)mark.run(row.id,row.id);
        links.run(ids);
        unindex.run(ids);
        dropSignal.run(ids);
        remove.run(ids);
      }
      for(const [id,n] of perNode) decrement.run(n,id);
      if(rows.length || (full&&!last))limitArchives(policy,full&&!last);
    });
    cursor=next;
    if(!store.embedded && rows.length)db.exec('PRAGMA incremental_vacuum(32)');
    return {more:!!cursor,removed:rows.length,scanned};
  }
  function orphanCleanup() {
    db.exec(`DELETE FROM plg_sirena_evidence WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_relations WHERE a NOT IN (SELECT id FROM plg_sirena_alerts) OR b NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_outbox WHERE alert_id NOT IN (SELECT id FROM plg_sirena_alerts);
      DELETE FROM plg_sirena_rule_versions WHERE rule_id NOT IN (SELECT id FROM plg_sirena_custom_rules)
        AND NOT EXISTS (SELECT 1 FROM plg_sirena_alerts a WHERE a.rule_id='custom_'||plg_sirena_rule_versions.rule_id);
      DELETE FROM plg_sirena_search WHERE id NOT IN (SELECT id FROM plg_sirena_events);
      DELETE FROM plg_sirena_diagnostics WHERE server_id NOT IN (SELECT server_id FROM plg_sirena_nodes);`);
  }
  return {batch,orphanCleanup};
}

// core/recheck.mjs
// Timeouts during live analysis must not trigger another pull or stall the
// writer. Persist just the affected IDs and per-rule digests of the policy in
// the same transaction as the cursor. Read one batch at a time on the shared reader.
export function createSirenaRecheck({db,store,transaction,jobs,createHash,policy,detection,apply,paused,now,notifyLive}) {
  const key='correlation_recheck';
  const load=()=>store.get(key,{items:[],completed:0,failed:0,created:0});
  const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
  const digest=skip=>hash(skip.map(({hit_count,last_hit_at,...rule})=>rule));
  const ruleHash=rule=>hash(rule);
  const count=db.prepare('SELECT count(*) n FROM plg_sirena_events WHERE id IN (SELECT value FROM json_each(?))');
  let timer=null,working=false,closed=false;
  function status() {
    const {items,...stats}=load();
    return {...stats,pending:items.length};
  }
  function schedule(ms) {
    if(closed||timer||working)return;
    timer=setTimeout(()=>{
      timer=null;
      void next().catch(()=>schedule(5000));
    },ms);
    timer.unref();
  }
  function usable(item,plan) {
    const active=[],valid=new Set(),stored=item.rules||{};
    const known=new Set(plan.active.map(rule=>String(rule.id)));
    let changed=digest(plan.skip)!==item.signature;
    for(const rule of plan.active){
      const prior=stored[rule.id];
      if(prior==null)continue; // created after this batch
      if(prior===ruleHash(rule)) {
        active.push(rule);
        valid.add('custom_'+rule.id);
      } else changed=true;
    }
    for(const id in stored)if(!known.has(id))changed=true;
    return {active,valid,changed};
  }
  function enqueue(rows,plan,diagnostic,banned) {
    const state=load();
    if(state.items.length>=8||rows.length>500) {
      state.failed++;
      state.last_failure=now();
      store.set(key,state);
      diagnostic.warnings.push('Исчерпан лимит очереди повторной проверки');
      return false;
    }
    const span=Math.max(1800,...plan.active.map(r=>r.window_sec||0))*1000+60000;
    const from=new Date(Math.min(...rows.map(r=>Date.parse(r.ts)))-span).toISOString();
    const to=new Date(Math.max(...rows.map(r=>Date.parse(r.end_ts||r.ts)))+span).toISOString();
    // Preserve the original Fail2ban decision without persisting IP addresses.
    const checked=new Set(),blocked=[];
    if(plan.ssh)for(const r of rows){
      if(r.event_type!=='ssh_failed'||r.origin!=='live'||!r.src_ip||r.suppressed)continue;
      const group=r.server_id+'/'+r.src_ip;
      if(checked.has(group))continue;
      checked.add(group);
      if(banned(r.server_id,r.src_ip))blocked.push(r.id);
    }
    state.items.push({ids:rows.map(r=>r.id),from,to,blocked,ssh:plan.ssh,signature:digest(plan.skip),
      rules:Object.fromEntries(plan.active.map(rule=>[rule.id,ruleHash(rule)])),ts:diagnostic.ts,attempts:0});
    store.set(key,state);
    schedule(200);
    return true;
  }
  const present=ids=>{
    const unique=[...new Set(ids)];
    return count.get(JSON.stringify(unique)).n===unique.length;
  };
  function incomplete(hits,text) {
    for(const hit of hits){
      hit.evidence_truncated=true;
      hit.description=hit.reason+=' '+text+'.';
      if(!Object.hasOwn(hit.group,'src_ip'))hit.src_ip=null;
    }
  }
  function finish(item,result,reason) {
    transaction(()=>{
      // Re-read after awaiting the worker. Further batches may have arrived.
      const state=load();
      const current=state.items[0];
      if(!current||current.ids[0]!==item.ids[0]||current.ts!==item.ts)return;
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      if(result) {
        // The policy may have changed while the worker was running. Built-in
        // chains are always valid; custom hits need the unchanged rule digest.
        result.matches=result.matches.filter(hit=>!hit.rule_id.startsWith('custom_')||currentRules.valid.has(hit.rule_id));
        const cited=result.matches.length;
        result.matches=result.matches.filter(hit=>present(hit.event_ids||[]));
        const missing=result.missing||!present(item.ids)||result.matches.length!==cited;
        let incompleteReason=null;
        if(current.history_changed)incompleteReason='За время ожидания удалены события из проверяемого интервала';
        else if(missing)incompleteReason='Часть событий уже недоступна';
        if(incompleteReason)incomplete(result.matches,incompleteReason);
        if(!reason)reason=incompleteReason;
        if(!reason&&currentRules.changed)reason='Правила или исключения изменились';
        if(!reason&&result.truncated)reason='Повторная проверка выполнена частично';
        state.created+=apply(result,plan,current.blocked);
      } else if(!reason&&currentRules.changed)reason='Правила или исключения изменились';
      const diagnostic={ts:now(),scanned:result?.scanned||0,truncated:!!reason,warnings:result?.warnings||[]};
      if(reason) {
        diagnostic.warnings=[reason,...diagnostic.warnings];
        state.failed++;
        state.last_failure=diagnostic.ts;
        store.set('last_incomplete',diagnostic);
      } else {
        state.completed++;
        state.last_success=diagnostic.ts;
      }
      state.items.shift();
      store.set(key,state);
      store.set('detection',diagnostic);
    });
    notifyLive();
  }
  function fallback(item,unavailable) {
    let result=null,reason=unavailable;
    try {
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      result=sirenaRecheckMatch({db,detection,ids:item.ids,active:currentRules.active,
        skip:plan.skip,bruteId:plan.bruteId,max_ms:80});
      if(!result.truncated&&!result.missing)reason=null;
    } catch {result=null;}
    try {finish(item,result,reason);}
    catch(error) {
      if(!result)throw error;
      finish(item,null,unavailable);
    }
  }
  async function next() {
    if(closed||working||!load().items.length)return;
    if(paused()||jobs.busy()){schedule(2000);return;}
    working=true;
    try {
      const state=load(),item=state.items[0];
      if(Date.now()-Date.parse(item.ts)>900000)return fallback(item,'Истёк срок повторной проверки');
      if(item.attempts>=2)return fallback(item,'Повторная проверка недоступна');
      item.attempts++;
      store.set(key,state);
      const plan=policy(item.ssh);
      const currentRules=usable(item,plan);
      const result=await jobs.run('recheck',{ids:item.ids,active:currentRules.active,skip:plan.skip,bruteId:plan.bruteId});
      if(closed||paused())return;
      finish(item,result,null);
    } finally {
      working=false;
      if(!closed&&load().items.length)schedule(2000);
    }
  }
  if(load().items.length)schedule(200);
  return {enqueue,status,dispose(){closed=true;clearTimeout(timer);}};
}

// core/fail2ban.mjs
// Fail2ban evidence, real SSH attempt counting and the deferred incident queue.
export function createSirenaFail2ban({db,store,now}) {
  const stamp=()=>new Date(now()).toISOString();
  const at=value=>Date.parse(value||0)||0;
  const parse=(text,fallback)=>{
    try {const value=JSON.parse(text||'');return value??fallback;} catch {return fallback;}
  };
  const relevant=name=>!name||/ssh|recidive/i.test(String(name));
  function snapshot(serverId) {
    const row=db.prepare('SELECT * FROM plg_sirena_node_fail2ban WHERE server_id=?').get(serverId);
    if(!row)return null;
    return {...row,jails:parse(row.jails_json,[]),config:parse(row.config_json,{})};
  }
  function fresh(row,maxMs=600000) {
    return !!row&&!row.last_error&&at(row.last_checked_at)>0&&Date.now()-at(row.last_checked_at)<=maxMs;
  }
  function sshJails(row) {
    return Array.isArray(row?.jails)?row.jails.filter(j=>relevant(j?.name)):[];
  }
  function snapshotState(row,ip) {
    if(!row)return 'unknown';
    const jails=sshJails(row);
    if(!row.installed||!row.running||!jails.length)return 'absent';
    let partial=false;
    for(const jail of jails) {
      const list=Array.isArray(jail?.banned_ips)?jail.banned_ips.map(String):[];
      if(list.includes(ip))return 'banned';
      if(Number(jail?.currently_banned||0)>list.length)partial=true;
    }
    return partial?'unknown':'clear';
  }
  function details(row) {
    return row?.details_json?parse(row.details_json,{}):{};
  }
  function eventStates(serverId,ip) {
    const rows=db.prepare(`SELECT event_type,ts,id,details_json FROM plg_sirena_events INDEXED BY idx_plg_sirena_ban_state
      WHERE server_id=? AND src_ip=? AND event_type IN ('fail2ban_ban','fail2ban_unban')
      ORDER BY ts DESC,id DESC LIMIT 100`).all(serverId,ip);
    const states=new Map();
    for(const row of rows) {
      const jail=String(details(row).jail||'');
      if(!relevant(jail)||states.has(jail))continue;
      states.set(jail,{type:row.event_type,ts:row.ts,id:row.id,jail});
    }
    return [...states.values()];
  }
  function ban(serverId,ip,batchState=null) {
    if(!ip)return 'unknown';
    if(batchState?.get(ip)==='ban')return 'banned';
    const row=snapshot(serverId);
    // Evidence older than a day says nothing about the current state.
    const horizon=Date.now()-86400000;
    const events=eventStates(serverId,ip).filter(ev=>at(ev.ts)>=horizon);
    const freshRow=fresh(row);
    // Only a fresh snapshot without errors carries data as of last_checked_at.
    // A stale or failed check cannot discard journal evidence.
    const reference=freshRow?at(row.last_checked_at):0;
    const newer=events.filter(ev=>!reference||at(ev.ts)>reference);
    if(newer.some(ev=>ev.type==='fail2ban_ban'))return 'banned';
    if(newer.length) {
      if(freshRow) {
        const base=snapshotState(row,ip);
        if(base==='banned') {
          const still=sshJails(row).some(jail=>{
            const list=Array.isArray(jail?.banned_ips)?jail.banned_ips.map(String):[];
            if(!list.includes(ip))return false;
            const name=String(jail?.name||'');
            return !newer.some(ev=>ev.type==='fail2ban_unban'&&(!ev.jail||ev.jail===name));
          });
          if(still)return 'banned';
        }
        if(base==='absent')return 'absent';
      }
      return newer.every(ev=>ev.type==='fail2ban_unban')?'clear':'unknown';
    }
    if(freshRow)return snapshotState(row,ip);
    return 'unknown';
  }
  function absentCause(serverId) {
    const row=snapshot(serverId);
    if(row?.installed&&row?.running&&!sshJails(row).length)return 'no_jail';
    return 'absent';
  }
  function sentence(state,{checkFailed=false,cause='absent'}={}) {
    if(checkFailed)return 'Проверить Fail2ban не удалось.';
    if(state==='clear')return 'Fail2ban работает, но адрес не заблокирован.';
    if(state==='absent')return cause==='no_jail'?'В Fail2ban не включена защита SSH.':'Fail2ban на сервере не установлен или остановлен.';
    return 'Список блокировок Fail2ban получен не полностью.';
  }
  function effectiveThreshold(serverId,base) {
    const row=snapshot(serverId);
    if(!fresh(row)||!row.installed||!row.running||!sshJails(row).length||!row.config?.managed)return base;
    const retry=Number(row.config?.maxretry);
    return Number.isFinite(retry)&&retry>=1?Math.max(base,Math.floor(retry)+1):base;
  }
  const attemptRows=db.prepare(`SELECT count,details_json FROM plg_sirena_events
    WHERE server_id=? AND src_ip=? AND event_type='ssh_failed' AND origin='live' AND suppressed=0
      AND ts<=? AND COALESCE(end_ts,ts)>=?`);
  function reasonOf(row) {
    const value=details(row).reason;
    if(value==='failed_password'||value==='failed_publickey')return 'auth';
    if(value==='invalid_user')return 'invalid_user';
    if(value==='preauth_closed')return 'preauth_closed';
    return 'other';
  }
  function attempts(serverId,ip,from,to) {
    const classes=new Map();
    for(const row of attemptRows.all(serverId,ip,to,from)) {
      const key=reasonOf(row);
      classes.set(key,(classes.get(key)||0)+Number(row.count||1));
    }
    return Math.max(0,...classes.values());
  }
  const key='fail2ban_pending';
  function state() {
    const value=store.get(key,null);
    return value&&Array.isArray(value.items)?value:{items:[],prevented:0,last_prevented:null};
  }
  function save(value) {store.set(key,value);}
  function pending(serverId=null) {
    const items=state().items;
    return serverId==null?items:items.filter(item=>Number(item.server_id)===Number(serverId));
  }
  function defer(hit) {
    const current=state();
    const serverId=Number(hit.server_id),ip=String(hit.src_ip||'');
    const existing=current.items.find(item=>Number(item.server_id)===serverId&&item.src_ip===ip);
    if(existing) {
      if(at(hit.first_ts)<at(existing.hit.first_ts))existing.hit.first_ts=hit.first_ts;
      if(at(hit.last_ts)>at(existing.hit.last_ts))existing.hit.last_ts=hit.last_ts;
      existing.hit.count=Math.max(Number(existing.hit.count||0),Number(hit.count||0));
      existing.hit.event_ids=[...new Set([...(existing.hit.event_ids||[]),...(hit.event_ids||[])])].slice(0,1000);
      save(current);
      return {pending:true,overflow:false};
    }
    if(current.items.length>=200)return {pending:false,overflow:true};
    current.items.push({server_id:serverId,src_ip:ip,queued_at:stamp(),hit:JSON.parse(JSON.stringify(hit))});
    save(current);
    return {pending:true,overflow:false};
  }
  function remove(item) {
    const current=state();
    const before=current.items.length;
    current.items=current.items.filter(row=>row!==item&&!(Number(row.server_id)===Number(item.server_id)&&row.src_ip===item.src_ip&&row.queued_at===item.queued_at));
    if(current.items.length!==before)save(current);
  }
  function prevented(serverId='',ip='') {
    const current=state();
    const key=`${serverId}/${ip}`;
    const seen=current.prevented_map&&typeof current.prevented_map==='object'?current.prevented_map:{};
    const hour=Date.now()-3600000;
    for(const entry of Object.keys(seen))if(at(seen[entry])<hour)delete seen[entry];
    const duplicate=serverId!==''&&ip&&seen[key]&&at(seen[key])>=hour;
    if(!duplicate) {
      current.prevented=Number(current.prevented||0)+1;
      current.last_prevented=stamp();
    }
    if(serverId!=='') {
      seen[key]=stamp();
      const keys=Object.keys(seen);
      if(keys.length>500)for(const entry of keys.sort((a,b)=>at(seen[a])-at(seen[b])).slice(0,keys.length-500))delete seen[entry];
      current.prevented_map=seen;
    }
    save(current);
    return current.prevented;
  }
  function stats() {
    const current=state();
    return {prevented:Number(current.prevented||0),last_prevented:current.last_prevented||null,pending:current.items.length};
  }
  function expired(maxMs=600000) {
    const cutoff=Date.now()-maxMs;
    return state().items.filter(item=>at(item.queued_at)<=cutoff);
  }
  return {attempts,ban,snapshot,snapshotState,fresh,sshJails,effectiveThreshold,defer,pending,remove,prevented,stats,expired,relevant,absentCause,sentence};
}

// core/alerts.mjs
export function createSirenaAlerts({db,store,detection,transaction,HttpError,recordAuditAction,
  jobs,createHash,notifyLive,loadEnabledExclusions,
  now,findMatchingExclusion,shouldNotifyTg,telegram,formatTelegram,settings,paused,cleanText,fail2ban}) {
  const ranks={info:0,low:1,medium:2,high:3,critical:4};
  const select=db.prepare('SELECT * FROM plg_sirena_custom_rules WHERE id=?');
  const history=db.prepare(`INSERT OR IGNORE INTO plg_sirena_rule_versions(rule_id,version,created_at,actor,rule_json)
    VALUES(?,?,?,?,?)`);
  function canonical(row) {
    if (row.v2_json) return {...JSON.parse(row.v2_json),id:row.id,version:row.version};
    const {v2_json,...simple}=row;
    return detection.normalize(simple);
  }
  function remember(row,actor,stamp=now()) {
    const rule=canonical(row);
    history.run(row.id,rule.version,stamp,actor,JSON.stringify(rule));
    return rule;
  }
  function save(input,id,version,actor) {
    const stamp=now();
    const previous=id?select.get(id):null;
    if(id&&!previous) throw new HttpError(404,'Правило не найдено');
    if(previous&&previous.version!==version)throw new HttpError(409,'Версия изменилась. Обновите правило и проверьте изменения.');
    if(!id && db.prepare('SELECT count(*) n FROM plg_sirena_custom_rules').get().n>=125)throw new HttpError(409,'Достигнут лимит в 125 правил');
    const prepared=detection.normalize({...input,id:id||undefined,version:(previous?.version||0)+1});
    return transaction(()=>{
      if(previous)remember(previous,'migration',previous.created_at);
      // A v1 runtime after a rollback must never mistake a v2 predicate for an
      // unrestricted rule. It only sees a disabled placeholder.
      if(!id) id=Number(db.prepare(`INSERT INTO plg_sirena_custom_rules(name,enabled,event_type,created_at)
        VALUES(?,0,'__sirena_v2__',?)`).run(prepared.name,stamp).lastInsertRowid);
      const rule={...prepared,id};
      db.prepare(`UPDATE plg_sirena_custom_rules SET name=?,enabled=0,event_type='__sirena_v2__',category=NULL,
        match_text='',server_id=?,severity=?,threshold=?,window_sec=?,notify_tg=?,mitre_tactic=?,mitre_technique=?,
        version=?,v2_json=? WHERE id=?`).run(rule.name,rule.server_id,rule.severity,rule.threshold,rule.window_sec,
        Number(rule.notify_tg),rule.mitre_tactic,rule.mitre_technique,rule.version,JSON.stringify(rule),id);
      const result=remember(select.get(id),actor,stamp);
      recordAuditAction(null,actor,previous?'custom_rule_updated':'custom_rule_created','Правило №'+id+' · '+rule.name+' · v'+rule.version,stamp);
      return result;
    });
  }
  function rules(enabled=false) {
    const sql=enabled
      ? 'SELECT * FROM plg_sirena_custom_rules WHERE enabled=1 OR v2_json IS NOT NULL ORDER BY id LIMIT 129'
      : 'SELECT * FROM plg_sirena_custom_rules ORDER BY id';
    return db.prepare(sql).all().flatMap(row=>{
      let rule;
      try {rule=canonical(row);}
      catch(error) {
        if(enabled)return [{id:row.id,name:row.name,enabled:true,steps:[]}]; // the engine records a diagnostic
        return [{id:row.id,name:row.name,version:row.version,enabled:false,error:error.message,steps:[]}];
      }
      if(enabled)return rule.enabled?[rule]:[];
      return [{...rule,created_at:row.created_at,hit_count:row.hit_count,last_hit_at:row.last_hit_at}];
    });
  }
  function versions(id) {
    const row=select.get(id);
    if(row)remember(row,'migration',row.created_at);
    return db.prepare('SELECT * FROM plg_sirena_rule_versions WHERE rule_id=? ORDER BY version DESC').all(id)
      .map(({rule_json,...rest})=>({...rest,rule:JSON.parse(rule_json)}));
  }
  const queued=db.prepare(`INSERT INTO plg_sirena_outbox(alert_id,due,body) VALUES(?,?,?)
    ON CONFLICT(alert_id) DO UPDATE SET body=excluded.body WHERE status='pending'`);
  const next=db.prepare("SELECT * FROM plg_sirena_outbox WHERE status='pending' AND due<=? ORDER BY due,alert_id LIMIT 5");
  let sending=false,closed=false;
  async function deliver() {
    if (sending||closed||paused()||settings().telegram_min_severity==='off') return;
    sending=true;
    try {
      for(const row of next.all(now())){
        if(closed||paused())break;
        const attempt=row.attempts+1;
        const due=new Date(Date.now()+Math.min(3600,30*2**attempt)*1000).toISOString();
        // Lease before sending. A crash retries after the deadline, never on a busy loop.
        if(!db.prepare("UPDATE plg_sirena_outbox SET attempts=?,due=? WHERE alert_id=? AND status='pending' AND due=?")
          .run(attempt,due,row.alert_id,row.due).changes)continue;
        let ok=false;
        try { ok=(await telegram.notify(row.body))===true; } catch { /* leave in outbox */ }
        if(closed)break;
        transaction(()=>{
          if(ok) {
            db.prepare("UPDATE plg_sirena_outbox SET status='sent',sent_at=?,body='' WHERE alert_id=?").run(now(),row.alert_id);
            db.prepare('UPDATE plg_sirena_alerts SET notified_tg=1 WHERE id=?').run(row.alert_id);
          } else if(attempt>=6)db.prepare("UPDATE plg_sirena_outbox SET status='failed' WHERE alert_id=?").run(row.alert_id);
        });
      }
    } finally {sending=false;}
  }
  function flush() {void deliver().catch(()=>{});}
  function counts(){
    const out={pending:0,failed:0,sent:0};
    for(const row of db.prepare('SELECT status,count(*) n FROM plg_sirena_outbox GROUP BY status').all())out[row.status]=row.n;
    return out;
  }
  function retry(){
    const result=db.prepare("UPDATE plg_sirena_outbox SET status='pending',attempts=0,due=? WHERE status='failed'").run(now());
    flush();
    return result.changes;
  }
  const addLinks=db.prepare(`INSERT OR IGNORE INTO plg_sirena_alert_events(alert_id,event_id,linked_at)
    SELECT ?,e.id,? FROM plg_sirena_events e WHERE e.id IN (SELECT value FROM json_each(?))`);
  const tags=db.prepare(`UPDATE plg_sirena_events SET incident_tags=coalesce((
      SELECT group_concat('inc:'||alert_id,',') FROM
       (SELECT alert_id FROM plg_sirena_alert_events WHERE event_id=plg_sirena_events.id ORDER BY alert_id)
    ),'') WHERE id IN (SELECT value FROM json_each(?))`);
  const old=db.prepare("SELECT * FROM plg_sirena_alerts INDEXED BY idx_plg_sirena_active_fp WHERE fingerprint=? AND status NOT IN ('resolved','false_positive','dismissed') ORDER BY id DESC LIMIT 1");
  const sample=db.prepare('SELECT ts,coalesce(end_ts,ts) end_ts FROM plg_sirena_events WHERE id=?');
  const add=db.prepare(`INSERT INTO plg_sirena_alerts
    (server_id,server_label,rule_id,fingerprint,severity,status,title,description,src_ip,username,pid,process_name,mitre_tactic,mitre_technique,event_count,sample_event_id,first_seen_at,last_seen_at,updated_at)
    VALUES(?,?,?,?,?,'open',?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const update=db.prepare(`UPDATE plg_sirena_alerts SET severity=?,event_count=?,first_seen_at=min(first_seen_at,?),
      last_seen_at=max(last_seen_at,?),updated_at=?,description=?,sample_event_id=coalesce(?,sample_event_id),
      src_ip=?,username=?,process_name=? WHERE id=?`);
  const evidence=db.prepare(`INSERT INTO plg_sirena_evidence(alert_id,rule_version,reason,group_json,first_ts,last_ts,complete,sample_id)
    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(alert_id) DO UPDATE SET
      first_ts=min(first_ts,excluded.first_ts),last_ts=max(last_ts,excluded.last_ts),
      reason=CASE WHEN last_ts<=excluded.last_ts THEN excluded.reason ELSE reason END,
      group_json=CASE WHEN last_ts<=excluded.last_ts THEN excluded.group_json ELSE group_json END,
      complete=min(complete,excluded.complete),sample_id=CASE WHEN last_ts<=excluded.last_ts THEN excluded.sample_id ELSE sample_id END`);
  // One update per matching window. Replaying a range containing old evidence
  // extends the same case without adding the whole previous count again.
  function emit(server,data,cfg,exclusions) {
    if(findMatchingExclusion(exclusions,'suppress_alerts',server.id,data,data.rule_id))return {created:false,id:null};
    const stamp=now(),previous=old.get(data.fingerprint);
    const origin=data.sample_event_id?sample.get(data.sample_event_id):null;
    const first=data.first_ts||origin?.ts||stamp,last=data.last_ts||origin?.end_ts||stamp;
    const count=Math.max(1,Number(data.count)||1);
    const severity=previous&&ranks[previous.severity]>ranks[data.severity]?previous.severity:data.severity;
    const desc=data.description||data.reason||'';
    const id=previous?.id??Number(add.run(server.id,server.name||null,data.rule_id,data.fingerprint,severity,data.title,desc,
      data.src_ip||null,data.username||null,data.pid??null,data.process_name||null,data.mitre_tactic||null,data.mitre_technique||null,
      count,data.sample_event_id??null,first,last,stamp).lastInsertRowid);
    const eventIds=[...new Set((data.event_ids||[data.sample_event_id]).filter(Number.isSafeInteger))];
    const json=JSON.stringify(eventIds);
    const linked=Number(addLinks.run(id,stamp,json).changes);
    if (linked)tags.run(json);
    if(previous){
      const combined=data.event_ids?Math.max(previous.event_count,count):previous.event_count+(linked?count:0);
      const common=k=>previous[k]===(data[k]||null)?previous[k]:null;
      const latest=last>=previous.last_seen_at;
      update.run(severity,combined,first,last,stamp,latest&&desc?desc:previous.description,
        latest?data.sample_event_id??null:null,common('src_ip'),common('username'),common('process_name'),id);
    }
    const reason=data.reason||desc||data.title;
    evidence.run(id,data.version||1,reason,JSON.stringify(data.group||{}),first,last,Number(!data.evidence_truncated),data.sample_event_id??null);
    if(!previous?.notified_tg && data.notify_tg!==false && (!previous||severity!==previous.severity) && shouldNotifyTg(severity,cfg)) {
      queued.run(id,stamp,cleanText(formatTelegram(server,{...data,severity})));
    }
    return {created:!previous,id,linked};
  }
  const countHit=db.prepare('UPDATE plg_sirena_custom_rules SET hit_count=hit_count+1,last_hit_at=? WHERE id=?');
  const bruteId=Number.MAX_SAFE_INTEGER;
  function policy(ssh,cfg=settings(),exclusions=loadEnabledExclusions()) {
    const active=rules(true);
    if(ssh)active.unshift({
      id:bruteId,name:'Перебор паролей SSH',threshold:cfg.ssh_bruteforce_threshold,window_sec:600,
      group_by:['server_id','src_ip'],steps:[{event_type:'ssh_failed',origin:'live'}],
      mitre_tactic:'Credential Access',mitre_technique:'T1110'
    });
    const skip=exclusions.filter(e=>e.action==='suppress_alerts');
    return {ssh,active,skip,bruteId,cfg,exclusions};
  }
  const openBrute=db.prepare("SELECT id FROM plg_sirena_alerts WHERE fingerprint=? AND status NOT IN ('resolved','false_positive','dismissed') LIMIT 1");
  function measureBrute(hit,cfg) {
    const threshold=fail2ban.effectiveThreshold(hit.server_id,cfg.ssh_bruteforce_threshold);
    let from=hit.first_ts,to=hit.last_ts;
    if(Date.parse(to)-Date.parse(from)>600000)from=new Date(Date.parse(to)-600000).toISOString();
    const count=fail2ban.attempts(hit.server_id,hit.src_ip,from,to);
    hit.count=Math.max(count,Number(hit.count)||0);
    hit.severity=hit.count>=threshold*3?'critical':'high';
    hit.description='Зафиксировано '+hit.count+' неудачных попыток входа за 10 мин.';
    return threshold;
  }
  function prepareBrute(hit,cfg,banned) {
    if(!hit.src_ip)return false;
    const threshold=fail2ban.effectiveThreshold(hit.server_id,cfg.ssh_bruteforce_threshold);
    hit.count=fail2ban.attempts(hit.server_id,hit.src_ip,hit.first_ts,hit.last_ts);
    if(hit.count<threshold)return false;
    Object.assign(hit,{rule_id:'ssh_bruteforce',fingerprint:'ssh_bf:'+hit.server_id+':'+hit.src_ip,process_name:'sshd',
      severity:hit.count>=threshold*3?'critical':'high',title:'Перебор паролей SSH с '+hit.src_ip,
      description:'Зафиксировано '+hit.count+' неудачных попыток входа за 10 мин.'});
    if(openBrute.get(hit.fingerprint))return true;
    const state=fail2ban.ban(hit.server_id,hit.src_ip);
    if(state==='banned'||banned(hit.server_id,hit.src_ip)) {
      fail2ban.prevented(hit.server_id,hit.src_ip);
      return false;
    }
    if(state==='absent') {
      hit.description=(hit.description+' '+fail2ban.sentence('absent',{cause:fail2ban.absentCause(hit.server_id)})).trim();
      return true;
    }
    if(fail2ban.defer(hit).pending)return false;
    return true;
  }
  function record(result,cfg,accept,banned) {
    let created=0;
    for(const hit of result.matches) {
      if(hit.rule_id==='custom_'+bruteId&&!prepareBrute(hit,cfg,banned))continue;
      const saved=accept(hit);
      if (saved.created)created++;
      if(saved.id && (saved.created||saved.linked) && hit.rule_id.startsWith('custom_')) {
        const id=Number(hit.rule_id.slice(7));
        const row=select.get(id);
        if(row)remember(row,'migration',row.created_at);
        countHit.run(now(),id);
      }
    }
    return created;
  }
  const prior=db.prepare(`SELECT a.status,a.id FROM plg_sirena_alert_events ae JOIN plg_sirena_alerts a ON a.id=ae.alert_id
    WHERE ae.event_id=? AND a.fingerprint=? ORDER BY a.id DESC LIMIT 1`);
  const label=db.prepare('SELECT id,name,host FROM servers WHERE id=?');
  const updateOpen=db.prepare(`UPDATE plg_sirena_nodes SET open_alerts=(SELECT COUNT(*) FROM plg_sirena_alerts
    WHERE server_id=? AND status='open') WHERE server_id=?`);
  function apply(result,{cfg,exclusions},blocked) {
    const bans=new Set();
    if(blocked.length)for(const row of db.prepare(`SELECT server_id,src_ip FROM plg_sirena_events
      WHERE id IN (SELECT value FROM json_each(?))`).all(JSON.stringify(blocked)))bans.add(row.server_id+'/'+row.src_ip);
    const changed=new Set();
    const created=record(result,cfg,hit=>{
      // A human may already have closed the incident after a partial hit.
      const already=prior.get(hit.sample_event_id,hit.fingerprint);
      if(already&&['resolved','false_positive','dismissed'].includes(already.status))return {created:false};
      const id=hit.server_id;
      const server=label.get(id)||{id,name:id===0?'Панель':id<0?'Windows №'+(-id):'#'+id,host:''};
      const saved=emit(server,hit,cfg,exclusions);
      if(saved.created&&id>0)changed.add(id);
      return saved;
    },(id,ip)=>bans.has(id+'/'+ip));
    for(const id of changed)updateOpen.run(id,id);
    return created;
  }
  const recheck=createSirenaRecheck({db,store,transaction,jobs,createHash,policy,detection,apply,paused,now,
    notifyLive(){flush();notifyLive();}});
  function detect(rows,cfg,exclusions,accept,banned) {
    if(!rows.length)return 0;
    const plan=policy(rows.some(e=>e.event_type==='ssh_failed'&&e.origin==='live'),cfg,exclusions);
    const result=detection.match(rows,plan.active,{max_ms:80,exclude:sirenaRuleFilter(plan.skip,bruteId)});
    const diagnostic={ts:now(),warnings:result.warnings,truncated:result.truncated,scanned:result.scanned};
    const pending=result.timed_out&&recheck.enqueue(rows,plan,diagnostic,banned);
    // A partial group can change its representative sample on retry. Avoid
    // announcing it twice or retaining incomplete evidence after recovery.
    if(pending)result.matches=result.matches.filter(hit=>!hit.evidence_truncated);
    const created=record(result,cfg,accept,banned);
    store.set('detection',diagnostic);
    if(result.truncated&&!pending)store.set('last_incomplete',diagnostic);
    return created;
  }
  return {emit,detect,rules,remember,save,versions,retry,flush,counts,recheckStatus:recheck.status,measureBrute,
    dispose(){closed=true;recheck.dispose();}};
}

// core/sources.mjs
export function createSirenaSources({db,store,codec,alerts,behavior,transaction,now,getSettings,exclusions,
  findMatchingExclusion,getPanelKnownPorts,isIpBannedByFail2ban,publicText}) {
  const panelCols=new Set(db.prepare('PRAGMA table_info(events)').all().map(row=>row.name));
  const hasPanel=['id','type','level','entity_kind','entity_id','created_at'].every(k=>panelCols.has(k));
  const integer=(n,max=Number.MAX_SAFE_INTEGER)=> Number.isSafeInteger(n)&&n>=0&&n<=max?n:0;
  const stamp=t=>new Date(t).toISOString();
  const labels=db.prepare('SELECT id,name,host FROM servers WHERE id=?');
  function serverFor(id,local) {
    if(id===local?.id)return local;
    return labels.get(id)||{id,name:id===0?'Панель':id<0?'Windows №'+(-id):'#'+id,host:''};
  }
  function evaluate(rows,cfg,excluded,server,banState) {
    if(!rows.length)return 0;
    const accept=hit=>alerts.emit(serverFor(hit.server_id,server),hit,cfg,excluded);
    let created=alerts.detect(rows,cfg,excluded,accept,(id,ip)=>isIpBannedByFail2ban(id,ip,banState));
    created+=behavior.observe(rows,accept);
    return created;
  }
  function append(item,server,origin,cfg,excluded,rows) {
    const ev=codec.normalize(item,{server,origin,generation:origin==='panel'?'panel-v1':''});
    if(findMatchingExclusion(excluded,'drop_event',server.id,ev,null))return null;
    ev.suppressed=Number(!!findMatchingExclusion(excluded,'suppress_alerts',server.id,ev,null));
    const row=store.add(ev);
    if(!row)return null;
    rows.push(row);
    if(!row.suppressed&&['high','critical'].includes(row.severity)){
      alerts.emit(server,{rule_id:ev.event_type,fingerprint:origin+':'+server.id+':'+ev.event_type,
        severity:ev.severity,title:ev.title,description:ev.summary,sample_event_id:row.id,
        src_ip:ev.src_ip,username:ev.username,reason:ev.context_note||ev.summary},cfg,excluded);
    }
    return row;
  }

  // Read only explicitly allowed event types and structured metadata. Messages
  // are intentionally ignored because old versions could include arbitrary text.
  const panelActions={
    'auth.login':['login','Вход администратора'], 'auth.operator_login':['operator_login','Вход оператора'],
    'auth.guest_login':['guest_login','Гостевой вход'], 'auth.login_failed':['login_failed','Неудачный вход','medium'],
    'auth.password_changed':['password_changed','Изменён пароль администратора','medium'],
    'auth.username_changed':['username_changed','Изменён логин администратора','medium'],
    'auth.guest_updated':['guest_updated','Изменён гостевой доступ','medium'],
    'auth.operator_updated':['operator_updated','Изменён доступ оператора','medium'],
    admin_2fa_enabled:['2fa_enabled','Включена двухфакторная аутентификация'],
    admin_2fa_disabled:['2fa_disabled','Отключена двухфакторная аутентификация','high'],
    'apikey.created':['api_key_created','Создан ключ API','medium'],
    'apikey.revoked':['api_key_revoked','Отозван ключ API','medium'],
    'server.plugin.updated':['service_updated','Обновлён сервис ноды'],
    'server.plugin.installed':['service_installed','Установлен сервис ноды'],
    'server.plugin.restarted':['service_restarted','Перезапущен сервис ноды'],
    'server.plugin.removed':['service_removed','Удалён сервис ноды'],
    'plugin.installed':['plugin_installed','Установлен плагин панели'],
    'plugin.uninstalled':['plugin_uninstalled','Отключён плагин панели'],
    'plugin.rollback':['plugin_rollback','Возврат к предыдущей версии плагина','medium'],
    'server.created':['node_created','Добавлена нода'],
    'server.updated':['node_updated','Изменены настройки ноды'],
    'server.deleted':['node_deleted','Удалена нода','medium'],
    'server.installed':['vpn_installed','Установлен сервис VPN'],
    'server.install_failed':['vpn_install_failed','Ошибка установки VPN','medium'],
    'server.cdn_enabled':['vpn_cdn_enabled','Включён вход через CDN','medium'],
    'server.cdn_disabled':['vpn_cdn_disabled','Отключён вход через CDN'],
    'vpn.config.updated':['vpn_config_updated','Изменены параметры VPN'],
    'subscriber.created':['vpn_subscriber_created','Создана подписка VPN'],
    'subscriber.updated':['vpn_subscriber_updated','Изменена подписка VPN'],
    'subscriber.archived':['vpn_subscriber_archived','Подписка перенесена в архив'],
    'subscriber.unarchived':['vpn_subscriber_unarchived','Подписка возвращена из архива'],
    'subscriber.deleted':['vpn_subscriber_deleted','Удалена подписка VPN','medium'],
    'subscriber.token_reset':['vpn_token_reset','Перевыпущена подписка VPN','medium'],
    'vpn.subscriber.enabled':['vpn_subscriber_enabled','Открыт доступ по подписке','medium'],
    'vpn.subscriber.disabled':['vpn_subscriber_disabled','Отключён доступ по подписке'],
    'vpn.client.created':['vpn_client_created','Создан VPN-клиент','medium'],
    'vpn.client.enabled':['vpn_client_enabled','Включён VPN-клиент','medium'],
    'vpn.client.disabled':['vpn_client_disabled','Отключён VPN-клиент'],
    'vpn.client.deleted':['vpn_client_deleted','Удалён VPN-клиент'],
  };
  const names=Object.keys(panelActions);
  const optional=['audit_actor','audit_ip','audit_service','audit_port'].map(k=>panelCols.has(k)?k:'NULL AS '+k);
  const readPanel=hasPanel?db.prepare(`SELECT id,type,entity_kind,entity_id,created_at,${optional.join(',')} FROM events
    WHERE id>? AND type IN (${names.map(()=>'?').join(',')}) ORDER BY id LIMIT 250`):null;
  function readJournal() {
    if(!readPanel)return;
    const prev=store.get('panel',{cursor:0,gap_count:0});
    const range=db.prepare('SELECT (SELECT min(id) FROM events) oldest,(SELECT max(id) FROM events) latest').get();
    if(!range.latest||range.latest<=prev.cursor)return;
    const gap=prev.cursor?Math.max(0,range.oldest-prev.cursor-1):0;
    const batch=readPanel.all(prev.cursor,...names);
    const rows=[],cfg=getSettings(),excluded=exclusions();
    transaction(()=>{
      for(const row of batch) {
        const [type,title,severity='info']=panelActions[row.type];
        const id=row.entity_kind==='server'?integer(Number(row.entity_id)):0;
        const actor=/^apikey:\d+$/.test(row.audit_actor||'')?row.audit_actor
          :publicText(row.audit_actor||(row.entity_kind==='admin'?'admin#'+row.entity_id:''));
        const service=row.audit_service||(row.entity_kind==='subscriber'&&integer(Number(row.entity_id))?'subscriber#'+row.entity_id:null);
        const second=type==='login_failed'&&service==='2fa';
        const raw=String(row.created_at);
        const ts=/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(raw)?raw.replace(' ','T')+'Z':raw;
        const vpn=type.startsWith('vpn_');
        append({id:row.id,ts,category:vpn?'vpn':'panel',event_type:vpn?type:second?'panel_2fa_failed':'panel_'+type,
          severity,title:second?'Неудачная проверка второго фактора':title,summary:[actor,service,row.audit_port].filter(Boolean).join(' · '),
          username:actor.split(':').slice(1).join(':')||null,actor_key:actor||null,src_ip:row.audit_ip,
          entity_id:service||null,dst_port:row.audit_port,details:{panel_id:row.id,action:row.type,service,port:row.audit_port},
          context_note:row.audit_actor?.startsWith('attempt:')?'Имя из запроса, личность не подтверждена.':actor?'Действие зафиксировано в журнале панели.':'Журнал панели не указал инициатора.'},
          serverFor(id), 'panel',cfg,excluded,rows);
      }
      evaluate(rows,cfg,excluded);
      store.set('panel',{cursor:batch.length===250?batch.at(-1).id:range.latest,gap_count:prev.gap_count+gap,last_sync_at:now()});
    });
  }
  function windows(changes) {
    if(!changes.length)return;
    const cfg=getSettings(),excluded=exclusions(),rows=[];
    const types={threats:'defender_threats',defender:'defender',lockouts:'lockout',logClears:'log_clear',
      failedLogons:'failed_logons',firewall:'firewall',rdp:'rdp'};
    // Called inside monitorFleet's transaction, together with the threshold
    // state. A failed append must leave the same snapshot eligible for retry.
    for(const {host,check,state,title} of changes) {
        const key=types[check.key];
        if(!key) continue;
        const aggregate=['threats','lockouts','logClears','failedLogons'].includes(check.key);
        const note=aggregate?'Переход порога за скользящие 15 минут. Время снимка, точные события и адреса неизвестны.':
          'Состояние на момент снимка Windows.';
        // The numeric value belongs to the window. It is not an event count.
        append({ts:host.sampledAt,category:'windows',event_type:'windows_'+key+(state?'':'_recovered'),
          title:(state?'Предупреждение · ':'Восстановлено · ')+title,
          severity:state?check.level==='high'?'high':'medium':'info',context_note:note,
          summary:[String(check.value),note,check.fix].filter(Boolean).join(' · '),count:1,
          details:{window_minutes:aggregate?15:null,value:check.value,active:state,sampled_at:host.sampledAt}},
          {id:-host.id,name:host.name,host:''},'windows',cfg,excluded,rows);
    }
    evaluate(rows,cfg,excluded);
  }
  const action=db.prepare(`SELECT ts,actor_key,entity_id,dst_port,title FROM plg_sirena_events INDEXED BY idx_plg_sirena_admin_time
    WHERE server_id=? AND origin='panel' AND event_type IN ('panel_service_installed','panel_service_updated','panel_service_restarted',
      'vpn_installed','vpn_config_updated','vpn_cdn_enabled','vpn_cdn_disabled','panel_node_updated')
    AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 10`);
  function contextualize(ev,cache={}) {
    if(ev.origin!=='live'||(!['listen_added','docker_event','docker_exec','docker_restart_burst','docker_network','docker_access_changed','systemd_event'].includes(ev.event_type)))return ev;
    const at=Date.parse(ev.ts);
    if(!Number.isFinite(at))return ev;
    const notes=[ev.context_note];
    if(ev.event_type==='listen_added' && ev.dst_port) {
      cache.ports??=getPanelKnownPorts(ev.server_id);
      let protocol='tcp';
      try {protocol=JSON.parse(ev.details_json).protocol||protocol;}catch{}
      if(cache.ports.has(protocol+':'+ev.dst_port))notes.push('Порт есть в реестре панели.');
    }
    const actions=action.all(ev.server_id,stamp(at-300000),stamp(at+300000));
    const related=actions.find(a=>(a.dst_port && ev.dst_port===a.dst_port) ||
      (a.entity_id && [a.entity_id,'velafall-'+a.entity_id,'dementia-'+a.entity_id].includes(ev.entity_id)));
    const near=related||actions[0];
    if(near) {
      notes.push([near.title,near.entity_id,near.actor_key,near.ts].filter(Boolean).join(' · ')+'.');
      notes.push(related?'Совпали нода, время и порт или сервис. Причинная связь требует проверки.':'Совпали только нода и время. Связь с действием не подтверждена.');
    }
    return {...ev,context_note:[...new Set(notes.filter(Boolean))].join(' ')};
  }
  const diag=db.prepare('SELECT * FROM plg_sirena_diagnostics WHERE server_id=?');
  const write=db.prepare(`INSERT OR REPLACE INTO plg_sirena_diagnostics
    (server_id,generation,oldest_id,latest_id,gap_count,body,last_data_at,partial,last_cursor)
    VALUES(?,?,?,?,?,?,?,?,?)`);
  function diagnostics(serverId,prev,payload,cursor,reset) {
    const d=payload.diagnostics;
    const body={sources:{}};
    for(const k of ['buffer_bytes','dropped','write_errors','parse_errors','throttled'])body[k]=integer(d?.[k]);
    if(typeof d?.sampled_at==='string')body.sampled_at=d.sampled_at.slice(0,40);
    for(const [key,value] of Object.entries(d?.sources||{}).slice(0,32)) {
      if(!/^[a-z][a-z0-9_]{0,40}$/.test(key)||typeof value?.state!=='string') continue;
      body.sources[key]={state:value.state.slice(0,30),last_event_at:typeof value.last_event_at==='string'?value.last_event_at.slice(0,40):null};
    }
    const previous=prev?JSON.parse(prev.body):{};
    body.generations=(previous.generations||0)+Number(reset);
    body.reduced_ssh=previous.reduced_ssh||0;
    // Re-reading a page after a manual cursor reset must not charge the gap twice.
    let lost=0,last=reset?cursor:Math.max(cursor,prev?.last_cursor||0);
    for(const event of payload.events){
      if(event.id>last && event.category==='ssh' && event.event_type==='ssh_overflow') {
        body.reduced_ssh+=integer(event.count,1000000);
      }
      lost+=Math.max(0,event.id-last-1);
      last=Math.max(last,event.id);
    }
    const newest=payload.events.at(-1)?.ts;
    const lastData=typeof newest==='string'?newest.slice(0,40):reset?null:prev?.last_data_at||null;
    const more=!!payload.partial||integer(payload.latest_id)>payload.cursor;
    const degraded=lost>0 || reset || body.dropped>(previous.dropped||0)||body.write_errors>(previous.write_errors||0)
      || body.parse_errors>(previous.parse_errors||0) || body.reduced_ssh>(previous.reduced_ssh||0)
      || ['ssh','journal'].some(k=>['unavailable','limited'].includes(body.sources[k]?.state));
    if(degraded)body.degraded_until=Date.now()+600000;
    else if(previous.degraded_until>Date.now())body.degraded_until=previous.degraded_until;
    write.run(serverId,payload.generation||prev?.generation||'',integer(payload.oldest_id),integer(payload.latest_id)||last,
      (prev?.gap_count||0)+lost,JSON.stringify(body),lastData,Number(more),last);
    return {lost,more,degraded:!!body.degraded_until};
  }
  function nodes() {
    return db.prepare(`SELECT n.server_id,s.name,n.status,n.last_error,n.last_sync_at,n.last_cursor,d.partial,d.oldest_id,d.latest_id,
      d.gap_count,d.body,d.last_data_at FROM plg_sirena_nodes n LEFT JOIN servers s ON s.id=n.server_id
      LEFT JOIN plg_sirena_diagnostics d ON d.server_id=n.server_id WHERE n.installed=1 ORDER BY n.server_id`).all()
      .map(({body,...row})=>{
        const synced=Date.parse(row.last_sync_at),latest=Date.parse(row.last_data_at);
        const stamp=row.partial&&Number.isFinite(latest)?Math.min(synced,latest):synced;
        return {...row,...JSON.parse(body||'{"sources":{}}'),gap_count:row.gap_count||0,
          lag_seconds:Number.isFinite(stamp)?Math.max(0,Math.round((Date.now()-stamp)/1000)):null};
      });
  }
  return {readJournal,windows,contextualize,evaluate,diagnostics,nodes,previous:id=>diag.get(id)};
}

// core/reports.mjs
// Aggregates run in the background reader without an attached inventory.
// The caller supplies only display labels, never server credentials.
export function createSirenaReports(db, labels=[]) {
  const names=new Map(labels);
  const ANALYTICS_GROUP_LIMIT = 20;
  const ANALYTICS_ACTION_LIMIT = 50;
  const ANALYTICS_CATEGORY_LIMIT = 20;
  const ANALYTICS_SEVERITY_BY_RANK = ['info', 'low', 'medium', 'high', 'critical'];
  function analyticsStartDate(days) {
    const now = new Date();
    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    start.setUTCDate(start.getUTCDate() - days + 1);
    return start;
  }

  function threatAnalytics(start, end) {
    // All charts use the same population. Counts include repetitions compressed by the agent.
    const scope = "e.ts >= ? AND e.ts < ? AND e.severity IN ('medium','high','critical') AND e.src_ip IS NOT NULL AND e.src_ip <> ''";
    const heat = Array.from({ length: 7 }, () => Array(24).fill(0));
    const slots = db.prepare(`SELECT (CAST(strftime('%w', e.ts) AS INTEGER) + 6) % 7 AS weekday,
      CAST(substr(e.ts, 12, 2) AS INTEGER) AS hour, SUM(e.count) AS hits
      FROM plg_sirena_events e WHERE ${scope} GROUP BY weekday, hour`).all(start, end);
    for (const slot of slots) {
      if (heat[slot.weekday] && slot.hour >= 0 && slot.hour < 24) heat[slot.weekday][slot.hour] = slot.hits;
    }
    const nodes = db.prepare(`SELECT e.server_id, max(e.server_label) name, SUM(e.count) AS hits, COUNT(DISTINCT e.src_ip) AS sources
      FROM plg_sirena_events e
      WHERE ${scope} GROUP BY e.server_id ORDER BY hits DESC, e.server_id LIMIT 10`).all(start, end);

    for(const node of nodes)node.name=names.get(node.server_id)||node.name;
    const countries = new Map(), networks = new Map(), sources = [];
    let total = 0, located = 0, identified = 0, unique = 0;
    const rank = (a, b) => b.score - a.score || b.hits - a.hits || a.ip.localeCompare(b.ip);
    function addTop(list, row, limit) {
      if (list.length >= limit && rank(row, list.at(-1)) >= 0) return;
      list.push(row);
      list.sort(rank);
      if (list.length > limit) list.pop();
    }
    const rows = db.prepare(`
      WITH per_node AS (
        SELECT e.src_ip AS ip, e.server_id, SUM(e.count) AS hits,
          MAX(CASE e.severity WHEN 'critical' THEN 50 WHEN 'high' THEN 35 ELSE 15 END) AS severity,
          MAX(e.ts) AS last_seen
        FROM plg_sirena_events e WHERE ${scope} GROUP BY e.src_ip, e.server_id
      )
      SELECT n.*, COALESCE(p.country,b.country) AS country, p.asn, p.provider
      FROM per_node n
      LEFT JOIN plg_sirena_sources p ON p.server_id = n.server_id AND p.ip = n.ip
      LEFT JOIN plg_sirena_blocks b ON b.server_id = n.server_id AND b.ip = n.ip
      ORDER BY n.ip, n.last_seen DESC, n.server_id
    `).iterate(start, end);
    function finish(r) {
      if (!r) return;
      unique++;
      total += r.hits;
      r.volume = Math.min(30, Math.floor(Math.log2(Math.max(1, r.hits))) * 5);
      r.spread = Math.min(20, (r.nodes - 1) * 10);
      r.score = r.severity + r.volume + r.spread;
      addTop(sources, r, 10);
      if (r.country) {
        located += r.hits;
        if (!countries.has(r.country)) countries.set(r.country, { code: r.country, hits: 0, sources: 0, top: [] });
        const c = countries.get(r.country);
        c.hits += r.hits;
        c.sources++;
        addTop(c.top, r, 3);
      }
      if (r.asn) {
        identified += r.hits;
        if (!networks.has(r.asn)) networks.set(r.asn, { asn: r.asn, provider: r.provider, hits: 0, sources: 0 });
        const n = networks.get(r.asn);
        n.hits += r.hits;
        n.sources++;
      }
    }
    let current;
    for (const row of rows) {
      if (current?.ip !== row.ip) {
        finish(current);
        current = { ip: row.ip, hits: 0, nodes: 0, severity: 0, country: null, asn: null, provider: '' };
      }
      current.hits += row.hits;
      current.nodes++;
      current.severity = Math.max(row.severity, current.severity);
      if (!current.country && /^[A-Z]{2}$/.test(row.country)) current.country = row.country;
      if (!current.asn && row.asn) {
        current.asn = row.asn;
        current.provider = row.provider;
      }
    }
    finish(current);
    return {
      total, unique, located, identified, heat, sources, nodes,
      countries: [...countries.values()].sort((a, b) => b.hits - a.hits || a.code.localeCompare(b.code)),
      networks: [...networks.values()].sort((a, b) => b.hits - a.hits || a.asn - b.asn).slice(0, 10),
    };
  }

  function buildAnalytics(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();

    const eventTotals = db.prepare(`
      SELECT COALESCE(SUM(count), 0) AS total_events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);
    const alertTotals = db.prepare(`
      SELECT COUNT(*) AS total_alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
    `).get(startIso, endIso);
    const openAlertTotals = db.prepare(`
      SELECT COUNT(*) AS open_alerts
      FROM plg_sirena_alerts
      WHERE status = 'open'
    `).get();
    const affectedNodes = db.prepare(`
      SELECT COUNT(DISTINCT server_id) AS c
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
    `).get(startIso, endIso);

    const eventDailyRows = db.prepare(`
      SELECT substr(ts, 1, 10) AS date, COALESCE(SUM(count), 0) AS events
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY substr(ts, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const alertDailyRows = db.prepare(`
      SELECT substr(first_seen_at, 1, 10) AS date, COUNT(*) AS alerts
      FROM plg_sirena_alerts
      WHERE first_seen_at >= ? AND first_seen_at < ?
      GROUP BY substr(first_seen_at, 1, 10)
      ORDER BY date ASC
      LIMIT 31
    `).all(startIso, endIso);
    const eventDaily = new Map(eventDailyRows.map((row) => [row.date, Number(row.events || 0)]));
    const alertDaily = new Map(alertDailyRows.map((row) => [row.date, Number(row.alerts || 0)]));
    const daily = [];
    for (let i = 0; i < days; i++) {
      const day = new Date(start);
      day.setUTCDate(day.getUTCDate() + i);
      const key = day.toISOString().slice(0, 10);
      daily.push({ date: key, events: eventDaily.get(key) || 0, alerts: alertDaily.get(key) || 0 });
    }

    const groupRows = db.prepare(`
      SELECT src_ip AS source,
        COUNT(DISTINCT server_id) AS node_count,
        COALESCE(SUM(count), 0) AS total_count,
        MAX(ts) AS last_at,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS severity_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND src_ip IS NOT NULL AND src_ip != ''
      GROUP BY src_ip
      HAVING COUNT(DISTINCT server_id) >= 2
      ORDER BY total_count DESC, last_at DESC, source ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_GROUP_LIMIT);

    const nodeNamesBySource = new Map();
    if (groupRows.length) {
      const sources = groupRows.map((row) => row.source);
      const placeholders = sources.map(() => '?').join(',');
      const nodeRows = db.prepare(`
        SELECT e.src_ip AS source, e.server_id, coalesce(max(nullif(e.server_label,'')), '#' || e.server_id) AS node_name
        FROM plg_sirena_events e

        WHERE e.ts >= ? AND e.ts < ? AND e.src_ip IN (${placeholders})
        GROUP BY e.src_ip, e.server_id
        ORDER BY e.src_ip ASC, node_name ASC
      `).all(startIso, endIso, ...sources);
      for (const row of nodeRows) {
        if (!nodeNamesBySource.has(row.source)) nodeNamesBySource.set(row.source, []);
        nodeNamesBySource.get(row.source).push(String(names.get(row.server_id)||row.node_name));
      }
    }
    const groups = groupRows.map((row) => ({
      source: String(row.source),
      nodes: (nodeNamesBySource.get(row.source) || []).sort(),
      count: Number(row.total_count || 0),
      severity: ANALYTICS_SEVERITY_BY_RANK[Number(row.severity_rank || 0)] || 'info',
      last_at: String(row.last_at),
    }));

    const categories = db.prepare(`
      SELECT category, COALESCE(SUM(count), 0) AS total_count
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ?
      GROUP BY category
      ORDER BY total_count DESC, category ASC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_CATEGORY_LIMIT).map((row) => ({
      category: String(row.category),
      count: Number(row.total_count || 0),
    }));

    const actions = db.prepare(`
      SELECT created_at AS ts, action, actor, detail
      FROM plg_sirena_audit_actions
      WHERE created_at >= ? AND created_at < ?
      ORDER BY created_at DESC, id DESC
      LIMIT ?
    `).all(startIso, endIso, ANALYTICS_ACTION_LIMIT).map((row) => ({
      ts: String(row.ts),
      action: String(row.action),
      actor: String(row.actor),
      detail: String(row.detail || ''),
    }));

    return {
      days,
      total_events: Number(eventTotals?.total_events || 0),
      total_alerts: Number(alertTotals?.total_alerts || 0),
      open_alerts: Number(openAlertTotals?.open_alerts || 0),
      affected_nodes: Number(affectedNodes?.c || 0),
      daily,
      groups,
      categories,
      actions,
      threats: threatAnalytics(startIso, endIso),
    };
  }

  function buildMitreMatrix(days) {
    const start = analyticsStartDate(days);
    const end = new Date(start);
    end.setUTCDate(end.getUTCDate() + days);
    const startIso = start.toISOString();
    const endIso = end.toISOString();
    const mitreRows = db.prepare(`
      SELECT
        COALESCE(NULLIF(mitre_tactic, ''), 'Other') AS tactic,
        mitre_technique AS technique,
        COALESCE(SUM(count), 0) AS events,
        MAX(CASE severity
          WHEN 'critical' THEN 4
          WHEN 'high' THEN 3
          WHEN 'medium' THEN 2
          WHEN 'low' THEN 1
          ELSE 0
        END) AS sev_rank
      FROM plg_sirena_events
      WHERE ts >= ? AND ts < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
      GROUP BY tactic, mitre_technique
      ORDER BY events DESC, mitre_technique ASC
      LIMIT 40
    `).all(startIso, endIso);
    const mitreAlertsMap = new Map(
      db.prepare(`
        SELECT mitre_technique AS technique, COUNT(*) AS c
        FROM plg_sirena_alerts
        WHERE first_seen_at >= ? AND first_seen_at < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
        GROUP BY mitre_technique
      `).all(startIso, endIso).map((r) => [String(r.technique), Number(r.c || 0)])
    );
    return mitreRows.map((r) => ({
      tactic: String(r.tactic),
      technique: String(r.technique),
      events: Number(r.events || 0),
      alerts: mitreAlertsMap.get(String(r.technique)) || 0,
      max_severity: ANALYTICS_SEVERITY_BY_RANK[Number(r.sev_rank || 0)] || 'info',
    }));
  }

  function overview() {
    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

    const ev24Row = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ?').get(since24h);
    const alertCounts = db.prepare(`
      SELECT
        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_alerts,
        SUM(CASE WHEN status = 'open' AND severity = 'high' THEN 1 ELSE 0 END) AS high_alerts
      FROM plg_sirena_alerts
    `).get();
    const activeBlocksRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1').get();

    const sevRows = db.prepare('SELECT severity, COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ? GROUP BY severity').all(since24h);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of sevRows) {
      if (r.severity in bySeverity) bySeverity[r.severity] = Number(r.c || 0);
    }

    const byCategory = db.prepare(
      'SELECT category, COUNT(*) AS count FROM plg_sirena_events WHERE ts >= ? GROUP BY category ORDER BY count DESC'
    ).all(since24h).map((r) => ({ category: r.category, count: Number(r.count || 0) }));

    const hourRows = db.prepare(`
      SELECT substr(ts, 1, 13) AS h,
        COUNT(*) AS total,
        SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_plus
      FROM plg_sirena_events
      WHERE ts >= ?
      GROUP BY h
      ORDER BY h ASC
    `).all(since24h);
    const hourMap = new Map(hourRows.map((r) => [r.h, { total: Number(r.total || 0), high_plus: Number(r.high_plus || 0) }]));
    const timeline24h = [];
    const nowMs = Date.now();
    for (let i = 23; i >= 0; i--) {
      const d = new Date(nowMs - i * 3600 * 1000);
      const key = d.toISOString().slice(0, 13);
      const entry = hourMap.get(key) || { total: 0, high_plus: 0 };
      timeline24h.push({ hour: `${key.slice(11, 13)}:00`, total: entry.total, high_plus: entry.high_plus });
    }

    const blockedIp = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND ip = ? LIMIT 1');
    const topIps = db.prepare(`
      SELECT src_ip AS ip, SUM(count) AS count, COUNT(DISTINCT server_id) AS nodes
      FROM plg_sirena_events
      WHERE ts >= ? AND src_ip IS NOT NULL AND src_ip != '' AND severity IN ('medium', 'high', 'critical')
      GROUP BY src_ip
      ORDER BY count DESC
      LIMIT 10
    `).all(since24h).map((r) => ({
      ip: r.ip,
      count: Number(r.count || 0),
      nodes: Number(r.nodes || 0),
      blocked: Boolean(blockedIp.get(r.ip)),
    }));

    const recentAlerts = db.prepare(`
      SELECT a.*, a.server_label AS server_name
      FROM plg_sirena_alerts a
      WHERE a.status NOT IN ('resolved', 'false_positive')
      ORDER BY a.last_seen_at DESC
      LIMIT 8
    `).all().map((a) => ({ ...a, server_name:names.get(a.server_id)||a.server_name,is_blocked: Boolean(a.src_ip && blockedIp.get(a.src_ip)) }));

    return {
      summary: {
        events_24h: Number(ev24Row?.c || 0),
        open_alerts: Number(alertCounts?.open_alerts || 0),
        critical_alerts: Number(alertCounts?.critical_alerts || 0),
        high_alerts: Number(alertCounts?.high_alerts || 0),
        active_blocks: Number(activeBlocksRow?.c || 0),
      },
      by_severity: bySeverity,
      by_category: byCategory,
      timeline_24h: timeline24h,
      top_ips: topIps,
      recent_alerts: recentAlerts,
    };
  }
  return {analytics:buildAnalytics,mitre:days=>({days,matrix:buildMitreMatrix(days)}),overview};
}

// core/queries.mjs
// Read-only queries shared by production workers and in-memory SDK tests.
export function createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection}) {
  const valid=(n,min,max,fallback)=>Number.isInteger(Number(n))?Math.min(max,Math.max(min,Number(n))):fallback;
  const fail=msg=>{throw new Error(msg);};
  function archived(from,to) {
    const scratch=new DatabaseSync(':memory:');
    try {
      scratch.exec(`CREATE TABLE plg_sirena_events(id INTEGER PRIMARY KEY,${codec.fields});
        CREATE INDEX sirena_tmp_orig ON plg_sirena_events(origin,ts);
        CREATE INDEX sirena_tmp_time ON plg_sirena_events(ts); BEGIN`);
      const put=codec.writer(scratch,'plg_sirena_events',{keepId:true});
      const chunks=db.prepare('SELECT body FROM plg_sirena_archives WHERE last_ts>=? AND first_ts<=? ORDER BY last_ts DESC');
      let truncated=false,n=0,bytes=0;
      for(const row of chunks.iterate(from,to)) {
        const payload=gunzipSync(row.body,{maxOutputLength:4*1024**2});
        bytes+=payload.length;
        if(bytes>32*1024**2) {truncated=true;break;}
        for(const line of payload.toString().trimEnd().split('\n')) {
          const e=JSON.parse(line);
          if(e.ts>=from && e.ts<=to) {
            if (++n>25000) {truncated=true;break;}
            put({...e,source_origin:e.source_origin||e.origin,origin:'archive'});
          }
        }
        if(truncated) break;
      }
      scratch.exec('COMMIT; PRAGMA query_only=ON');
      return {db:scratch,truncated};
    } catch (e) {scratch.close();throw e;}
  }
  function search(input,restricted) {
    const plan=hunt.compile(input,restricted);
    const sources=[];
    if(['live','all'].includes(plan.origin)) sources.push({db});
    if(['import','all'].includes(plan.origin)) sources.push({db,table:'plg_sirena_import_events'});
    if(['archive','all'].includes(plan.origin)) sources.push(archived(plan.from,plan.to));
    try {return hunt.run(plan,sources);}
    finally {for(const s of sources) if (s.db!==db) s.db.close();}
  }
  function replay(input) {
    const origin=input.origin||'live';
    if (!['live','import','archive'].includes(origin)) fail('Выберите один источник событий');
    const range=createDetection({db}).range(input);
    const src=origin==='archive'?archived(range.from,range.to):{db};
    try {
      const result=createDetection({db:src.db,imports:origin==='import'}).replay(input.rule,{
        origin,from:input.from,to:input.to,limit:valid(input.limit,1,10000,5000),import_id:input.import_id,
        max_ms:1000,max_links:6000,max_matches:100});
      if(src.truncated){result.truncated=true;result.warnings.push('Ограничено чтение архива. Сузьте период.');}
      return result;
    } finally {if(src.db!==db)src.db.close();}
  }
  // Internal only. IDs come from one committed live page, never from a
  // user-supplied query. Retention may have run since this job was enqueued.
  function recheck({ids,active,skip,bruteId}) {
    return sirenaRecheckMatch({db,detection:createDetection({db}),ids,active,skip,bruteId,max_ms:300});
  }
  // SQL and parameters for this call are compiled by buildEventFilters in the
  // trusted runtime, never taken from the body of a request.
  function legacy({sql,params,limit,offset,onlyRows=false}) {
    db.function('plg_sirena_contains',{deterministic:true},(s,v)=>Number(String(s??'').toLowerCase().includes(v)));
    const from=' FROM plg_sirena_events e '+sql;
    const total=onlyRows?null:db.prepare('SELECT count(*) n'+from).get(...params).n;
    const events=[];
    let bytes=0;
    for(const ev of db.prepare('SELECT e.*'+from+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?').iterate(...params,limit,offset)) {
      bytes+=Buffer.byteLength(JSON.stringify(ev));
      if (bytes>24*1024**2) fail('Сузьте выборку до 24 МиБ');
      events.push(ev);
    }
    return {events,total};
  }
  const entityCols={ip:'src_ip',user:'username',process:'process_name',file:'file_path',host:'server_id',container:'entity_id'};
  function values(e) {
    const list=[];
    for (const [kind,col] of Object.entries(entityCols)) {
      if(e[col]!=null && e[col]!=='' && (kind!=='container'||e.category==='docker')) list.push([kind,String(e[col])]);
    }
    if(e.dst_ip && e.dst_ip!==e.src_ip) list.push(['ip',e.dst_ip]);
    return list;
  }
  function entities(input,detail) {
    const kind=input.kind||'ip';
    if (typeof kind!=='string'||!Object.hasOwn(entityCols,kind)) fail('Проверьте тип объекта');
    const value=String(input.value??'').slice(0,320),q=String(input.q||'').trim().toLowerCase().slice(0,128);
    if(detail&&!value) fail('Выберите объект');
    const days=valid(input.days,1,30,7),since=new Date(Date.now()-days*86400000).toISOString();
    const limit=valid(input.limit,1,100,50),offset=valid(input.offset,0,100000,0);
    const c=entityCols[kind];
    const column=kind==='host'?'CAST(e.server_id AS TEXT)':'e.'+c;
    const extra=kind==='container'?" AND category='docker'":'';
    const match=kind==='ip'?'(src_ip=? OR dst_ip=?)':column+'=?';
    const predicates=kind==='ip'?[value,value]:[value];
    const filters=detail?' AND '+match:extra+' AND '+column+' IS NOT NULL AND '+column+"<>''";
    const source=`SELECT id,${column} value,server_id,ts,end_ts,count,severity FROM plg_sirena_events e
      WHERE ts>=?${filters}${detail?extra:''}`;
    const data=kind==='ip'&&!detail ? source+` UNION ALL SELECT id,dst_ip,server_id,ts,end_ts,count,severity
      FROM plg_sirena_events WHERE ts>=? AND dst_ip IS NOT NULL AND dst_ip IS NOT src_ip` : source;
    const args=detail?[since,...predicates]:kind==='ip'?[since,since]:[since];
    if(q) db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());
    const sql=`WITH base AS (${data}), grouped AS (
      SELECT ${detail?'?':'value'} value, min(ts) first_seen,max(coalesce(end_ts,ts)) last_seen,
        sum(count) hits, count(*) rows, count(distinct server_id) nodes,
        max(CASE severity WHEN 'critical' THEN 85 WHEN 'high' THEN 60 WHEN 'medium' THEN 30 WHEN 'low' THEN 10 ELSE 0 END) base_risk
        FROM base ${q&&!detail?'WHERE instr(sirena_fold(value),?)>0':''} ${detail?'HAVING COUNT(*)>0':'GROUP BY value'}),
      scores AS (SELECT value,count(*) n,sum(risk) bonus FROM plg_sirena_signals WHERE kind=? AND ts>=? GROUP BY value)
      SELECT ? kind,g.*,min(100,base_risk+min(50,coalesce(s.bonus,0))) risk,coalesce(n,0) signals, count(*) OVER() total
      FROM grouped g LEFT JOIN scores s ON s.value=g.value ORDER BY risk DESC,hits DESC,last_seen DESC,value LIMIT ? OFFSET ?`;
    const items=db.prepare(sql).all(...args,...(detail?[value]:q?[q]:[]),kind,since,kind,limit,offset);
    if(!detail) return {items,total:items[0]?.total||0};
    const stat=items[0]||{kind,value,risk:0,first_seen:null,last_seen:null,hits:0,nodes:0,signals:0,rows:0};
    const selector=' FROM plg_sirena_events e WHERE ts>=? AND '+match+extra;
    const events=db.prepare('SELECT *'+selector+' ORDER BY ts DESC,id DESC LIMIT 100').all(...args);
    const alerts=db.prepare(`SELECT a.* FROM plg_sirena_alerts a WHERE id IN (SELECT ae.alert_id FROM plg_sirena_alert_events ae
      WHERE ae.event_id IN (SELECT id ${selector})) ORDER BY a.last_seen_at DESC LIMIT 51`).all(...args);
    const reasons=db.prepare('SELECT DISTINCT reason FROM plg_sirena_signals WHERE kind=? AND value=? AND ts>=? ORDER BY ts DESC LIMIT 12')
      .all(kind,value,since).map(r=>r.reason);
    if(stat.base_risk) reasons.unshift('Максимальная критичность событий даёт '+stat.base_risk+' баллов.');
    const seen=new Map();
    for(const event of events) for(const [k,v] of values(event)){
      if (k===kind && v===value) continue;
      const key=k+' '+v,item=seen.get(key)||{kind:k,value:v,hits:0};
      item.hits+=event.count;
      seen.set(key,item);
    }
    return {...stat,events,alerts:alerts.slice(0,50),reasons,
      related:[...seen.values()].sort((a,b)=>b.hits-a.hits).slice(0,30),
      truncated:alerts.length>50||stat.rows>events.length||seen.size>30};
  }
  function fullCase(id,redacted) {
    const alert=db.prepare('SELECT * FROM plg_sirena_alerts WHERE id=?').get(id);
    if (!alert) fail('Инцидент не найден');
    let bytes=0;
    const collect=(sql,...params)=>{
      const rows=[];
      for (const row of db.prepare(sql).iterate(...params)) {
        bytes+=Buffer.byteLength(JSON.stringify(row));
        if (rows.length>=20000||bytes>22*1024**2) fail('Дело слишком большое. Частичная копия не создана.');
        rows.push(row);
      }
      return rows;
    };
    const events=collect(`SELECT e.*,ae.link_source,ae.linked_at,ae.note link_note
      FROM plg_sirena_events e LEFT JOIN plg_sirena_alert_events ae ON ae.event_id=e.id AND ae.alert_id=?
      WHERE e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)
      ORDER BY e.ts,e.id`,id,id,alert.sample_event_id);
    const stored=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(id);
    const ruleId=/^custom_(\d+)$/.exec(alert.rule_id)?.[1];
    const rule=ruleId?db.prepare('SELECT rule_json FROM plg_sirena_rule_versions WHERE rule_id=? AND version=?').get(Number(ruleId),stored?.rule_version??1):null;
    const evidence={rule_id:alert.rule_id,rule_version:stored?.rule_version??1,reason:stored?.reason||alert.description,group:JSON.parse(stored?.group_json||'{}'),
      first_ts:stored?.first_ts||alert.first_seen_at,last_ts:stored?.last_ts||alert.last_seen_at,
      event_ids:alert.is_manual?[]:events.filter(e=>e.link_source!=='manual').map(e=>e.id),
      complete:!alert.evidence_lost && stored?.complete!==0 && (!alert.sample_event_id||events.some(e=>e.id===alert.sample_event_id)),lost:alert.evidence_lost};
    const payload=packages.assemble({alert,events,evidence,rule:rule?JSON.parse(rule.rule_json):{id:alert.rule_id,version:evidence.rule_version},
      notes:collect('SELECT * FROM plg_sirena_alert_notes WHERE alert_id=? ORDER BY id',id),
      responses:collect('SELECT * FROM plg_sirena_responses WHERE alert_id=? ORDER BY id',id),
      audit:collect('SELECT * FROM plg_sirena_audit_actions WHERE alert_id=? ORDER BY id',id),
      related_alerts:collect('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?)',id,id)});
    return {filename:'sirena-'+id+'.sirena',events:events.length,redacted,data:packages.pack(payload,redacted).toString('base64')};
  }
  function inspect(raw) {
    if(typeof raw!=='string'||raw.length>1398104||!/^[a-zA-Z0-9+/]+={0,2}$/.test(raw)) fail('Для пакетов больше 1 МиБ используйте автономный инструмент');
    const item=packages.unpack(Buffer.from(raw,'base64'),1048576);
    return {manifest:item.manifest,alert:item.alert,events:item.events.slice(0,100),notes:item.notes.slice(0,100),
      responses:item.responses.slice(0,100),related_alerts:item.related_alerts.slice(0,100),evidence:item.evidence};
  }
  return function query(name,args) {
    const start=performance.now();
    let result;
    if(name==='hunt')result=search(args.input,args.restricted);
    else if(name==='replay')result=replay(args);
    else if(name==='recheck')result=recheck(args);
    else if(name==='legacy')result=legacy(args);
    else if(name==='entities')result=entities(args.input,args.detail);
    else if(name==='package')result=fullCase(args.id,args.redacted);
    else if(name==='inspect')result=inspect(args.data);
    else if(['analytics','overview','mitre'].includes(name))return createSirenaReports(db,args.names)[name](args.days);
    else fail('Неизвестная операция');
    return {...result,elapsed_ms:Math.round((performance.now()-start)*10)/10};
  };
}

// core/jobs.mjs
// Production uses one short-lived reader. Only verified function sources
// enter the worker module. Parameters travel separately by structured clone.
export function createSirenaReader(db) {
  const codec=createSirenaEvents({isIP});
  const hunt=createSirenaHunt({codec,detection:createSirenaDetection({db})});
  const packages=createSirenaPackage({createHash,gzipSync,gunzipSync});
  return createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection:createSirenaDetection});
}

export function startSirenaReader() {
  const db=new DatabaseSync(workerData.file,{readOnly:true});
  db.exec('PRAGMA query_only=ON;PRAGMA trusted_schema=OFF;PRAGMA temp_store=FILE;PRAGMA cache_size=-4096;PRAGMA busy_timeout=1000');
  const read=createSirenaReader(db);
  parentPort.on('message',({name,args})=>{
    try {
      db.exec('BEGIN');
      const value=read(name,args);
      db.exec('COMMIT');
      parentPort.postMessage({value});
    } catch (error) {
      if(db.isTransaction) db.exec('ROLLBACK');
      parentPort.postMessage({error:error.code==='ERR_SQLITE_ERROR'?'Не удалось прочитать журнал Сирены':String(error.message||error).slice(0,400)});
    }
  });
}

export function createSirenaJobs({db,Worker,HttpError}) {
  const file=db.prepare('PRAGMA database_list').all().find(r=>r.name==='main')?.file;
  let thread=null,active=null,idle=null,closed=false,inline=null;
  const queue=[];
  const busy=()=>new HttpError(503,'Очередь анализа занята. Повторите запрос позже.');
  const stop=()=>{
    clearTimeout(idle);
    const worker=thread;
    thread=null;
    if(worker) void worker.terminate();
  };
  function complete(error,value) {
    if(!active)return;
    const job=active;
    active=null;
    clearTimeout(job.timer);
    if(error) job.reject(error);
    else job.resolve(value);
    drain();
  }
  function drain() {
    if(closed||active) return;
    if(!queue.length){idle=setTimeout(stop,20000);idle.unref();return;}
    clearTimeout(idle);
    active=queue.shift();
    try {
      if(!thread) {
        const module=SIRENA_SHARED_SOURCE+SIRENA_READER_SOURCE;
        const worker=thread=new Worker(new URL('data:text/javascript;base64,'+Buffer.from(module).toString('base64')),{
          workerData:{file},execArgv:[],resourceLimits:{maxOldGenerationSizeMb:128,maxYoungGenerationSizeMb:12,stackSizeMb:3}
        });
        worker.on('message',msg=>{
          if(worker===thread)complete(msg.error ? new HttpError(400,msg.error):null,msg.value);
        });
        const fail=()=>{
          if(worker!==thread)return;
          stop();
          complete(new HttpError(503,'Фоновый анализ прерван. Сузьте период или уменьшите размер выборки.'));
        };
        worker.on('error',fail);
        worker.on('exit',fail);
      }
      active.timer=setTimeout(()=>{
        stop();
        complete(new HttpError(503,'Время фонового анализа исчерпано. Сузьте период.'));
      },10000);
      thread.postMessage({name:active.name,args:active.args});
    } catch {
      stop();
      complete(busy());
    }
  }
  async function run(name,args) {
    if(closed||queue.length>=5)throw busy();
    if(!file){
      inline ||= createSirenaReader(db);
      try {return inline(name,args);}catch(error){throw new HttpError(400,error.message);}
    }
    return new Promise((resolve,reject)=>{queue.push({name,args,resolve,reject});drain();});
  }
  function dispose() {
    closed=true;
    stop();
    for(const job of queue.splice(0))job.reject(busy());
    complete(busy());
  }
  return {run,dispose,busy:()=>closed||!!active||queue.length>0};
}

// core/api.mjs
export function registerSirenaApi(env) {
  const {db,router,HttpError,asyncHandler,parseId,transaction}=env.ctx;
  const {requireAdmin,requireOperator,operatorActor,recordAuditAction,buildCasePayload,notifyLive,getSettings,
    codec,packages,store,jobs,alerts,sources,detection,hunt,now}=env;
  const owner=req=>[req.user.role,req.user.id??'',operatorActor(req)].join('/');
  const limited=req=>req.user.role!=='admin';
  const id=v=>{
    const n=parseId(v);
    if(!Number.isSafeInteger(n)||n<=0)throw new HttpError(400,'Проверьте идентификатор');
    return n;
  };
  const clean=(v,n)=>typeof v==='string'?v.replace(/[\x00-\x1f]/g,' ').slice(0,n).trim():'';
  const reject=msg=>{throw new HttpError(400,msg);};
  function scoped(req,value) {
    return limited(req)?packages.mask(value):value;
  }
  function decorate(rows) {
    const names=new Map(db.prepare('SELECT id,name FROM servers').all().map(row=>[row.id,row.name]));
    const cache=new Map();
    return rows.map(ev=>{
      if(!cache.has(ev.server_id))cache.set(ev.server_id,{});
      const e=sources.contextualize(ev,cache.get(ev.server_id));
      return {...e,server_name:['import','archive'].includes(e.origin)?e.server_label:
        names.get(e.server_id)||e.server_label||(e.server_id===0?'Панель':null)};
    });
  }
  function route(method,path,admin,fn) {
    router[method](path,asyncHandler(async (req,res)=>{
      if(admin)requireAdmin(req);else requireOperator(req);
      try {
        const payload=await fn(req,req.body||{},req.query||{});
        res.json(payload);
      } catch(error) {
        if(error instanceof HttpError) throw error;
        if(error.code==='ERR_SQLITE_ERROR') throw new HttpError(500,'Ошибка хранилища Сирены');
        throw new HttpError(400,clean(error.message,400)||'Проверьте параметры запроса');
      }
    }));
  }
  route('get','/session',false,req=>({role:req.user.role,username:operatorActor(req)}));
  route('post','/hunt',false,async(req,input)=>{
    const data=await jobs.run('hunt',{input,restricted:limited(req)});
    return scoped(req,{...data,events:decorate(data.events)});
  });
  route('get','/hunt/saved',false,req=>({
    items:db.prepare('SELECT id,name,q,origin,created_at FROM plg_sirena_saved WHERE owner=? ORDER BY id DESC').all(owner(req))
  }));
  route('post','/hunt/saved',false,(req,b)=>{
    const name=clean(b.name,100);
    if(!name)reject('Назовите запрос');
    const who=owner(req);
    const plan=hunt.compile(b,limited(req));
    if(db.prepare('SELECT count(*) n FROM plg_sirena_saved WHERE owner=?').get(who).n>=100)reject('Сохранено уже 100 запросов');
    const item={name,q:b.q||'',origin:plan.origin,created_at:now()};
    item.id=Number(db.prepare('INSERT INTO plg_sirena_saved(owner,name,q,origin,created_at) VALUES(?,?,?,?,?)')
      .run(who,name,item.q,item.origin,item.created_at).lastInsertRowid);
    return {item};
  });
  route('delete','/hunt/saved/:id',false,req=>{
    if(!db.prepare('DELETE FROM plg_sirena_saved WHERE id=? AND owner=?').run(id(req.params.id),owner(req)).changes)
      throw new HttpError(404,'Запрос не найден');
    return {ok:true};
  });
  for (const detail of [false,true]) route('get',detail?'/entities/detail':'/entities',false,async(req,b,input)=>{
    const result=await jobs.run('entities',{detail,input:{...input}});
    if(result.events)result.events=decorate(result.events);
    return scoped(req,result);
  });
  route('get','/detection',true,()=>({rules:alerts.rules(),templates:detection.templates(),behavior:store.behavior()}));
  route('get','/detection/:id/versions',true,req=>({versions:alerts.versions(id(req.params.id))}));
  route('post','/detection',true,(req,b)=>{
    const rule=alerts.save(b.rule,b.id==null?null:id(b.id),b.version,operatorActor(req));
    notifyLive();
    return {rule};
  });
  route('post','/detection/sigma',true,(req,b)=>({rule:detection.sigma(b.text)}));
  route('post','/detection/replay',true,(req,b)=>jobs.run('replay',b));
  route('put','/behavior',true,(req,b)=>{
    if(typeof b.enabled!=='boolean'||![7,14,30].includes(b.days)||!Number.isInteger(b.threshold)||b.threshold<10||b.threshold>100)
      reject('Выберите профиль на 7, 14 или 30 дней и порог 10–100');
    const policy={enabled:b.enabled,days:b.days,threshold:b.threshold};
    store.set('behavior',policy);
    recordAuditAction(null,operatorActor(req),'behavior_changed',JSON.stringify(policy));
    return policy;
  });
  route('post','/alerts/:id/related',false,(req,b)=>{
    const first=id(req.params.id),second=id(b.alert_id);
    if(first===second)reject('Нельзя связать инцидент с собой');
    const a=Math.min(first,second),z=Math.max(first,second),who=operatorActor(req);
    if (db.prepare('SELECT count(*) n FROM plg_sirena_alerts WHERE id IN (?,?)').get(a,z).n!==2)throw new HttpError(404,'Инцидент не найден');
    transaction(()=>{
      const stamp=now(),unlink=b.unlink===true;
      const result=unlink?db.prepare('DELETE FROM plg_sirena_relations WHERE a=? AND b=?').run(a,z):
        db.prepare('INSERT OR IGNORE INTO plg_sirena_relations(a,b,actor,created_at) VALUES(?,?,?,?)').run(a,z,who,stamp);
      if(result.changes)for(const current of [a,z])recordAuditAction(current,who,unlink?'case_unlinked':'case_linked',
        (unlink?'Убрана связь с делом №':'Связано с делом №')+(current===a?z:a),stamp);
    });
    notifyLive();
    return scoped(req,buildCasePayload(first));
  });
  route('post','/alerts/:id/package',false,async(req,b)=>{
    const alertId=id(req.params.id);
    const data=await jobs.run('package',{id:alertId,redacted:limited(req)||b.redact!==false});
    recordAuditAction(alertId,operatorActor(req),'case_export','Пакет .sirena · '+data.events+' событий · '+(data.redacted?'с маскированием':'исходные данные'));
    return data;
  });
  route('post','/packages/inspect',true,(req,b)=>jobs.run('inspect',{data:b.data}));
  route('get','/packages/tool',true,()=>({filename:'standalone.mjs',data:Buffer.from(sirenaToolSource()).toString('base64')}));
  route('get','/sources',true,()=>{
    const detection=store.get('detection',null);
    const last=store.get('last_incomplete',null);
    const {max_events,retention_days}=getSettings();
    return {nodes:sources.nodes(),storage:{...store.storage(),max_events,retention_days},notifications:alerts.counts(),panel:store.get('panel',null),
      detection:last&&Date.now()-Date.parse(last.ts)<86400000?last:detection,recheck:alerts.recheckStatus(),
      profile_full:store.get('profile_full',false),
      profile_sampled:Date.now()-store.get('profile_sampled',0)<86400000,
      behavior_incomplete:Date.now()-store.get('behavior_incomplete',0)<86400000,
      imports:db.prepare('SELECT * FROM plg_sirena_imports ORDER BY id DESC').all()};
  });
  route('put','/sources/policy',true,(req,b)=>{
    const policy=store.savePolicy(b);
    recordAuditAction(null,operatorActor(req),'storage_policy',JSON.stringify(policy));
    return {policy};
  });
  route('post','/sources/retry',true,req=>{
    const queued=alerts.retry();
    recordAuditAction(null,operatorActor(req),'notification_retry','Возвращено в очередь · '+queued);
    return {queued};
  });
  route('post','/sources/import',true,(req,b)=>{
    if(store.paused())throw new HttpError(507,'Достигнут предел базы Сирены. Проверьте раздел хранения.');
    const p=codec.parse({format:b.format,name:b.name,mapping:b.mapping,text:b.text});
    const used=db.prepare('SELECT count(*) n,coalesce(sum(count),0) total FROM plg_sirena_imports').get();
    if(used.n>=100||used.total+p.rows.length>25000)reject('Лимит 100 загрузок и 25000 строк. Удалите прежние загрузки.');
    if(!p.rows.length)return {id:null,inserted:0,skipped:p.skipped,errors:p.errors};
    const sorted=p.rows.map(e=>e.ts).sort();
    return transaction(()=>{
      const key=Number(db.prepare(`INSERT INTO plg_sirena_imports(name,format,count,created_at,first_ts,last_ts) VALUES(?,?,?,?,?,?)`)
        .run(p.name,p.format,p.rows.length,now(),sorted[0],sorted.at(-1)).lastInsertRowid);
      const put=codec.writer(db,'plg_sirena_import_events',{batch:true});
      for(const row of p.rows)put({...row,batch_id:key});
      recordAuditAction(null,operatorActor(req),'journal_import','Загрузка №'+key+' · '+p.rows.length+' строк');
      return {id:key,inserted:p.rows.length,skipped:p.skipped,errors:p.errors};
    });
  });
  route('delete','/sources/import/:id',true,req=>transaction(()=>{
    const key=id(req.params.id);
    if(!db.prepare('DELETE FROM plg_sirena_imports WHERE id=?').run(key).changes)throw new HttpError(404,'Загрузка не найдена');
    db.prepare('DELETE FROM plg_sirena_import_events WHERE batch_id=?').run(key);
    recordAuditAction(null,operatorActor(req),'journal_delete','Удалена загрузка №'+key);
    return {ok:true};
  }));
  route('get','/sources/archives',true,(req,b,q)=>{
    const offset=Math.min(1000000,Math.max(0,Number(q.offset)||0));
    return {items:db.prepare('SELECT id,first_ts,last_ts,count,bytes,created_at FROM plg_sirena_archives ORDER BY id DESC LIMIT 500 OFFSET ?').all(offset),
      total:db.prepare('SELECT count(*) n FROM plg_sirena_archives').get().n};
  });
  route('post','/sources/archives/:id',true,req=>{
    const key=id(req.params.id);
    const row=db.prepare('SELECT body FROM plg_sirena_archives WHERE id=?').get(key);
    if(!row)throw new HttpError(404,'Архив не найден');
    recordAuditAction(null,operatorActor(req),'archive_export','Выгружен архив №'+key);
    return {filename:'sirena-'+key+'.jsonl.gz',data:Buffer.from(row.body).toString('base64')};
  });
  function overview() {
    const nodes=sources.nodes(),panel=store.get('panel',null),notify=alerts.counts();
    const priority=db.prepare(`SELECT a.id,a.rule_id,a.title,a.severity,a.status,a.server_id,coalesce(s.name,a.server_label) server_name,
      min(100,(CASE a.severity WHEN 'critical' THEN 85 WHEN 'high' THEN 65 WHEN 'medium' THEN 40 ELSE 15 END)
        + CASE WHEN a.status='open' THEN 10 ELSE 0 END + CASE WHEN a.event_count>=5 THEN 5 ELSE 0 END) risk,
      coalesce(v.reason,nullif(a.description,''),a.title) reason
      FROM plg_sirena_alerts a LEFT JOIN plg_sirena_evidence v ON a.id=v.alert_id LEFT JOIN servers s ON s.id=a.server_id
      WHERE a.status IN ('open','ack','investigating','contained') ORDER BY risk DESC,a.last_seen_at DESC LIMIT 12`).all();
    const signals=db.prepare('SELECT * FROM plg_sirena_signals ORDER BY ts DESC LIMIT 12').all();
    const grace=Math.max(90,getSettings().poll_interval_sec*3);
    return {priority,signals,storage_paused:store.paused(),undelivered:notify.pending+notify.failed,
      lagging:nodes.filter(n=>n.partial||n.lag_seconds==null||n.lag_seconds>grace).length,
      gaps:nodes.reduce((s,n)=>s+n.gap_count,panel?.gap_count||0)};
  }
  function evidence(alert) {
    const row=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(alert.id);
    const links=db.prepare(`SELECT count(*) n,min(ts) first_ts,max(coalesce(end_ts,ts)) last_ts FROM plg_sirena_events
      WHERE id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)`).get(alert.id,alert.sample_event_id);
    const related_alerts=db.prepare(`SELECT a.id,a.title,a.severity,a.status,a.server_id,coalesce(s.name,a.server_label) server_name,a.last_seen_at
      FROM plg_sirena_alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE a.id IN
       (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?) ORDER BY last_seen_at DESC`).all(alert.id,alert.id);
    return {total_events:links.n,related_alerts,evidence:{rule_id:alert.rule_id,rule_version:row?.rule_version||1,reason:row?.reason||alert.description,
      group:JSON.parse(row?.group_json||'{}'),first_ts:links.first_ts||row?.first_ts||alert.first_seen_at,
      last_ts:links.last_ts||row?.last_ts||alert.last_seen_at,complete:row?.complete!==0&&!alert.evidence_lost,
      lost:alert.evidence_lost}};
  }
  return {scoped,decorate,evidence,overview};
}

const SIRENA_SHARED_SOURCE="import {isIP} from 'node:net';\nimport {createHash} from 'node:crypto';\nimport {gzipSync,gunzipSync} from 'node:zlib';\n// core/events.mjs\n// Shared by the signed bundle and the offline tool. No filesystem or network access.\nexport function createSirenaEvents({ isIP }) {\n  const definition = {\n    server_id:'INTEGER', node_event_id:'INTEGER', ts:'TEXT', end_ts:'TEXT', ingested_at:'TEXT',\n    origin:'TEXT', source_origin:'TEXT', generation:'TEXT', category:'TEXT', event_type:'TEXT', severity:'TEXT', title:'TEXT',\n    summary:'TEXT', src_ip:'TEXT', dst_ip:'TEXT', src_port:'INTEGER', dst_port:'INTEGER',\n    username:'TEXT', pid:'INTEGER', process_name:'TEXT', cmdline:'TEXT', file_path:'TEXT', mitre_tactic:'TEXT',\n    mitre_technique:'TEXT', count:'INTEGER', details_json:'TEXT', raw_log:'TEXT',\n    actor_key:'TEXT', entity_id:'TEXT', country:'TEXT', asn:'INTEGER', suppressed:'INTEGER', context_note:'TEXT',\n    incident_tags:'TEXT', server_label:'TEXT',\n  };\n  const columns = Object.keys(definition);\n  const fields = columns.map(k => k + ' ' + definition[k]).join(',');\n  const aliases = { 'event.type':'event_type', user:'username', 'source.country':'country', 'source.ip':'src_ip',\n    'source.port':'src_port','source.asn':'asn','destination.ip':'dst_ip','destination.port':'dst_port',\n    host:'server_id', process:'process_name', file:'file_path', container:'entity_id', actor:'actor_key' };\n  const allowed = new Set(columns.concat(['id']));\n  const name = key => Object.hasOwn(aliases,key) ? aliases[key] : allowed.has(key) ? key : null;\n  const severities = new Set(['info','low','medium','high','critical']);\n  const categories = new Set(['ssh','auth','exec','network','fim','docker','systemd','firewall','anomaly','web',\n    'wordpress','database','mail','vpn','dns','ftp','waf','malware','kernel','panel','windows','syslog']);\n  const cut = (v, max) => (v == null || typeof v === 'object' ? '' : String(v).replaceAll('\\0','').slice(0,max));\n  const int = (v, min=1, max=Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(v) && v >= min && v <= max ? v : null;\n  const ip = v => typeof v === 'string' && isIP(v.trim()) ? v.trim() : null;\n  const date = v => typeof v === 'string' && v.length <= 60 ? Date.parse(v) : NaN;\n  const obj = v => v && typeof v === 'object' && !Array.isArray(v);\n  const encoded = d => {\n    const s = JSON.stringify(obj(d) ? d : {});\n    return s.length <= 16384 ? s : JSON.stringify({truncated:true,preview:s.slice(0,4096)});\n  };\n  const clean = (v, max) => cut(v,max).replace(/[\\u0000-\\u001f\\u007f]/g,' ').trim();\n  function normalize(ev, { server, origin='live', generation='', received=new Date().toISOString(), profile }={}) {\n    const d = obj(ev.details) ? ev.details : {};\n    const historical = origin === 'import' || origin === 'archive';\n    const now = date(received);\n    const valid = n => Number.isFinite(n) && (historical || (n <= now + 300000 && n >= now - 31536000000));\n    const nominal = date(ev.ts);\n    const explicitEnd = date(d.last_ts ?? ev.end_ts);\n    const end = valid(explicitEnd) && valid(nominal) && Math.abs(explicitEnd - nominal) <= 86400000\n      ? explicitEnd : valid(nominal) ? nominal : now;\n    const start = date(d.first_ts ?? ev.ts);\n    const first = valid(start) && start <= end && end-start <= 86400000 ? start : end;\n    const src = ip(ev.src_ip);\n    const eventType = clean(ev.event_type,64) || 'generic';\n    const category = categories.has(ev.category) ? ev.category : 'anomaly';\n    const mixed=eventType==='ssh_failed'&&((Array.isArray(d.usernames)&&d.usernames.length>1)\n      || (obj(d.user_counts)&&Object.keys(d.user_counts).length>1)||d.unattributed_count>0);\n    const username = mixed ? null : clean(ev.username,64) || null;\n    const entity = category === 'docker' ? d.container_name || d.container || d.name || d.container_id : null;\n    const country = profile?.country ?? ev.country;\n    const clockNote = !valid(nominal) ? 'Исходное время неизвестно, использовано время получения.' :\n      origin === 'live' && !generation && d.first_ts && !d.last_ts ? 'Старый агент, время окончания агрегата приблизительное.' : '';\n    return {\n      server_id: server.id, node_event_id:int(ev.id) ?? 0, server_label:clean(server.name,120), generation,\n      ts:new Date(first).toISOString(), end_ts:new Date(end).toISOString(), ingested_at:received, origin,\n      source_origin:historical ? (['live','panel','windows'].includes(ev.source_origin||ev.origin) ? ev.source_origin||ev.origin : null) : origin,\n      category, event_type:eventType, severity:severities.has(ev.severity) ? ev.severity : 'info',\n      title:cut(ev.title || 'Событие',240), summary:cut(ev.summary,600),\n      src_ip:src, dst_ip:ip(ev.dst_ip), src_port:int(ev.src_port,1,65535), dst_port:int(ev.dst_port,1,65535),\n      username, pid:int(ev.pid,0), process_name:clean(ev.process_name,120) || null,\n      cmdline:cut(ev.cmdline,1000) || null, file_path:cut(ev.file_path,300) || null,\n      mitre_tactic:clean(ev.mitre_tactic,80) || null, mitre_technique:clean(ev.mitre_technique,32) || null,\n      count:Math.min(1000000,int(ev.count) || 1), details_json:encoded(d), raw_log:cut(ev.raw_log,2000),\n      actor_key:clean(ev.actor_key,120) || username || src, entity_id:clean(ev.entity_id || entity,160) || null,\n      country:typeof country === 'string' && /^[a-z]{2}$/i.test(country) ? country.toUpperCase() : null,\n      asn:int(profile?.asn ?? ev.asn,1,4294967295), suppressed:0, incident_tags:'',\n      context_note:[clockNote, clean(ev.context_note,300)].filter(Boolean).join(' '),\n    };\n  }\n  function writer(db, table, { keepId=false, batch=false }={}) {\n    if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) throw new Error('Неизвестный журнал');\n    const keys = [...(keepId ? ['id'] : []), ...(batch ? ['batch_id'] : []), ...columns];\n    const insert = db.prepare('INSERT INTO ' + table + '(' + keys.join(',') + ') VALUES ('\n      + keys.map(() => '?').join(',') + ') ON CONFLICT DO NOTHING');\n    return ev => {\n      const row = insert.run(...keys.map(k => ev[k] ?? null));\n      return row.changes ? Number(row.lastInsertRowid) : null;\n    };\n  }\n  const docFields = ['title','summary','cmdline','file_path','raw_log','src_ip','dst_ip','username','process_name',\n    'event_type','category','mitre_technique','mitre_tactic','details_json'];\n  const document = row => docFields.map(k => row[k] || '').join('\\u001e').toLowerCase();\n  const invalid = s => { throw new Error(s); };\n  const month = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');\n  function syslog(s, received) {\n    const modern = /^(?:<\\d{1,3}>)?(?:1 )?(\\d{4}-\\d\\d-\\d\\dT\\S+)\\s+(\\S+)\\s+(\\S+?)[: ]\\s*(.*)$/.exec(s);\n    const old = /^(?:<\\d{1,3}>)?([A-Z][a-z]{2})\\s+(\\d{1,2}) (\\d\\d:\\d\\d:\\d\\d) (\\S+) ([^: ]+):\\s*(.*)$/.exec(s);\n    if (!modern && !old) invalid('неизвестный формат syslog');\n    let ts = modern?.[1];\n    if (old) {\n      const year = new Date(received).getUTCFullYear(), m = month.indexOf(old[1])+1;\n      const base = '-' + String(m).padStart(2,'0') + '-' + old[2].padStart(2,'0') + 'T' + old[3] + 'Z';\n      ts = (date(year+base) > date(received)+86400000 ? year-1 : year) + base;\n    }\n    const host = modern ? modern[2] : old[4], process = (modern ? modern[3] : old[5]).split('[')[0];\n    const message = modern ? modern[4] : old[6];\n    const ssh = process === 'sshd' && /(Failed|Accepted) \\S+ for (?:invalid user )?(\\S+) from (\\S+)/.exec(message);\n    return { ts, server_label:host, category:ssh ? 'ssh':'syslog', event_type:ssh ? ssh[1] === 'Accepted' ? 'ssh_login':'ssh_failed' : 'syslog',\n      title:process, process_name:process, summary:message, src_ip:ssh ? ssh[3] : null, username:ssh ? ssh[2] : null,\n      context_note:old ? 'Год определён по дате импорта, часовой пояс принят за UTC.' : '' };\n  }\n  function web(s) {\n    const match = /^(\\S+) \\S+ (\\S+) \\[(\\d\\d)\\/(\\w{3})\\/(\\d{4}):(\\d\\d:\\d\\d:\\d\\d) ([+-]\\d{4})\\] \"([^\"]*)\" (\\d{3}) (\\d+|-)(?: |$)/.exec(s);\n    if (!match) invalid('ожидается Common или Combined Log Format');\n    const [,address,user,d,m,y,t,zone,request,status,size] = match;\n    const route = request.split(' ')[1]?.split('?')[0] || '/';\n    return { ts:y+'-'+String(month.indexOf(m)+1).padStart(2,'0')+'-'+d+'T'+t+zone, src_ip:address,\n      category:'web',event_type:'web_access', username:user === '-' ? null : user, title:'HTTP ' + status,\n      summary:request.split(' ')[0] + ' ' + route, details:{status:Number(status),bytes:Number(size)||0} };\n  }\n  function parse({format='jsonl',text,mapping={},name:label='Журнал',received=new Date().toISOString()}, limits={}) {\n    if (!['jsonl','syslog','web','vpn'].includes(format)) invalid('Выберите jsonl, syslog, web или vpn');\n    if (typeof text !== 'string' || Buffer.byteLength(text) > (limits.bytes ?? 262144)) invalid('Превышен размер загрузки');\n    if (!obj(mapping) || Object.keys(mapping).length > columns.length) invalid('Проверьте сопоставление полей');\n    const attrs = Object.entries(mapping).map(([field,path]) => {\n      const k = name(field);\n      if (!k || ['id','generation','origin','node_event_id','ingested_at','suppressed','incident_tags','details_json','context_note'].includes(k)\n        || typeof path !== 'string' || !/^[a-zA-Z0-9_@-]{1,60}(\\.[a-zA-Z0-9_@-]{1,60}){0,6}$/.test(path)) invalid('Неизвестное поле или путь в сопоставлении');\n      return [k,path.split('.')];\n    });\n    const lines = text.replace(/^\\uFEFF/,'').split(/\\r?\\n/).filter(s => s.trim());\n    if (!lines.length || lines.length > (limits.lines ?? 1000)) invalid('Проверьте число строк в загрузке');\n    const rows = [], errors = [];\n    let skipped=0;\n    for (const [pos,s] of lines.entries()) {\n      try {\n        if (Buffer.byteLength(s)>32768) invalid('строка больше 32 КиБ');\n        const row = format === 'web' ? web(s) : format === 'syslog' ? syslog(s,received) : JSON.parse(s);\n        if (!obj(row)) invalid('ожидается объект');\n        const ev = { ...row };\n        if (typeof ev.details_json==='string' && !ev.details) ev.details=JSON.parse(ev.details_json);\n        if (format==='syslog' && ev.category==='ssh')ev.source_origin='live';\n        for (const [k,path] of attrs) ev[k] = path.reduce((v,p) => obj(v) && Object.hasOwn(v,p) ? v[p] : undefined, row);\n        if (format==='vpn') { ev.category='vpn'; ev.event_type ||= 'vpn_event'; }\n        ev.ts ??= ev['@timestamp'] ?? ev.timestamp;\n        if (typeof ev.ts === 'number' && Number.isSafeInteger(ev.ts)) ev.ts = new Date(ev.ts < 1e12 ? ev.ts * 1000 : ev.ts).toISOString();\n        if (!Number.isFinite(date(ev.ts)) || !/^\\d{4}-\\d\\d-\\d\\d[T ]\\d\\d:\\d\\d/.test(ev.ts)) invalid('укажите время ts в формате ISO 8601');\n        if (!/(Z|[+-]\\d\\d:?\\d\\d)$/i.test(ev.ts)) ev.ts = ev.ts.replace(' ','T') + 'Z';\n        if (!Number.isFinite(date(ev.ts))) invalid('неверное время');\n        if ((ev.src_ip && !ip(ev.src_ip)) || (ev.dst_ip && !ip(ev.dst_ip))) invalid('неверный IP');\n        for (const k of ['server_id','pid','src_port','dst_port','asn','count']) {\n          if (ev[k]!=null && ev[k] !== '') {\n            if (typeof ev[k]==='string' && /^-?\\d{1,15}$/.test(ev[k])) ev[k] = Number(ev[k]);\n            if (int(ev[k],k==='server_id'?-Number.MAX_SAFE_INTEGER:k==='pid'?0:1,k.endsWith('port')?65535:Number.MAX_SAFE_INTEGER)===null) invalid('проверьте числовое поле '+k);\n          }\n        }\n        ev.title ||= ev.event_type || ev.message || 'Импорт';\n        ev.summary ||= ev.message;\n        ev.raw_log ||= format === 'web' ? '' : s;\n        const server = {id:ev.server_id ?? 0,name:ev.server_label || label};\n        rows.push(normalize(ev,{server,origin:'import',received}));\n      } catch (e) {\n        skipped++;\n        if (errors.length<20) errors.push('Строка '+(pos+1)+' — '+(e instanceof SyntaxError ? 'некорректный JSON' : cut(e.message,120)));\n      }\n    }\n    return {rows,skipped,errors,format,name:clean(label,100)||'Журнал'};\n  }\n  return { definition, columns, fields, name, normalize, writer, document, parse };\n}\n\n// core/detection.mjs\n// Shared by ingestion and offline review. Only reads the supplied event database.\n// A live caller must pass newly inserted rows with their panel event IDs.\nexport function createSirenaDetection({ db, limits = {}, imports = false } = {}) {\n  const liveOrigins = ['live', 'windows', 'panel'];\n  const textFields = ['title', 'summary', 'cmdline', 'file_path', 'raw_log'];\n  const keys = new Set([\n    'server_id', 'category', 'event_type', 'severity', 'src_ip', 'dst_ip', 'src_port', 'dst_port',\n    'username', 'pid', 'process_name', 'file_path', 'mitre_tactic', 'mitre_technique',\n    'actor_key', 'entity_id', 'origin', 'source_origin', 'country', 'asn',\n  ]);\n  const fields = new Set([...keys, ...textFields, 'match_text']);\n  const numeric = new Set(['server_id', 'src_port', 'dst_port', 'pid', 'asn']);\n  const severities = new Set(['info', 'low', 'medium', 'high', 'critical']);\n  const ruleFields = new Set([\n    'id', 'version', 'name', 'enabled', 'severity', 'server_id', 'category', 'event_type', 'match_text',\n    'window_sec', 'threshold', 'distinct', 'group_by', 'steps', 'notify_tg', 'mitre_tactic', 'mitre_technique',\n    'hit_count', 'last_hit_at', 'created_at', 'updated_at', 'server_name',\n  ]);\n  const isMap = v => v !== null && typeof v === 'object' && !Array.isArray(v)\n    && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);\n  const values = v => Array.isArray(v) ? v : [v];\n  const present = v => v !== null && v !== undefined && v !== '';\n  function valueOf(row, field) {\n    if (field !== 'source_origin') return row[field];\n    if (liveOrigins.includes(row.origin)) return row.origin;\n    return liveOrigins.includes(row.source_origin) ? row.source_origin : null;\n  }\n  const lower = v => String(v).toLowerCase();\n  const iso = ms => new Date(ms).toISOString();\n  const invalid = msg => { throw new Error(msg); };\n\n  function integer(v, key, min, max) {\n    if (typeof v === 'string' && /^-?\\d{1,16}$/.test(v)) v = Number(v);\n    if (!Number.isSafeInteger(v) || v < min || v > max) invalid('Проверьте значение ' + key + ' (' + min + '…' + max + ')');\n    return v;\n  }\n\n  function flag(v, fallback, key) {\n    if (v === undefined) return fallback;\n    if (v === 1 || v === true) return true;\n    if (v === 0 || v === false) return false;\n    invalid('Проверьте переключатель ' + key);\n  }\n\n  function text(v, key, length) {\n    if (typeof v !== 'string' || v.length > length || !v.trim() || /[\\u0000-\\u001f\\u007f]/.test(v)) {\n      invalid('Укажите ' + key + ' длиной до ' + length + ' символов');\n    }\n    return v;\n  }\n\n  function normalizeValue(field, value, op) {\n    if (numeric.has(field)) {\n      const min = field === 'server_id' ? -Number.MAX_SAFE_INTEGER : field.endsWith('_port') ? 1 : 0;\n      const max = field.endsWith('_port') ? 65535 : field === 'asn' ? 4294967295 : Number.MAX_SAFE_INTEGER;\n      return integer(value, field, min, max);\n    }\n    const val = text(value, field, field === 'file_path' ? 300 : 240);\n    if (!op || op === 'neq') {\n      if (field === 'severity' && !severities.has(lower(val))) invalid('Неизвестный уровень события');\n      if (field === 'origin' && ![...liveOrigins, 'import', 'archive'].includes(lower(val))) invalid('Неизвестный источник');\n      if (field === 'source_origin' && !liveOrigins.includes(lower(val))) invalid('Неизвестный исходный источник');\n    }\n    return val;\n  }\n\n  function normalizeStep(raw) {\n    if (!isMap(raw) || !Object.keys(raw).length || Object.keys(raw).length > 12) invalid('Шаг должен содержать от 1 до 12 условий');\n    const step = {};\n    for (const [key, input] of Object.entries(raw)) {\n      const [field, op] = key.split('|');\n      if (!fields.has(field) || key.split('|').length > 2) invalid('Неизвестное поле или модификатор шага');\n      if (op !== undefined && (!['contains', 'startswith', 'endswith', 'neq'].includes(op)\n          || field === 'match_text' || (numeric.has(field) && op !== 'neq'))) {\n        invalid('Оператор не поддерживается для поля ' + field);\n      }\n      const list = values(input);\n      if (!list.length || list.length > 16) invalid('Укажите от 1 до 16 значений');\n      const normalized = list.map(val => normalizeValue(field, val, op));\n      step[key] = Array.isArray(input) ? [...new Set(normalized)] : normalized[0];\n    }\n    return step;\n  }\n\n  function normalize(raw) {\n    if (!isMap(raw) || Object.keys(raw).some(key => !ruleFields.has(key))) invalid('Неизвестное поле правила');\n    if (raw.severity !== undefined && !severities.has(raw.severity)) invalid('Неизвестная критичность правила');\n    const simple = Object.fromEntries(['category', 'event_type', 'match_text']\n      .filter(k => present(raw[k])).map(k => [k, raw[k]]));\n    const steps = raw.steps === undefined ? [simple] : raw.steps;\n    if (!Array.isArray(steps) || steps.length < 1 || steps.length > 5) invalid('Укажите от 1 до 5 шагов');\n    if (raw.steps !== undefined && Object.keys(simple).some(k => steps[0]?.[k] !== simple[k])) {\n      invalid('Условия первого шага расходятся с полями правила');\n    }\n    const group = raw.group_by ?? [];\n    if (!Array.isArray(group) || group.length > 4 || new Set(group).size !== group.length || group.some(k => !keys.has(k))) {\n      invalid('Группировка допускает до четырёх разных полей');\n    }\n    const groupBy = group.length ? group.slice() : ['server_id'];\n    const distinct = present(raw.distinct) ? raw.distinct : null;\n    if (distinct !== null && (!keys.has(distinct) || groupBy.includes(distinct))) invalid('Выберите отдельное поле для подсчёта разных значений');\n    return {\n      ...(raw.id == null ? {} : { id: integer(raw.id, 'id', 1, Number.MAX_SAFE_INTEGER) }),\n      version: integer(raw.version ?? 1, 'version', 1, Number.MAX_SAFE_INTEGER),\n      name: text(raw.name, 'название', 120).trim(),\n      severity: raw.severity ?? 'medium',\n      enabled: flag(raw.enabled, true, 'enabled'),\n      notify_tg: flag(raw.notify_tg, true, 'notify_tg'),\n      server_id: present(raw.server_id) ? normalizeValue('server_id', raw.server_id) : null,\n      mitre_tactic: present(raw.mitre_tactic) ? text(raw.mitre_tactic, 'тактику', 64) : null,\n      mitre_technique: present(raw.mitre_technique) ? text(raw.mitre_technique, 'технику', 32) : null,\n      window_sec: integer(raw.window_sec ?? 300, 'window_sec', 10, 86400),\n      threshold: integer(raw.threshold ?? 1, 'threshold', 1, 1000),\n      group_by: groupBy, distinct, steps: steps.map(normalizeStep),\n    };\n  }\n\n  function templates() {\n    return [\n      { name: 'Ошибки и вход SSH в одну учётную запись', severity: 'high', group_by: ['server_id', 'src_ip', 'username'],\n        window_sec: 1800, threshold: 3, steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], mitre_technique: 'T1078' },\n      { name: 'Ошибки SSH с одного IP на трёх серверах', group_by: ['src_ip'], window_sec: 600, threshold: 3,\n        distinct: 'server_id', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },\n      { name: 'Отказы для разных логинов SSH', group_by: ['server_id', 'src_ip'], window_sec: 300, threshold: 6,\n        distinct: 'username', steps: [{ event_type: 'ssh_failed' }], mitre_technique: 'T1110' },\n      { name: 'Вход SSH и изменение ключей на сервере', group_by: ['server_id'], window_sec: 600,\n        steps: [{ event_type: 'ssh_login' }, { event_type: 'drift_ssh_key' }], mitre_technique: 'T1098.004' },\n      { name: 'Изменение службы и новый слушающий порт', group_by: ['server_id'], window_sec: 300,\n        steps: [{ event_type: 'drift_systemd_unit' }, { event_type: 'listen_added' }] },\n      { name: 'Выдача доступа VPN на нескольких нодах одним администратором', group_by: ['actor_key'],\n        distinct: 'server_id', threshold: 2, window_sec: 600,\n        steps: [{ source_origin: 'panel', event_type: ['vpn_client_created','vpn_client_enabled'] }] },\n      { name: 'Новый источник VPN после изменения конфигурации на ноде', group_by: ['server_id'], window_sec: 900,\n        steps: [{ source_origin: 'panel', event_type: 'vpn_config_updated' }, { event_type: 'vpn_new_source' }] },\n      { name: 'Расширение прав контейнера Docker', group_by: ['server_id','entity_id'], severity: 'high',\n        steps: [{ category: 'docker', event_type: 'docker_access_changed', severity: 'high' }] },\n    ].map(t => normalize({ ...t, enabled: false, notify_tg: false }));\n  }\n\n  function compileStep(step) {\n    const tests = Object.entries(step).map(([fieldOp, val]) => {\n      const [field, op] = fieldOp.split('|');\n      const list = values(val).map(lower);\n      if (field === 'match_text') return row => textFields.some(k => {\n        if (!row[k]) return false;\n        const haystack = lower(row[k]);\n        return list.some(needle => haystack.includes(needle));\n      });\n      if (!op || op === 'neq') {\n        const choices = new Set(list);\n        return row => {\n          const value = valueOf(row, field);\n          return present(value) && (choices.has(lower(value)) !== (op === 'neq'));\n        };\n      }\n      const method = { startswith: 'startsWith', endswith: 'endsWith', contains: 'includes' }[op];\n      return row => {\n        const value = valueOf(row, field);\n        if (!present(value)) return false;\n        const haystack = lower(value);\n        return list.some(term => haystack[method](term));\n      };\n    });\n    return row => tests.every(test => test(row));\n  }\n\n  const sshRule = normalize({\n    name: 'Успешный вход SSH после серии неудачных попыток', severity: 'critical',\n    steps: [{ event_type: 'ssh_failed' }, { event_type: 'ssh_login' }], group_by: ['server_id', 'src_ip'],\n    threshold: 3, window_sec: 1800, mitre_tactic: 'Initial Access', mitre_technique: 'T1078',\n  });\n\n  function compile(rule) {\n    const columns = new Set(rule.group_by);\n    if (rule.distinct) columns.add(rule.distinct);\n    for (const step of rule.steps) {\n      for (const key of Object.keys(step)) {\n        const [field] = key.split('|');\n        if (field === 'match_text') textFields.forEach(f => columns.add(f));\n        else columns.add(field);\n      }\n    }\n    return {\n      rule,\n      id: rule === sshRule ? 'ssh_compromise_suspected' : 'custom_' + (rule.id ?? 'preview'),\n      tests: rule.steps.map(compileStep),\n      types: rule.steps.every(step => step.event_type)\n        ? new Set(rule.steps.flatMap(step => values(step.event_type)).map(lower)) : null,\n      byUser: rule.steps.map(s => Object.keys(s).some(k => k.split('|')[0] === 'username')),\n      columns,\n      duration: rule.window_sec * 1000,\n      history: rule.threshold > 1 || rule.steps.length > 1,\n      groups: new Map(),\n    };\n  }\n\n  // Budgets are per call, shared by every rule and group in the batch.\n  function budget(options, replay) {\n    const cap = (key, ceiling, otherwise = ceiling) => {\n      const bound = integer(limits[key] ?? ceiling, key, 1, ceiling);\n      return Math.min(bound, integer(options[key] ?? otherwise, key, 1, ceiling));\n    };\n    const duration = cap('max_ms', 1000, replay ? 300 : 150);\n    const deadline = performance.now() + duration;\n    const intakeDeadline = deadline - duration / 4;\n    const maxRows = cap('limit', 10000, replay ? 5000 : 10000);\n    const maxRules = cap('max_rules', 128);\n    // A full collector page can legitimately contain 500 independent groups.\n    // Keep response previews smaller than the ingestion budget.\n    const maxMatches = cap('max_matches', replay ? 100 : 512);\n    const maxLinks = cap('max_links', 6000);\n    const maxCandidates = cap('max_candidates', 32000);\n    const result = { matches: [], scanned: 0, truncated: false, warnings: [] };\n    const warn = msg => {\n      result.truncated = true;\n      if (!result.warnings.includes(msg) && result.warnings.length < 8) result.warnings.push(msg);\n    };\n    let stopped = false;\n    let intakeClosed = false;\n    let readingClosed = false;\n    let partial = false;\n    let bytes = 0;\n    let links = 0;\n    let candidates = 0;\n    function incomplete(msg) {\n      partial = true;\n      warn(msg);\n    }\n    function expired() {\n      if (!stopped && performance.now() >= deadline) {\n        result.timed_out = true;\n        warn('Достигнут предел времени корреляции');\n        stopped = true;\n      }\n      return stopped;\n    }\n    // Reserve part of the time for evaluating already classified evidence.\n    // A row can fan out to many usernames and rules, so cap that separately.\n    function canClassify() {\n      if (!intakeClosed && performance.now() >= intakeDeadline) {\n        result.timed_out = true;\n        incomplete('Достигнут предел времени отбора событий');\n        intakeClosed = true;\n      }\n      return !stopped && !intakeClosed;\n    }\n    function candidate() {\n      if (++candidates <= maxCandidates) return true;\n      incomplete('Достигнут предел числа событий в группах правил');\n      intakeClosed = true;\n      return false;\n    }\n    const canRead = () => !readingClosed && canClassify();\n    function consume(row) {\n      // Cap string storage as well as row count. The caller also bounds a single row.\n      if (result.scanned >= maxRows) {\n        incomplete('Достигнут предел числа проверяемых записей');\n        readingClosed = true;\n        return false;\n      }\n      for (const k in row) if (typeof row[k] === 'string') bytes += row[k].length * 2;\n      if (bytes > 16 * 1024 * 1024) {\n        incomplete('Достигнут предел объёма данных корреляции');\n        readingClosed = true;\n        return false;\n      }\n      ++result.scanned;\n      return true;\n    }\n    function emit(hit) {\n      if (result.matches.length >= maxMatches || links + hit.event_ids.length > maxLinks) {\n        warn('Достигнут предел результатов или связей с событиями');\n        stopped = true;\n        return;\n      }\n      links += hit.event_ids.length;\n      if (partial) {\n        hit.evidence_truncated = true;\n        hit.reason += ' Проверена только часть исходных событий.';\n        hit.description = hit.reason;\n        if (!Object.hasOwn(hit.group, 'src_ip')) hit.src_ip = null;\n      }\n      result.matches.push(hit);\n    }\n    return { result, maxRows, maxRules, untilId: options.until_id ?? Infinity, warn, incomplete, expired, canClassify, canRead, candidate, consume, emit,\n      linkSlots: () => maxLinks - links };\n  }\n\n  function members(raw, details, count) {\n    // Older collectors only sent a list of names. A list with several names\n    // establishes one attempt for each, not \"count\" attempts for the first.\n    if (details && Object.hasOwn(details, 'user_counts')) {\n      if (!isMap(details.user_counts)) return new Map();\n      const names = Object.entries(details.user_counts);\n      const unknown = details.unattributed_count ?? 0;\n      if (names.length > 12 || !Number.isSafeInteger(unknown) || unknown < 0\n        || names.some(([name, n]) => !name || name.length > 64 || !Number.isSafeInteger(n) || n < 1)\n        || names.reduce((s, [, n]) => s + n, unknown) > count) return new Map();\n      return new Map(names);\n    }\n    if (Array.isArray(details?.usernames)) {\n      const names = [...new Set(details.usernames)];\n      if (names.length > 12 || names.length > count || names.some(n => typeof n !== 'string' || n.length > 64 || !n)) return new Map();\n      return new Map(names.map(name => [name, names.length === 1 ? count : 1]));\n    }\n    return new Map(raw.username ? [[raw.username, count]] : []);\n  }\n\n  function eventInfo(raw, fresh, b) {\n    let at = Date.parse(raw.ts);\n    let end = raw.end_ts ? Date.parse(raw.end_ts) : at;\n    const count = raw.count ?? 1;\n    let users = null;\n    let row = raw;\n    if (raw.event_type === 'ssh_failed') {\n      let details = raw.details;\n      if (!details && raw.details_json) {\n        try { details = JSON.parse(raw.details_json); } catch { details = { truncated: true }; }\n      }\n      // Old agents used the flush time for ts and kept the real interval here.\n      if (!raw.end_ts && details?.first_ts && details?.last_ts) {\n        const first = Date.parse(details.first_ts);\n        const last = Date.parse(details.last_ts);\n        if (first <= last && last <= at && at - last <= 60000) {\n          at = first;\n          end = last;\n        }\n      }\n      users = details?.truncated ? new Map() : members(raw, details, count);\n      const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;\n      if (raw.username !== username) row = { ...raw, username };\n    }\n    if (!Number.isSafeInteger(raw.id) || raw.id < 1 || !Number.isSafeInteger(raw.server_id)\n      || !Number.isFinite(at) || !Number.isFinite(end) || end < at || !Number.isSafeInteger(count) || count < 1 || count > 1000000) {\n      b.incomplete('Пропущена запись с некорректным временем, номером или счётчиком');\n      return null;\n    }\n    return { row, at, end, count, users, fresh };\n  }\n\n  function included(plan, ev, exclude) {\n    const row = ev.row;\n    if (plan.rule.server_id !== null && row.server_id !== plan.rule.server_id) return null;\n    if (plan.rule === sshRule && (row.origin !== 'live' || row.server_id <= 0 || !row.src_ip\n        || !['ssh_failed', 'ssh_login'].includes(row.event_type))) return null;\n    if (!exclude) return ev;\n    if (exclude(row, plan.id)) return null;\n    // Suppressing one name in a shared SSH bucket must not charge those\n    // attempts to a different account, nor suppress all other attempts.\n    if (!ev.users?.size || row.username) return ev;\n    const users = new Map();\n    let count = ev.count;\n    for (const [username, n] of ev.users) {\n      if (exclude({ ...row, username, count: n }, plan.id)) count -= n;\n      else users.set(username, n);\n    }\n    if (!count) return null;\n    if (count === ev.count) return ev;\n    const username = users.size === 1 && users.values().next().value === count ? users.keys().next().value : null;\n    return { ...ev, row: { ...row, count, username }, users, count, named: null };\n  }\n\n  function classify(plan, event, b, exclude) {\n    const ev = included(plan, event, exclude);\n    if (!ev) return;\n    const { rule } = plan;\n    const groupsByUser = rule.group_by.includes('username');\n    const named = ev.users && plan.columns.has('username')\n      ? ev.named ??= Array.from(ev.users, ([username, count]) => ({ ...ev.row, username, count })) : null;\n    const variants = groupsByUser && named ? named : [ev.row];\n    for (const row of variants) {\n      const parts = rule.group_by.map(k => valueOf(row, k));\n      if (!parts.every(present)) continue;\n      const key = JSON.stringify(parts);\n      if (!ev.fresh && !plan.groups.has(key)) continue;\n      let mask = 0;\n      let amount = groupsByUser && named ? row.count : ev.count;\n      let names = named;\n      for (let i = 0; i < plan.tests.length; i++) {\n        const test = plan.tests[i];\n        if (!groupsByUser && named && plan.byUser[i]) {\n          const selected = named.filter(test);\n          if (!selected.length) continue;\n          if (i === 0) {\n            names = selected;\n            amount = selected.reduce((sum, r) => sum + r.count, 0);\n          }\n        } else if (!test(row)) continue;\n        mask |= 1 << i;\n      }\n      if (!mask) continue;\n      let distinct = null;\n      if (rule.distinct) {\n        const value = valueOf(row, rule.distinct);\n        distinct = rule.distinct === 'username' && names ? names.map(r => r.username)\n          : present(value) ? [value] : [];\n        if (!distinct.length) mask &= ~1;\n        if (!mask) continue;\n      }\n      if (!b.candidate()) return;\n      if (!plan.groups.has(key)) {\n        const group = Object.fromEntries(rule.group_by.map((k, i) => [k, parts[i]]));\n        plan.groups.set(key, { key, group, events: [] });\n      }\n      plan.groups.get(key).events.push({ ev, mask, amount, distinct, row });\n    }\n  }\n\n  function readRows(b, columns, selector, terms, from, to, visit, imported = false) {\n    if (!terms.length || !b.canRead()) return;\n    if (!db?.prepare) invalid('Не подключено хранилище событий');\n    // Every branch is an indexed equality followed by a bounded time range.\n    // MERGE UNION ALL avoids sorting all occurrences of several origins/types.\n    // No negative predicate or user string is interpolated into this SQL.\n    const table = imported ? 'plg_sirena_import_events' : 'plg_sirena_events';\n    const historical = imported || (selector === 'origin' && !liveOrigins.includes(terms[0]));\n    // Older archives can lack the source column. Do not infer the original\n    // platform of a historical row from a label or a host number.\n    const readSource = historical && columns.has('source_origin')\n      && db.prepare('PRAGMA table_info(' + table + ')').all().some(col => col.name === 'source_origin');\n    const select = Array.from(columns).filter(k => k !== 'source_origin' || readSource).join(',');\n    const where = selector === 'event_type' ? 'event_type COLLATE NOCASE' : selector;\n    const prefix = 'SELECT ' + select + ' FROM ' + table + ' WHERE ' + where;\n    // A deferred live batch must see its original ID range. Filter inside\n    // each index seek so later arrivals cannot exhaust its row allowance.\n    const bounded = Number.isSafeInteger(b.untilId);\n    const range = ' AND ts >= ? AND ts <= ?' + (bounded ? ' AND id <= ?' : '');\n    // Each index ends with an implicit rowid ASC. Reverse both keys together\n    // to avoid a temp sort even for a burst sharing one timestamp.\n    const tie = selector === 'src_ip' || selector === 'server_id' ? 'ASC' : 'DESC';\n    // A wide SSH batch can include hundreds of addresses. Seek once per\n    // address in index order instead of scanning every server's SSH history.\n    const manyIps = selector === 'src_ip' && terms.length > 8;\n    const sql = manyIps\n      ? prefix + ' IN (' + terms.map(() => '?').join(',') + ')' + range + ' ORDER BY src_ip, ts DESC, id ASC LIMIT ?'\n      : terms.map(() => prefix + ' = ?' + range).join(' UNION ALL ') + ' ORDER BY ts DESC, id ' + tie + ' LIMIT ?';\n    const bounds = [iso(from), iso(to)];\n    if (bounded) bounds.push(b.untilId);\n    const args = manyIps ? [...terms, ...bounds] : terms.flatMap(term => [term, ...bounds]);\n    const stmt = db.prepare(sql);\n    for (const row of stmt.iterate(...args, Math.max(1, b.maxRows - b.result.scanned + 1))) {\n      if (!b.canRead() || !b.consume(row)) break;\n      visit(row);\n    }\n  }\n\n  function columnsFor(plans, exclude) {\n    const columns = new Set(['id', 'ts', 'end_ts', 'origin', 'suppressed', 'server_id', 'event_type',\n      'src_ip', 'username', 'process_name', 'count']);\n    if (exclude) for (const k of ['category', 'title', 'cmdline', 'file_path']) columns.add(k);\n    for (const plan of plans) for (const k of plan.columns) columns.add(k);\n    // Only SSH aggregates need the extra JSON. This avoids transferring large\n    // unrelated payloads for arbitrary filters and for offline playback.\n    columns.add(\"CASE WHEN event_type='ssh_failed' THEN details_json END AS details_json\");\n    return columns;\n  }\n\n  function selectorFor(plans) {\n    const uses = key => plans.every(plan => plan.rule.group_by.includes(key));\n    const terms = (key, max) => {\n      const unique = new Set();\n      for (const plan of plans) for (const g of plan.groups.values()) {\n        unique.add(g.group[key]);\n        if (unique.size > max) return null;\n      }\n      return [...unique];\n    };\n    if (uses('src_ip')) {\n      const ips = terms('src_ip', 512);\n      if (ips) return ['src_ip', ips];\n    }\n    const all = plans.flatMap(p => p.rule.steps);\n    if (all.every(step => step.event_type)) {\n      const types = [...new Set(all.flatMap(step => values(step.event_type)).map(lower))];\n      if (types.length <= 12 && types.every(v => /^[a-z0-9._-]+$/.test(v))) return ['event_type', types];\n    }\n    if (uses('server_id')) {\n      const servers = terms('server_id', 8);\n      if (servers) return ['server_id', servers];\n    }\n    return ['origin', liveOrigins];\n  }\n\n  function liveHistory(plans, incoming, b, exclude) {\n    if (!plans.length || !b.canRead()) return;\n    const [selector, terms] = selectorFor(plans);\n    const projection = columnsFor(plans, exclude);\n    const durations = new Map();\n    for (const plan of plans) for (const group of plan.groups.values()) {\n      for (const { ev, mask } of group.events) {\n        if (plan.rule === sshRule && !(mask & 2)) continue;\n        durations.set(ev, Math.max(durations.get(ev) ?? 0, plan.duration));\n      }\n    }\n    // Leave headroom for the flush timestamp of pre-2.0 SSH aggregates.\n    const onlyLogins = plans.length === 1 && plans[0].rule === sshRule;\n    const timeWindows = Array.from(durations, ([ev, duration]) =>\n      [ev.end - duration, ev.at + (onlyLogins ? 0 : duration) + 60000]);\n    const ranges = [];\n    for (const [from, to] of timeWindows.sort((a, b) => a[0] - b[0])) {\n      const prev = ranges.at(-1);\n      if (prev && from <= prev[1]) prev[1] = Math.max(prev[1], to);\n      else ranges.push([from, to]);\n    }\n    if (ranges.length > 16) b.incomplete('Часть разрозненных интервалов не вошла в проверку');\n    for (const [from, to] of ranges.slice(-16).reverse()) {\n      if (!b.canRead()) break;\n      readRows(b, projection, selector, terms, from, to, row => {\n        if (incoming.has(row.id) || row.suppressed || !liveOrigins.includes(row.origin)) return;\n        const ev = eventInfo(row, false, b);\n        if (!ev) return;\n        const type = lower(row.event_type);\n        for (const plan of plans) {\n          if (plan.types && !plan.types.has(type)) continue;\n          if (!b.canClassify()) break;\n          classify(plan, ev, b, exclude);\n        }\n      });\n    }\n  }\n\n  // In the usual SSH noise-only batch there are no successes to explain.\n  // First check the sparse login index, and fetch failures only for groups\n  // with a possible terminal event. This also handles a late failure batch.\n  function sshHistory(plan, incoming, b, exclude) {\n    const waiting = new Map();\n    const seen = new Set(incoming);\n    let from = Infinity;\n    let to = -Infinity;\n    for (const [key, g] of plan.groups) {\n      // A fresh login for this IP may belong to another window. Any fresh\n      // failure can still explain an earlier delivery of a different login.\n      let minEnd = Infinity;\n      let maxStart = -Infinity;\n      for (const { ev, mask } of g.events) {\n        if (!(mask & 1)) continue;\n        minEnd = Math.min(minEnd, ev.end);\n        maxStart = Math.max(maxStart, ev.at);\n      }\n      if (minEnd === Infinity) continue;\n      waiting.set(key, [minEnd, maxStart + plan.duration]);\n      from = Math.min(minEnd, from);\n      to = Math.max(maxStart + plan.duration, to);\n    }\n    if (waiting.size) {\n      readRows(b, columnsFor([plan], exclude), 'event_type', ['ssh_login'], from, to, row => {\n        if (row.suppressed || row.origin !== 'live' || seen.has(row.id)) return;\n        const window = waiting.get(JSON.stringify([row.server_id, row.src_ip]));\n        if (!window) return;\n        const ev = eventInfo(row, false, b);\n        if (!ev || ev.at < window[0] || ev.end > window[1]) return;\n        seen.add(row.id);\n        classify(plan, ev, b, exclude);\n      });\n      for (const [key, g] of plan.groups) if (!g.events.some(e => e.mask & 2)) plan.groups.delete(key);\n    }\n    if (plan.groups.size) liveHistory([plan], seen, b, exclude);\n  }\n\n  // A group is swept by start time. Entries become eligible for a following\n  // step only once their interval has ended. A Fenwick tree over start ranks\n  // gives the latest possible start of a qualifying first step in O(log n).\n  // For distinct counts, only the most recent occurrence owns each rank.\n  function counter(size, threshold) {\n    const tree = new Float64Array(size + 1);\n    const latest = new Map();\n    let total = 0;\n    let fresh = -1;\n    function update(index, delta) {\n      total += delta;\n      for (let k = index + 1; k <= size; k += k & -k) tree[k] += delta;\n    }\n    function add(index, item) {\n      if (!(item.mask & 1)) return;\n      if (item.ev.fresh) fresh = Math.max(index, fresh);\n      if (!item.distinct) return update(index, item.amount);\n      for (const value of item.distinct) {\n        const previous = latest.get(value);\n        if (previous !== undefined) {\n          if (previous >= index) continue;\n          update(previous, -1);\n        }\n        latest.set(value, index);\n        update(index, 1);\n      }\n    }\n    function start(needFresh) {\n      if (total < threshold || (needFresh && fresh < 0)) return -1;\n      let rank = total - threshold;\n      let index = 0;\n      for (let bit = 1 << (31 - Math.clz32(size)); bit; bit >>>= 1) {\n        const next = index + bit;\n        if (next <= size && tree[next] <= rank) {\n          rank -= tree[next];\n          index = next;\n        }\n      }\n      return needFresh ? Math.min(fresh, index) : index;\n    }\n    return { add, start };\n  }\n\n  // Keep the latest feasible prefix both with and without a fresh row. An\n  // unrelated newly arrived row must never reopen a historic occurrence.\n  function chains(plan, events, b) {\n    const last = plan.tests.length - 1;\n    const counterA = counter(events.length, plan.rule.threshold);\n    const byEnd = events.map((_, i) => i).sort((a, z) => events[a].ev.end - events[z].ev.end || a - z);\n    const hits = [];\n    if (!last) {\n      for (let k = 0; k < byEnd.length; ++k) {\n        if (!(k & 255) && b.expired()) break;\n        const index = byEnd[k];\n        const item = events[index];\n        counterA.add(index, item);\n        const first = counterA.start(true);\n        if (first >= 0 && item.ev.end - events[first].ev.at <= plan.duration) hits.push([index]);\n      }\n      return hits;\n    }\n    const best = [];\n    const recent = [];\n    let completed = 0;\n    function retain(set, stage, path) {\n      if (path && (!set[stage] || path.first >= set[stage].first)) set[stage] = path;\n    }\n    for (let index = 0; index < events.length; ++index) {\n      if (!(index & 255) && b.expired()) break;\n      const item = events[index];\n      while (completed < byEnd.length && byEnd[completed] < index && events[byEnd[completed]].ev.end <= item.ev.at) {\n        const i = byEnd[completed++];\n        const done = events[i];\n        counterA.add(i, done);\n        if (done.paths) for (const [stage, path, fresh] of done.paths) {\n          retain(best, stage, path);\n          retain(recent, stage, fresh);\n        }\n      }\n      for (let stage = 1; stage <= last; ++stage) {\n        if (!(item.mask & (1 << stage))) continue;\n        const extend = needFresh => {\n          const prefix = stage === 1 ? { first: counterA.start(needFresh), tail: [] }\n            : (needFresh ? recent : best)[stage - 1];\n          if (!prefix || prefix.first < 0 || item.ev.end - events[prefix.first].ev.at > plan.duration) return null;\n          return { first: prefix.first, tail: [...prefix.tail, index] };\n        };\n        const path = extend(false);\n        if (!path) continue;\n        const fresh = item.ev.fresh ? path : extend(true);\n        if (stage === last) {\n          if (fresh) hits.push(fresh.tail);\n        } else {\n          (item.paths ??= []).push([stage, path, fresh]);\n        }\n      }\n    }\n    return hits;\n  }\n\n  // When the evidence budget is tight, keep a witness for every required\n  // step, its threshold, account attribution and a newly inserted event.\n  // If even that will not fit, emit() rejects the result and warns.\n  function evidence(rule, eligible, firstN, last, sameAccount, slots) {\n    if (eligible.length <= slots) return eligible;\n    const chosen = new Set(eligible.slice(firstN));\n    chosen.add(last);\n    if (![...chosen].some(r => r.ev.fresh)) chosen.add(eligible.find(r => r.ev.fresh));\n    const seen = new Set();\n    let remaining = rule.threshold;\n    let account = sameAccount >= 3 ? 3 : 0;\n    function keep(item) {\n      chosen.add(item);\n      if (item.distinct) {\n        for (const value of item.distinct) seen.add(value);\n        remaining = rule.threshold - seen.size;\n      } else remaining -= item.amount;\n      if (account > 0) account -= item.ev.users?.get(last.row.username) ?? 0;\n    }\n    for (let i = 0; i < firstN; ++i) if (chosen.has(eligible[i])) keep(eligible[i]);\n    for (let i = 0; i < firstN && account > 0; ++i) {\n      const item = eligible[i];\n      if (!chosen.has(item) && item.ev.users?.has(last.row.username)) keep(item);\n    }\n    for (let i = 0; i < firstN && remaining > 0; ++i) {\n      const item = eligible[i];\n      if (chosen.has(item) || item.distinct?.every(value => seen.has(value))) continue;\n      keep(item);\n    }\n    for (let i = 0; i < firstN && chosen.size < slots; ++i) chosen.add(eligible[i]);\n    return eligible.filter(item => chosen.has(item));\n  }\n\n  function occurrence(plan, bucket, tail, b) {\n    const { rule } = plan;\n    const { group, key, events } = bucket;\n    const last = events[tail.at(-1)];\n    const fence = events[tail[0]];\n    const start = last.ev.end - plan.duration;\n    const eligible = [];\n    const distinct = new Set();\n    let total = 0;\n    let sameAccount = 0;\n    // Keep every relevant time-bounded observation, including the ones that\n    // contributed to a threshold before this batch. Never charge the last\n    // source for all observations when the rule is grouped by a wider key.\n    let lo = 0, hi = events.length;\n    while (lo < hi) {\n      const mid = (lo + hi) >>> 1;\n      if (events[mid].ev.at < start) lo = mid + 1;\n      else hi = mid;\n    }\n    const ordered = rule.steps.length > 1;\n    for (let i = lo; i < events.length; ++i) {\n      const current = events[i];\n      if (ordered ? i >= tail[0] : current.ev.at > last.ev.end) break;\n      if (!(current.mask & 1)) continue;\n      if (ordered ? current.ev.end > fence.ev.at\n        : (current.ev.end > last.ev.end || (current.ev.end === last.ev.end && i > tail[0]))) continue;\n      eligible.push(current);\n      total += current.amount;\n      if (current.distinct) for (const v of current.distinct) distinct.add(v);\n      if (rule === sshRule && last.row.username) sameAccount += current.ev.users?.get(last.row.username) ?? 0;\n    }\n    const count = rule.distinct ? distinct.size : total;\n    if (count < rule.threshold) return;\n    const firstN = eligible.length;\n    if (ordered) for (const index of tail) eligible.push(events[index]);\n    if (!eligible.some(r => r.ev.fresh)) return;\n\n    const one = field => {\n      const value = eligible[0].row[field];\n      return present(value) && eligible.every(e => e.row[field] === value) ? value : null;\n    };\n    const ssh = rule === sshRule;\n    const src = one('src_ip');\n    const username = ssh ? last.row.username || null : one('username');\n    const fingerprint = ssh ? 'ssh_comp:' + last.row.server_id + ':' + src + ':' + (username || '')\n      : 'custom:' + (rule.id ?? 'preview') + ':v' + rule.version + ':' + key;\n    let reason = 'Порог — ' + rule.threshold + '. '\n      + (rule.distinct ? 'Разных значений ' + rule.distinct : 'Событий первого шага')\n      + ' за ' + rule.window_sec + ' с — ' + count + '. Группировка по ' + rule.group_by.join(', ') + '.';\n    if (ordered) reason += ' Шагов по порядку — ' + rule.steps.length + '.';\n    if (ssh) {\n      reason = 'Ошибок с этого IP за 30 минут до входа — ' + total + '. '\n        + (sameAccount ? 'Из них для той же учётной записи — ' + sameAccount + '.' : 'Совпал только IP.');\n      if (sameAccount < 3) reason += ' За общим адресом могут быть разные пользователи.';\n    }\n    const proof = evidence(rule, eligible, firstN, last, sameAccount, b.linkSlots());\n    if (proof.length < eligible.length) {\n      b.warn('Часть записей не вошла в доказательства из-за предела числа связей');\n      reason += ' В доказательствах ' + proof.length + ' из ' + eligible.length + ' записей.';\n    }\n    const serverIds = [...new Set(eligible.map(item => item.row.server_id))];\n    b.emit({\n      rule_id: plan.id, version: rule.version, fingerprint, server_id: last.row.server_id, server_ids: serverIds,\n      severity: ssh && sameAccount < 3 ? 'high' : rule.severity,\n      title: ssh ? rule.name + ' (' + src + ')' : rule.name,\n      description: reason, reason, src_ip: src, username, process_name: ssh ? 'sshd' : one('process_name'),\n      mitre_tactic: rule.mitre_tactic, mitre_technique: rule.mitre_technique, notify_tg: rule.notify_tg,\n      count, sample_event_id: last.row.id, event_ids: proof.map(item => item.row.id),\n      ...(proof.length < eligible.length ? { evidence_truncated: true } : {}),\n      first_ts: iso(eligible[0].ev.at), last_ts: iso(last.ev.end), group,\n    });\n  }\n\n  function evaluate(plan, b) {\n    for (const bucket of plan.groups.values()) {\n      if (b.expired()) break;\n      const events = bucket.events;\n      if (events.length < plan.tests.length) continue;\n      if (plan.rule.threshold > 1 && events.reduce((n, e) => n + (e.mask & 1 ? e.amount : 0), 0) < plan.rule.threshold) continue;\n      events.sort((a, z) => a.ev.at - z.ev.at || a.ev.end - z.ev.end || a.row.id - z.row.id);\n      const hits = chains(plan, events, b);\n      hits.sort((a, z) => events[z.at(-1)].ev.end - events[a.at(-1)].ev.end || z.at(-1) - a.at(-1));\n      const covered = new Map();\n      for (const tail of hits) {\n        if (b.expired()) break;\n        const last = events[tail.at(-1)];\n        const key = plan.rule === sshRule ? last.row.username : '';\n        if (last.ev.end >= (covered.get(key) ?? Infinity)) continue;\n        occurrence(plan, bucket, tail, b);\n        covered.set(key, last.ev.end - plan.duration);\n      }\n    }\n  }\n\n  function finish(b) {\n    b.result.matches.sort((a, z) => z.last_ts.localeCompare(a.last_ts) || z.sample_event_id - a.sample_event_id);\n    return b.result;\n  }\n\n  function match(inserted, rules = [], options = {}) {\n    if (!Array.isArray(inserted) || !Array.isArray(rules)) invalid('Ожидаются пакеты событий и правил');\n    const b = budget(options, false);\n    const incoming = new Set();\n    const rows = [];\n    const byType = new Map();\n    for (const raw of inserted) {\n      if (!b.canRead() || !b.consume(raw)) break;\n      if (incoming.has(raw.id) || !liveOrigins.includes(raw.origin) || raw.suppressed) continue;\n      incoming.add(raw.id);\n      const event = eventInfo(raw, true, b);\n      if (event) {\n        rows.push(event);\n        const type = lower(raw.event_type);\n        if (!byType.has(type)) byType.set(type, []);\n        byType.get(type).push(event);\n      }\n    }\n    const classifyNew = plan => {\n      const sources = plan.types ? Array.from(plan.types, key => byType.get(key) ?? []) : [rows];\n      for (const source of sources) for (const ev of source) {\n        if (!b.canClassify()) return plan;\n        classify(plan, ev, b, options.exclude);\n      }\n      return plan;\n    };\n    if (options.ssh !== false && (byType.has('ssh_login') || byType.has('ssh_failed'))) {\n      const ssh = classifyNew(compile(sshRule));\n      sshHistory(ssh, incoming, b, options.exclude);\n      evaluate(ssh, b);\n    }\n    const complex = [];\n    let enabled = 0;\n    for (const raw of rules) {\n      if (raw?.enabled === false || raw?.enabled === 0) continue;\n      if (++enabled > b.maxRules) {\n        b.warn('Достигнут предел числа активных правил');\n        break;\n      }\n      if (!b.canClassify()) break;\n      let rule;\n      try { rule = normalize(raw); }\n      catch (err) {\n        b.warn('Правило ' + (Number.isSafeInteger(raw?.id) ? '№' + raw.id : 'без номера') + ' пропущено. ' + err.message);\n        continue;\n      }\n      const plan = classifyNew(compile(rule));\n      if (!plan.groups.size) continue;\n      if (plan.history) complex.push(plan);\n      else evaluate(plan, b);\n    }\n    for (const byIp of [true, false]) {\n      const plans = complex.filter(p => p.rule.group_by.includes('src_ip') === byIp);\n      liveHistory(plans, incoming, b, options.exclude);\n    }\n    for (const plan of complex) evaluate(plan, b);\n    return finish(b);\n  }\n\n  function range(options = {}) {\n    const date = (value, fallback) => {\n      if (value == null || value === '') return fallback;\n      if (typeof value !== 'string' || !/^\\d{4}-\\d{2}-\\d{2}(?:T(?:[01]\\d|2[0-3]):\\d{2}(?::\\d{2}(?:\\.\\d{1,3})?)?(?:Z|[+-]\\d{2}:\\d{2}))?$/.test(value)) {\n        invalid('Укажите дату в ISO 8601 с часовым поясом');\n      }\n      const time = Date.parse(value);\n      const day = value.slice(0, 10);\n      if (!Number.isFinite(time) || iso(time).length !== 24 || !iso(Date.parse(day)).startsWith(day)) invalid('Проверьте дату и время');\n      return iso(time);\n    };\n    const from = date(options.from, '0000-01-01T00:00:00.000Z');\n    const to = date(options.to, '9999-12-31T23:59:59.999Z');\n    if (from > to) invalid('Начало периода позже окончания');\n    return { from, to };\n  }\n\n  function replay(rule, options = {}) {\n    const plan = compile(normalize(rule));\n    const b = budget(options, true);\n    const origin = options.origin ?? 'live';\n    if (!['live', 'import', 'archive'].includes(origin)) invalid('Выберите рабочую историю, импорт или архив');\n    const period = range(options);\n    const from = Date.parse(period.from), to = Date.parse(period.to);\n    const origins = origin === 'live' ? liveOrigins : [origin];\n    const imported = imports === true && origin === 'import';\n    const batch = options.import_id == null ? null : integer(options.import_id, 'import_id', 1, Number.MAX_SAFE_INTEGER);\n    if (batch !== null && !imported) invalid('Пакет доступен только при проверке отдельного журнала импорта');\n    const selector = batch === null ? 'origin' : 'batch_id';\n    readRows(b, columnsFor([plan], options.exclude), selector, batch === null ? origins : [batch], from, to, row => {\n      if (!origins.includes(row.origin) || (row.suppressed && options.include_suppressed !== true)) return;\n      const ev = eventInfo(row, true, b);\n      if (ev && ev.at >= from && ev.end <= to) classify(plan, ev, b, options.exclude);\n    }, imported);\n    evaluate(plan, b);\n    return finish(b);\n  }\n\n  // Deliberately small YAML grammar: indented maps, scalar values, and\n  // homogeneous scalar lists. No tags, references, implicit dates, or merges.\n  function yaml(source) {\n    function split(line, delim) {\n      let quote = '', start = 0;\n      const out = [];\n      for (let i = 0; i < line.length; i++) {\n        const c = line[i];\n        if (quote) {\n          if (c === '\\\\' && quote === '\"') ++i;\n          else if (c === \"'\" && quote === \"'\" && line[i + 1] === \"'\") ++i;\n          else if (c === quote) quote = '';\n        } else if (c === '\"' || c === \"'\") quote = c;\n        else if (c === delim) {\n          if (delim === '#' && (i === 0 || line[i - 1] === ' ')) return line.slice(0, i);\n          if (delim !== '#') {\n            out.push(line.slice(start, i).trim());\n            start = i + 1;\n          }\n        }\n      }\n      if (quote) invalid('Sigma YAML содержит незакрытую кавычку');\n      if (delim === '#') return line;\n      out.push(line.slice(start).trim());\n      return out;\n    }\n\n    function scalar(input) {\n      if (!input || input.length > 1024) invalid('Некорректное значение Sigma YAML');\n      if (input.startsWith('\"')) {\n        try {\n          const value = JSON.parse(input);\n          if (typeof value === 'string') return value;\n        } catch { /* Invalid double-quoted string. */ }\n        invalid('Проверьте двойные кавычки Sigma YAML');\n      }\n      if (input.startsWith(\"'\")) {\n        if (!/^'(?:[^']|'')*'$/.test(input)) invalid('Проверьте одинарные кавычки Sigma YAML');\n        return input.slice(1, -1).replaceAll(\"''\", \"'\");\n      }\n      if (/^[!&*{}[\\]|>@%`~]|^-(?: |$)|:(?: |$)|^(?:true|false|null|yes|no|on|off)$/i.test(input)) {\n        invalid('Неподдерживаемая конструкция Sigma YAML');\n      }\n      if (/^-?(?:0|[1-9]\\d*)$/.test(input)) return Number(input);\n      return input;\n    }\n\n    const lines = [];\n    for (const raw of source.split(/\\r?\\n/)) {\n      if (raw.includes('\\t') || raw.length > 1024 || lines.length >= 256) invalid('Проверьте длину строк и пробелы в Sigma YAML');\n      const line = split(raw, '#').trimEnd();\n      if (!line || (!lines.length && line === '---')) continue;\n      const body = line.trimStart();\n      lines.push({ body, indent: line.length - body.length });\n    }\n    if (lines.at(-1)?.body === '...') lines.pop();\n    let pos = 0;\n    function parse(indent, depth) {\n      if (depth > 4 || lines[pos]?.indent !== indent) invalid('Проверьте вложенность Sigma YAML');\n      const list = lines[pos].body.startsWith('- ');\n      const obj = list ? [] : Object.create(null);\n      while (pos < lines.length && lines[pos].indent === indent) {\n        const { body } = lines[pos++];\n        if (list) {\n          if (!body.startsWith('- ')) invalid('Ожидается список значений Sigma YAML');\n          obj.push(scalar(body.slice(2).trim()));\n        } else {\n          const pair = /^([a-zA-Z_][a-zA-Z0-9._|-]*):(?: +(.+))?$/.exec(body);\n          if (!pair || ['__proto__', 'prototype', 'constructor'].includes(pair[1]) || Object.hasOwn(obj, pair[1])) {\n            invalid('Проверьте ключи и повторы в Sigma YAML');\n          }\n          const [, key, value] = pair;\n          if (!value) {\n            if (!(lines[pos]?.indent > indent)) invalid('Нет значения поля Sigma YAML');\n            obj[key] = parse(lines[pos].indent, depth + 1);\n          } else if (value.startsWith('[') && value.endsWith(']')) {\n            obj[key] = split(value.slice(1, -1), ',').map(scalar);\n          } else obj[key] = scalar(value);\n        }\n      }\n      return obj;\n    }\n    const result = parse(0, 0);\n    if (pos !== lines.length) invalid('Проверьте отступы Sigma YAML');\n    return result;\n  }\n\n  function sigmaJSON(source) {\n    let result;\n    try { result = JSON.parse(source); }\n    catch { invalid('Некорректный JSON правила Sigma'); }\n    // JSON.parse alone quietly replaces earlier values of duplicate keys.\n    const stack = [];\n    for (const token of source.matchAll(/\"(?:[^\"\\\\]|\\\\.)*\"|[{}]/g)) {\n      if (token[0] === '{') stack.push(new Set());\n      else if (token[0] === '}') stack.pop();\n      else if (/^\\s*:/.test(source.slice(token.index + token[0].length))) {\n        const name = JSON.parse(token[0]);\n        if (stack.at(-1)?.has(name)) invalid('Повторяющийся ключ в Sigma JSON');\n        stack.at(-1)?.add(name);\n      }\n    }\n    return result;\n  }\n\n  function sigma(input) {\n    if (typeof input === 'string') {\n      if (input.length > 32768) invalid('Правило Sigma превышает 32 768 символов');\n      const source = input.trim();\n      input = source.startsWith('{') ? sigmaJSON(source) : yaml(source);\n    }\n    const header = ['title', 'id', 'name', 'status', 'description', 'author', 'references', 'date', 'modified',\n      'tags', 'level', 'fields', 'license', 'falsepositives', 'taxonomy', 'logsource', 'detection'];\n    if (!isMap(input) || Object.keys(input).some(k => !header.includes(k))\n      || (Object.hasOwn(input, 'taxonomy') && input.taxonomy !== 'sigma')) invalid('Неподдерживаемый заголовок Sigma');\n    const { logsource: source, detection } = input;\n    if (!isMap(source) || Object.keys(source).some(k => !['product', 'service', 'category', 'definition'].includes(k))\n      || (Object.hasOwn(source, 'product') && source.product !== 'linux')) invalid('Поддерживается источник Linux');\n    if (!isMap(detection) || typeof detection.condition !== 'string'\n      || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(detection.condition)\n      || !Object.hasOwn(detection, detection.condition) || Object.keys(detection).length !== 2\n      || !isMap(detection[detection.condition])) invalid('Поддерживается одно условие Sigma с именем выборки');\n    const selection = detection[detection.condition];\n    if (!Object.keys(selection).length || Object.keys(selection).length > 12) invalid('Проверьте число условий Sigma');\n    const aliases = {\n      User: 'username', Image: 'file_path', TargetFilename: 'file_path', CommandLine: 'cmdline',\n      ProcessName: 'process_name', ProcessId: 'pid', SourceIp: 'src_ip', SourceIP: 'src_ip', SourcePort: 'src_port',\n      DestinationIp: 'dst_ip', DestinationIP: 'dst_ip', DestinationPort: 'dst_port', EventType: 'event_type', Message: 'raw_log',\n    };\n    const step = {};\n    for (const [fieldOp, val] of Object.entries(selection)) {\n      const [rawField, ...mods] = fieldOp.split('|');\n      const field = Object.hasOwn(aliases, rawField) ? aliases[rawField] : rawField;\n      const key = [field, ...mods].join('|');\n      if (!fields.has(field) || field === 'match_text' || Object.hasOwn(step, key)\n        || mods.length > 1 || values(val).length > 16 || values(val).some(v => typeof v === 'string' && /[*?]/.test(v))) {\n        invalid('Проверьте поля и модификаторы Sigma. Маски * и ? не поддерживаются');\n      }\n      step[key] = val;\n    }\n    const restrict = (key, val) => {\n      if (Object.hasOwn(step, key)) {\n        const list = values(step[key]);\n        if (!list.length || list.some(v => typeof v !== 'string' || !values(val).includes(lower(v)))) {\n          invalid('Условие расходится с источником Sigma');\n        }\n      } else step[key] = val;\n    };\n    if (Object.hasOwn(step, 'origin')) restrict('origin', 'live');\n    restrict('source_origin', 'live');\n    const categories = { process_creation: 'exec', network_connection: 'network', file_event: 'fim' };\n    if (Object.hasOwn(source, 'category')) {\n      if (typeof source.category !== 'string' || !Object.hasOwn(categories, source.category)) invalid('Неизвестная категория Sigma');\n      restrict('category', categories[source.category]);\n      if (source.category === 'network_connection') restrict('event_type', 'net_connect');\n      if (source.category === 'process_creation') restrict('event_type', ['execve', 'suspicious_exec']);\n      if (source.category === 'file_event') restrict('event_type', ['fim_created', 'fim_modified', 'fim_deleted']);\n    }\n    if (Object.hasOwn(source, 'service')) {\n      if (source.service !== 'sshd') invalid('Поддерживается служба sshd');\n      restrict('category', 'ssh');\n      restrict('process_name', 'sshd');\n    }\n    if (!source.product && !source.category && !source.service) invalid('Укажите источник Sigma');\n    if (input.level !== undefined && !['informational', 'low', 'medium', 'high', 'critical'].includes(input.level)) {\n      invalid('Неизвестная критичность Sigma');\n    }\n    const tags = input.tags ?? [];\n    if (!Array.isArray(tags) || tags.length > 64 || tags.some(t => typeof t !== 'string')) invalid('Некорректные теги Sigma');\n    const technique = tags.find(t => /^attack\\.t\\d{4}(?:\\.\\d{3})?$/i.test(t))?.slice(7).toUpperCase();\n    return normalize({\n      name: input.title, severity: input.level === 'informational' ? 'info' : input.level,\n      enabled: false, notify_tg: false, steps: [step], mitre_technique: technique,\n    });\n  }\n\n  return { normalize, sigma, templates, match, replay, range };\n}\n\n// Shared by the live caller, the read-only retry worker and the standalone tool.\nfunction sirenaIpv4Bits(input) {\n  const parts=String(input||'').split('.');\n  if(parts.length!==4)return null;\n  let value=0n;\n  for(const part of parts) {\n    if(!/^\\d{1,3}$/.test(part))return null;\n    const n=Number(part);\n    if(n>255)return null;\n    value=(value<<8n)+BigInt(n);\n  }\n  return {version:4,bits:value,width:32};\n}\nfunction sirenaIpv6Bits(input) {\n  let text=String(input||'');\n  if(!text||text.includes('%'))return null;\n  if(text.includes('.')) {\n    const at=text.lastIndexOf(':');\n    if(at<0)return null;\n    const v4=sirenaIpv4Bits(text.slice(at+1));\n    if(!v4)return null;\n    const n=Number(v4.bits);\n    text=text.slice(0,at)+':'+((n>>>16)&65535).toString(16)+':'+(n&65535).toString(16);\n  }\n  const halves=text.split('::');\n  if(halves.length>2)return null;\n  const parseHalf=part=>!part?[]:part.split(':').map(x=>{\n    if(!/^[0-9a-fA-F]{1,4}$/.test(x))return null;\n    return parseInt(x,16);\n  });\n  const head=parseHalf(halves[0]),tailParts=parseHalf(halves[1]||'');\n  if(!head||!tailParts||head.some(x=>x==null)||tailParts.some(x=>x==null))return null;\n  if(halves.length===1&&head.length!==8)return null;\n  if(head.length+tailParts.length>8)return null;\n  const zeros=Array(8-head.length-tailParts.length).fill(0);\n  const groups=halves.length===1?head:[...head,...zeros,...tailParts];\n  if(groups.length!==8)return null;\n  let value=0n;\n  for(const group of groups)value=(value<<16n)+BigInt(group);\n  return {version:6,bits:value,width:128};\n}\nfunction sirenaIpBits(input) {\n  return sirenaIpv4Bits(input)||sirenaIpv6Bits(input);\n}\nfunction sirenaCanonIp(parsed) {\n  if(parsed.version===4) {\n    const n=Number(parsed.bits);\n    return [(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join('.');\n  }\n  const groups=[];\n  for(let i=0;i<8;i++)groups.push(Number((parsed.bits>>BigInt((7-i)*16))&0xffffn).toString(16));\n  let bestAt=-1,bestLen=0;\n  for(let i=0;i<8;) {\n    if(groups[i]!=='0'){i++;continue;}\n    let end=i;\n    while(end<8&&groups[end]==='0')end++;\n    if(end-i>bestLen){bestAt=i;bestLen=end-i;}\n    i=end;\n  }\n  if(bestLen<2)return groups.join(':');\n  const left=groups.slice(0,bestAt).join(':'),right=groups.slice(bestAt+bestLen).join(':');\n  return left+'::'+right;\n}\nexport function sirenaNormalizeIpOrCidr(input) {\n  const text=String(input||'').trim();\n  if(!text||text.length>80)return null;\n  const [addr,prefixText,extra]=text.split('/');\n  if(extra!==undefined)return null;\n  const parsed=sirenaIpBits(addr);\n  if(!parsed)return null;\n  if(prefixText===undefined)return sirenaCanonIp(parsed);\n  if(!/^\\d+$/.test(prefixText))return null;\n  const prefix=Number(prefixText);\n  const min=parsed.version===4?8:16,max=parsed.version===4?32:128;\n  if(prefix<min||prefix>max)return null;\n  const shift=BigInt(parsed.width-prefix);\n  const network=(parsed.bits>>shift)<<shift;\n  return sirenaCanonIp({...parsed,bits:network})+'/'+prefix;\n}\nfunction sirenaIpMatches(value,pattern) {\n  const ip=sirenaIpBits(value);\n  if(!ip)return false;\n  const [addr,prefixText]=String(pattern).split('/');\n  const network=sirenaIpBits(addr);\n  if(!network||network.version!==ip.version)return false;\n  if(prefixText===undefined)return ip.bits===network.bits;\n  const prefix=Number(prefixText);\n  const shift=BigInt(ip.width-prefix);\n  return (ip.bits>>shift)===(network.bits>>shift);\n}\n\n// Shared by the live caller and the read-only retry worker.\nexport function sirenaExclusionMatches(ex, serverId, item, ruleId = null) {\n  if (ex.server_id !== null && ex.server_id !== undefined && Number(ex.server_id) !== Number(serverId)) return false;\n  if (ex.rule_id && ruleId !== null && ex.rule_id !== ruleId) return false;\n  if (ex.rule_id && ruleId === null && item.rule_id && ex.rule_id !== item.rule_id) return false;\n  if (ex.rule_id && ruleId === null && !item.rule_id) return false;\n  if (ex.category && item.category !== ex.category) return false;\n  if (ex.event_type && item.event_type !== ex.event_type) return false;\n  if (ex.src_ip && !sirenaIpMatches(item.src_ip || '', ex.src_ip)) return false;\n  if (ex.username && (item.username || '') !== ex.username) return false;\n  if (ex.process_name && (item.process_name || '') !== ex.process_name) return false;\n  if (ex.cmdline_contains && !String(item.cmdline || item.description || '').toLowerCase().includes(ex.cmdline_contains.toLowerCase())) return false;\n  if (ex.file_path_contains && !String(item.file_path || item.title || '').toLowerCase().includes(ex.file_path_contains.toLowerCase())) return false;\n  if (ex.title_contains && !String(item.title || '').toLowerCase().includes(ex.title_contains.toLowerCase())) return false;\n  return true;\n}\n\nexport function sirenaRuleFilter(skip, bruteId) {\n  if (!skip.length) return undefined;\n  return (ev, id) => skip.some(ex => sirenaExclusionMatches(ex, ev.server_id, ev,\n    id === 'custom_' + bruteId ? 'ssh_bruteforce' : id));\n}\n\n// Match one persisted ingestion batch. Retention may remove rows between the\n// live pass and the retry; evaluate the remainder without moving the upper\n// bound, so later arrivals are never joined into old evidence.\nexport function sirenaRecheckMatch({ db, detection, ids, active = [], skip = [], bruteId, max_ms = 300 }) {\n  const empty = { matches: [], scanned: 0, truncated: false, warnings: [], missing: true };\n  if (!Array.isArray(ids) || !ids.length || ids.length > 500 || !ids.every(Number.isSafeInteger)) return empty;\n  const rows = db.prepare(`SELECT * FROM plg_sirena_events\n    WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id`).all(JSON.stringify(ids));\n  if (!rows.length) return empty;\n  const result = detection.match(rows, active, {\n    max_ms, until_id: Math.max(...ids), exclude: sirenaRuleFilter(skip, bruteId),\n  });\n  return { ...result, missing: rows.length !== ids.length };\n}\n\n// core/hunt.mjs\n// Deliberately small grammar. All operands become SQLite parameters. A field\n// can only come from the schema allowlist and boolean expressions have a budget.\nexport function createSirenaHunt({ codec, detection }) {\n  const fail = s => { throw new Error(s); };\n  const time = (v, fallback) => {\n    if (v == null || v === '') return fallback;\n    if (typeof v !== 'string' || v.length > 40 || !/^\\d{4}-\\d\\d-\\d\\d[T ]\\d\\d:\\d\\d/.test(v) || !Number.isFinite(Date.parse(v))) fail('Укажите границы в формате ISO 8601');\n    return Date.parse(v);\n  };\n  const bound = (n,min,max,defaultValue) => Number.isSafeInteger(n) ? Math.min(max,Math.max(min,n)) : defaultValue;\n  function compile(input={}, restricted=false, now=Date.now()) {\n    const {q='',origin='live'}=input;\n    if (!['live','import','archive','all'].includes(origin)) fail('Проверьте источник');\n    if (typeof q !== 'string' || q.length>2048 || /[\\u0000-\\u0008\\u000b-\\u001f]/.test(q)) fail('Проверьте текст запроса, максимум 2048 символов');\n    const tokens = [];\n    let i=0;\n    while (i<q.length) {\n      if (/\\s/.test(q[i])) {i++; continue;}\n      if (tokens.length>=160) fail('Слишком много частей запроса');\n      const c=q[i];\n      if (c==='\"' || c===\"'\") {\n        let v='';\n        i++;\n        while (i<q.length && q[i]!==c) {\n          if (q[i]==='\\\\' && [c,'\\\\'].includes(q[i+1])) i++;\n          v+=q[i++];\n        }\n        if (q[i++]!==c) fail('Закройте кавычки');\n        tokens.push({value:v,quoted:true});\n      } else {\n        const part = /^(?:!=|\\^=|\\$=|[()=~]|[^\\s()=!~^$\"']+)/.exec(q.slice(i))?.[0];\n        if (!part) fail('Неизвестный символ на позиции '+(i+1));\n        tokens.push({value:part,quoted:false});\n        i+=part.length;\n      }\n    }\n    let at=0, duration=null, possible=true, depth=0, terms=0;\n    const step={}, params=[];\n    const peek = w => tokens[at] && !tokens[at].quoted && tokens[at].value.toUpperCase()===w;\n    const take = word => peek(word) && ++at;\n    function term() {\n      if (take('(')) {\n        if (++depth>8) fail('Допускается до 8 уровней скобок');\n        const result = or();\n        if (!take(')')) fail('Закройте скобку');\n        depth--;\n        return '('+result+')';\n      }\n      if (++terms>32) fail('Допускается до 32 условий');\n      const field = tokens[at++], op=tokens[at++], val=tokens[at++];\n      const k = field&&!field.quoted ? codec.name(field.value.toLowerCase()) : null;\n      if (!k || ['generation','suppressed','node_event_id','context_note','ingested_at','incident_tags','end_ts','ts'].includes(k)\n        || restricted && ['cmdline','raw_log','summary','details_json'].includes(k)) fail('Неизвестное или недоступное поле');\n      if (!op || op.quoted || !['=','!=','~','^=','$='].includes(op.value)) fail('Поддерживаются =, !=, ~, ^= и $=');\n      if (!val?.value || val.value.length>300 || !val.quoted && ['(',')','=','!=','~','^=','$=','AND','OR','LAST'].includes(val.value.toUpperCase())) fail('Укажите значение, сложный текст заключите в кавычки');\n      const numeric=k==='id'||codec.definition[k]==='INTEGER';\n      const text=val.value, value=numeric ? Number(text) : text.toLowerCase();\n      const eq=op.value==='='||op.value==='!=';\n      if (numeric && (!eq||!/^-?\\d+$/.test(text)||!Number.isSafeInteger(value))) fail('Для '+k+' используйте = или != и целое число');\n      const key=k+({'=':'','!=':'|neq','~':'|contains','^=':'|startswith','$=':'|endswith'})[op.value];\n      if (Object.hasOwn(step,key)) possible=false;\n      step[key]=numeric ? value:text;\n      const col='e.'+k;\n      const simple=['src_ip','dst_ip','event_type','category','severity','origin','country','mitre_technique'].includes(k)\n        && /^[\\x20-\\x7e]*$/.test(value);\n      if (eq && (numeric || simple)) {\n        params.push(value);\n        const binary=numeric||(['src_ip','dst_ip'].includes(k)&&/^[0-9.]+$/.test(value));\n        return '('+col+(binary ? '':' COLLATE NOCASE')+(op.value==='='?' = ?':' != ? AND '+col+\" <> ''\") + ')';\n      }\n      const folded='sirena_fold('+col+')';\n      if (op.value==='$=') {\n        params.push(value,value);\n        return 'substr('+folded+', -length(?)) = ?';\n      }\n      params.push(value);\n      if (eq) return '('+folded+(op.value==='='?' = ?':' != ? AND '+col+\" <> ''\") + ')';\n      return 'instr('+folded+', ?) '+(op.value==='~'?'> 0':'= 1');\n    }\n    function and() {\n      const parts=[term()];\n      while (take('AND')) parts.push(term());\n      return parts.join(' AND ');\n    }\n    function or() {\n      const parts=[and()];\n      while (take('OR')) { possible=false; parts.push(and()); }\n      return parts.join(' OR ');\n    }\n    const sql=tokens.length && !peek('LAST') && !peek('FIRST') && !peek('ACROSS') ? or() : '1';\n    let firstProcess=false,hosts=0;\n    if (take('FIRST')) {\n      if (!take('PROCESS')) fail('Используйте FIRST process для первого наблюдения запуска на каждой ноде');\n      firstProcess=true;\n    } else if (take('ACROSS')) {\n      const n=tokens[at++];\n      if (n?.quoted || !/^\\d{1,4}$/.test(n?.value||'') || Number(n.value)<2 || !take('HOSTS')) fail('Укажите от 2 до 9999 узлов, например ACROSS 2 HOSTS');\n      hosts=Number(n.value);\n    }\n    if (firstProcess || hosts) {\n      possible=false;\n      if (!['live','import'].includes(origin)) fail('Для FIRST и ACROSS выберите основной журнал или импорт');\n    }\n    if (take('LAST')) {\n      const token=tokens[at++];\n      const match=!token?.quoted && /^([1-9]\\d{0,5})(m|h|d)$/i.exec(token?.value||'');\n      if (!match) fail('Укажите интервал, например LAST 24h');\n      duration=Number(match[1])*({m:60000,h:3600000,d:86400000})[match[2].toLowerCase()];\n      if (duration>366*86400000) fail('Интервал LAST больше года');\n    }\n    if (at!==tokens.length) fail('Ожидается AND, OR, FIRST process, ACROSS N HOSTS или LAST');\n    const to=time(input.to,now);\n    const from=time(input.from,to-(duration||86400000));\n    if (from>to) fail('Начало интервала позже конца');\n    let rule=null;\n    if (terms && possible && !restricted) {\n      try { rule=detection.normalize({name:'Из поиска',steps:[step],group_by:['server_id'],notify_tg:false}); } catch { /* not a lossless conversion */ }\n    }\n    const importId=input.import_id;\n    if (importId!=null && (origin!=='import'||!Number.isSafeInteger(importId)||importId<=0)) fail('Проверьте номер загрузки');\n    return {origin, rule, importId, firstProcess, hosts, from:new Date(from).toISOString(),to:new Date(to).toISOString(),\n      where:'e.ts >= ? AND e.ts <= ? AND ('+sql+')', params,offset:bound(input.offset,0,100000,0),limit:bound(input.limit,1,100,50)};\n  }\n\n  function run(plan,sources) {\n    // Fetch keys before fetching log bodies. Even at offset 100k we need only\n    // a page of raw log text. Archived data is mounted in a separate scratch DB.\n    const lists=[];\n    let total=0;\n    for (const [index,source] of sources.entries()) {\n      const {db,table='plg_sirena_events'}=source;\n      if (!['plg_sirena_events','plg_sirena_import_events'].includes(table)) fail('Недопустимый источник');\n      db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());\n      let where=plan.where+(plan.importId!=null ? ' AND e.batch_id=?' : '');\n      const args=[plan.from,plan.to,...plan.params,...(plan.importId!=null?[plan.importId]:[])];\n      // Rank *before* applying the operator's time and text filters. Otherwise\n      // a familiar process starting today would also look new. Labelled log\n      // files without host IDs can still scope FIRST, but never count as\n      // separate hosts for ACROSS (the label might be just a filename).\n      if (plan.firstProcess) {\n        const labels=plan.origin==='import'?',CASE WHEN server_id=0 THEN server_label END':'';\n        where+=' AND e.id IN (SELECT id FROM (SELECT id,row_number() OVER (PARTITION BY server_id'+labels+\n          ',process_name ORDER BY ts,id) pos FROM '+table+\n          \" WHERE event_type IN ('execve','suspicious_exec') AND process_name<>''\"+\n          (plan.importId!=null?' AND batch_id=?':'')+') WHERE pos=1)';\n        if(plan.importId!=null) args.push(plan.importId);\n      } else if (plan.hosts) {\n        const contacts=where+' AND e.server_id<>0 AND e.src_ip IS NOT NULL';\n        where=contacts+' AND e.src_ip IN (SELECT e.src_ip FROM '+table+' e WHERE '+contacts+\n          ' GROUP BY e.src_ip HAVING count(DISTINCT e.server_id)>=?)';\n        args.push(...args,plan.hosts);\n      }\n      const tail=' FROM '+table+' e WHERE '+where;\n      total+=Number(db.prepare('SELECT count(*) n'+tail).get(...args).n);\n      lists.push({db,table,index,rows:db.prepare('SELECT e.id,e.ts'+tail+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?')\n        .all(...args,plan.limit+(sources.length>1 ? plan.offset : 0),sources.length>1?0:plan.offset)});\n    }\n    const all=lists.flatMap(l=>l.rows.map(row=>({id:row.id,ts:row.ts,index:l.index})));\n    if (lists.length>1) all.sort((a,b)=>a.ts>b.ts?-1:a.ts<b.ts?1:b.id-a.id||a.index-b.index);\n    const skip=lists.length===1 ? 0:plan.offset;\n    const fetch=lists.map(l=>l.db.prepare('SELECT * FROM '+l.table+' WHERE id=?'));\n    const events=all.slice(skip,skip+plan.limit).map(row=>fetch[row.index].get(row.id)).filter(Boolean);\n    return {events,total,from:plan.from,to:plan.to,rule:plan.rule,truncated:sources.some(s=>s.truncated===true)};\n  }\n  return {compile,run};\n}\n\n// core/package.mjs\n// A .sirena file is data only. The checksum detects corruption, not provenance.\n// No tar entries, paths, active markup, programs or extension code are loaded.\nexport function createSirenaPackage({ createHash, gzipSync, gunzipSync }) {\n  const magic='SIRENA/1\\n';\n  const hidden='[скрыто]';\n  const digest=b=>createHash('sha256').update(b).digest('hex');\n  const obj=v=>v && typeof v==='object' && !Array.isArray(v);\n  const omit=new Set(['raw_log','cmdline','details','details_json','target_process','top_processes','fingerprint','server_host','generation']);\n  const secret=/(?:password|passwd|passphrase|api[._-]?key[\"']?\\s*[:=]|credential|secret|private[._-]?key|token|authorization|cookie|session_id|recovery_code|пароль|токен)/i;\n  const protectedField=/^(?:api[._-]?key|password|token|authorization|cookie|private[._-]?key)$/i;\n  function clean(s) {\n    // Drop a whole suspect line, including quoted, nested or multiline values.\n    if (/-----BEGIN [\\w ]{0,80}PRIVATE KEY|(?:^|\\s)(?:ssh-rsa|ssh-ed25519)\\s|(?:[a-z][\\w+.-]{0,20}:\\/\\/)[^/\\s@]+@/i.test(s)) return hidden;\n    return s.split('\\n').map(line=>secret.test(line)||/\\b(?:bearer|basic)\\s+\\S+|\\beyJ[\\w-]+\\.[\\w-]+\\.[\\w-]+|\\b(?:gh[pousr]_|sk-)[a-z0-9_-]{12}/i.test(line) ? hidden : line).join('\\n');\n  }\n  function mask(value,depth=0) {\n    if (depth>16) return hidden;\n    if (Array.isArray(value)) return value.map(v=>mask(v,depth+1));\n    if (typeof value==='string') return clean(value);\n    if (!obj(value)) return value;\n    const out={};\n    for (const [k,v] of Object.entries(value)) {\n      if (['__proto__','prototype','constructor'].includes(k) || omit.has(k) || omit.has(k.split('|')[0])) continue;\n      if (k==='triage' && obj(v)) {out[k]={hostname:clean(String(v.hostname||''))};continue;}\n      if ((k==='actor_key'||k==='actor') && typeof v==='string' && /^apikey:\\d+$/.test(v)) {out[k]=v;continue;}\n      const command=value.category==='exec'||['suspicious_exec','execve','sudo_exec','cron_suspicious','cron_suspicious_exec'].includes(value.event_type||value.rule_id);\n      if (protectedField.test(k) || secret.test(k) || (value.kind==='triage' && ['content','summary'].includes(k))\n        || (command && ['summary','description','reason'].includes(k))) out[k]=hidden;\n      else out[k]=mask(v,depth+1);\n    }\n    return out;\n  }\n  function pack(payload,redact=true) {\n    if (!obj(payload.alert)||!Array.isArray(payload.events)) throw new Error('В деле отсутствуют данные');\n    const data=redact ? mask(payload) : payload;\n    const manifest={format:'sirena',version:1,created_at:new Date().toISOString(),redacted:redact,events:data.events.length,\n      complete:data.evidence?.complete!==false,alert_id:data.alert.id,checksum:'sha256',plugin_version:'2.2.0'};\n    const json=JSON.stringify({...data,manifest});\n    if (Buffer.byteLength(json)>24*1024**2) throw new Error('Дело превышает 24 МиБ. Выгрузка прервана, частичная копия не создана.');\n    const compressed=gzipSync(json,{level:3});\n    return Buffer.concat([Buffer.from(magic+digest(compressed)+'\\n'),compressed]);\n  }\n  function unpack(bytes,maxBytes=32*1024**2) {\n    const invalid=()=>{throw new Error('Повреждённый или неподдерживаемый пакет Sirena');};\n    const offset=magic.length+65;\n    if (!Buffer.isBuffer(bytes)||bytes.length<=offset||bytes.length>maxBytes||bytes.subarray(0,magic.length).toString()!==magic||bytes[offset-1]!==10) invalid();\n    const zipped=bytes.subarray(offset);\n    if (bytes.subarray(magic.length,offset-1).toString()!==digest(zipped)) throw new Error('Контрольная сумма пакета не совпадает');\n    let payload;\n    try {\n      payload=JSON.parse(gunzipSync(zipped,{maxOutputLength:24*1024**2}).toString('utf8'));\n    } catch { invalid(); }\n    const m=payload?.manifest;\n    if (!obj(m) || m.format!=='sirena' || m.version!==1 || typeof m.redacted!=='boolean'||m.checksum!=='sha256'\n      || !Number.isFinite(Date.parse(m.created_at)) || !obj(payload.alert) || !Number.isSafeInteger(payload.alert.id)\n      || m.alert_id!==payload.alert.id || !Array.isArray(payload.events) || payload.events.length!==m.events || m.events>20000\n      || !payload.events.every(e=>obj(e)&&Number.isSafeInteger(e.id)&&typeof e.ts==='string'&&Number.isFinite(Date.parse(e.ts)))) invalid();\n    for (const k of ['notes','audit','responses','related_alerts','timeline']) if(!Array.isArray(payload[k])||!payload[k].every(obj)) invalid();\n    let budget=1200000;\n    function check(v,n) {\n      if (--budget<0 || n>20) invalid();\n      if (v && typeof v==='object') for(const [k,item] of Object.entries(v)) {\n        if (k==='__proto__'||k==='prototype'||k==='constructor') invalid();\n        check(item,n+1);\n      }\n    }\n    check(payload,0);\n    return payload;\n  }\n  function assemble({alert,events,notes=[],responses=[],audit=[],related_alerts=[],evidence={},...extra}) {\n    const ips=new Set(),users=new Set(),processes=new Set(),files=new Set(),nodes=new Map();\n    for (const ev of [alert,...events]) {\n      if(ev.src_ip)ips.add(ev.src_ip);\n      if(ev.dst_ip)ips.add(ev.dst_ip);\n      if(ev.username)users.add(ev.username);\n      if(ev.process_name)processes.add(ev.process_name);\n      if(ev.file_path)files.add(ev.file_path);\n      nodes.set(ev.server_id,ev.server_name||ev.server_label||nodes.get(ev.server_id)||'#'+ev.server_id);\n    }\n    const iocs={ips:[...ips],users:[...users],processes:[...processes],files:[...files],\n      nodes:[...nodes].map(([server_id,name])=>({server_id,name}))};\n    const timeline=[\n      ...events.map(e=>({ts:e.ts,end_ts:e.end_ts,ingested_at:e.ingested_at,kind:'event',id:e.id,title:e.title,severity:e.severity})),\n      ...notes.map(n=>({ts:n.created_at,kind:n.kind,id:n.id,title:n.title,actor:n.actor})),\n      ...responses.map(r=>({ts:r.created_at,kind:'response',id:r.id,title:r.action,actor:r.actor})),\n      ...audit.map(a=>({ts:a.created_at,kind:'audit',id:a.id,title:a.action,actor:a.actor})),\n    ].sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:0);\n    return {alert,events,notes,responses,audit,related_alerts,evidence,iocs,timeline,...extra};\n  }\n  function html(data) {\n    const esc=v=>String(v??'').replace(/[<>&\"']/g,k=>({'<':'&lt;','>':'&gt;','&':'&amp;','\"':'&quot;',\"'\":'&#39;'})[k]);\n    const sections=[['Индикаторы',data.iocs],['Обоснование',data.evidence],['Правило',data.rule],['Связанные дела',data.related_alerts],\n      ['Заметки и диагностика',data.notes],['Реагирование',data.responses],['Журнал действий',data.audit],['События',data.events],['Манифест',data.manifest]];\n    return '<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">'\n      + '<meta http-equiv=\"Content-Security-Policy\" content=\"default-src \\x27none\\x27; style-src \\x27unsafe-inline\\x27; base-uri \\x27none\\x27; form-action \\x27none\\x27\">'\n      + '<title>Sirena · '+esc(data.alert.title)+'</title><style>body{margin:auto;max-width:980px;padding:4vw;color:#e3edf3;background:#111b23;font:16px/1.5 system-ui}h1{font-size:clamp(22px,4vw,36px)}small,time{color:#8fdbca}dt{font-weight:bold}article,details{padding:14px 0;border-top:1px solid #334754}summary{cursor:pointer;font-weight:600}pre,body{overflow-wrap:anywhere;white-space:normal}pre{white-space:pre-wrap;color:#b9cddd}time{font-variant-numeric:tabular-nums}strong{color:#ffc86a}</style>'\n      + '<small>SIRENA · ДЕЛО № '+esc(data.alert.id)+' · UTC</small><h1>'+esc(data.alert.title)+'</h1><p>'+esc(data.alert.description)+'</p>'\n      + '<strong>'+esc(data.alert.severity)+' · '+esc(data.alert.status)+' · Событий '+esc(data.manifest.events)\n      + (data.manifest.complete?'':' · Неполные данные')+(data.manifest.redacted?' · Данные очищены':' · Содержит исходные данные')+'</strong><h2>Хронология</h2>'\n      + data.timeline.map(row=>'<article><time>'+esc(row.ts)+'</time> · '+esc(row.kind)+' № '+esc(row.id)+'<br>'+esc(row.title)+'</article>').join('')\n      + sections.map(([title,value])=>'<details><summary>'+title+'</summary><pre>'+esc(JSON.stringify(value??null,null,2))+'</pre></details>').join('')+'</html>';\n  }\n  return {pack,unpack,mask,clean,assemble,html};\n}\n\n";
const SIRENA_READER_SOURCE="import {parentPort,workerData} from 'node:worker_threads';\nimport {DatabaseSync} from 'node:sqlite';\n// core/reports.mjs\n// Aggregates run in the background reader without an attached inventory.\n// The caller supplies only display labels, never server credentials.\nexport function createSirenaReports(db, labels=[]) {\n  const names=new Map(labels);\n  const ANALYTICS_GROUP_LIMIT = 20;\n  const ANALYTICS_ACTION_LIMIT = 50;\n  const ANALYTICS_CATEGORY_LIMIT = 20;\n  const ANALYTICS_SEVERITY_BY_RANK = ['info', 'low', 'medium', 'high', 'critical'];\n  function analyticsStartDate(days) {\n    const now = new Date();\n    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));\n    start.setUTCDate(start.getUTCDate() - days + 1);\n    return start;\n  }\n\n  function threatAnalytics(start, end) {\n    // All charts use the same population. Counts include repetitions compressed by the agent.\n    const scope = \"e.ts >= ? AND e.ts < ? AND e.severity IN ('medium','high','critical') AND e.src_ip IS NOT NULL AND e.src_ip <> ''\";\n    const heat = Array.from({ length: 7 }, () => Array(24).fill(0));\n    const slots = db.prepare(`SELECT (CAST(strftime('%w', e.ts) AS INTEGER) + 6) % 7 AS weekday,\n      CAST(substr(e.ts, 12, 2) AS INTEGER) AS hour, SUM(e.count) AS hits\n      FROM plg_sirena_events e WHERE ${scope} GROUP BY weekday, hour`).all(start, end);\n    for (const slot of slots) {\n      if (heat[slot.weekday] && slot.hour >= 0 && slot.hour < 24) heat[slot.weekday][slot.hour] = slot.hits;\n    }\n    const nodes = db.prepare(`SELECT e.server_id, max(e.server_label) name, SUM(e.count) AS hits, COUNT(DISTINCT e.src_ip) AS sources\n      FROM plg_sirena_events e\n      WHERE ${scope} GROUP BY e.server_id ORDER BY hits DESC, e.server_id LIMIT 10`).all(start, end);\n\n    for(const node of nodes)node.name=names.get(node.server_id)||node.name;\n    const countries = new Map(), networks = new Map(), sources = [];\n    let total = 0, located = 0, identified = 0, unique = 0;\n    const rank = (a, b) => b.score - a.score || b.hits - a.hits || a.ip.localeCompare(b.ip);\n    function addTop(list, row, limit) {\n      if (list.length >= limit && rank(row, list.at(-1)) >= 0) return;\n      list.push(row);\n      list.sort(rank);\n      if (list.length > limit) list.pop();\n    }\n    const rows = db.prepare(`\n      WITH per_node AS (\n        SELECT e.src_ip AS ip, e.server_id, SUM(e.count) AS hits,\n          MAX(CASE e.severity WHEN 'critical' THEN 50 WHEN 'high' THEN 35 ELSE 15 END) AS severity,\n          MAX(e.ts) AS last_seen\n        FROM plg_sirena_events e WHERE ${scope} GROUP BY e.src_ip, e.server_id\n      )\n      SELECT n.*, COALESCE(p.country,b.country) AS country, p.asn, p.provider\n      FROM per_node n\n      LEFT JOIN plg_sirena_sources p ON p.server_id = n.server_id AND p.ip = n.ip\n      LEFT JOIN plg_sirena_blocks b ON b.server_id = n.server_id AND b.ip = n.ip\n      ORDER BY n.ip, n.last_seen DESC, n.server_id\n    `).iterate(start, end);\n    function finish(r) {\n      if (!r) return;\n      unique++;\n      total += r.hits;\n      r.volume = Math.min(30, Math.floor(Math.log2(Math.max(1, r.hits))) * 5);\n      r.spread = Math.min(20, (r.nodes - 1) * 10);\n      r.score = r.severity + r.volume + r.spread;\n      addTop(sources, r, 10);\n      if (r.country) {\n        located += r.hits;\n        if (!countries.has(r.country)) countries.set(r.country, { code: r.country, hits: 0, sources: 0, top: [] });\n        const c = countries.get(r.country);\n        c.hits += r.hits;\n        c.sources++;\n        addTop(c.top, r, 3);\n      }\n      if (r.asn) {\n        identified += r.hits;\n        if (!networks.has(r.asn)) networks.set(r.asn, { asn: r.asn, provider: r.provider, hits: 0, sources: 0 });\n        const n = networks.get(r.asn);\n        n.hits += r.hits;\n        n.sources++;\n      }\n    }\n    let current;\n    for (const row of rows) {\n      if (current?.ip !== row.ip) {\n        finish(current);\n        current = { ip: row.ip, hits: 0, nodes: 0, severity: 0, country: null, asn: null, provider: '' };\n      }\n      current.hits += row.hits;\n      current.nodes++;\n      current.severity = Math.max(row.severity, current.severity);\n      if (!current.country && /^[A-Z]{2}$/.test(row.country)) current.country = row.country;\n      if (!current.asn && row.asn) {\n        current.asn = row.asn;\n        current.provider = row.provider;\n      }\n    }\n    finish(current);\n    return {\n      total, unique, located, identified, heat, sources, nodes,\n      countries: [...countries.values()].sort((a, b) => b.hits - a.hits || a.code.localeCompare(b.code)),\n      networks: [...networks.values()].sort((a, b) => b.hits - a.hits || a.asn - b.asn).slice(0, 10),\n    };\n  }\n\n  function buildAnalytics(days) {\n    const start = analyticsStartDate(days);\n    const end = new Date(start);\n    end.setUTCDate(end.getUTCDate() + days);\n    const startIso = start.toISOString();\n    const endIso = end.toISOString();\n\n    const eventTotals = db.prepare(`\n      SELECT COALESCE(SUM(count), 0) AS total_events\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ?\n    `).get(startIso, endIso);\n    const alertTotals = db.prepare(`\n      SELECT COUNT(*) AS total_alerts\n      FROM plg_sirena_alerts\n      WHERE first_seen_at >= ? AND first_seen_at < ?\n    `).get(startIso, endIso);\n    const openAlertTotals = db.prepare(`\n      SELECT COUNT(*) AS open_alerts\n      FROM plg_sirena_alerts\n      WHERE status = 'open'\n    `).get();\n    const affectedNodes = db.prepare(`\n      SELECT COUNT(DISTINCT server_id) AS c\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ?\n    `).get(startIso, endIso);\n\n    const eventDailyRows = db.prepare(`\n      SELECT substr(ts, 1, 10) AS date, COALESCE(SUM(count), 0) AS events\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ?\n      GROUP BY substr(ts, 1, 10)\n      ORDER BY date ASC\n      LIMIT 31\n    `).all(startIso, endIso);\n    const alertDailyRows = db.prepare(`\n      SELECT substr(first_seen_at, 1, 10) AS date, COUNT(*) AS alerts\n      FROM plg_sirena_alerts\n      WHERE first_seen_at >= ? AND first_seen_at < ?\n      GROUP BY substr(first_seen_at, 1, 10)\n      ORDER BY date ASC\n      LIMIT 31\n    `).all(startIso, endIso);\n    const eventDaily = new Map(eventDailyRows.map((row) => [row.date, Number(row.events || 0)]));\n    const alertDaily = new Map(alertDailyRows.map((row) => [row.date, Number(row.alerts || 0)]));\n    const daily = [];\n    for (let i = 0; i < days; i++) {\n      const day = new Date(start);\n      day.setUTCDate(day.getUTCDate() + i);\n      const key = day.toISOString().slice(0, 10);\n      daily.push({ date: key, events: eventDaily.get(key) || 0, alerts: alertDaily.get(key) || 0 });\n    }\n\n    const groupRows = db.prepare(`\n      SELECT src_ip AS source,\n        COUNT(DISTINCT server_id) AS node_count,\n        COALESCE(SUM(count), 0) AS total_count,\n        MAX(ts) AS last_at,\n        MAX(CASE severity\n          WHEN 'critical' THEN 4\n          WHEN 'high' THEN 3\n          WHEN 'medium' THEN 2\n          WHEN 'low' THEN 1\n          ELSE 0\n        END) AS severity_rank\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ? AND src_ip IS NOT NULL AND src_ip != ''\n      GROUP BY src_ip\n      HAVING COUNT(DISTINCT server_id) >= 2\n      ORDER BY total_count DESC, last_at DESC, source ASC\n      LIMIT ?\n    `).all(startIso, endIso, ANALYTICS_GROUP_LIMIT);\n\n    const nodeNamesBySource = new Map();\n    if (groupRows.length) {\n      const sources = groupRows.map((row) => row.source);\n      const placeholders = sources.map(() => '?').join(',');\n      const nodeRows = db.prepare(`\n        SELECT e.src_ip AS source, e.server_id, coalesce(max(nullif(e.server_label,'')), '#' || e.server_id) AS node_name\n        FROM plg_sirena_events e\n\n        WHERE e.ts >= ? AND e.ts < ? AND e.src_ip IN (${placeholders})\n        GROUP BY e.src_ip, e.server_id\n        ORDER BY e.src_ip ASC, node_name ASC\n      `).all(startIso, endIso, ...sources);\n      for (const row of nodeRows) {\n        if (!nodeNamesBySource.has(row.source)) nodeNamesBySource.set(row.source, []);\n        nodeNamesBySource.get(row.source).push(String(names.get(row.server_id)||row.node_name));\n      }\n    }\n    const groups = groupRows.map((row) => ({\n      source: String(row.source),\n      nodes: (nodeNamesBySource.get(row.source) || []).sort(),\n      count: Number(row.total_count || 0),\n      severity: ANALYTICS_SEVERITY_BY_RANK[Number(row.severity_rank || 0)] || 'info',\n      last_at: String(row.last_at),\n    }));\n\n    const categories = db.prepare(`\n      SELECT category, COALESCE(SUM(count), 0) AS total_count\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ?\n      GROUP BY category\n      ORDER BY total_count DESC, category ASC\n      LIMIT ?\n    `).all(startIso, endIso, ANALYTICS_CATEGORY_LIMIT).map((row) => ({\n      category: String(row.category),\n      count: Number(row.total_count || 0),\n    }));\n\n    const actions = db.prepare(`\n      SELECT created_at AS ts, action, actor, detail\n      FROM plg_sirena_audit_actions\n      WHERE created_at >= ? AND created_at < ?\n      ORDER BY created_at DESC, id DESC\n      LIMIT ?\n    `).all(startIso, endIso, ANALYTICS_ACTION_LIMIT).map((row) => ({\n      ts: String(row.ts),\n      action: String(row.action),\n      actor: String(row.actor),\n      detail: String(row.detail || ''),\n    }));\n\n    return {\n      days,\n      total_events: Number(eventTotals?.total_events || 0),\n      total_alerts: Number(alertTotals?.total_alerts || 0),\n      open_alerts: Number(openAlertTotals?.open_alerts || 0),\n      affected_nodes: Number(affectedNodes?.c || 0),\n      daily,\n      groups,\n      categories,\n      actions,\n      threats: threatAnalytics(startIso, endIso),\n    };\n  }\n\n  function buildMitreMatrix(days) {\n    const start = analyticsStartDate(days);\n    const end = new Date(start);\n    end.setUTCDate(end.getUTCDate() + days);\n    const startIso = start.toISOString();\n    const endIso = end.toISOString();\n    const mitreRows = db.prepare(`\n      SELECT\n        COALESCE(NULLIF(mitre_tactic, ''), 'Other') AS tactic,\n        mitre_technique AS technique,\n        COALESCE(SUM(count), 0) AS events,\n        MAX(CASE severity\n          WHEN 'critical' THEN 4\n          WHEN 'high' THEN 3\n          WHEN 'medium' THEN 2\n          WHEN 'low' THEN 1\n          ELSE 0\n        END) AS sev_rank\n      FROM plg_sirena_events\n      WHERE ts >= ? AND ts < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''\n      GROUP BY tactic, mitre_technique\n      ORDER BY events DESC, mitre_technique ASC\n      LIMIT 40\n    `).all(startIso, endIso);\n    const mitreAlertsMap = new Map(\n      db.prepare(`\n        SELECT mitre_technique AS technique, COUNT(*) AS c\n        FROM plg_sirena_alerts\n        WHERE first_seen_at >= ? AND first_seen_at < ? AND mitre_technique IS NOT NULL AND mitre_technique != ''\n        GROUP BY mitre_technique\n      `).all(startIso, endIso).map((r) => [String(r.technique), Number(r.c || 0)])\n    );\n    return mitreRows.map((r) => ({\n      tactic: String(r.tactic),\n      technique: String(r.technique),\n      events: Number(r.events || 0),\n      alerts: mitreAlertsMap.get(String(r.technique)) || 0,\n      max_severity: ANALYTICS_SEVERITY_BY_RANK[Number(r.sev_rank || 0)] || 'info',\n    }));\n  }\n\n  function overview() {\n    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();\n\n    const ev24Row = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ?').get(since24h);\n    const alertCounts = db.prepare(`\n      SELECT\n        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_alerts,\n        SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_alerts,\n        SUM(CASE WHEN status = 'open' AND severity = 'high' THEN 1 ELSE 0 END) AS high_alerts\n      FROM plg_sirena_alerts\n    `).get();\n    const activeBlocksRow = db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_blocks WHERE active = 1').get();\n\n    const sevRows = db.prepare('SELECT severity, COUNT(*) AS c FROM plg_sirena_events WHERE ts >= ? GROUP BY severity').all(since24h);\n    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };\n    for (const r of sevRows) {\n      if (r.severity in bySeverity) bySeverity[r.severity] = Number(r.c || 0);\n    }\n\n    const byCategory = db.prepare(\n      'SELECT category, COUNT(*) AS count FROM plg_sirena_events WHERE ts >= ? GROUP BY category ORDER BY count DESC'\n    ).all(since24h).map((r) => ({ category: r.category, count: Number(r.count || 0) }));\n\n    const hourRows = db.prepare(`\n      SELECT substr(ts, 1, 13) AS h,\n        COUNT(*) AS total,\n        SUM(CASE WHEN severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_plus\n      FROM plg_sirena_events\n      WHERE ts >= ?\n      GROUP BY h\n      ORDER BY h ASC\n    `).all(since24h);\n    const hourMap = new Map(hourRows.map((r) => [r.h, { total: Number(r.total || 0), high_plus: Number(r.high_plus || 0) }]));\n    const timeline24h = [];\n    const nowMs = Date.now();\n    for (let i = 23; i >= 0; i--) {\n      const d = new Date(nowMs - i * 3600 * 1000);\n      const key = d.toISOString().slice(0, 13);\n      const entry = hourMap.get(key) || { total: 0, high_plus: 0 };\n      timeline24h.push({ hour: `${key.slice(11, 13)}:00`, total: entry.total, high_plus: entry.high_plus });\n    }\n\n    const blockedIp = db.prepare('SELECT 1 FROM plg_sirena_blocks WHERE active = 1 AND ip = ? LIMIT 1');\n    const topIps = db.prepare(`\n      SELECT src_ip AS ip, SUM(count) AS count, COUNT(DISTINCT server_id) AS nodes\n      FROM plg_sirena_events\n      WHERE ts >= ? AND src_ip IS NOT NULL AND src_ip != '' AND severity IN ('medium', 'high', 'critical')\n      GROUP BY src_ip\n      ORDER BY count DESC\n      LIMIT 10\n    `).all(since24h).map((r) => ({\n      ip: r.ip,\n      count: Number(r.count || 0),\n      nodes: Number(r.nodes || 0),\n      blocked: Boolean(blockedIp.get(r.ip)),\n    }));\n\n    const recentAlerts = db.prepare(`\n      SELECT a.*, a.server_label AS server_name\n      FROM plg_sirena_alerts a\n      WHERE a.status NOT IN ('resolved', 'false_positive')\n      ORDER BY a.last_seen_at DESC\n      LIMIT 8\n    `).all().map((a) => ({ ...a, server_name:names.get(a.server_id)||a.server_name,is_blocked: Boolean(a.src_ip && blockedIp.get(a.src_ip)) }));\n\n    return {\n      summary: {\n        events_24h: Number(ev24Row?.c || 0),\n        open_alerts: Number(alertCounts?.open_alerts || 0),\n        critical_alerts: Number(alertCounts?.critical_alerts || 0),\n        high_alerts: Number(alertCounts?.high_alerts || 0),\n        active_blocks: Number(activeBlocksRow?.c || 0),\n      },\n      by_severity: bySeverity,\n      by_category: byCategory,\n      timeline_24h: timeline24h,\n      top_ips: topIps,\n      recent_alerts: recentAlerts,\n    };\n  }\n  return {analytics:buildAnalytics,mitre:days=>({days,matrix:buildMitreMatrix(days)}),overview};\n}\n\n// core/queries.mjs\n// Read-only queries shared by production workers and in-memory SDK tests.\nexport function createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection}) {\n  const valid=(n,min,max,fallback)=>Number.isInteger(Number(n))?Math.min(max,Math.max(min,Number(n))):fallback;\n  const fail=msg=>{throw new Error(msg);};\n  function archived(from,to) {\n    const scratch=new DatabaseSync(':memory:');\n    try {\n      scratch.exec(`CREATE TABLE plg_sirena_events(id INTEGER PRIMARY KEY,${codec.fields});\n        CREATE INDEX sirena_tmp_orig ON plg_sirena_events(origin,ts);\n        CREATE INDEX sirena_tmp_time ON plg_sirena_events(ts); BEGIN`);\n      const put=codec.writer(scratch,'plg_sirena_events',{keepId:true});\n      const chunks=db.prepare('SELECT body FROM plg_sirena_archives WHERE last_ts>=? AND first_ts<=? ORDER BY last_ts DESC');\n      let truncated=false,n=0,bytes=0;\n      for(const row of chunks.iterate(from,to)) {\n        const payload=gunzipSync(row.body,{maxOutputLength:4*1024**2});\n        bytes+=payload.length;\n        if(bytes>32*1024**2) {truncated=true;break;}\n        for(const line of payload.toString().trimEnd().split('\\n')) {\n          const e=JSON.parse(line);\n          if(e.ts>=from && e.ts<=to) {\n            if (++n>25000) {truncated=true;break;}\n            put({...e,source_origin:e.source_origin||e.origin,origin:'archive'});\n          }\n        }\n        if(truncated) break;\n      }\n      scratch.exec('COMMIT; PRAGMA query_only=ON');\n      return {db:scratch,truncated};\n    } catch (e) {scratch.close();throw e;}\n  }\n  function search(input,restricted) {\n    const plan=hunt.compile(input,restricted);\n    const sources=[];\n    if(['live','all'].includes(plan.origin)) sources.push({db});\n    if(['import','all'].includes(plan.origin)) sources.push({db,table:'plg_sirena_import_events'});\n    if(['archive','all'].includes(plan.origin)) sources.push(archived(plan.from,plan.to));\n    try {return hunt.run(plan,sources);}\n    finally {for(const s of sources) if (s.db!==db) s.db.close();}\n  }\n  function replay(input) {\n    const origin=input.origin||'live';\n    if (!['live','import','archive'].includes(origin)) fail('Выберите один источник событий');\n    const range=createDetection({db}).range(input);\n    const src=origin==='archive'?archived(range.from,range.to):{db};\n    try {\n      const result=createDetection({db:src.db,imports:origin==='import'}).replay(input.rule,{\n        origin,from:input.from,to:input.to,limit:valid(input.limit,1,10000,5000),import_id:input.import_id,\n        max_ms:1000,max_links:6000,max_matches:100});\n      if(src.truncated){result.truncated=true;result.warnings.push('Ограничено чтение архива. Сузьте период.');}\n      return result;\n    } finally {if(src.db!==db)src.db.close();}\n  }\n  // Internal only. IDs come from one committed live page, never from a\n  // user-supplied query. Retention may have run since this job was enqueued.\n  function recheck({ids,active,skip,bruteId}) {\n    return sirenaRecheckMatch({db,detection:createDetection({db}),ids,active,skip,bruteId,max_ms:300});\n  }\n  // SQL and parameters for this call are compiled by buildEventFilters in the\n  // trusted runtime, never taken from the body of a request.\n  function legacy({sql,params,limit,offset,onlyRows=false}) {\n    db.function('plg_sirena_contains',{deterministic:true},(s,v)=>Number(String(s??'').toLowerCase().includes(v)));\n    const from=' FROM plg_sirena_events e '+sql;\n    const total=onlyRows?null:db.prepare('SELECT count(*) n'+from).get(...params).n;\n    const events=[];\n    let bytes=0;\n    for(const ev of db.prepare('SELECT e.*'+from+' ORDER BY e.ts DESC,e.id DESC LIMIT ? OFFSET ?').iterate(...params,limit,offset)) {\n      bytes+=Buffer.byteLength(JSON.stringify(ev));\n      if (bytes>24*1024**2) fail('Сузьте выборку до 24 МиБ');\n      events.push(ev);\n    }\n    return {events,total};\n  }\n  const entityCols={ip:'src_ip',user:'username',process:'process_name',file:'file_path',host:'server_id',container:'entity_id'};\n  function values(e) {\n    const list=[];\n    for (const [kind,col] of Object.entries(entityCols)) {\n      if(e[col]!=null && e[col]!=='' && (kind!=='container'||e.category==='docker')) list.push([kind,String(e[col])]);\n    }\n    if(e.dst_ip && e.dst_ip!==e.src_ip) list.push(['ip',e.dst_ip]);\n    return list;\n  }\n  function entities(input,detail) {\n    const kind=input.kind||'ip';\n    if (typeof kind!=='string'||!Object.hasOwn(entityCols,kind)) fail('Проверьте тип объекта');\n    const value=String(input.value??'').slice(0,320),q=String(input.q||'').trim().toLowerCase().slice(0,128);\n    if(detail&&!value) fail('Выберите объект');\n    const days=valid(input.days,1,30,7),since=new Date(Date.now()-days*86400000).toISOString();\n    const limit=valid(input.limit,1,100,50),offset=valid(input.offset,0,100000,0);\n    const c=entityCols[kind];\n    const column=kind==='host'?'CAST(e.server_id AS TEXT)':'e.'+c;\n    const extra=kind==='container'?\" AND category='docker'\":'';\n    const match=kind==='ip'?'(src_ip=? OR dst_ip=?)':column+'=?';\n    const predicates=kind==='ip'?[value,value]:[value];\n    const filters=detail?' AND '+match:extra+' AND '+column+' IS NOT NULL AND '+column+\"<>''\";\n    const source=`SELECT id,${column} value,server_id,ts,end_ts,count,severity FROM plg_sirena_events e\n      WHERE ts>=?${filters}${detail?extra:''}`;\n    const data=kind==='ip'&&!detail ? source+` UNION ALL SELECT id,dst_ip,server_id,ts,end_ts,count,severity\n      FROM plg_sirena_events WHERE ts>=? AND dst_ip IS NOT NULL AND dst_ip IS NOT src_ip` : source;\n    const args=detail?[since,...predicates]:kind==='ip'?[since,since]:[since];\n    if(q) db.function('sirena_fold',{deterministic:true},s=>s==null?null:String(s).toLowerCase());\n    const sql=`WITH base AS (${data}), grouped AS (\n      SELECT ${detail?'?':'value'} value, min(ts) first_seen,max(coalesce(end_ts,ts)) last_seen,\n        sum(count) hits, count(*) rows, count(distinct server_id) nodes,\n        max(CASE severity WHEN 'critical' THEN 85 WHEN 'high' THEN 60 WHEN 'medium' THEN 30 WHEN 'low' THEN 10 ELSE 0 END) base_risk\n        FROM base ${q&&!detail?'WHERE instr(sirena_fold(value),?)>0':''} ${detail?'HAVING COUNT(*)>0':'GROUP BY value'}),\n      scores AS (SELECT value,count(*) n,sum(risk) bonus FROM plg_sirena_signals WHERE kind=? AND ts>=? GROUP BY value)\n      SELECT ? kind,g.*,min(100,base_risk+min(50,coalesce(s.bonus,0))) risk,coalesce(n,0) signals, count(*) OVER() total\n      FROM grouped g LEFT JOIN scores s ON s.value=g.value ORDER BY risk DESC,hits DESC,last_seen DESC,value LIMIT ? OFFSET ?`;\n    const items=db.prepare(sql).all(...args,...(detail?[value]:q?[q]:[]),kind,since,kind,limit,offset);\n    if(!detail) return {items,total:items[0]?.total||0};\n    const stat=items[0]||{kind,value,risk:0,first_seen:null,last_seen:null,hits:0,nodes:0,signals:0,rows:0};\n    const selector=' FROM plg_sirena_events e WHERE ts>=? AND '+match+extra;\n    const events=db.prepare('SELECT *'+selector+' ORDER BY ts DESC,id DESC LIMIT 100').all(...args);\n    const alerts=db.prepare(`SELECT a.* FROM plg_sirena_alerts a WHERE id IN (SELECT ae.alert_id FROM plg_sirena_alert_events ae\n      WHERE ae.event_id IN (SELECT id ${selector})) ORDER BY a.last_seen_at DESC LIMIT 51`).all(...args);\n    const reasons=db.prepare('SELECT DISTINCT reason FROM plg_sirena_signals WHERE kind=? AND value=? AND ts>=? ORDER BY ts DESC LIMIT 12')\n      .all(kind,value,since).map(r=>r.reason);\n    if(stat.base_risk) reasons.unshift('Максимальная критичность событий даёт '+stat.base_risk+' баллов.');\n    const seen=new Map();\n    for(const event of events) for(const [k,v] of values(event)){\n      if (k===kind && v===value) continue;\n      const key=k+' '+v,item=seen.get(key)||{kind:k,value:v,hits:0};\n      item.hits+=event.count;\n      seen.set(key,item);\n    }\n    return {...stat,events,alerts:alerts.slice(0,50),reasons,\n      related:[...seen.values()].sort((a,b)=>b.hits-a.hits).slice(0,30),\n      truncated:alerts.length>50||stat.rows>events.length||seen.size>30};\n  }\n  function fullCase(id,redacted) {\n    const alert=db.prepare('SELECT * FROM plg_sirena_alerts WHERE id=?').get(id);\n    if (!alert) fail('Инцидент не найден');\n    let bytes=0;\n    const collect=(sql,...params)=>{\n      const rows=[];\n      for (const row of db.prepare(sql).iterate(...params)) {\n        bytes+=Buffer.byteLength(JSON.stringify(row));\n        if (rows.length>=20000||bytes>22*1024**2) fail('Дело слишком большое. Частичная копия не создана.');\n        rows.push(row);\n      }\n      return rows;\n    };\n    const events=collect(`SELECT e.*,ae.link_source,ae.linked_at,ae.note link_note\n      FROM plg_sirena_events e LEFT JOIN plg_sirena_alert_events ae ON ae.event_id=e.id AND ae.alert_id=?\n      WHERE e.id IN (SELECT event_id FROM plg_sirena_alert_events WHERE alert_id=? UNION SELECT ?)\n      ORDER BY e.ts,e.id`,id,id,alert.sample_event_id);\n    const stored=db.prepare('SELECT * FROM plg_sirena_evidence WHERE alert_id=?').get(id);\n    const ruleId=/^custom_(\\d+)$/.exec(alert.rule_id)?.[1];\n    const rule=ruleId?db.prepare('SELECT rule_json FROM plg_sirena_rule_versions WHERE rule_id=? AND version=?').get(Number(ruleId),stored?.rule_version??1):null;\n    const evidence={rule_id:alert.rule_id,rule_version:stored?.rule_version??1,reason:stored?.reason||alert.description,group:JSON.parse(stored?.group_json||'{}'),\n      first_ts:stored?.first_ts||alert.first_seen_at,last_ts:stored?.last_ts||alert.last_seen_at,\n      event_ids:alert.is_manual?[]:events.filter(e=>e.link_source!=='manual').map(e=>e.id),\n      complete:!alert.evidence_lost && stored?.complete!==0 && (!alert.sample_event_id||events.some(e=>e.id===alert.sample_event_id)),lost:alert.evidence_lost};\n    const payload=packages.assemble({alert,events,evidence,rule:rule?JSON.parse(rule.rule_json):{id:alert.rule_id,version:evidence.rule_version},\n      notes:collect('SELECT * FROM plg_sirena_alert_notes WHERE alert_id=? ORDER BY id',id),\n      responses:collect('SELECT * FROM plg_sirena_responses WHERE alert_id=? ORDER BY id',id),\n      audit:collect('SELECT * FROM plg_sirena_audit_actions WHERE alert_id=? ORDER BY id',id),\n      related_alerts:collect('SELECT * FROM plg_sirena_alerts WHERE id IN (SELECT a FROM plg_sirena_relations WHERE b=? UNION SELECT b FROM plg_sirena_relations WHERE a=?)',id,id)});\n    return {filename:'sirena-'+id+'.sirena',events:events.length,redacted,data:packages.pack(payload,redacted).toString('base64')};\n  }\n  function inspect(raw) {\n    if(typeof raw!=='string'||raw.length>1398104||!/^[a-zA-Z0-9+/]+={0,2}$/.test(raw)) fail('Для пакетов больше 1 МиБ используйте автономный инструмент');\n    const item=packages.unpack(Buffer.from(raw,'base64'),1048576);\n    return {manifest:item.manifest,alert:item.alert,events:item.events.slice(0,100),notes:item.notes.slice(0,100),\n      responses:item.responses.slice(0,100),related_alerts:item.related_alerts.slice(0,100),evidence:item.evidence};\n  }\n  return function query(name,args) {\n    const start=performance.now();\n    let result;\n    if(name==='hunt')result=search(args.input,args.restricted);\n    else if(name==='replay')result=replay(args);\n    else if(name==='recheck')result=recheck(args);\n    else if(name==='legacy')result=legacy(args);\n    else if(name==='entities')result=entities(args.input,args.detail);\n    else if(name==='package')result=fullCase(args.id,args.redacted);\n    else if(name==='inspect')result=inspect(args.data);\n    else if(['analytics','overview','mitre'].includes(name))return createSirenaReports(db,args.names)[name](args.days);\n    else fail('Неизвестная операция');\n    return {...result,elapsed_ms:Math.round((performance.now()-start)*10)/10};\n  };\n}\n\n// core/jobs.mjs\n// Production uses one short-lived reader. Only verified function sources\n// enter the worker module. Parameters travel separately by structured clone.\nexport function createSirenaReader(db) {\n  const codec=createSirenaEvents({isIP});\n  const hunt=createSirenaHunt({codec,detection:createSirenaDetection({db})});\n  const packages=createSirenaPackage({createHash,gzipSync,gunzipSync});\n  return createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection:createSirenaDetection});\n}\n\nexport function startSirenaReader() {\n  const db=new DatabaseSync(workerData.file,{readOnly:true});\n  db.exec('PRAGMA query_only=ON;PRAGMA trusted_schema=OFF;PRAGMA temp_store=FILE;PRAGMA cache_size=-4096;PRAGMA busy_timeout=1000');\n  const read=createSirenaReader(db);\n  parentPort.on('message',({name,args})=>{\n    try {\n      db.exec('BEGIN');\n      const value=read(name,args);\n      db.exec('COMMIT');\n      parentPort.postMessage({value});\n    } catch (error) {\n      if(db.isTransaction) db.exec('ROLLBACK');\n      parentPort.postMessage({error:error.code==='ERR_SQLITE_ERROR'?'Не удалось прочитать журнал Сирены':String(error.message||error).slice(0,400)});\n    }\n  });\n}\n\n\nstartSirenaReader();\n";
export function sirenaToolSource(){return "#!/usr/bin/env node\n// Sirena 2 · generated via scripts/build-sirena.mjs · requires Node.js 22.13+\n"+SIRENA_SHARED_SOURCE+"// core/standalone.mjs\n// Exposed both as a single download from the panel and as a self-contained\n// file in the release tree. Generation is verified by scripts/build-sirena.mjs.\nexport async function sirenaOffline(args) {\n  const {readFileSync,writeFileSync,statSync}=await import('node:fs');\n  const usage=`Sirena 2 · локальный анализ, Node.js 22.13+ · соединения с панелью нет\n\n  node standalone.mjs open case.sirena [--html case.html]\n  node standalone.mjs note case.sirena --note comment.txt --case updated.sirena\n  node standalone.mjs hunt log.jsonl --q 'user = root AND event.type = ssh_login'\n  node standalone.mjs hunt case.sirena --q 'source.ip = 192.0.2.1'\n  node standalone.mjs hunt log.jsonl --q 'FIRST process LAST 24h'\n  node standalone.mjs hunt log.jsonl --q 'event.type = ssh_failed ACROSS 2 HOSTS LAST 7d'\n  node standalone.mjs replay log.jsonl --rule rule.json [--case result.sirena]\n  node standalone.mjs replay logs.txt --format syslog --sigma rule.yml\n\nВходные форматы — .sirena, .jsonl, .jsonl.gz, --format syslog|web|vpn.\n--mapping fields.json задаёт пути JSONL. --from, --to принимают время ISO 8601.\nПо умолчанию поиск охватывает весь файл. LAST отсчитывается от последнего события.\n--limit ограничивает страницу поиска (1…100) или проверку правил (1…10000).\n--offset задаёт смещение в поиске. replay --case сохраняет первое совпадение с маскированием.\nnote добавляет заметку UTF-8 до 4000 байт в новую копию с маскированием и ссылкой на SHA-256 исходного пакета.\nОграничения — 32 МиБ после распаковки, 25000 строк, 32 КиБ на одну строку.\nПолные журналы могут содержать секреты. Новые файлы создаются с правами 0600.`;\n  if (!args.length || args[0]==='--help' || args[0]==='help') {console.log(usage);return;}\n  const [action,file,...rest]=args;\n  if (!file || !['open','hunt','replay','note'].includes(action)) throw new Error(usage);\n  const flags=Object.create(null);\n  const common=['--from','--to','--limit','--format','--mapping'];\n  const allowed={open:['--html'],note:['--note','--case'],hunt:[...common,'--q','--offset'],replay:[...common,'--rule','--sigma','--case']};\n  for(let i=0;i<rest.length;i+=2){\n    if (!allowed[action].includes(rest[i])\n      || rest[i+1]==null || rest[i] in flags) throw new Error('Проверьте параметры. Используйте --help.');\n    flags[rest[i]]=rest[i+1];\n  }\n  const read=(name,cap=32*1024**2)=>{\n    const st=statSync(name);\n    if(!st.isFile()||st.size>cap)throw new Error('Укажите обычный файл в пределах лимита');\n    return readFileSync(name);\n  };\n  const save=(path,body)=>writeFileSync(path,body,{mode:0o600,flag:'wx'});\n  const data=read(file),packages=createSirenaPackage({createHash,gzipSync,gunzipSync});\n  const pack=data.subarray(0,7).toString()==='SIRENA/'?packages.unpack(data):null;\n  if(action==='note'){\n    if(!pack || !flags['--note'] || !flags['--case']) throw new Error('Укажите пакет .sirena, --note и --case для новой копии');\n    const content=new TextDecoder('utf-8',{fatal:true}).decode(read(flags['--note'],4000)).trim();\n    if (!content || content.includes('\\0')) throw new Error('Укажите непустую текстовую заметку');\n    const created_at=new Date().toISOString(),actor='offline',alert_id=pack.alert.id;\n    const next=rows=>{\n      const id=rows.reduce((n,r)=>Number.isSafeInteger(r.id)?Math.max(n,r.id):n,0)+1;\n      if(!Number.isSafeInteger(id)||rows.length>=20000) throw new Error('Лимит записей в пакете');\n      return id;\n    };\n    const note={id:next(pack.notes),alert_id,kind:'note',title:'Автономная заметка',actor,created_at,content};\n    const audit={id:next(pack.audit),alert_id,action:'offline_note',actor,created_at,note_id:note.id,\n      source_sha256:createHash('sha256').update(data).digest('hex')};\n    pack.notes.push(note);\n    pack.audit.push(audit);\n    pack.timeline.push({ts:created_at,kind:'note',id:note.id,title:note.title,actor},\n      {ts:created_at,kind:'audit',id:audit.id,title:audit.action,actor});\n    pack.timeline.sort((a,b)=>a.ts<b.ts?-1:a.ts>b.ts?1:0);\n    const copy=packages.pack(pack,true);\n    packages.unpack(copy);\n    save(flags['--case'],copy);\n    console.log('Заметка добавлена в копию с маскированием. Исходный пакет сохранён.');\n    return;\n  }\n  if(action==='open'){\n    if(!pack) throw new Error('Укажите пакет .sirena');\n    const target=flags['--html']||file+'.html';\n    save(target,packages.html(pack));\n    console.log('Проверено событий — '+pack.events.length+'. Откройте в браузере '+target);\n    return;\n  }\n  const codec=createSirenaEvents({isIP});\n  const {DatabaseSync}=await import('node:sqlite');\n  const db=new DatabaseSync(':memory:');\n  try{\n    db.exec(`CREATE TABLE plg_sirena_events(id INTEGER PRIMARY KEY,${codec.fields});\n      CREATE INDEX offline_origin ON plg_sirena_events(origin,ts);\n      CREATE INDEX offline_ts ON plg_sirena_events(ts); BEGIN`);\n    const insert=codec.writer(db,'plg_sirena_events',{keepId:!!pack});\n    let skipped=0,errors=[];\n    if(pack) {\n      for(const row of pack.events) {\n        const safe=Object.fromEntries(codec.columns.map(k=>[k,['string','number'].includes(typeof row[k])?row[k]:null]));\n        if(!insert({...safe,id:row.id,source_origin:safe.source_origin||safe.origin,origin:'import',suppressed:Number(!!safe.suppressed),details_json:safe.details_json||'{}'})) throw new Error('Повторяющийся номер события в пакете');\n      }\n    } else {\n      const bytes=file.endsWith('.gz')?gunzipSync(data,{maxOutputLength:32*1024**2}):data;\n      const text=bytes.toString('utf8');\n      if(text.split('\\n',25002).length>25001) throw new Error('Больше 25000 строк');\n      const parsed=codec.parse({format:flags['--format']||'jsonl',text,name:'Импорт',\n        mapping:flags['--mapping']?JSON.parse(read(flags['--mapping'],8192).toString()):{}},{bytes:32*1024**2,lines:25000});\n      skipped=parsed.skipped;\n      errors=parsed.errors;\n      for(const row of parsed.rows)insert(row);\n    }\n    db.exec('COMMIT;PRAGMA query_only=ON');\n    const range=db.prepare('SELECT min(ts) start,max(coalesce(end_ts,ts)) end,count(*) count FROM plg_sirena_events').get();\n    if(!range.count)throw new Error(errors[0]||'В источнике нет событий');\n    const engine=createSirenaDetection({db}),hunt=createSirenaHunt({codec,detection:engine});\n    const q=flags['--q']||'',limit=Number(flags['--limit']|| (action==='hunt'?50:5000));\n    if(!Number.isSafeInteger(limit)||limit<1||limit>(action==='hunt'?100:10000)) throw new Error('Проверьте --limit');\n    if(flags['--offset'] && (!/^\\d{1,6}$/.test(flags['--offset']) || Number(flags['--offset'])>100000)) throw new Error('Проверьте --offset');\n    const input={q,limit,offset:Number(flags['--offset']||0),origin:'import',\n      from:flags['--from']||(/\\bLAST\\s+\\d+[mhd]\\s*$/i.test(q)?undefined:range.start),to:flags['--to']||range.end};\n    let result;\n    if(action==='hunt'){\n      result=hunt.run(hunt.compile(input),[{db}]);\n    } else {\n      if(!!flags['--rule']===!!flags['--sigma']) throw new Error('Укажите один файл --rule или --sigma');\n      const rule=flags['--rule']?engine.normalize(JSON.parse(read(flags['--rule'],65536).toString())):engine.sigma(read(flags['--sigma'],65536).toString());\n      result=engine.replay(rule,{...input,max_ms:1000,max_matches:100,max_links:6000,limit:Math.min(10000,limit)});\n      if(flags['--case']){\n        const m=result.matches[0];\n        if(!m)throw new Error('Нет совпадения для пакета');\n        const fetch=db.prepare('SELECT * FROM plg_sirena_events WHERE id=?');\n        const events=m.event_ids.map(id=>fetch.get(id));\n        const payload=packages.assemble({alert:{...m,id:1,status:'preview',first_seen_at:m.first_ts,last_seen_at:m.last_ts},\n          evidence:{rule_version:m.version,event_ids:m.event_ids,group:m.group,reason:m.reason,complete:!m.evidence_truncated&&!skipped&&!result.truncated},rule,events});\n        save(flags['--case'],packages.pack(payload,true));\n      }\n    }\n    console.log(JSON.stringify({input_events:range.count,skipped,errors,...result},null,2));\n    if (skipped || result.truncated) process.exitCode=2;\n  }finally{db.close();}\n}\nsirenaOffline(process.argv.slice(2)).catch(err=>{console.error('Sirena · '+err.message);process.exitCode=1;});\n";}
