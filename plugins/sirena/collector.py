#!/usr/bin/env python3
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
