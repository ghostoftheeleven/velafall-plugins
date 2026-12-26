#!/usr/bin/env python3
"""
Dementia Sirena Node Agent (stdlib only).
Collects SSH/Auth, Auditd/Proc Exec, Network/Firewall, FIM, Docker & Systemd events
into a bounded JSONL ring buffer with monotonic IDs for cursor-based SSH pull.
"""
import glob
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
        script_path = os.path.realpath(argv[1])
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


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        self._next_id = self._load_last_id() + 1

    def _load_last_id(self):
        last_id = 0
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            last_id = int(data.get("last_id", 0))
        except (FileNotFoundError, ValueError, TypeError, AttributeError):
            pass
        # The checkpoint can lag behind the journal after an unclean stop.
        for path in (EVENTS_PATH, EVENTS_ROTATED):
            try:
                with open(path, "a+b" if path == EVENTS_PATH else "rb") as fh:
                    pos = fh.seek(0, os.SEEK_END)
                    # Separate an interrupted write from the next JSON record.
                    if pos and path == EVENTS_PATH:
                        fh.seek(-1, os.SEEK_END)
                        if fh.read(1) != b"\n":
                            fh.write(b"\n")
                    tail = b""
                    while pos:
                        size = min(pos, 16384)
                        pos -= size
                        fh.seek(pos)
                        lines = (fh.read(size) + tail).split(b"\n")
                        tail = lines.pop(0) if pos else b""
                        for line in reversed(lines):
                            try:
                                return max(last_id, int(json.loads(line)["id"]))
                            except (ValueError, KeyError, TypeError):
                                continue
            except FileNotFoundError:
                continue
        return last_id

    def _save_last_id(self, last_id):
        tmp = STATE_PATH + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"last_id": last_id, "updated_at": utc_now()}, fh)
            os.replace(tmp, STATE_PATH)
        except Exception:
            pass

    def emit(self, event):
        with self._lock:
            eid = self._next_id
            self._next_id += 1
            rec = {
                "id": eid,
                "ts": event.get("ts") or utc_now(),
                "category": event.get("category", "anomaly"),
                "event_type": event.get("event_type", "generic"),
                "severity": event.get("severity", "info"),
                "title": str(event.get("title", "Событие"))[:240],
                "summary": str(event.get("summary", ""))[:600],
                "src_ip": event.get("src_ip") or None,
                "dst_ip": event.get("dst_ip") or None,
                "src_port": event.get("src_port"),
                "dst_port": event.get("dst_port"),
                "username": event.get("username") or None,
                "pid": event.get("pid"),
                "process_name": event.get("process_name") or None,
                "cmdline": str(event.get("cmdline") or "")[:1000] or None,
                "file_path": event.get("file_path") or None,
                "mitre_tactic": event.get("mitre_tactic") or None,
                "mitre_technique": event.get("mitre_technique") or None,
                "count": int(event.get("count") or 1),
                "details": event.get("details") if isinstance(event.get("details"), dict) else {},
                "raw_log": str(event.get("raw_log") or "")[:2000],
            }
            line = json.dumps(rec, ensure_ascii=False) + "\n"
            try:
                if os.path.exists(EVENTS_PATH) and os.path.getsize(EVENTS_PATH) >= MAX_LOG_BYTES:
                    try:
                        os.replace(EVENTS_PATH, EVENTS_ROTATED)
                    except Exception:
                        pass
                with open(EVENTS_PATH, "a", encoding="utf-8") as fh:
                    fh.write(line)
                if eid % 10 == 0 or rec["severity"] in ("high", "critical"):
                    self._save_last_id(eid)
            except Exception:
                pass

    def flush_state(self):
        with self._lock:
            self._save_last_id(self._next_id - 1)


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


class SshAuthCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="ssh-auth")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(15)
            self._flush_buckets(force=False)

    def _flush_buckets(self, force=False):
        now = time.time()
        to_emit = []
        with self._agg_lock:
            for key in list(self._agg.keys()):
                item = self._agg[key]
                if force or (now - item["first_t"] >= 14):
                    to_emit.append(self._agg.pop(key))
        for item in to_emit:
            users = sorted(item["users"])[:12]
            cnt = item["count"]
            sev = "high" if cnt >= int(self.cfg.get("ssh_bruteforce_threshold", 6)) else ("medium" if cnt >= 3 else "low")
            title = f"Неудачный вход SSH ({cnt}x)" if cnt > 1 else "Неудачный вход SSH"
            summary = f"IP {item['ip']} -> логины: {', '.join(users) if users else 'неизвестно'}"
            self.writer.emit({
                "category": "ssh",
                "event_type": "ssh_failed",
                "severity": sev,
                "title": title,
                "summary": summary,
                "src_ip": item["ip"],
                "username": users[0] if users else None,
                "process_name": "sshd",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1110",
                "count": cnt,
                "details": {"usernames": users, "reason": item["reason"], "first_ts": item["first_ts"], "last_ts": item["last_ts"]},
                "raw_log": item["sample_raw"],
            })

    def _record_fail(self, ip, user, reason, raw):
        ip = normalize_ip(ip)
        if not ip or is_ignored_ip(ip, self.cfg):
            return
        key = (ip, reason)
        now = time.time()
        ts = utc_now()
        with self._agg_lock:
            bucket = self._agg.get(key)
            if not bucket:
                self._agg[key] = {
                    "ip": ip,
                    "reason": reason,
                    "users": {user} if user else set(),
                    "count": 1,
                    "first_t": now,
                    "first_ts": ts,
                    "last_ts": ts,
                    "sample_raw": raw,
                }
            else:
                bucket["count"] += 1
                if user:
                    bucket["users"].add(user)
                bucket["last_ts"] = ts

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
            if is_ignored_ip(ip, self.cfg):
                return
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

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="ssh-flush").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                cmd = [
                    "journalctl", "-n", "0", "-f", "-o", "json",
                    "_SYSTEMD_UNIT=ssh.service", "+",
                    "_SYSTEMD_UNIT=sshd.service", "+",
                    "_SYSTEMD_UNIT=sshd@.service", "+",
                    "_COMM=sshd", "+",
                    "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su", "SYSLOG_IDENTIFIER=login",
                    "SYSLOG_IDENTIFIER=CRON", "SYSLOG_IDENTIFIER=crond", "SYSLOG_IDENTIFIER=crontab",
                    "SYSLOG_IDENTIFIER=useradd", "SYSLOG_IDENTIFIER=usermod", "SYSLOG_IDENTIFIER=userdel",
                    "SYSLOG_IDENTIFIER=passwd", "SYSLOG_IDENTIFIER=chpasswd",
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        entry = json.loads(line)
                        unit = journal_auth_source(entry)
                        msg = entry.get("MESSAGE") or ""
                        if isinstance(msg, list):
                            msg = bytes(msg).decode("utf-8", errors="replace")
                        self._parse_line(str(unit), str(msg))
                    except Exception:
                        continue
            except FileNotFoundError:
                self._tail_auth_file()
            except Exception:
                time.sleep(3)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()
            STOP_EVENT.wait(2)
        self._flush_buckets(force=True)

    @staticmethod
    def _split_auth_line(line):
        iso = re.match(r"^\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if iso:
            return iso.group(1), iso.group(2)
        traditional = re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$", line)
        if traditional:
            return traditional.group(1), traditional.group(2)
        return "auth", line

    def _tail_auth_file(self):
        path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
        if not os.path.exists(path):
            STOP_EVENT.wait(10)
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            inode = os.fstat(fh.fileno()).st_ino
            while not STOP_EVENT.is_set():
                line = fh.readline()
                if not line:
                    try:
                        if not os.path.exists(path) or os.stat(path).st_ino != inode:
                            return
                    except Exception:
                        return
                    STOP_EVENT.wait(1)
                    continue
                ident, parsed_msg = self._split_auth_line(line.strip())
                self._parse_line(ident, parsed_msg)


class AuditExecCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="audit-exec")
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

    def _run_audit_tail(self):
        path = "/var/log/audit/audit.log"
        pending = {}
        last_flush = time.time()

        def flush_pending(now_ts):
            for eid in list(pending.keys()):
                item = pending[eid]
                if now_ts - item["t"] >= 1.5:
                    pending.pop(eid, None)
                    self._emit_exec(item.get("exe"), item.get("cmdline"), item.get("pid"), item.get("uid"), item.get("ppid"), item.get("cwd"), item.get("raw", ""))

        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            inode = os.fstat(fh.fileno()).st_ino
            while not STOP_EVENT.is_set():
                line = fh.readline()
                now = time.time()
                if (now - last_flush >= 2 or len(pending) > 500) and pending:
                    flush_pending(now)
                    if len(pending) > 1000:
                        for eid in list(pending.keys())[:len(pending) - 500]:
                            pending.pop(eid, None)
                    last_flush = now
                if not line:
                    try:
                        if os.stat(path).st_ino != inode:
                            return
                    except Exception:
                        pass
                    STOP_EVENT.wait(0.5)
                    continue

                m_id = re.search(r"type=(\S+)\s+msg=audit\(([^)]+)\):\s*(.*)", line)
                if not m_id:
                    continue
                rtype, aid, body = m_id.group(1), m_id.group(2), m_id.group(3)
                if rtype == "SYSCALL" and ("sirena_exec" in body or "sirena_mod" in body):
                    exe_m = re.search(r'exe="([^"]+)"', body)
                    pid_m = re.search(r"\bpid=(\d+)", body)
                    ppid_m = re.search(r"\bppid=(\d+)", body)
                    uid_m = re.search(r"\buid=(\d+)", body)
                    pending[aid] = {
                        "t": time.time(),
                        "exe": exe_m.group(1) if exe_m else "",
                        "pid": int(pid_m.group(1)) if pid_m else None,
                        "ppid": int(ppid_m.group(1)) if ppid_m else None,
                        "uid": int(uid_m.group(1)) if uid_m else None,
                        "cmdline": "",
                        "cwd": "",
                        "raw": line.strip(),
                    }
                elif rtype == "EXECVE" and aid in pending:
                    args = re.findall(r'a\d+=("[^"]*"|\S+)', body)
                    pending[aid]["cmdline"] = " ".join(decode_audit_hex(a) for a in args)
                elif rtype == "PROCTITLE" and aid in pending and not pending[aid]["cmdline"]:
                    pt_m = re.search(r"proctitle=(\S+)", body)
                    if pt_m:
                        pending[aid]["cmdline"] = decode_audit_hex(pt_m.group(1))
                elif rtype == "CWD" and aid in pending:
                    cwd_m = re.search(r'cwd="([^"]+)"', body)
                    if cwd_m:
                        pending[aid]["cwd"] = cwd_m.group(1)

    def _run_proc_fallback(self):
        seen = set()
        try:
            for name in os.listdir("/proc"):
                if name.isdigit():
                    seen.add(int(name))
        except Exception:
            pass
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(3)
            current = set()
            try:
                for name in os.listdir("/proc"):
                    if not name.isdigit():
                        continue
                    pid = int(name)
                    current.add(pid)
                    if pid in seen:
                        continue
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as fh:
                            cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                        exe = ""
                        try:
                            exe = os.readlink(f"/proc/{pid}/exe")
                        except Exception:
                            pass
                        uid = None
                        ppid = None
                        try:
                            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
                                for ln in fh:
                                    if ln.startswith("Uid:"):
                                        uid = int(ln.split()[1])
                                    elif ln.startswith("PPid:"):
                                        ppid = int(ln.split()[1])
                        except Exception:
                            pass
                        self._emit_exec(exe, cmdline, pid, uid, ppid, "", f"proc pid={pid} exe={exe} cmd={cmdline}")
                    except Exception:
                        continue
            except Exception:
                pass
            seen = current

    def run(self):
        while not STOP_EVENT.is_set():
            if os.path.exists("/var/log/audit/audit.log") and os.access("/var/log/audit/audit.log", os.R_OK):
                try:
                    self._run_audit_tail()
                    continue
                except Exception:
                    pass
            self._run_proc_fallback()


class NetworkCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="network")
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

    def _read_listeners(self):
        out = {}
        try:
            res = subprocess.run(["ss", "-tulnpH"], capture_output=True, text=True, timeout=5)
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0]
                local_ip, local_port = self._parse_addr_port(parts[4])
                if not local_port:
                    continue
                proc, pid = self._parse_proc(" ".join(parts[6:]))
                out[(proto, local_ip or "*", local_port)] = (proc, pid, line.strip())
        except Exception:
            pass
        return out

    def _read_established(self):
        conns = {}
        try:
            res = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True, timeout=5)
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 6 or parts[1] != "ESTAB":
                    continue
                proto = parts[0]
                lip, lport = self._parse_addr_port(parts[4])
                rip, rport = self._parse_addr_port(parts[5])
                if not rip or is_ignored_ip(rip, self.cfg):
                    continue
                proc, pid = self._parse_proc(" ".join(parts[6:]))
                conns[(proto, rip, rport, lport, proc)] = (lip, pid, line.strip())
        except Exception:
            pass
        return conns

    def _tail_fail2ban(self):
        path = "/var/log/fail2ban.log"
        while not STOP_EVENT.is_set():
            if not os.path.exists(path):
                STOP_EVENT.wait(30)
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(0, os.SEEK_END)
                    inode = os.fstat(fh.fileno()).st_ino
                    while not STOP_EVENT.is_set():
                        line = fh.readline()
                        if not line:
                            try:
                                if not os.path.exists(path) or os.stat(path).st_ino != inode:
                                    break
                            except Exception:
                                break
                            STOP_EVENT.wait(2)
                            continue
                        m = re.search(r"\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)", line)
                        if m:
                            jail, action, ip = m.group(1), m.group(2), normalize_ip(m.group(3))
                            self.writer.emit({
                                "category": "firewall",
                                "event_type": "fail2ban_ban" if action == "Ban" else "fail2ban_unban",
                                "severity": "medium" if action == "Ban" else "info",
                                "title": f"Fail2ban {action}: {ip} ({jail})",
                                "summary": f"Jail: {jail}, IP: {ip}",
                                "src_ip": ip,
                                "process_name": "fail2ban",
                                "mitre_tactic": "Initial Access",
                                "mitre_technique": "T1110",
                                "details": {"jail": jail, "action": action},
                                "raw_log": line.strip(),
                            })
            except Exception:
                STOP_EVENT.wait(10)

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
            if now - seen.get(proc_name, 0) >= 60:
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
                b = wb.get(src)
                if not b or now - b["t"] > 60:
                    b = {"t": now, "count": 0, "emitted": False, "raw": s}
                    wb[src] = b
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
                        "count": b["count"],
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
        b = buckets.get(src)
        if not b or now - b["t"] > 60:
            b = {"t": now, "ports": set(), "count": 0, "emitted_scan": False, "emitted_burst": False, "raw": s}
            buckets[src] = b
        b["count"] += 1
        if dpt:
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
                "details": {"ports": sorted(b["ports"])[:30]},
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
                "details": {"ports": sorted(b["ports"])[:30]},
                "raw_log": b["raw"][:1500],
            })

    def _tail_kernel_drops(self):
        buckets = {}
        wg_buckets = {}
        segfault_seen = {}
        last_prune = time.time()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(["journalctl", "-k", "-n", "0", "-f", "-o", "cat"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    self._parse_kernel_line(line, buckets, wg_buckets, segfault_seen)
                    now = time.time()
                    if now - last_prune >= 60 or len(buckets) > 2000:
                        last_prune = now
                        for k in [k for k, v in buckets.items() if now - v["t"] > 120]:
                            buckets.pop(k, None)
                        for k in [k for k, v in wg_buckets.items() if now - v["t"] > 120]:
                            wg_buckets.pop(k, None)
                        for k in [k for k, t in segfault_seen.items() if now - t > 300]:
                            segfault_seen.pop(k, None)
            except Exception:
                STOP_EVENT.wait(10)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()

    def run(self):
        threading.Thread(target=self._tail_fail2ban, daemon=True, name="fail2ban").start()
        threading.Thread(target=self._tail_kernel_drops, daemon=True, name="kdrops").start()
        listen_base = self._read_listeners()
        estab_seen = set(self._read_established().keys())
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(5)
            cur_listen = self._read_listeners()
            for key, (proc, pid, raw) in cur_listen.items():
                if key not in listen_base:
                    proto, lip, lport = key
                    external = lip not in ("127.0.0.1", "::1") and not (lip or "").startswith("127.")
                    self.writer.emit({
                        "category": "network",
                        "event_type": "listen_added",
                        "severity": "high" if external else "low",
                        "title": f"Открыт новый порт {proto.upper()}/{lport}",
                        "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'} (PID {pid or '?'})",
                        "dst_ip": lip,
                        "dst_port": lport,
                        "pid": pid,
                        "process_name": proc,
                        "mitre_tactic": "Command and Control",
                        "mitre_technique": "T1571",
                        "details": {"protocol": proto, "external": external},
                        "raw_log": raw,
                    })
            for key, (proc, pid, raw) in listen_base.items():
                if key not in cur_listen:
                    proto, lip, lport = key
                    self.writer.emit({
                        "category": "network",
                        "event_type": "listen_removed",
                        "severity": "info",
                        "title": f"Закрыт порт {proto.upper()}/{lport}",
                        "summary": f"Адрес: {lip}:{lport}, процесс: {proc or 'неизвестно'}",
                        "dst_ip": lip,
                        "dst_port": lport,
                        "pid": pid,
                        "process_name": proc,
                        "raw_log": raw,
                    })
            listen_base = cur_listen

            cur_estab = self._read_established()
            for key, (lip, pid, raw) in cur_estab.items():
                if key not in estab_seen:
                    proto, rip, rport, lport, proc = key
                    direction = "in" if (lport is not None and lport < 32768 and (rport or 0) >= 1024) else "out"
                    self.writer.emit({
                        "category": "network",
                        "event_type": "net_connect",
                        "severity": "info",
                        "title": f"Внешнее подключение ({'входящее' if direction == 'in' else 'исходящее'}): {rip}",
                        "summary": f"{proto.upper()} {lip or '*'}:{lport} ↔ {rip}:{rport} ({proc or 'unknown'})",
                        "src_ip": rip if direction == "in" else lip,
                        "dst_ip": lip if direction == "in" else rip,
                        "src_port": rport if direction == "in" else lport,
                        "dst_port": lport if direction == "in" else rport,
                        "pid": pid,
                        "process_name": proc,
                        "details": {"direction": direction, "protocol": proto, "remote_ip": rip, "remote_port": rport},
                        "raw_log": raw,
                    })
            estab_seen = set(cur_estab.keys())


class FimCollector(threading.Thread):
    WATCH_PATTERNS = [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
        "/etc/ssh/sshd_config", "/etc/crontab", "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys", "/etc/cron.d/*", "/etc/systemd/system/*.service",
    ]
    CRITICAL_FILES = {"/etc/shadow", "/etc/sudoers", "/etc/passwd", "/etc/ssh/sshd_config"}

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="fim")
        self.writer = writer
        self.cfg = cfg

    def _snapshot(self):
        snap = {}
        for pattern in self.WATCH_PATTERNS:
            for path in glob.glob(pattern):
                if not os.path.isfile(path) or os.path.islink(path):
                    continue
                if "dementia-sirena" in path:
                    continue
                try:
                    h = hashlib.sha256()
                    with open(path, "rb") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            h.update(chunk)
                    st = os.stat(path)
                    snap[path] = (h.hexdigest(), int(st.st_mtime), st.st_size)
                except Exception:
                    continue
        return snap

    def run(self):
        baseline = self._snapshot()
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(15)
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


class DockerCollector(threading.Thread):
    INTERESTING = {"start", "stop", "die", "create", "destroy", "exec_create", "exec_start"}

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="docker")
        self.writer = writer
        self.cfg = cfg

    def run(self):
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["docker", "events", "--filter", "type=container", "--format", "{{json .}}"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    action = str(ev.get("Action") or ev.get("status") or "")
                    base_action = action.split(":", 1)[0]
                    if base_action not in self.INTERESTING:
                        continue
                    actor = ev.get("Actor") or {}
                    attrs = actor.get("Attributes") or {}
                    cname = attrs.get("name") or (ev.get("id") or "")[:12]
                    sev = "medium" if base_action in ("exec_create", "exec_start", "die") else "info"
                    self.writer.emit({
                        "category": "docker",
                        "event_type": "docker_event",
                        "severity": sev,
                        "title": f"Docker {base_action}: {cname}",
                        "summary": action[:240],
                        "process_name": "dockerd",
                        "mitre_tactic": "Execution" if "exec" in base_action else None,
                        "mitre_technique": "T1609" if "exec" in base_action else None,
                        "details": {"container": cname, "action": action, "image": attrs.get("image")},
                        "raw_log": line.strip(),
                    })
            except FileNotFoundError:
                STOP_EVENT.wait(60)
            except Exception:
                STOP_EVENT.wait(10)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()


class SystemdCollector(threading.Thread):
    CLAMAV_FOUND_RE = re.compile(r"^(?:[A-Z][a-z]{2}\s+\w+\s+\d+\s+[\d:]+\s+\d+\s*->\s*)?(/\S+):\s+([^\s]+)\s+FOUND\b")

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="systemd")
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

    def _tail_clamav(self):
        log_paths = ["/var/log/clamav/clamav.log", "/var/log/clamav/freshclam.log"]
        handles = {}
        while not STOP_EVENT.is_set():
            for p in log_paths:
                if p not in handles and os.path.isfile(p):
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.stat(p).st_ino)
                    except Exception:
                        pass
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_clamav_line(line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def _tail_clamav_journal(self):
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["journalctl", "-u", "clamav-daemon*", "-u", "clamd*", "-t", "clamd", "-t", "clamscan", "-n", "0", "-f", "-o", "cat"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    self._parse_clamav_line(line)
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()

    def run(self):
        threading.Thread(target=self._tail_clamav, daemon=True, name="clamav-file").start()
        threading.Thread(target=self._tail_clamav_journal, daemon=True, name="clamav-journal").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                proc = subprocess.Popen(
                    ["journalctl", "-t", "systemd", "-n", "0", "-f", "-o", "cat"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    s = line.strip()
                    if "dementia-sirena" in s:
                        continue
                    if any(k in s for k in ("Failed with result", "Entered failed state", "Started ", "Stopped ")):
                        failed = "failed" in s.lower()
                        self.writer.emit({
                            "category": "systemd",
                            "event_type": "systemd_event",
                            "severity": "medium" if failed else "info",
                            "title": "Сбой службы systemd" if failed else "Изменение состояния службы systemd",
                            "summary": s[:240],
                            "process_name": "systemd",
                            "raw_log": s,
                        })
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()


class WebWordPressCollector(threading.Thread):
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

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="web-wp")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record_agg(self, key, category, event_type, ip, title, detail, raw, threshold, severity, tactic, technique):
        if ip and is_ignored_ip(ip, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip,
                    "title": title, "samples": {detail} if detail else set(), "count": 1,
                    "threshold": threshold, "severity": severity, "tactic": tactic,
                    "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1
                if detail and len(b["samples"]) < 10:
                    b["samples"].add(detail)

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            now = time.time()
            ready = []
            with self._agg_lock:
                for k in list(self._agg.keys()):
                    if now - self._agg[k]["t"] >= 18:
                        ready.append(self._agg.pop(k))
            for item in ready:
                if item["count"] < item["threshold"]:
                    continue
                samples = sorted(item["samples"])[:6]
                self.writer.emit({
                    "category": item["category"],
                    "event_type": item["event_type"],
                    "severity": item["severity"],
                    "title": f"{item['title']} ({item['count']}x)",
                    "summary": f"IP {item['ip']} -> {', '.join(samples)}" if samples else f"IP {item['ip']}",
                    "src_ip": item["ip"],
                    "process_name": "web",
                    "mitre_tactic": item["tactic"],
                    "mitre_technique": item["technique"],
                    "count": item["count"],
                    "details": {"samples": samples},
                    "raw_log": item["raw"][:1500],
                })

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

    def _wp_fim_loop(self):
        baseline_files = {}
        baseline_uploads = {}
        first = True
        while not STOP_EVENT.is_set():
            cur_files = {}
            cur_uploads = {}
            for root_glob in self.WP_ROOT_GLOBS:
                for root in glob.glob(root_glob):
                    wp_cfg = os.path.join(root, "wp-config.php")
                    if not os.path.isfile(wp_cfg):
                        continue
                    watch_list = [wp_cfg, os.path.join(root, ".htaccess")]
                    watch_list.extend(glob.glob(os.path.join(root, "wp-content/themes/*/functions.php")))
                    for p in watch_list:
                        if os.path.isfile(p):
                            try:
                                with open(p, "rb") as fh:
                                    h = hashlib.sha256(fh.read()).hexdigest()
                                cur_files[p] = h
                            except Exception:
                                pass
                    uploads_dir = os.path.join(root, "wp-content", "uploads")
                    if os.path.isdir(uploads_dir):
                        for dirpath, _dirs, files in os.walk(uploads_dir):
                            for fn in files:
                                if fn.lower().endswith((".php", ".phtml", ".phar", ".php5")):
                                    full = os.path.join(dirpath, fn)
                                    cur_uploads[full] = True
            if not first:
                for p, h in cur_files.items():
                    if p in baseline_files and baseline_files[p] != h:
                        self.writer.emit({
                            "category": "wordpress", "event_type": "fim_modified", "severity": "critical",
                            "title": f"Изменён файл WordPress: {p}",
                            "summary": f"SHA-256 изменился ({baseline_files[p][:12]}… → {h[:12]}…)",
                            "file_path": p, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                            "raw_log": f"WP FIM MODIFIED {p}",
                        })
                for p in cur_uploads:
                    if p not in baseline_uploads:
                        self.writer.emit({
                            "category": "wordpress", "event_type": "wp_php_in_uploads", "severity": "critical",
                            "title": f"Обнаружен PHP-файл в wp-content/uploads: {os.path.basename(p)}",
                            "summary": f"Возможный веб-шелл WordPress: {p}",
                            "file_path": p, "mitre_tactic": "Persistence", "mitre_technique": "T1505.003",
                            "raw_log": f"WP UPLOAD PHP {p}",
                        })
            baseline_files = cur_files
            baseline_uploads = cur_uploads
            first = False
            STOP_EVENT.wait(30)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="web-flush").start()
        threading.Thread(target=self._wp_fim_loop, daemon=True, name="wp-fim").start()
        handles = {}
        while not STOP_EVENT.is_set():
            found = set()
            for pat in self.LOG_GLOBS:
                for p in glob.glob(pat):
                    if os.path.isfile(p):
                        found.add(p)
            for p in found:
                if p not in handles:
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.fstat(fh.fileno()).st_ino)
                    except Exception:
                        continue
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(300):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_log_line(line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(2)


class ServiceAuthCollector(threading.Thread):
    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="services-auth")
        self.writer = writer
        self.cfg = cfg
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "users": {user} if user else set(), "proc": proc_name, "title": title,
                    "count": 1, "threshold": threshold, "raw": raw,
                }
            else:
                b["count"] += 1
                if user:
                    b["users"].add(user)

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            now = time.time()
            ready = []
            with self._agg_lock:
                for k in list(self._agg.keys()):
                    if now - self._agg[k]["t"] >= 18:
                        ready.append(self._agg.pop(k))
            for item in ready:
                if item["count"] < item["threshold"]:
                    continue
                users = sorted(item["users"])[:8]
                self.writer.emit({
                    "category": item["category"],
                    "event_type": item["event_type"],
                    "severity": "high" if item["count"] >= item["threshold"] * 2 else "medium",
                    "title": f"{item['title']} ({item['count']}x)",
                    "summary": f"IP: {item['ip'] or 'local'}, пользователи: {', '.join(users) if users else '—'}",
                    "src_ip": item["ip"],
                    "username": users[0] if users else None,
                    "process_name": item["proc"],
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110",
                    "count": item["count"],
                    "details": {"users": users},
                    "raw_log": item["raw"][:1500],
                })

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

    def _tail_service_files(self):
        file_map = [
            ("/var/log/mongodb/mongod.log", "mongod"),
            ("/var/log/clickhouse-server/clickhouse-server.err.log", "clickhouse-server"),
            ("/var/log/vsftpd.log", "vsftpd"),
            ("/var/log/proftpd/proftpd.log", "proftpd"),
        ]
        handles = {}
        while not STOP_EVENT.is_set():
            for p, svc in file_map:
                if p not in handles and os.path.isfile(p):
                    try:
                        fh = open(p, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        handles[p] = (fh, os.stat(p).st_ino, svc)
                    except Exception:
                        pass
            for p in list(handles.keys()):
                fh, ino, svc = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_service_line(svc, line.strip())
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="svc-flush").start()
        threading.Thread(target=self._tail_service_files, daemon=True, name="svc-files").start()
        while not STOP_EVENT.is_set():
            proc = None
            try:
                cmd = [
                    "journalctl", "-n", "0", "-f", "-o", "json",
                    "-u", "postgresql*", "-u", "mysql*", "-u", "mariadb*", "-u", "redis*",
                    "-u", "mongod*", "-u", "mongodb*", "-u", "clickhouse-server*",
                    "-u", "vsftpd*", "-u", "proftpd*", "-u", "pure-ftpd*",
                    "-u", "postfix*", "-u", "dovecot*", "-u", "stalwart*",
                    "-t", "postfix/smtpd", "-t", "dovecot", "-t", "postgres", "-t", "mysqld", "-t", "redis-server",
                    "-t", "mongod", "-t", "clickhouse-server", "-t", "vsftpd", "-t", "proftpd", "-t", "pure-ftpd",
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                for line in proc.stdout:
                    if STOP_EVENT.is_set():
                        break
                    try:
                        entry = json.loads(line)
                        unit = entry.get("SYSLOG_IDENTIFIER") or entry.get("_SYSTEMD_UNIT") or ""
                        msg = entry.get("MESSAGE") or ""
                        if isinstance(msg, list):
                            msg = bytes(msg).decode("utf-8", errors="replace")
                        self._parse_service_line(str(unit), str(msg))
                    except Exception:
                        continue
            except Exception:
                STOP_EVENT.wait(15)
            finally:
                if proc and proc.poll() is None:
                    proc.terminate()
            STOP_EVENT.wait(5)


def _extract_ip_from_text(text):
    m_v4 = re.search(r"(?:from\s+|remote[_a-z]*[=:\s\"']+|client[_a-z]*[=:\s\"']+|peer[=:\s\"']+|ip[=:\s\"']+|rip=|\[)(\d{1,3}(?:\.\d{1,3}){3})\b", text, re.I)
    if m_v4:
        return normalize_ip(m_v4.group(1))
    m_v6 = re.search(r"\[([0-9a-fA-F:]{3,})\]", text)
    if m_v6:
        return normalize_ip(m_v6.group(1))
    m2 = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    return normalize_ip(m2.group(1)) if m2 else None


class _DockerLogMixin:
    def _discover_containers(self, pattern):
        try:
            out = subprocess.check_output(
                ["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"],
                stderr=subprocess.DEVNULL, text=True, timeout=10,
            )
        except Exception:
            return []
        found = []
        for raw in out.splitlines():
            parts = raw.split("\t")
            if len(parts) < 3:
                continue
            cid, name, image = parts[0].strip(), parts[1].strip(), parts[2].strip()
            if pattern.search(name) or pattern.search(image):
                found.append((cid, name, image))
        return found

    def _tail_container(self, cid, name, image, on_line, active_set):
        proc = None
        try:
            proc = subprocess.Popen(
                ["docker", "logs", "--since", "1s", "-f", cid],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
            for line in proc.stdout:
                if STOP_EVENT.is_set():
                    break
                on_line(name, image, line.strip())
        except Exception:
            pass
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
            active_set.discard(cid)


class VpnProxyCollector(threading.Thread, _DockerLogMixin):
    CONTAINER_RE = re.compile(r"(?:xray|vless|amnezia-?awg|wireguard|caddy|traefik|haproxy)", re.I)
    XRAY_LOG_GLOBS = ["/var/log/xray/*.log", "/opt/dementia-vless/*.log"]

    def __init__(self, writer, cfg, web_collector=None):
        super().__init__(daemon=True, name="vpn-proxy")
        self.writer = writer
        self.cfg = cfg
        self.web_collector = web_collector
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, proc_name, title, raw, threshold=5, severity="medium", tactic="Reconnaissance", technique="T1595"):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "proc": proc_name, "title": title, "count": 1, "threshold": threshold,
                    "severity": severity, "tactic": tactic, "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1

    def _flush_buckets(self, force=False):
        now = time.time()
        ready = []
        with self._agg_lock:
            for k in list(self._agg.keys()):
                if force or now - self._agg[k]["t"] >= 18:
                    ready.append(self._agg.pop(k))
        for item in ready:
            if item["count"] < item["threshold"]:
                continue
            sev = "high" if (item["severity"] == "high" or item["count"] >= item["threshold"] * 2) else item["severity"]
            self.writer.emit({
                "category": item["category"],
                "event_type": item["event_type"],
                "severity": sev,
                "title": f"{item['title']} ({item['count']}x)",
                "summary": f"IP: {item['ip'] or 'local'} — {item['raw'][:180]}",
                "src_ip": item["ip"],
                "process_name": item["proc"],
                "mitre_tactic": item["tactic"],
                "mitre_technique": item["technique"],
                "count": item["count"],
                "raw_log": item["raw"][:1500],
            })

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            self._flush_buckets()

    def _parse_vpn_line(self, service, line):
        s = (line or "").strip()
        if not s:
            return
        svc_l = (service or "").lower()
        s_l = s.lower()

        # Xray / VLESS + Reality
        if "xray" in svc_l or "vless" in svc_l:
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

    def _tail_xray_files(self):
        handles = {}
        while not STOP_EVENT.is_set():
            for pattern in self.XRAY_LOG_GLOBS:
                for p in glob.glob(pattern):
                    if p not in handles and os.path.isfile(p):
                        try:
                            fh = open(p, "r", encoding="utf-8", errors="replace")
                            fh.seek(0, os.SEEK_END)
                            handles[p] = (fh, os.stat(p).st_ino)
                        except Exception:
                            pass
            for p in list(handles.keys()):
                fh, ino = handles[p]
                try:
                    for _ in range(200):
                        line = fh.readline()
                        if not line:
                            break
                        self._parse_vpn_line("xray", line)
                    if not os.path.exists(p) or os.stat(p).st_ino != ino:
                        fh.close()
                        handles.pop(p, None)
                except Exception:
                    try:
                        fh.close()
                    except Exception:
                        pass
                    handles.pop(p, None)
            STOP_EVENT.wait(3)

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="vpn-flush").start()
        threading.Thread(target=self._tail_xray_files, daemon=True, name="xray-files").start()
        active = set()
        while not STOP_EVENT.is_set():
            for cid, name, image in self._discover_containers(self.CONTAINER_RE):
                if cid in active:
                    continue
                active.add(cid)
                threading.Thread(
                    target=self._tail_container,
                    args=(cid, name, image, lambda n, img, ln: self._parse_vpn_line(f"{n} {img}", ln), active),
                    daemon=True, name=f"vpn-{name[:16]}",
                ).start()
            STOP_EVENT.wait(30)


class DockerServiceLogsCollector(threading.Thread, _DockerLogMixin):
    CONTAINER_RE = re.compile(r"(?:stalwart|adguard|rustdesk|hbbs|hbbr|midnight|postgres|mysql|mariadb|redis|mongo|clickhouse)", re.I)

    def __init__(self, writer, cfg, service_collector=None):
        super().__init__(daemon=True, name="docker-svcs")
        self.writer = writer
        self.cfg = cfg
        self.service_collector = service_collector
        self._agg_lock = threading.Lock()
        self._agg = {}

    def _record(self, key, category, event_type, ip, user, proc_name, title, raw, threshold=5, severity="medium", tactic="Credential Access", technique="T1110"):
        ip_n = normalize_ip(ip) if ip else None
        if ip_n and is_ignored_ip(ip_n, self.cfg):
            return
        now = time.time()
        with self._agg_lock:
            b = self._agg.get(key)
            if not b:
                self._agg[key] = {
                    "t": now, "category": category, "event_type": event_type, "ip": ip_n,
                    "users": {user} if user else set(), "proc": proc_name, "title": title,
                    "count": 1, "threshold": threshold, "severity": severity,
                    "tactic": tactic, "technique": technique, "raw": raw,
                }
            else:
                b["count"] += 1
                if user:
                    b["users"].add(user)

    def _flush_buckets(self, force=False):
        now = time.time()
        ready = []
        with self._agg_lock:
            for k in list(self._agg.keys()):
                if force or now - self._agg[k]["t"] >= 18:
                    ready.append(self._agg.pop(k))
        for item in ready:
            if item["count"] < item["threshold"]:
                continue
            users = sorted(item["users"])[:8]
            sev = "high" if (item["severity"] == "high" or item["count"] >= item["threshold"] * 2) else item["severity"]
            self.writer.emit({
                "category": item["category"],
                "event_type": item["event_type"],
                "severity": sev,
                "title": f"{item['title']} ({item['count']}x)",
                "summary": f"IP: {item['ip'] or 'local'}" + (f", пользователи: {', '.join(users)}" if users else ""),
                "src_ip": item["ip"],
                "username": users[0] if users else None,
                "process_name": item["proc"],
                "mitre_tactic": item["tactic"],
                "mitre_technique": item["technique"],
                "count": item["count"],
                "details": {"users": users} if users else {},
                "raw_log": item["raw"][:1500],
            })

    def _flush_loop(self):
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(20)
            self._flush_buckets()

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

    def run(self):
        threading.Thread(target=self._flush_loop, daemon=True, name="dsvc-flush").start()
        active = set()
        while not STOP_EVENT.is_set():
            for cid, name, image in self._discover_containers(self.CONTAINER_RE):
                if cid in active:
                    continue
                active.add(cid)
                threading.Thread(
                    target=self._tail_container,
                    args=(cid, name, image, lambda n, img, ln: self._parse_container_line(f"{n} {img}", ln), active),
                    daemon=True, name=f"dsvc-{name[:16]}",
                ).start()
            STOP_EVENT.wait(30)


class DriftCollector(threading.Thread):
    """Отслеживает дрейф критичных списков: SSH authorized_keys, пользователи с shell/UID 0, systemd-юниты, cron."""

    def __init__(self, writer, cfg):
        super().__init__(daemon=True, name="drift")
        self.writer = writer
        self.cfg = cfg
        self.state_path = os.path.join(BASE_DIR, "drift_baseline.json")

    def _collect_ssh_keys(self):
        keys = {}
        paths = ["/root/.ssh/authorized_keys"]
        try:
            if os.path.isdir("/home"):
                for name in os.listdir("/home"):
                    paths.append(os.path.join("/home", name, ".ssh", "authorized_keys"))
        except Exception:
            pass
        for p in paths:
            if not os.path.isfile(p):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        parts = s.split()
                        if len(parts) >= 2:
                            digest = hashlib.sha256(parts[1].encode("utf-8", errors="ignore")).hexdigest()[:16]
                            comment = parts[2][:64] if len(parts) >= 3 else ""
                            keys[f"{p}:{digest}"] = f"{parts[0]} {comment}".strip()
            except Exception:
                pass
        return keys

    def _collect_users(self):
        users = {}
        nologin = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync")
        try:
            with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    parts = ln.strip().split(":")
                    if len(parts) < 7:
                        continue
                    uname, _, uid_s, _, _, home, shell = parts[:7]
                    try:
                        uid = int(uid_s)
                    except ValueError:
                        continue
                    if uid == 0 or (shell and shell not in nologin):
                        users[uname] = f"uid={uid} shell={shell} home={home}"
        except Exception:
            pass
        return users

    def _collect_systemd(self):
        units = {}
        base = "/etc/systemd/system"
        try:
            if os.path.isdir(base):
                for name in sorted(os.listdir(base)):
                    if not (name.endswith(".service") or name.endswith(".timer")):
                        continue
                    p = os.path.join(base, name)
                    if os.path.isfile(p):
                        try:
                            st = os.stat(p)
                            units[name] = f"size={st.st_size}"
                        except Exception:
                            units[name] = "present"
        except Exception:
            pass
        return units

    def _collect_cron(self):
        jobs = {}
        sources = ["/etc/crontab"]
        for d in ("/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"):
            if os.path.isdir(d):
                try:
                    for name in sorted(os.listdir(d)):
                        p = os.path.join(d, name)
                        if os.path.isfile(p):
                            sources.append(p)
                except Exception:
                    pass
        for p in sources:
            if not os.path.isfile(p):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        digest = hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]
                        jobs[f"{p}:{digest}"] = s[:180]
            except Exception:
                pass
        return jobs

    def _snapshot(self):
        return {
            "ssh_keys": self._collect_ssh_keys(),
            "users": self._collect_users(),
            "systemd": self._collect_systemd(),
            "cron": self._collect_cron(),
        }

    def _load_baseline(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return None

    def _save_baseline(self, snap):
        try:
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f, ensure_ascii=False)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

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
            added = [f"{k} ({new_map[k]})" for k in new_map if k not in old_map]
            removed = [f"{k} ({old_map[k]})" for k in old_map if k not in new_map]
            if not added and not removed:
                continue
            parts = []
            if added:
                parts.append(f"добавлено: {len(added)}")
            if removed:
                parts.append(f"удалено: {len(removed)}")
            self.writer.emit({
                "category": cat,
                "event_type": ev_type,
                "severity": sev if added else "low",
                "title": f"{title} ({', '.join(parts)})",
                "summary": "; ".join((added[:3] + [f"-{x}" for x in removed[:2]]))[:300],
                "mitre_tactic": tactic,
                "mitre_technique": tech,
                "details": {"drift_kind": key, "added": added[:20], "removed": removed[:20]},
                "raw_log": json.dumps({"added": added[:10], "removed": removed[:10]}, ensure_ascii=False)[:1500],
            })

    def run(self):
        prev = self._load_baseline()
        if prev is None:
            prev = self._snapshot()
            self._save_baseline(prev)
        while not STOP_EVENT.is_set():
            STOP_EVENT.wait(60)
            if STOP_EVENT.is_set():
                break
            try:
                cur = self._snapshot()
                self._diff_and_emit(prev, cur)
                if cur != prev:
                    self._save_baseline(cur)
                prev = cur
            except Exception:
                pass


def handle_sig(signum, frame):
    STOP_EVENT.set()


def main():
    os.makedirs(BASE_DIR, exist_ok=True)
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)
    cfg = load_config()
    mods = cfg.get("modules", {})
    writer = EventWriter()

    threads = []
    web_collector = WebWordPressCollector(writer, cfg) if mods.get("web", True) else None
    svc_collector = ServiceAuthCollector(writer, cfg) if mods.get("services", True) else None
    if mods.get("ssh", True):
        threads.append(SshAuthCollector(writer, cfg))
    if mods.get("auditd", True):
        threads.append(AuditExecCollector(writer, cfg))
    if mods.get("network", True):
        threads.append(NetworkCollector(writer, cfg))
    if mods.get("fim", True):
        threads.append(FimCollector(writer, cfg))
    if mods.get("docker", True):
        threads.append(DockerCollector(writer, cfg))
    if mods.get("systemd", True):
        threads.append(SystemdCollector(writer, cfg))
    if web_collector is not None:
        threads.append(web_collector)
    if svc_collector is not None:
        threads.append(svc_collector)
    if mods.get("vpn", True):
        threads.append(VpnProxyCollector(writer, cfg, web_collector=web_collector))
    if mods.get("docker_logs", True):
        threads.append(DockerServiceLogsCollector(writer, cfg, service_collector=svc_collector))
    if mods.get("fim", True) or mods.get("ssh", True):
        threads.append(DriftCollector(writer, cfg))

    for t in threads:
        t.start()

    writer.emit({
        "category": "systemd",
        "event_type": "agent_started",
        "severity": "info",
        "title": "Агент Сирена запущен",
        "summary": f"Хост: {socket.gethostname()}, активные модули: {', '.join(k for k, v in mods.items() if v)}",
        "process_name": "dementia-sirena",
    })

    while not STOP_EVENT.is_set():
        STOP_EVENT.wait(5)
    writer.flush_state()


if __name__ == "__main__":
    main()
