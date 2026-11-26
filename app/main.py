from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, Response
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash
from cryptography.fernet import Fernet, InvalidToken

import sqlite3
import os
import hmac
import hashlib
import ipaddress
import secrets
import uuid
import base64
import json
import requests
import subprocess
import shlex
import shutil
import re
from datetime import datetime, timezone, timedelta

APP_DIR = "/opt/relay-manager"
CONFIG_DIR = os.path.join(APP_DIR, "config")
DB_PATH = os.path.join(APP_DIR, "data", "relay.db")
ADMIN_TOKEN_PATH = os.path.join(APP_DIR, "config", "api-token")
ADMIN_PASSWORD_PATH = os.path.join(APP_DIR, "config", "admin-password.hash")
SESSION_SECRET_PATH = os.path.join(APP_DIR, "config", "session-secret")
NYANPASS_COMMAND_PATH = os.path.join(APP_DIR, "config", "nyanpass-install-command")
SYSTEM_SETTINGS_PATH = os.path.join(APP_DIR, "config", "system-settings.json")
PROBE_TOKEN_PATH = os.path.join(APP_DIR, "config", "probe-token")
MANAGER_URL = os.environ.get("RELAY_MANAGER_URL", "https://rm.cocozf.com").rstrip("/")
OFFLINE_AFTER_SECONDS = 90

app = Flask(__name__, template_folder=os.path.join(APP_DIR, "templates"), static_folder=os.path.join(APP_DIR, "static"))

def read_secret(path):
    with open(path, "r", encoding="utf-8") as f:
        value = f.read().strip()
    if not value:
        raise RuntimeError(f"Secret file is empty: {path}")
    return value

def load_probe_token():
    return read_secret(PROBE_TOKEN_PATH)

def probe_api_authorized():
    supplied = get_bearer_token()
    if not supplied:
        return False
    try:
        expected = load_probe_token()
    except Exception:
        return False
    return hmac.compare_digest(supplied, expected)

SESSION_SECRET = read_secret(SESSION_SECRET_PATH)
ADMIN_TOKEN = read_secret(ADMIN_TOKEN_PATH)
app.secret_key = SESSION_SECRET
fernet_key = base64.urlsafe_b64encode(hashlib.sha256(SESSION_SECRET.encode()).digest())
TOKEN_CIPHER = Fernet(fernet_key)

# Update Panel (GitHub Private): standalone module, optional. A registration
# error must never break the existing panel features.
try:
    from app.update_panel import init_update_panel
except ImportError:
    from update_panel import init_update_panel
try:
    # Hooks resolve lazily: create_notification/log_activity are defined below.
    init_update_panel(
        app, cipher=TOKEN_CIPHER, app_dir=APP_DIR, config_dir=CONFIG_DIR,
        notifier=lambda t, m, l="info": create_notification(t, m, l),
        activity_logger=lambda e, m, l="INFO": log_activity(e, m, l),
    )
except Exception as _update_panel_error:
    app.logger.warning("Update Panel disabled: %s", _update_panel_error)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

class AdminUser(UserMixin):
    id = "admin"

@login_manager.user_loader
def load_user(user_id):
    return AdminUser() if user_id == "admin" else None

def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn

def utcnow():
    return datetime.now(timezone.utc).isoformat()

def refresh_offline_statuses(sync_dns=False):
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)
    conn = db()
    changed = [r[0] for r in conn.execute("""
        SELECT id FROM servers
        WHERE status = 'ONLINE'
          AND last_seen IS NOT NULL
          AND last_seen < ?
    """, (cutoff.isoformat(),)).fetchall()]
    if changed:
        conn.executemany(
            "UPDATE servers SET status='OFFLINE', updated_at=? WHERE id=?",
            [(utcnow(), sid) for sid in changed]
        )
        conn.commit()
    conn.close()
    if changed:
        try:
            conn2 = db()
            for sid in changed:
                rr = conn2.execute("SELECT name,current_ip FROM servers WHERE id=?", (sid,)).fetchone()
                if rr:
                    log_activity("VPS_OFFLINE", f"{rr['name']} đã offline - {rr['current_ip'] or '-'}", "WARN", sid)
                    create_notification("VPS offline", f"{rr['name']} đã mất heartbeat quá 90 giây", "warning")
            conn2.close()
        except Exception:
            pass
    if sync_dns:
        for sid in changed:
            try:
                sync_dns_for_server(sid)
            except Exception as e:
                try:
                    conn3 = db()
                    rr = conn3.execute("SELECT name FROM servers WHERE id=?", (sid,)).fetchone()
                    conn3.close()
                    name = rr["name"] if rr else f"VPS {sid}"
                    log_activity(
                        "DNS_SYNC_ERROR",
                        f"{name}: đồng bộ DNS khi OFFLINE lỗi: {str(e)[:220]}",
                        "ERROR",
                        sid
                    )
                except Exception:
                    pass
    return changed

def load_admin_password_hash():
    return read_secret(ADMIN_PASSWORD_PATH)

def load_nyanpass_command():
    if not os.path.exists(NYANPASS_COMMAND_PATH):
        return ""
    with open(NYANPASS_COMMAND_PATH, "r", encoding="utf-8") as f:
        return f.read().strip()

def nyanpass_command_for_server(row):
    """
    Default/legacy keeps the global Settings Nyanpass command.
    Independent groups use only their own command.
    Empty independent-group command means: install Relay Agent only, no Nyanpass.
    """
    group_name = str(row["group_name"] or "Default").strip() if "group_name" in row.keys() else "Default"
    profile = get_group_dns_profile(group_name)
    if str(profile.get("dns_mode") or "legacy").lower() == "legacy":
        return load_nyanpass_command()
    return str(profile.get("nyanpass_command") or "").strip()


def save_nyanpass_command(command):
    os.makedirs(os.path.dirname(NYANPASS_COMMAND_PATH), exist_ok=True)
    with open(NYANPASS_COMMAND_PATH, "w", encoding="utf-8") as f:
        f.write(command.strip() + ("\n" if command.strip() else ""))
    os.chmod(NYANPASS_COMMAND_PATH, 0o600)

def encrypt_text(value):
    return TOKEN_CIPHER.encrypt(value.encode()).decode() if value else ""

def decrypt_text(value):
    if not value:
        return ""
    try:
        return TOKEN_CIPHER.decrypt(value.encode()).decode()
    except InvalidToken:
        return ""

def default_settings():
    return {
        "panel_name": "Relay Manager",
        "panel_url": MANAGER_URL,
        "cf_zone": "",
        "cf_hostname": "",
        "cf_proxied": False,
        "cf_auto_dns": False,
        "cf_token_enc": "",
        "dns_ttl": 60,
        "china_probe_enabled": False,
        "china_probe_fail_threshold": 3,
        "china_probe_recover_threshold": 3,
        "china_probe_port": 0,
        "china_probe_auto_ports": "443,80,22",
        "china_target_pool_enabled": False,
        "china_target_mode": "auto",
        "china_target_pool": "",
        "china_target_pool_v4": "",
        "china_target_pool_v6": "",
        "china_target_interval": 15,
        "china_target_timeout": 3,
        "china_target_fail_threshold": 3,
        "china_target_recover_threshold": 2,
        "china_target_stale_seconds": 120,
        # V8.9.6.2 hard safety master. OFF by default: traffic rotation and monthly reboot
        # cannot change DNS/network until the administrator explicitly enables it.
        "new_dns_pool_controller_enabled": True,
        # Operator switch: only suppress NEW OFFLINE -> replacement handoffs.
        # Existing handoffs, China/IP safety and traffic policy remain independent.
        "dns_auto_failover_enabled": True,
        "traffic_rotation_master_enabled": False,
        # V8.9.9.26 traffic accounting/reset control. Fixed operator timezone:
        # Vietnam (Asia/Ho_Chi_Minh, UTC+7). No DNS action is performed here.
        "traffic_data_check_enabled": False,
        "traffic_reset_day": 1,
        "traffic_reset_time": "11:00",
        "traffic_reset_grace_minutes": 30,
    }

# Cached at startup - process identity for health check verification
_APP_VERSION_CACHED = None
_APP_STARTED_AT = None

def read_app_version():
    """Return cached version set at process start, never re-read from disk."""
    return _APP_VERSION_CACHED or "v8.9.9.65"

def _init_app_version():
    """Cache version once at startup. Bug 4 fix: VERSION from disk must not change running process identity."""
    global _APP_VERSION_CACHED, _APP_STARTED_AT
    try:
        with open(os.path.join(APP_DIR, "VERSION"), "r", encoding="utf-8") as f:
            value = f.read().strip()
        _APP_VERSION_CACHED = value or "v8.9.9.65"
    except Exception:
        _APP_VERSION_CACHED = "v8.9.9.65"
    # Sub-second precision: the updater compares this against the restart time,
    # and int truncation could make a fresh process look older than the restart.
    _APP_STARTED_AT = round(datetime.now(timezone.utc).timestamp(), 6)

_init_app_version()

def load_settings():
    data = default_settings()
    if os.path.exists(SYSTEM_SETTINGS_PATH):
        try:
            with open(SYSTEM_SETTINGS_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                data.update(saved)
        except Exception:
            pass
    data["panel_name"] = data.get("panel_name") or "Relay Manager"
    data["panel_url"] = (data.get("panel_url") or MANAGER_URL).rstrip("/")
    data["cf_token"] = decrypt_text(data.get("cf_token_enc", ""))
    # V8.9.9.26: Legacy Auto DNS is permanently retired.
    # DNS Pool Controller is the only automatic DNS owner.
    data["cf_auto_dns"] = False
    try:
        data["dns_ttl"] = int(data.get("dns_ttl", 60) or 60)
    except Exception:
        data["dns_ttl"] = 60

    # V8.9.5.3 migration: split historical combined China target pool into
    # dedicated IPv4 / IPv6 pools without losing the user's existing targets.
    if not str(data.get("china_target_pool_v4") or "").strip() and not str(data.get("china_target_pool_v6") or "").strip():
        old_pool=str(data.get("china_target_pool") or "").strip()
        if old_pool:
            v4_lines=[]; v6_lines=[]
            for raw in old_pool.splitlines():
                line=raw.strip()
                if not line or line.startswith("#"):
                    continue
                host=line
                if "|" in line:
                    host=line.rsplit("|",1)[0].strip()
                try:
                    fam=ipaddress.ip_address(host).version
                except Exception:
                    continue
                (v6_lines if fam==6 else v4_lines).append(line)
            data["china_target_pool_v4"]="\n".join(v4_lines)
            data["china_target_pool_v6"]="\n".join(v6_lines)
    return data

def save_settings(values, token_plain=""):
    values = dict(values or {})
    values["cf_auto_dns"] = False
    current = load_settings()
    saved = default_settings()
    saved.update(current)
    saved.update(values)
    if token_plain.strip():
        saved["cf_token_enc"] = encrypt_text(token_plain.strip())
    saved.pop("cf_token", None)
    with open(SYSTEM_SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(saved, f, ensure_ascii=False, indent=2)
    os.chmod(SYSTEM_SETTINGS_PATH, 0o600)

def enqueue_remote_job(server_id, action, batch_id=None):
    action=(action or "").strip().upper()
    if action not in ("TEST_SSH","INSTALL","UPDATE_AGENT","REBOOT"):
        raise ValueError("Loại job không hợp lệ.")

    conn=db()
    try:
        row=conn.execute("SELECT id,name FROM servers WHERE id=?",(server_id,)).fetchone()
        if not row:
            raise ValueError("Không tìm thấy VPS.")

        # Only one PENDING/RUNNING remote action is allowed per VPS.
        existing=conn.execute("""
            SELECT id,status,action FROM remote_jobs
            WHERE server_id=? AND status IN ('PENDING','RUNNING')
            ORDER BY id DESC LIMIT 1
        """,(server_id,)).fetchone()

        if existing:
            # Do not duplicate or change the existing job. Attach it to this
            # batch together with what the admin requested. If requested_action
            # differs from existing.action, the batch API exposes BUSY.
            if batch_id:
                conn.execute("""
                    INSERT OR IGNORE INTO remote_job_batches(
                        batch_id,job_id,requested_action,created_at
                    ) VALUES(?,?,?,?)
                """,(batch_id,existing["id"],action,utcnow()))
                conn.commit()
            return existing["id"], False

        now=utcnow()
        conn.execute("""
            INSERT INTO remote_jobs(server_id,action,status,batch_id,created_at)
            VALUES(?,?,'PENDING',?,?)
        """,(server_id,action,batch_id,now))
        job_id=conn.execute("SELECT last_insert_rowid()").fetchone()[0]

        if batch_id:
            conn.execute("""
                INSERT OR IGNORE INTO remote_job_batches(
                    batch_id,job_id,requested_action,created_at
                ) VALUES(?,?,?,?)
            """,(batch_id,job_id,action,now))

        conn.commit()
        return job_id, True
    finally:
        conn.close()


def log_remote_install(server, status, exit_code=None, stdout="", stderr=""):
    conn = db()
    try:
        conn.execute("""
            INSERT INTO remote_install_logs(
                server_id, server_name, status, exit_code, stdout, stderr, created_at
            ) VALUES(?,?,?,?,?,?,?)
        """, (
            server["id"] if server else None,
            server["name"] if server else "",
            status, exit_code, stdout or "", stderr or "", utcnow()
        ))
        log_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.commit()
        return log_id
    finally:
        conn.close()

def log_activity(event_type, message, level="INFO", server_id=None):
    try:
        conn = db()
        conn.execute(
            "INSERT INTO activity_logs(level,event_type,message,server_id,created_at) VALUES(?,?,?,?,?)",
            (level, event_type, message, server_id, utcnow())
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

def create_notification(title, message, level="info"):
    try:
        conn = db()
        conn.execute(
            "INSERT INTO notifications(title,message,level,is_read,created_at) VALUES(?,?,?,?,?)",
            (title, message, level, 0, utcnow())
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

def system_stats():
    import shutil as _shutil
    load1 = load5 = load15 = 0.0
    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        pass
    mem_total = mem_avail = 0
    try:
        with open("/proc/meminfo","r",encoding="utf-8") as f:
            vals={}
            for line in f:
                k,v = line.split(":",1)
                vals[k]=int(v.strip().split()[0]) * 1024
        mem_total = vals.get("MemTotal",0)
        mem_avail = vals.get("MemAvailable",0)
    except Exception:
        pass
    disk = _shutil.disk_usage("/")
    mem_used = max(0, mem_total - mem_avail)
    return {
        "load1": round(load1,2),
        "ram_used": mem_used,
        "ram_total": mem_total,
        "ram_pct": round((mem_used/mem_total*100),1) if mem_total else 0,
        "disk_used": disk.used,
        "disk_total": disk.total,
        "disk_pct": round((disk.used/disk.total*100),1) if disk.total else 0,
    }

def human_since(value):
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    except Exception:
        return "-"
    sec = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    if sec < 60:
        return f"{sec} giây trước"
    if sec < 3600:
        return f"{sec // 60} phút trước"
    if sec < 86400:
        return f"{sec // 3600} giờ trước"
    return f"{sec // 86400} ngày trước"

def human_duration_from(value):
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    except Exception:
        return "-"
    sec = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d} ngày {h} giờ {m} phút"
    if h:
        return f"{h} giờ {m} phút"
    return f"{m} phút"

def host_uptime_text():
    try:
        sec = int(float(open("/proc/uptime", "r", encoding="utf-8").read().split()[0]))
    except Exception:
        return "-"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d} ngày {h} giờ {m} phút" if d else f"{h} giờ {m} phút"

@app.template_filter("since")
def since_filter(v):
    return human_since(v)

@app.template_filter("duration")
def duration_filter(v):
    return human_duration_from(v)

def fmt_bytes(n):
    try:
        n=float(n)
    except Exception:
        return "-"
    for u in ["B","KB","MB","GB","TB"]:
        if n < 1024 or u=="TB":
            return f"{n:.1f}{u}"
        n/=1024

@app.template_filter("bytes")
def bytes_filter(n):
    return fmt_bytes(n)

def ssh_key_dir():
    p=os.path.join(CONFIG_DIR,"ssh-keys")
    os.makedirs(p, mode=0o700, exist_ok=True)
    return p

def ssh_key_path(filename):
    return os.path.join(ssh_key_dir(), filename)

def normalize_private_key_bytes(raw):
    """
    Make pasted/uploaded private keys safe for OpenSSH tools without altering
    the cryptographic payload:
    - strips UTF-8 BOM
    - normalizes CRLF/CR to LF
    - removes blank whitespace outside the key
    - guarantees exactly one trailing newline
    """
    if raw is None:
        return b""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    raw = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    raw = raw.strip(b" \t\n") + b"\n"
    return raw

def ssh_public_from_private(path, with_error=False):
    try:
        p=subprocess.run(
            ["ssh-keygen","-y","-f",path],
            capture_output=True,text=True,timeout=15,
            stdin=subprocess.DEVNULL
        )
        public = p.stdout.strip() if p.returncode == 0 else ""
        error = (p.stderr or "").strip()
        return (public, error) if with_error else public
    except Exception as e:
        return ("", str(e)) if with_error else ""

def normalize_public_key(value):
    parts=(value or "").strip().split()
    return " ".join(parts[:2]) if len(parts)>=2 else (value or "").strip()

def ssh_fingerprint(path):
    try:
        pub=ssh_public_from_private(path)
        if not pub:
            return ""
        p=subprocess.run(["ssh-keygen","-lf","-"],input=pub+"\n",capture_output=True,text=True,timeout=10)
        return p.stdout.strip() if p.returncode==0 else ""
    except Exception:
        return ""

# V8.8.0: remote SSH always prefers latest current_ip; ssh_host is fallback only.
def ssh_exec_server(server, command, timeout=30, require_root=True):
    """
    Execute a command on a managed VPS.

    Auto privilege mode:
    - SSH user already root -> run directly.
    - Non-root user with passwordless sudo -> run command via sudo -n bash -lc.
    - Non-root user without passwordless sudo -> return a clear SUDO_REQUIRED error.

    require_root=False is available for harmless identity/probe commands.
    """
    host=(server["current_ip"] or server["ssh_host"] or "").strip()
    user=(server["ssh_user"] or "root").strip()
    port=int(server["ssh_port"] or 22)
    auth=(server["ssh_auth_type"] or "key").strip().lower() if "ssh_auth_type" in server.keys() else "key"
    if not host:
        return 2,"","VPS chưa có SSH Host/IP."
    if auth == "none":
        return 2,"","VPS đang bỏ qua SSH. Hãy chọn SSH Key hoặc Mật khẩu trước khi Test/Cài từ xa."

    base=["ssh","-p",str(port),"-o","StrictHostKeyChecking=accept-new","-o","ConnectTimeout=15"]
    run_env=None
    if auth=="password":
        password=decrypt_text(server["ssh_password_enc"] or "") if "ssh_password_enc" in server.keys() else ""
        if not password:
            return 2,"","VPS chưa lưu mật khẩu SSH."
        if not shutil.which("sshpass"):
            return 2,"","Relay Manager chưa cài sshpass."
        prefix=["sshpass","-e"]+base+[
            "-o","PreferredAuthentications=password","-o","PubkeyAuthentication=no",
            f"{user}@{host}"
        ]
        run_env=os.environ.copy()
        run_env["SSHPASS"]=password
    else:
        key_id=server["ssh_key_id"] if "ssh_key_id" in server.keys() else None
        if not key_id:
            return 2,"","VPS chưa chọn SSH Key."
        conn=db(); key=conn.execute("SELECT * FROM ssh_keys WHERE id=?",(key_id,)).fetchone(); conn.close()
        if not key:
            return 2,"","SSH Key không tồn tại."
        path=ssh_key_path(key["filename"])
        if not os.path.isfile(path):
            return 2,"","Không tìm thấy Private Key."
        prefix=base+["-i",path,"-o","IdentitiesOnly=yes","-o","BatchMode=yes",f"{user}@{host}"]

    def _remote(remote_command, call_timeout, retry_timeout=True):
        attempts=2 if retry_timeout else 1
        for attempt in range(1,attempts+1):
            try:
                p=subprocess.run(
                    prefix+[remote_command],
                    capture_output=True,
                    text=True,
                    timeout=call_timeout,
                    env=run_env
                )
                return p.returncode,p.stdout,p.stderr
            except subprocess.TimeoutExpired:
                if attempt < attempts:
                    time.sleep(2)
                    continue
                return 124,"",f"SSH timeout sau {attempts} lần thử."
            except Exception as e:
                return 2,"",str(e)

    if not require_root:
        return _remote(command, timeout)

    # One non-interactive probe determines whether the session is already root
    # or can become root without a sudo password prompt.
    marker="__RELAY_PRIV__"
    probe=(
        'if [ "$(id -u)" -eq 0 ]; then '
        f'printf "{marker}ROOT\\n"; '
        'elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then '
        f'printf "{marker}SUDO\\n"; '
        'else '
        f'printf "{marker}DENIED\\n"; '
        'fi'
    )
    rc,out,err=_remote(probe,min(timeout,30),retry_timeout=True)
    if rc != 0:
        return rc,out,err

    privilege=""
    for line in (out or "").splitlines():
        if line.startswith(marker):
            privilege=line[len(marker):].strip()
    if privilege=="ROOT":
        return _remote(command,timeout)
    if privilege=="SUDO":
        # Pass the original command through stdin to root bash. This avoids
        # fragile nested shell quoting for long installer commands.
        root_wrapper="sudo -n sh -c 'if command -v bash >/dev/null 2>&1; then exec bash -s; else exec sh -s; fi'"
        try:
            p=subprocess.run(
                prefix+[root_wrapper],
                input=command+"\n",
                capture_output=True,text=True,timeout=timeout,env=run_env
            )
            return p.returncode,p.stdout,p.stderr
        except subprocess.TimeoutExpired:
            return 124,"","SSH/root command timeout."
        except Exception as e:
            return 2,"",str(e)

    return 126,"","SUDO_REQUIRED: SSH thành công nhưng user không phải root và không có sudo không cần mật khẩu."

def get_panel_url():
    return load_settings()["panel_url"]

@app.context_processor
def inject_globals():
    cfg = load_settings()
    return {
        "panel_name": cfg["panel_name"],
        "panel_url": cfg["panel_url"],
        "now_vn": (datetime.now(timezone.utc) + timedelta(hours=7)).strftime("%Y-%m-%d %H:%M:%S"),
        "system_uptime_text": host_uptime_text(),
        "app_version": read_app_version(),
    }

def get_bearer_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[7:].strip() or None

def admin_api_authorized():
    supplied = get_bearer_token()
    return bool(supplied and hmac.compare_digest(supplied, ADMIN_TOKEN))

def encrypt_agent_token(token):
    return TOKEN_CIPHER.encrypt(token.encode()).decode()

def decrypt_agent_token(value):
    if not value:
        return None
    try:
        return TOKEN_CIPHER.decrypt(value.encode()).decode()
    except InvalidToken:
        return None

def safe_add_column(conn, table, column, ddl):
    """Idempotent ALTER TABLE helper; safe if manager + monitor boot together."""
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column in cols:
        return
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")
    except sqlite3.OperationalError as e:
        if "duplicate column name" not in str(e).lower():
            raise

def ensure_schema():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_uuid TEXT NOT NULL UNIQUE,
            name TEXT,
            current_ip TEXT,
            previous_ip TEXT,
            relay_port INTEGER DEFAULT 443,
            status TEXT DEFAULT 'NEW',
            fail_count INTEGER DEFAULT 0,
            success_count INTEGER DEFAULT 0,
            last_seen TEXT,
            cloudflare_record_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            agent_token_hash TEXT,
            agent_token_enc TEXT
        )
    """)
    safe_add_column(conn, "servers", "agent_token_hash", "agent_token_hash TEXT")
    safe_add_column(conn, "servers", "agent_token_enc", "agent_token_enc TEXT")
    safe_add_column(conn, "servers", "china_status", "china_status TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "china_fail_count", "china_fail_count INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_success_count", "china_success_count INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_last_check", "china_last_check TEXT")
    safe_add_column(conn, "servers", "china_last_latency_ms", "china_last_latency_ms INTEGER")
    safe_add_column(conn, "servers", "china_probe_note", "china_probe_note TEXT")
    safe_add_column(conn, "servers", "china_check_enabled", "china_check_enabled INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_probe_port", "china_probe_port INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_good_port", "china_good_port INTEGER")
    safe_add_column(conn, "servers", "china_recover_count", "china_recover_count INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_status", "china_outbound_status TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "china_outbound_fail_count", "china_outbound_fail_count INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_recover_count", "china_outbound_recover_count INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_last_check", "china_outbound_last_check TEXT")
    safe_add_column(conn, "servers", "china_outbound_latency_ms", "china_outbound_latency_ms INTEGER")
    safe_add_column(conn, "servers", "china_outbound_target", "china_outbound_target TEXT")
    safe_add_column(conn, "servers", "china_outbound_note", "china_outbound_note TEXT")
    # V8.9.5.0: IPv6 China Check state is fully independent from IPv4.
    safe_add_column(conn, "servers", "china_status_v6", "china_status_v6 TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "china_fail_count_v6", "china_fail_count_v6 INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_success_count_v6", "china_success_count_v6 INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_last_check_v6", "china_last_check_v6 TEXT")
    safe_add_column(conn, "servers", "china_last_latency_ms_v6", "china_last_latency_ms_v6 INTEGER")
    safe_add_column(conn, "servers", "china_probe_note_v6", "china_probe_note_v6 TEXT")
    safe_add_column(conn, "servers", "china_good_port_v6", "china_good_port_v6 INTEGER")
    safe_add_column(conn, "servers", "china_recover_count_v6", "china_recover_count_v6 INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_status_v6", "china_outbound_status_v6 TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "china_outbound_fail_count_v6", "china_outbound_fail_count_v6 INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_recover_count_v6", "china_outbound_recover_count_v6 INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "china_outbound_last_check_v6", "china_outbound_last_check_v6 TEXT")
    safe_add_column(conn, "servers", "china_outbound_latency_ms_v6", "china_outbound_latency_ms_v6 INTEGER")
    safe_add_column(conn, "servers", "china_outbound_target_v6", "china_outbound_target_v6 TEXT")
    safe_add_column(conn, "servers", "china_outbound_note_v6", "china_outbound_note_v6 TEXT")
    safe_add_column(conn, "servers", "group_name", "group_name TEXT DEFAULT 'Default'")
    safe_add_column(conn, "servers", "ssh_host", "ssh_host TEXT")
    safe_add_column(conn, "servers", "ssh_user", "ssh_user TEXT DEFAULT 'root'")
    safe_add_column(conn, "servers", "ssh_port", "ssh_port INTEGER DEFAULT 22")
    safe_add_column(conn, "servers", "ssh_key_id", "ssh_key_id INTEGER")
    safe_add_column(conn, "servers", "ssh_auth_type", "ssh_auth_type TEXT DEFAULT 'key'")
    safe_add_column(conn, "servers", "ssh_password_enc", "ssh_password_enc TEXT")
    safe_add_column(conn, "servers", "dns_hostname", "dns_hostname TEXT")
    safe_add_column(conn, "servers", "dns_status", "dns_status TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "dns_last_check", "dns_last_check TEXT")
    safe_add_column(conn, "servers", "dns_last_error", "dns_last_error TEXT")
    # V8.9.0 additive dual-stack fields. Existing IPv4 record IDs stay untouched.
    safe_add_column(conn, "servers", "current_ipv6", "current_ipv6 TEXT")
    safe_add_column(conn, "servers", "previous_ipv6", "previous_ipv6 TEXT")
    safe_add_column(conn, "servers", "cloudflare_record_id_v6", "cloudflare_record_id_v6 TEXT")
    safe_add_column(conn, "servers", "dns_status_v6", "dns_status_v6 TEXT DEFAULT 'UNKNOWN'")
    safe_add_column(conn, "servers", "dns_last_error_v6", "dns_last_error_v6 TEXT")
    # V8.9.6.0 monthly traffic accounting + safe DNS rotation.
    safe_add_column(conn, "servers", "traffic_month_bytes", "traffic_month_bytes INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "traffic_last_raw_bytes", "traffic_last_raw_bytes INTEGER")
    safe_add_column(conn, "servers", "traffic_month_key", "traffic_month_key TEXT")
    safe_add_column(conn, "servers", "traffic_updated_at", "traffic_updated_at TEXT")
    safe_add_column(conn, "servers", "traffic_limit_override_gb", "traffic_limit_override_gb REAL")
    safe_add_column(conn, "servers", "rotation_selected", "rotation_selected INTEGER DEFAULT 0")
    safe_add_column(conn, "servers", "monthly_reboot_key", "monthly_reboot_key TEXT")
    safe_add_column(conn, "servers", "monthly_reboot_protected", "monthly_reboot_protected INTEGER DEFAULT 0")
    # V8.9.7.0: logical Local/POP metadata. This is management metadata only and
    # does not change live DNS behavior by itself.
    safe_add_column(conn, "servers", "local_code", "local_code TEXT")
    safe_add_column(conn, "servers", "local_source", "local_source TEXT DEFAULT 'manual'")
    safe_add_column(conn, "servers", "local_updated_at", "local_updated_at TEXT")
    # V8.9.7.5: explicit admin DNS removal must survive heartbeat/monitor resync.
    safe_add_column(conn, "servers", "manual_dns_disabled", "manual_dns_disabled INTEGER DEFAULT 0")
    # Latest VPS resource snapshot only. No history and no monitoring worker.
    safe_add_column(conn, "servers", "resource_cpu_pct", "resource_cpu_pct REAL")
    safe_add_column(conn, "servers", "resource_ram_used_bytes", "resource_ram_used_bytes INTEGER")
    safe_add_column(conn, "servers", "resource_ram_total_bytes", "resource_ram_total_bytes INTEGER")
    safe_add_column(conn, "servers", "resource_disk_used_bytes", "resource_disk_used_bytes INTEGER")
    safe_add_column(conn, "servers", "resource_disk_total_bytes", "resource_disk_total_bytes INTEGER")
    safe_add_column(conn, "servers", "resource_updated_at", "resource_updated_at TEXT")

    # Repair historical SSH-auth mismatches from older bulk-import builds.
    conn.execute("""
        UPDATE servers
        SET ssh_auth_type='key'
        WHERE ssh_auth_type='password'
          AND (ssh_password_enc IS NULL OR ssh_password_enc='')
          AND ssh_key_id IS NOT NULL
    """)
    conn.execute("""
        UPDATE servers
        SET ssh_auth_type='none'
        WHERE (ssh_auth_type IS NULL OR ssh_auth_type='' OR ssh_auth_type='key')
          AND ssh_key_id IS NULL
          AND (ssh_password_enc IS NULL OR ssh_password_enc='')
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_resync_queue (
            server_id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ssh_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            filename TEXT NOT NULL,
            fingerprint TEXT,
            note TEXT,
            created_at TEXT NOT NULL
        )
    """)
    key_cols = [r[1] for r in conn.execute("PRAGMA table_info(ssh_keys)").fetchall()]
    if "public_key" not in key_cols:
        safe_add_column(conn, "ssh_keys", "public_key", "public_key TEXT")
    if "key_type" not in key_cols:
        safe_add_column(conn, "ssh_keys", "key_type", "key_type TEXT")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS remote_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            message TEXT,
            log_id INTEGER,
            batch_id TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        )
    """)
    safe_add_column(conn, "remote_jobs", "batch_id", "batch_id TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_remote_jobs_status ON remote_jobs(status,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_remote_jobs_batch ON remote_jobs(batch_id,id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_remote_jobs_server ON remote_jobs(server_id,status)")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS remote_job_batches (
            batch_id TEXT NOT NULL,
            job_id INTEGER NOT NULL,
            requested_action TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY(batch_id, job_id)
        )
    """)
    safe_add_column(conn, "remote_job_batches", "requested_action", "requested_action TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_remote_job_batches_batch ON remote_job_batches(batch_id,job_id)")

    # Backfill membership for jobs created by V8.6.2/V8.6.3.
    conn.execute("""
        INSERT OR IGNORE INTO remote_job_batches(batch_id,job_id,requested_action,created_at)
        SELECT batch_id,id,action,created_at
        FROM remote_jobs
        WHERE batch_id IS NOT NULL AND batch_id<>''
    """)
    conn.execute("""
        UPDATE remote_job_batches
        SET requested_action=(
            SELECT action FROM remote_jobs WHERE remote_jobs.id=remote_job_batches.job_id
        )
        WHERE requested_action IS NULL OR requested_action=''
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS remote_install_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            server_name TEXT,
            status TEXT NOT NULL,
            exit_code INTEGER,
            stdout TEXT,
            stderr TEXT,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS vps_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            note TEXT,
            created_at TEXT NOT NULL
        )
    """)
    # Existing groups remain legacy and therefore keep the exact pre-V8.9.0
    # global DNS behavior. Only groups created/configured as dns_mode='group'
    # use isolated DNS hostnames and dual-stack records.
    safe_add_column(conn, "vps_groups", "dns_mode", "dns_mode TEXT DEFAULT 'legacy'")
    safe_add_column(conn, "vps_groups", "dns_hostname", "dns_hostname TEXT")
    safe_add_column(conn, "vps_groups", "dns_auto", "dns_auto INTEGER DEFAULT 1")
    safe_add_column(conn, "vps_groups", "dns_ipv4_enabled", "dns_ipv4_enabled INTEGER DEFAULT 1")
    safe_add_column(conn, "vps_groups", "dns_ipv6_enabled", "dns_ipv6_enabled INTEGER DEFAULT 0")
    safe_add_column(conn, "vps_groups", "dns_ttl", "dns_ttl INTEGER DEFAULT 60")
    safe_add_column(conn, "vps_groups", "nyanpass_command", "nyanpass_command TEXT")
    safe_add_column(conn, "vps_groups", "rotation_enabled", "rotation_enabled INTEGER DEFAULT 0")
    safe_add_column(conn, "vps_groups", "rotation_slots", "rotation_slots INTEGER DEFAULT 2")
    safe_add_column(conn, "vps_groups", "traffic_limit_gb", "traffic_limit_gb REAL DEFAULT 950")
    safe_add_column(conn, "vps_groups", "monthly_reboot_enabled", "monthly_reboot_enabled INTEGER DEFAULT 0")
    # V8.9.9.43: DNS Pool family policy is independent from Legacy DNS toggles.
    # Existing groups are NOT made authoritative automatically on upgrade.
    # A group becomes authoritative only after the admin explicitly applies a policy.
    safe_add_column(conn, "vps_groups", "pool_dns_family", "pool_dns_family TEXT NOT NULL DEFAULT 'NONE'")
    safe_add_column(conn, "vps_groups", "pool_dns_family_managed", "pool_dns_family_managed INTEGER NOT NULL DEFAULT 0")
    conn.execute("UPDATE vps_groups SET pool_dns_family=CASE WHEN UPPER(COALESCE(pool_dns_family,'')) IN ('A','AAAA','NONE') THEN UPPER(pool_dns_family) ELSE 'NONE' END")
    conn.execute("UPDATE vps_groups SET pool_dns_family_managed=CASE WHEN COALESCE(pool_dns_family_managed,0)<>0 THEN 1 ELSE 0 END")
    _managed_migrated=conn.execute("SELECT value FROM settings WHERE key='group_pool_family_managed_backfill_v89943'").fetchone()
    if not _managed_migrated:
        # A/AAAA in V8.9.9.42 can only have come from an explicit group apply, so
        # preserve that intent. NONE remains unmanaged to avoid changing old VPS.
        conn.execute("UPDATE vps_groups SET pool_dns_family_managed=1 WHERE pool_dns_family IN ('A','AAAA')")
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('group_pool_family_managed_backfill_v89943','1')")

    # V8.9.9.26: multi-zone Cloudflare registry. This is additive and does not
    # replace the legacy single-zone settings automatically. Each managed zone
    # keeps its own encrypted API token so future DNS Pools can move/add domains
    # without exposing credentials or changing live legacy DNS.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS cf_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            zone_name TEXT NOT NULL UNIQUE,
            api_token_enc TEXT NOT NULL,
            proxied INTEGER NOT NULL DEFAULT 0,
            ttl INTEGER NOT NULL DEFAULT 60,
            enabled INTEGER NOT NULL DEFAULT 1,
            is_default INTEGER NOT NULL DEFAULT 0,
            last_test_status TEXT DEFAULT 'UNKNOWN',
            last_test_message TEXT,
            last_test_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cf_domains_default ON cf_domains(is_default,enabled)")

    # V8.9.7.0: DNS Pool UI is intentionally decoupled from the legacy/group
    # DNS controller. New pools are inventory/planning objects first; no
    # Cloudflare add/delete is performed by these tables in this release.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_pools (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            source_group TEXT NOT NULL DEFAULT 'Default',
            enabled INTEGER NOT NULL DEFAULT 1,
            ipv4_enabled INTEGER NOT NULL DEFAULT 1,
            ipv6_enabled INTEGER NOT NULL DEFAULT 0,
            ttl INTEGER NOT NULL DEFAULT 60,
            traffic_limit_gb REAL NOT NULL DEFAULT 2000,
            rotation_enabled INTEGER NOT NULL DEFAULT 0,
            control_enabled INTEGER NOT NULL DEFAULT 0,
            note TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_pool_locals (
            pool_id INTEGER NOT NULL,
            local_code TEXT NOT NULL,
            active_slots INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(pool_id, local_code)
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_pool_locals_pool ON dns_pool_locals(pool_id)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dns_pool_assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pool_id INTEGER NOT NULL,
            local_code TEXT NOT NULL,
            server_id INTEGER NOT NULL,
            record_id_a TEXT,
            record_id_aaaa TEXT,
            state TEXT NOT NULL DEFAULT 'ACTIVE',
            assigned_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(pool_id, server_id)
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dpa_pool_local ON dns_pool_assignments(pool_id,local_code)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dpa_server ON dns_pool_assignments(server_id)")
    # V8.9.9.49: remember the exact content Relay Manager last proved for each
    # assignment-owned record. This lets DELETE fail closed if an operator or
    # another system repurposes the same Cloudflare record ID/content.
    safe_add_column(conn, "dns_pool_assignments", "expected_content_a", "expected_content_a TEXT")
    safe_add_column(conn, "dns_pool_assignments", "expected_content_aaaa", "expected_content_aaaa TEXT")
    # Global reservation invariant: one VPS may belong to only one DNS Pool.
    # V8.9.9.38: never discard duplicate historical assignment metadata silently.
    # Archive every conflicting row (including Cloudflare record IDs) before dedupe so
    # a damaged/old DB remains recoverable and the global unique index can be created.
    conn.execute("""CREATE TABLE IF NOT EXISTS dns_pool_assignment_conflicts (
        original_id INTEGER, pool_id INTEGER NOT NULL, local_code TEXT NOT NULL,
        server_id INTEGER NOT NULL, record_id_a TEXT, record_id_aaaa TEXT,
        state TEXT, assigned_at TEXT, updated_at TEXT, archived_at TEXT NOT NULL,
        reason TEXT NOT NULL
    )""")
    # V8.9.9.40: independent ownership registry for Cloudflare records that
    # were created but could not be attached to dns_pool_assignments (for example
    # a DB uniqueness/race failure after Cloudflare returned a record ID).
    # Keeping the record ID here prevents invisible/orphan DNS ownership loss.
    conn.execute("""CREATE TABLE IF NOT EXISTS dns_pool_orphan_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pool_id INTEGER NOT NULL,
        local_code TEXT NOT NULL,
        server_id INTEGER,
        family TEXT NOT NULL,
        record_id TEXT NOT NULL UNIQUE,
        expected_content TEXT,
        reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dpor_pool_local ON dns_pool_orphan_records(pool_id,local_code)")
    dup_rows=conn.execute("""SELECT server_id,MIN(id) keep_id FROM dns_pool_assignments
        GROUP BY server_id HAVING COUNT(*)>1""").fetchall()
    for dup in dup_rows:
        conflicts=conn.execute("SELECT * FROM dns_pool_assignments WHERE server_id=? AND id<>?",
                               (dup["server_id"],dup["keep_id"])).fetchall()
        for conflict in conflicts:
            conn.execute("""INSERT INTO dns_pool_assignment_conflicts(
                original_id,pool_id,local_code,server_id,record_id_a,record_id_aaaa,state,
                assigned_at,updated_at,archived_at,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (conflict["id"],conflict["pool_id"],conflict["local_code"],conflict["server_id"],
                 conflict["record_id_a"],conflict["record_id_aaaa"],conflict["state"],
                 conflict["assigned_at"],conflict["updated_at"],utcnow(),
                 "GLOBAL_ONE_VPS_ONE_POOL_DEDUPE"))
        conn.execute("DELETE FROM dns_pool_assignments WHERE server_id=? AND id<>?",
                     (dup["server_id"],dup["keep_id"]))
    conn.execute("""CREATE TABLE IF NOT EXISTS dns_pool_handoffs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, pool_id INTEGER NOT NULL, local_code TEXT NOT NULL,
        family TEXT NOT NULL, old_server_id INTEGER NOT NULL, new_server_id INTEGER,
        phase TEXT NOT NULL DEFAULT 'ADDING', trigger_reason TEXT, error TEXT, created_at TEXT, updated_at TEXT)""")
    # V8.9.9.54: persist why a handoff was created so a traffic-only handoff can
    # be safely aborted when the Traffic Rotation master is switched OFF, while
    # OFFLINE/BLOCKED/IP/family safety handoffs remain independent.
    safe_add_column(conn, "dns_pool_handoffs", "trigger_reason", "trigger_reason TEXT")
    conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS uq_dph_active
        ON dns_pool_handoffs(pool_id,local_code,family)
        WHERE phase IN ('ADDING','CONFIRMED','REMOVING','ERROR')""")
    # V8.9.9.45: committed lease closes the race between an in-flight
    # Controller Cloudflare operation and an admin structural mutation.
    conn.execute("""CREATE TABLE IF NOT EXISTS dns_pool_cycle_leases (
        pool_id INTEGER PRIMARY KEY, source_group TEXT NOT NULL, owner_pid INTEGER NOT NULL,
        token TEXT NOT NULL, started_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
    # V8.9.9.49: distinguish a real live lease owner from Linux PID reuse.
    # A stale persisted PID must never block a Pool forever after restart/reboot.
    safe_add_column(conn, "dns_pool_cycle_leases", "owner_start_ticks", "owner_start_ticks TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dpcl_group ON dns_pool_cycle_leases(source_group)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_dpa_server_global ON dns_pool_assignments(server_id)")
    safe_add_column(conn,"servers","dns_family","dns_family TEXT NOT NULL DEFAULT 'NONE'")
    safe_add_column(conn,"dns_pools","dns_family","dns_family TEXT NOT NULL DEFAULT 'A'")
    conn.execute("UPDATE servers SET dns_family=CASE WHEN UPPER(COALESCE(dns_family,'')) IN ('A','AAAA','NONE') THEN UPPER(dns_family) ELSE 'NONE' END")
    # Internal idempotent migration markers only. Operational settings remain in system-settings.json.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    _fam_migrated=conn.execute("SELECT value FROM settings WHERE key='dns_family_backfill_v8994'").fetchone()
    if not _fam_migrated:
        conn.execute("UPDATE dns_pools SET dns_family=CASE WHEN COALESCE(ipv4_enabled,0)=0 AND COALESCE(ipv6_enabled,0)=1 THEN 'AAAA' ELSE 'A' END")
        conn.execute("UPDATE dns_pools SET ipv4_enabled=CASE WHEN dns_family='A' THEN 1 ELSE 0 END, ipv6_enabled=CASE WHEN dns_family='AAAA' THEN 1 ELSE 0 END")
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('dns_family_backfill_v8994','1')")


    # V8.9.9.26 migration: DNS Pool is now the sole automatic DNS mechanism.
    conn.execute("UPDATE dns_pools SET control_enabled=0 WHERE control_enabled IS NULL")


    safe_add_column(conn, "dns_pools", "cf_domain_id", "cf_domain_id INTEGER")

    # Import the current legacy Cloudflare zone once as a managed-domain entry.
    # This only copies configuration into the registry; it does NOT switch DNS.
    try:
        legacy_cfg = load_settings()
        legacy_zone = str(legacy_cfg.get("cf_zone") or "").strip().lower().rstrip(".")
        legacy_token_enc = str(legacy_cfg.get("cf_token_enc") or "").strip()
        if legacy_zone and legacy_token_enc:
            exists = conn.execute("SELECT id FROM cf_domains WHERE zone_name=?", (legacy_zone,)).fetchone()
            if not exists:
                has_default = conn.execute("SELECT 1 FROM cf_domains WHERE is_default=1 LIMIT 1").fetchone()
                conn.execute("""INSERT INTO cf_domains(zone_name,api_token_enc,proxied,ttl,enabled,is_default,last_test_status,last_test_message,created_at,updated_at)
                              VALUES(?,?,?,?,1,?,'UNKNOWN','Nhập từ cấu hình Cloudflare legacy',?,?)""",
                             (legacy_zone, legacy_token_enc, 1 if legacy_cfg.get("cf_proxied") else 0,
                              int(legacy_cfg.get("dns_ttl",60) or 60), 0 if has_default else 1, utcnow(), utcnow()))
    except Exception:
        pass
    conn.execute("""
        INSERT OR IGNORE INTO vps_groups(name,note,created_at,dns_mode)
        VALUES('Default','Nhóm hiện tại - giữ nguyên DNS legacy',?,'legacy')
    """, (utcnow(),))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            level TEXT NOT NULL DEFAULT 'INFO',
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            server_id INTEGER,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            level TEXT NOT NULL DEFAULT 'info',
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS system_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def slugify_hostname(value):
    value = re.sub(r"[^a-zA-Z0-9.-]+", "-", str(value or "").strip()).strip("-.").lower()
    return value or "vps"

def get_group_dns_profile(group_name, cfg=None):
    """Return isolated DNS settings for a group; legacy groups return mode=legacy."""
    cfg = cfg or load_settings()
    name = str(group_name or "Default").strip() or "Default"
    conn = db()
    row = conn.execute("SELECT * FROM vps_groups WHERE name=?", (name,)).fetchone()
    conn.close()
    if not row:
        return {"name": name, "dns_mode": "legacy"}
    data = dict(row)
    data["dns_mode"] = str(data.get("dns_mode") or "legacy").lower()
    return data

def _clean_hhmm(value):
    value=str(value or "11:00").strip()
    try:
        hh,mm=value.split(":",1)
        hh=max(0,min(23,int(hh))); mm=max(0,min(59,int(mm)))
        return f"{hh:02d}:{mm:02d}"
    except Exception:
        return "11:00"

def _traffic_cycle_info(cfg=None, now=None):
    """Return provider quota cycle using fixed Vietnam UTC+7 operator time.
    The configured grace period delays the effective reset, avoiding an early
    reset when the provider says the quota returns only 'around' a given time.
    """
    from datetime import timezone, timedelta
    cfg=cfg or load_settings()
    vn_tz=timezone(timedelta(hours=7), name="UTC+07:00")
    now=(now or datetime.now(vn_tz)).astimezone(vn_tz)
    requested_day=max(1,min(31,int(cfg.get("traffic_reset_day",1) or 1)))
    import calendar
    day=min(requested_day, calendar.monthrange(now.year, now.month)[1])
    hhmm=_clean_hhmm(cfg.get("traffic_reset_time","11:00"))
    hh,mm=[int(x) for x in hhmm.split(":")]
    grace=max(0,min(1440,int(cfg.get("traffic_reset_grace_minutes",30) or 0)))
    effective=datetime(now.year,now.month,day,hh,mm,tzinfo=vn_tz)+timedelta(minutes=grace)
    if now < effective:
        if now.month==1: py,pm=now.year-1,12
        else: py,pm=now.year,now.month-1
        cycle=f"{py:04d}-{pm:02d}"
    else:
        cycle=f"{now.year:04d}-{now.month:02d}"
    return cycle,effective,now

def _month_key_now():
    # Compatibility helper. Traffic reset logic uses the configurable quota cycle.
    return _traffic_cycle_info()[0]

BYTES_PER_GIB = 1024 ** 3

def _bytes_to_gib(value):
    try:
        return float(value or 0) / BYTES_PER_GIB
    except Exception:
        return 0.0

def _gib_to_bytes(value):
    try:
        return max(0, int(float(value or 0) * BYTES_PER_GIB))
    except Exception:
        return 0

def _server_effective_pool_limit_gb(conn, row):
    """Return the traffic limit relevant to the new DNS Pool inventory UI.

    Priority:
      1) per-VPS override;
      2) the Pool that currently owns the ACTIVE assignment;
      3) for Standby, the highest limit among enabled Pools matching Group+Local+family;
      4) legacy Group limit only when no new DNS Pool can use this VPS.

    Using the highest matching Pool threshold for Standby means the global Local page
    does not mark a VPS EXHAUSTED while at least one matching Pool could still use it.
    The Controller itself continues to enforce each Pool's own threshold independently.
    """
    override = row["traffic_limit_override_gb"] if "traffic_limit_override_gb" in row.keys() else None
    if override not in (None, ""):
        try: return float(override), "VPS override"
        except Exception: pass
    sid=int(row["id"])
    active=conn.execute("""SELECT p.traffic_limit_gb,p.name FROM dns_pool_assignments a
        JOIN dns_pools p ON p.id=a.pool_id
        WHERE a.server_id=? AND a.state='ACTIVE' AND p.enabled=1
        ORDER BY p.id LIMIT 1""",(sid,)).fetchone()
    if active:
        try: return float(active["traffic_limit_gb"] or 0), f"DNS Pool: {active['name']}"
        except Exception: pass
    group_name=str(row["group_name"] or "Default")
    local_code=str(row["local_code"] or "").strip().upper()
    family=str(row["dns_family"] or "NONE").strip().upper() if "dns_family" in row.keys() else "NONE"
    if local_code and family in ("A","AAAA"):
        matches=conn.execute("""SELECT p.traffic_limit_gb,p.name FROM dns_pools p
            JOIN dns_pool_locals l ON l.pool_id=p.id
            WHERE p.enabled=1 AND p.source_group=?
              AND UPPER(COALESCE(p.dns_family,'A'))=?
              AND UPPER(COALESCE(l.local_code,''))=?
            ORDER BY p.traffic_limit_gb DESC,p.control_enabled DESC,p.id ASC""",
            (group_name,family,local_code)).fetchall()
        if matches:
            try: return max(float(r["traffic_limit_gb"] or 0) for r in matches), "DNS Pool"
            except Exception: pass
    g=conn.execute("SELECT traffic_limit_gb FROM vps_groups WHERE name=?",(group_name,)).fetchone()
    try: return float(g["traffic_limit_gb"] or 950) if g else 950.0, "Legacy Group"
    except Exception: return 950.0, "Legacy Group"

def _traffic_limit_bytes(row, profile):
    override = row["traffic_limit_override_gb"] if "traffic_limit_override_gb" in row.keys() else None
    gb = override if override not in (None, "") else profile.get("traffic_limit_gb", 950)
    try: gb=float(gb)
    except Exception: gb=950.0
    return _gib_to_bytes(gb)

def rotation_allows_server(row, profile=None):
    # Global hard lock: when OFF, rotation is transparent and preserves existing DNS.
    if not bool(load_settings().get("traffic_rotation_master_enabled", False)):
        return True
    profile = profile or get_group_dns_profile(row["group_name"] if "group_name" in row.keys() else "Default")
    if not bool(profile.get("rotation_enabled")):
        return True
    return bool(row["rotation_selected"] if "rotation_selected" in row.keys() else 0)

def rebalance_rotation_group(group_name):
    """Keep current healthy selected VPS until quota/offline; fill only empty slots.
    Rotation is opt-in per isolated group, so legacy/current DNS is untouched.
    """
    if not bool(load_settings().get("traffic_rotation_master_enabled", False)):
        return []
    profile=get_group_dns_profile(group_name)
    if profile.get("dns_mode")!="group" or not bool(profile.get("rotation_enabled")):
        return []
    try: slots=max(1,min(500,int(profile.get("rotation_slots") or 2)))
    except Exception: slots=2
    conn=db(); rows=conn.execute("SELECT * FROM servers WHERE COALESCE(group_name,'Default')=? ORDER BY id",(group_name,)).fetchall()
    keep=[]; eligible=[]
    for r in rows:
        used=int(r["traffic_month_bytes"] or 0) if "traffic_month_bytes" in r.keys() else 0
        under=used < _traffic_limit_bytes(r,profile)
        fams=china_check_families_for_server(r)
        gates=[china_dns_gate_family(r,f) for f in fams]
        healthy=(r["status"]=="ONLINE" and under and all(g=="ALLOW" for g in gates))
        if healthy:
            eligible.append(r)
            if bool(r["rotation_selected"]): keep.append(r)
    selected_ids=[r["id"] for r in keep[:slots]]
    if len(selected_ids)<slots:
        for r in eligible:
            if r["id"] not in selected_ids:
                selected_ids.append(r["id"])
                if len(selected_ids)>=slots: break
    old={r["id"]:bool(r["rotation_selected"]) for r in rows}
    changed=[]
    for r in rows:
        new=r["id"] in selected_ids
        if old[r["id"]]!=new: changed.append(r["id"])
        conn.execute("UPDATE servers SET rotation_selected=?,updated_at=? WHERE id=?",(1 if new else 0,utcnow(),r["id"]))
    conn.commit(); conn.close()
    # Legacy DNS resync queue is fully retired. Selection metadata may still
    # be maintained for compatibility/UI, but it must never enqueue old DNS work.
    return changed

def rebalance_all_rotation_groups():
    if not bool(load_settings().get("traffic_rotation_master_enabled", False)):
        return
    conn=db(); names=[r[0] for r in conn.execute("SELECT name FROM vps_groups WHERE dns_mode='group' AND COALESCE(rotation_enabled,0)=1").fetchall()]; conn.close()
    for name in names:
        try: rebalance_rotation_group(name)
        except Exception as e: log_activity("ROTATION_ERROR",f"{name}: {str(e)[:220]}","ERROR")

def server_dns_hostname(row, cfg=None):
    """
    V8.9.0 compatibility rule:
    - legacy group: EXACT old global/per-VPS hostname logic.
    - isolated group: group's own dns_hostname.
    Existing live VPS are not moved or rewritten during migration.
    """
    cfg = cfg or load_settings()
    group_name = row["group_name"] if "group_name" in row.keys() else "Default"
    profile = get_group_dns_profile(group_name, cfg)
    if profile.get("dns_mode") == "group":
        name = str(profile.get("dns_hostname") or "").strip().rstrip(".")
        zone = str(cfg.get("cf_zone") or "").strip().strip(".")
        if name:
            if "." in name or not zone:
                return name
            return f"{name}.{zone}"

    # Legacy V8.8.7 behavior, intentionally byte-for-byte equivalent.
    zone = str(cfg.get("cf_zone") or "").strip().strip(".")
    explicit = str(row["dns_hostname"] or "").strip() if "dns_hostname" in row.keys() else ""
    name = explicit or str(cfg.get("cf_hostname") or "").strip()
    if not name:
        name = "relay-pool"
    if "." in name or not zone:
        return name.rstrip(".")
    return f"{name}.{zone}"

def group_dns_isolated(row, cfg=None):
    group_name = row["group_name"] if "group_name" in row.keys() else "Default"
    return get_group_dns_profile(group_name, cfg).get("dns_mode") == "group"


def china_check_families_for_server(row, cfg=None):
    """Return the China-Check families that are operational for this VPS.

    V8.9.9.44 safety rule:
    - Once a Group explicitly manages DNS Pool Family, China Check follows the
      VPS *actual* dns_family (A/AAAA/NONE), not the retired/legacy Group DNS
      toggles. This is important while a protected Active/handoff/orphan VPS is
      temporarily allowed to differ from the Group target policy.
    - Unmanaged groups preserve the historical behavior byte-for-byte.

    The IPv4 and IPv6 state machines remain independent.
    """
    cfg=cfg or load_settings()
    profile=get_group_dns_profile(row["group_name"] if "group_name" in row.keys() else "Default",cfg)

    if bool(int(profile.get("pool_dns_family_managed") or 0)):
        actual=str(row["dns_family"] or "NONE").upper() if "dns_family" in row.keys() else "NONE"
        if actual=="A":
            return ("ipv4",)
        if actual=="AAAA":
            return ("ipv6",)
        # NONE is intentionally not probed. Once convergence assigns A/AAAA,
        # the next Agent/probe configuration starts the matching check and the
        # DNS Pool gate remains PENDING until a real result exists.
        return tuple()

    if str(profile.get("dns_mode") or "legacy").lower()!="group":
        return ("ipv4",)

    families=[]
    if bool(profile.get("dns_ipv4_enabled")):
        families.append("ipv4")
    if bool(profile.get("dns_ipv6_enabled")):
        families.append("ipv6")
    return tuple(families)


def china_family_enabled_for_server(row, family, cfg=None):
    family="ipv6" if str(family).lower() in ("ipv6","v6","6","aaaa") else "ipv4"
    return family in china_check_families_for_server(row,cfg)


def make_agent_update_command(row):
    token = decrypt_agent_token(row["agent_token_enc"])
    if not token:
        return ""

    panel_url = get_panel_url()
    script_url = str(panel_url).rstrip("/") + "/install-agent.sh"

    bootstrap = r"""if command -v curl >/dev/null 2>&1; then
    bash <(curl -fsSL "$RELAY_AGENT_INSTALL_URL")
elif command -v wget >/dev/null 2>&1; then
    tmp="$(mktemp)"
    wget -qO "$tmp" "$RELAY_AGENT_INSTALL_URL"
    bash "$tmp"
    rc=$?
    rm -f "$tmp"
    exit $rc
else
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update >/dev/null 2>&1 || true
        apt-get install -y curl ca-certificates >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl ca-certificates >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl ca-certificates >/dev/null 2>&1 || true
    fi

    if command -v curl >/dev/null 2>&1; then
        bash <(curl -fsSL "$RELAY_AGENT_INSTALL_URL")
    elif command -v wget >/dev/null 2>&1; then
        tmp="$(mktemp)"
        wget -qO "$tmp" "$RELAY_AGENT_INSTALL_URL"
        bash "$tmp"
        rc=$?
        rm -f "$tmp"
        exit $rc
    else
        echo "ERROR: Không có curl/wget để tải Relay Agent installer."
        exit 1
    fi
fi""".strip()

    return (
        f"SERVER_UUID={shlex.quote(str(row['server_uuid']))} "
        f"AGENT_TOKEN={shlex.quote(str(token))} "
        f"MANAGER_URL={shlex.quote(str(panel_url))} "
        f"RELAY_AGENT_INSTALL_URL={shlex.quote(script_url)} "
        "bash -c " + shlex.quote(bootstrap)
    )



def make_install_command(row):
    token = decrypt_agent_token(row["agent_token_enc"])
    if not token:
        return ""

    panel_url = get_panel_url()
    agent_command = (
        "apt-get update && apt-get install -y curl ca-certificates && "
        f"SERVER_UUID='{row['server_uuid']}' "
        f"AGENT_TOKEN='{token}' "
        f"MANAGER_URL='{panel_url}' "
        f"bash <(curl -fsSL {panel_url}/install-agent.sh)"
    )

    nyanpass_command = nyanpass_command_for_server(row)
    if nyanpass_command:
        # Nyanpass installer asks 3 interactive questions:
        # 1) service name -> blank ENTER (keep default "nyanpass")
        # 2) optimize system -> y
        # 3) install common tools -> y
        # Run the saved command under bash so process substitution <(...) still works.
        auto_input = "printf '\\ny\\ny\\n'"
        return agent_command + " && " + auto_input + " | bash -c " + shlex.quote(nyanpass_command)

    return agent_command

def _clean_zone_name(value):
    zone=(value or "").strip().lower().rstrip(".")
    if not zone or len(zone)>253 or "." not in zone:
        raise ValueError("Tên miền Cloudflare không hợp lệ.")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", zone):
        raise ValueError("Tên miền chỉ được chứa chữ, số, dấu chấm và dấu gạch ngang.")
    if any(not label or len(label)>63 or label.startswith("-") or label.endswith("-") for label in zone.split(".")):
        raise ValueError("Tên miền Cloudflare không hợp lệ.")
    return zone

def _pool_hostname_for_domain(raw, zone_name=""):
    host=(raw or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Vui lòng nhập hostname DNS Pool.")
    zone=(zone_name or "").strip().lower().rstrip(".")
    if zone:
        if "." not in host:
            host=f"{host}.{zone}"
        elif host != zone and not host.endswith("."+zone):
            raise ValueError(f"Hostname phải nằm trong tên miền {zone}.")
    if len(host)>253 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
        raise ValueError("Hostname DNS Pool không hợp lệ.")
    return host

def cloudflare_zone_id_for(token, zone):
    token=(token or "").strip(); zone=_clean_zone_name(zone)
    if not token:
        raise RuntimeError("Thiếu Cloudflare API Token")
    r=requests.get("https://api.cloudflare.com/client/v4/zones", headers=cf_headers(token),
                   params={"name":zone,"status":"active","per_page":50}, timeout=15)
    try:
        data=r.json()
    except Exception:
        raise RuntimeError(f"Cloudflare trả dữ liệu không hợp lệ (HTTP {r.status_code})")
    if not r.ok or not data.get("success"):
        raise RuntimeError("API Token Cloudflare không hợp lệ hoặc không đủ quyền đọc Zone.")
    for item in data.get("result") or []:
        if str(item.get("name") or "").lower().rstrip(".")==zone:
            return item.get("id")
    raise RuntimeError(f"Không tìm thấy Zone {zone} trong API Token này.")

def cf_domain_secret(row):
    if not row:
        raise RuntimeError("Không tìm thấy tên miền Cloudflare.")
    token=decrypt_text(row["api_token_enc"] if "api_token_enc" in row.keys() else row.get("api_token_enc"))
    if not token:
        raise RuntimeError("API Token của tên miền không đọc được.")
    return {
        "id": row["id"], "zone": row["zone_name"], "token": token,
        "proxied": bool(row["proxied"]), "ttl": int(row["ttl"] or 60),
        "enabled": bool(row["enabled"]),
    }

def cf_domain_test_row(row):
    cfg=cf_domain_secret(row)
    zid=cloudflare_zone_id_for(cfg["token"], cfg["zone"])
    return zid

def get_cf_domains(enabled_only=False):
    conn=db()
    sql="SELECT * FROM cf_domains" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY is_default DESC, zone_name"
    rows=[dict(r) for r in conn.execute(sql).fetchall()]
    conn.close()
    for r in rows:
        r["token_saved"]=bool(r.get("api_token_enc"))
        r.pop("api_token_enc",None)
    return rows

def cf_headers(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

def cloudflare_zone_id(cfg):
    token = cfg.get("cf_token", "")
    zone = cfg.get("cf_zone", "").strip()
    if not token or not zone:
        raise RuntimeError("Thiếu Cloudflare API Token hoặc Zone")
    r = requests.get(
        "https://api.cloudflare.com/client/v4/zones",
        headers=cf_headers(token), params={"name": zone}, timeout=15
    )
    data = r.json()
    if not r.ok or not data.get("success") or not data.get("result"):
        raise RuntimeError("Không tìm thấy Zone hoặc API Token không đủ quyền")
    return data["result"][0]["id"]

def cloudflare_test():
    cfg = load_settings()
    zid = cloudflare_zone_id(cfg)
    return zid

def cloudflare_create_record(cfg, zid, ip, hostname):
    payload = {
        "type": "A", "name": hostname, "content": ip,
        "ttl": int(cfg.get("dns_ttl", 60) or 60), "proxied": bool(cfg.get("cf_proxied"))
    }
    r = requests.post(
        f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records",
        headers=cf_headers(cfg["cf_token"]), json=payload, timeout=15
    )
    data = r.json()
    if not r.ok or not data.get("success"):
        raise RuntimeError(f"Cloudflare ADD lỗi: {data}")
    return data["result"]["id"]

def cloudflare_update_record(cfg, zid, rid, ip, hostname):
    payload = {
        "type": "A", "name": hostname, "content": ip,
        "ttl": int(cfg.get("dns_ttl", 60) or 60), "proxied": bool(cfg.get("cf_proxied"))
    }
    r = requests.put(
        f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records/{rid}",
        headers=cf_headers(cfg["cf_token"]), json=payload, timeout=15
    )
    data = r.json()
    if not r.ok or not data.get("success"):
        raise RuntimeError(f"Cloudflare UPDATE lỗi: {data}")

class CloudflareLookupError(RuntimeError):
    pass


def cloudflare_get_record_state(cfg, zid, rid, timeout=15):
    """Return FOUND / NOT_FOUND / ERROR without conflating API failures with absence."""
    try:
        r = requests.get(
            f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records/{rid}",
            headers=cf_headers(cfg["cf_token"]), timeout=timeout
        )
    except requests.RequestException as e:
        return "ERROR", {"error": f"network: {e}"}

    try:
        data = r.json()
    except Exception as e:
        return "ERROR", {"error": f"invalid-json: {e}", "status_code": r.status_code}

    if r.status_code == 404:
        return "NOT_FOUND", None
    if not r.ok:
        return "ERROR", {"error": data, "status_code": r.status_code}

    if not data.get("success"):
        result = data.get("result")
        errors = data.get("errors") or []
        err_text = " ".join(str(x) for x in errors).lower()
        if not result and ("not found" in err_text or "does not exist" in err_text):
            return "NOT_FOUND", None
        return "ERROR", {"error": data, "status_code": r.status_code}

    result = data.get("result")
    return ("FOUND", result) if result else ("NOT_FOUND", None)


def cloudflare_get_record(cfg, zid, rid):
    state, rec = cloudflare_get_record_state(cfg, zid, rid)
    if state == "ERROR":
        raise CloudflareLookupError(f"Cloudflare GET lỗi: {rec}")
    return None if state == "NOT_FOUND" else rec


def cloudflare_find_exact_record(cfg, zid, hostname, ip):
    """Find exact A record. API/network errors raise instead of pretending 'not found'."""
    try:
        r = requests.get(
            f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records",
            headers=cf_headers(cfg["cf_token"]),
            params={"type": "A", "name": hostname, "content": ip, "per_page": 100},
            timeout=15
        )
    except requests.RequestException as e:
        raise CloudflareLookupError(f"Cloudflare FIND network lỗi: {e}")
    try:
        data = r.json()
    except Exception as e:
        raise CloudflareLookupError(f"Cloudflare FIND JSON lỗi: {e}")
    if not r.ok or not data.get("success"):
        raise CloudflareLookupError(f"Cloudflare FIND lỗi: {data}")
    for rec in data.get("result") or []:
        if rec.get("type") == "A" and rec.get("name") == hostname and rec.get("content") == ip:
            return rec
    return None



DNS_FREEZE_STATE_FILE = "/opt/relay-manager/data/dns_freeze_state.json"
DNS_FREEZE_FAIL_THRESHOLD = 2
DNS_FREEZE_RECOVER_THRESHOLD = 3

def _dns_freeze_load():
    default = {
        "frozen": False,
        "fail_count": 0,
        "ok_count": 0,
        "reason": "",
        "updated_at": "",
    }
    try:
        with open(DNS_FREEZE_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            default.update(data)
    except Exception:
        pass
    return default

def _dns_freeze_save(state):
    try:
        os.makedirs(os.path.dirname(DNS_FREEZE_STATE_FILE), exist_ok=True)
        tmp = DNS_FREEZE_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.replace(tmp, DNS_FREEZE_STATE_FILE)
    except Exception:
        pass

def dns_control_plane_health(cfg):
    """
    Verify the Cloudflare control plane used by the *active DNS owner*.

    New DNS Pool Controllers use credentials stored per ``cf_domains`` row and
    must never be frozen merely because the retired Legacy/global Cloudflare
    settings are empty.  When at least one Pool Controller is ON, validate every
    distinct enabled Cloudflare Domain referenced by those Pools.  If there is no
    active Pool Controller, preserve the historical Legacy/global health check.

    This function is read-only: it never creates, updates or deletes DNS records.
    """
    conn = db()
    try:
        pool_refs = conn.execute("""
            SELECT id,name,cf_domain_id
            FROM dns_pools
            WHERE enabled=1 AND control_enabled=1
            ORDER BY id
        """).fetchall()

        if pool_refs:
            domains = {}
            for pool in pool_refs:
                domain_id = pool["cf_domain_id"]
                if not domain_id:
                    return False, f"DNS Pool {pool['name']} chưa chọn Cloudflare Domain"
                row = conn.execute(
                    "SELECT * FROM cf_domains WHERE id=? AND enabled=1",
                    (domain_id,),
                ).fetchone()
                if not row:
                    return False, f"Cloudflare Domain của DNS Pool {pool['name']} không tồn tại hoặc đang tắt"
                domains[int(row["id"])] = dict(row)
    finally:
        conn.close()

    if pool_refs:
        # A single unhealthy domain freezes automatic DNS globally.  This is
        # deliberately fail-closed because cloudflare_delete_record() is the
        # last-line DELETE guard shared by all Pool ownership paths.
        for row in domains.values():
            try:
                secret = cf_domain_secret(row)
                zid = cloudflare_zone_id_for(secret["token"], secret["zone"])
                if not zid:
                    return False, f"Cloudflare Zone {secret['zone']} không xác minh được"
            except Exception as e:
                zone = str(row.get("zone_name") or "?")
                return False, (f"Cloudflare Domain {zone}: {e}")[:180]
        return True, "ok"

    # No new DNS Pool Controller owns DNS right now: keep the old fail-safe
    # behavior for any remaining Legacy/manual path.
    if not cloudflare_configured(cfg):
        return False, "Cloudflare chưa cấu hình"

    try:
        r = requests.get(
            "https://api.cloudflare.com/client/v4/user/tokens/verify",
            headers=cf_headers(cfg["cf_token"]),
            timeout=8,
        )
        data = r.json()
        if not r.ok or not data.get("success"):
            return False, f"Cloudflare verify HTTP {r.status_code}"
        return True, "ok"
    except Exception as e:
        return False, ("Cloudflare/network: " + str(e))[:180]

def dns_failsafe_tick(cfg):
    """
    Two consecutive control-plane failures enter DNS FREEZE.
    Three consecutive healthy checks are required to leave FREEZE.
    State is persisted on disk so restarting RM/monitor cannot clear protection.
    """
    state = _dns_freeze_load()
    healthy, reason = dns_control_plane_health(cfg)

    if healthy:
        state["fail_count"] = 0
        state["ok_count"] = int(state.get("ok_count") or 0) + 1
        if state.get("frozen") and state["ok_count"] >= DNS_FREEZE_RECOVER_THRESHOLD:
            state["frozen"] = False
            state["reason"] = ""
    else:
        state["ok_count"] = 0
        state["fail_count"] = int(state.get("fail_count") or 0) + 1
        state["reason"] = reason
        if state["fail_count"] >= DNS_FREEZE_FAIL_THRESHOLD:
            state["frozen"] = True

    state["updated_at"] = utcnow()
    _dns_freeze_save(state)
    return state

def dns_delete_allowed():
    """
    Fail closed for DELETE:
    if state cannot be trusted, preserve existing Cloudflare records.
    """
    state = _dns_freeze_load()
    return not bool(state.get("frozen"))

def dns_freeze_reason():
    state = _dns_freeze_load()
    return str(state.get("reason") or "RM DNS FREEZE đang bật")

def cloudflare_delete_record(cfg, zid, rid, timeout=15):
    # V8.9.2 global last-line protection:
    # every DNS deletion path reaches this function. During RM/network/CF
    # instability we fail closed and preserve A/AAAA records.
    if not dns_delete_allowed():
        raise RuntimeError("DNS FREEZE: chặn DELETE Cloudflare - " + dns_freeze_reason())

    r = requests.delete(
        f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records/{rid}",
        headers=cf_headers(cfg["cf_token"]), timeout=timeout
    )
    data = r.json()
    if not r.ok or not data.get("success"):
        raise RuntimeError(f"Cloudflare DELETE lỗi: {data}")


def cloudflare_create_typed_record(cfg, zid, record_type, content, hostname, ttl=None):
    record_type = str(record_type).upper()
    payload = {
        "type": record_type, "name": hostname, "content": content,
        "ttl": int(ttl or cfg.get("dns_ttl",60) or 60),
        "proxied": bool(cfg.get("cf_proxied"))
    }
    r=requests.post(
        f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records",
        headers=cf_headers(cfg["cf_token"]),json=payload,timeout=15
    )
    data=r.json()
    if not r.ok or not data.get("success"):
        raise RuntimeError(f"Cloudflare ADD {record_type} lỗi: {data}")
    return data["result"]["id"]

def cloudflare_update_typed_record(cfg, zid, rid, record_type, content, hostname, ttl=None):
    record_type = str(record_type).upper()
    payload={
        "type":record_type,"name":hostname,"content":content,
        "ttl":int(ttl or cfg.get("dns_ttl",60) or 60),
        "proxied":bool(cfg.get("cf_proxied"))
    }
    r=requests.put(
        f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records/{rid}",
        headers=cf_headers(cfg["cf_token"]),json=payload,timeout=15
    )
    data=r.json()
    if not r.ok or not data.get("success"):
        raise RuntimeError(f"Cloudflare UPDATE {record_type} lỗi: {data}")

def cloudflare_find_exact_typed_record(cfg,zid,record_type,hostname,content):
    record_type=str(record_type).upper()
    try:
        r=requests.get(
            f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records",
            headers=cf_headers(cfg["cf_token"]),
            params={"type":record_type,"name":hostname,"content":content,"per_page":100},
            timeout=15
        )
    except requests.RequestException as e:
        raise CloudflareLookupError(f"Cloudflare FIND {record_type} network lỗi: {e}")
    data=r.json()
    if not r.ok or not data.get("success"):
        raise CloudflareLookupError(f"Cloudflare FIND {record_type} lỗi: {data}")
    for rec in data.get("result") or []:
        if rec.get("type")==record_type and rec.get("name")==hostname and rec.get("content")==content:
            return rec
    return None

def parse_probe_ports(value):
    ports = []
    for part in str(value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part)
        except Exception:
            continue
        if 1 <= p <= 65535 and p not in ports:
            ports.append(p)
    return ports or [443, 80, 22]

def _row_safe_value(row, key, default=None):
    """Read sqlite3.Row/dict fields without turning a projection mistake into a controller crash."""
    try:
        if row is None:
            return default
        if hasattr(row, "keys") and key not in row.keys():
            return default
        return row[key]
    except Exception:
        return default

def china_check_active(row, cfg=None):
    cfg = cfg or load_settings()
    if not bool(cfg.get("china_probe_enabled")):
        return False
    # Missing per-VPS flag is treated as enabled/fail-closed. A projection bug
    # must never silently bypass a globally enabled China safety gate.
    enabled=_row_safe_value(row,"china_check_enabled",None)
    return True if enabled is None else bool(enabled)

def parse_china_target_pool(value):
    """
    One target per line:
      IP
      IP|PORT
    Plain IP defaults to TCP/443.
    Invalid lines are ignored.
    """
    targets=[]
    seen=set()
    for raw in str(value or "").replace(",", "\n").splitlines():
        line=raw.strip()
        if not line or line.startswith("#"):
            continue
        ip_text=line
        port=443
        if "|" in line:
            ip_text, port_text = line.split("|",1)
            ip_text=ip_text.strip()
            try:
                port=int(port_text.strip())
            except Exception:
                continue
        try:
            ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        if port < 1 or port > 65535:
            continue
        key=(ip_text,port)
        if key in seen:
            continue
        seen.add(key)
        targets.append({"ip":ip_text,"port":port})
    return targets


def china_outbound_active(row, cfg=None):
    cfg=cfg or load_settings()
    if not bool(cfg.get("china_target_pool_enabled")):
        return False
    # Same fail-closed rule as the external China gate.
    enabled=_row_safe_value(row,"china_check_enabled",None)
    return True if enabled is None else bool(enabled)


def china_dns_gate_family(row, family="ipv4", cfg=None):
    """Independent China gate for IPv4(A) and IPv6(AAAA)."""
    cfg=cfg or load_settings()
    is_v6=str(family).lower() in ("ipv6","v6","aaaa","6")

    # A China result is allowed to control ONLY the matching DNS family.
    # If the group does not use this family, China Check cannot gate it.
    if not china_family_enabled_for_server(row,"ipv6" if is_v6 else "ipv4",cfg):
        return "ALLOW"

    states=[]

    if china_check_active(row,cfg):
        field="china_status_v6" if is_v6 else "china_status"
        s=str(_row_safe_value(row,field,"UNKNOWN") or "UNKNOWN").upper()
        if is_v6 and not str(_row_safe_value(row,"current_ipv6","") or "").strip():
            return "ALLOW"
        if s=="BLOCKED": states.append("BLOCKED")
        elif s in ("OK","STALE"): states.append("ALLOW")
        else: states.append("PENDING")

    if china_outbound_active(row,cfg):
        field="china_outbound_status_v6" if is_v6 else "china_outbound_status"
        s=str(_row_safe_value(row,field,"UNKNOWN") or "UNKNOWN").upper()
        if is_v6 and not str(_row_safe_value(row,"current_ipv6","") or "").strip():
            return "ALLOW"
        if s=="BLOCKED": states.append("BLOCKED")
        elif s in ("OK","STALE","DISABLED"): states.append("ALLOW")
        else: states.append("PENDING")

    if "BLOCKED" in states: return "BLOCKED"
    if "PENDING" in states: return "PENDING"
    return "ALLOW"

def china_dns_gate(row, cfg=None):
    # Backward-compatible IPv4 gate used by legacy A-record logic.
    return china_dns_gate_family(row,"ipv4",cfg)

def china_dns_blocked(row, cfg=None):
    return china_dns_gate(row, cfg) == "BLOCKED"


def china_dns_allowed(row, cfg=None):
    return china_dns_gate(row, cfg) == "ALLOW"


def refresh_china_outbound_stale():
    """
    Prevent a historical outbound BLOCKED state from holding DNS OFF forever
    when the China target checker stops reporting while the main heartbeat
    remains ONLINE.

    After china_target_stale_seconds without an outbound report:
    - china_outbound_status -> STALE
    - fail/recover counters reset
    - DNS is re-evaluated using the combined priority rule
    STALE itself does not block DNS.
    """
    cfg = load_settings()
    if not cfg.get("china_target_pool_enabled"):
        return []

    interval=max(5,min(300,int(cfg.get("china_target_interval",15) or 15)))
    configured_stale=max(60,min(600,int(cfg.get("china_target_stale_seconds",120) or 120)))
    stale_seconds=min(600,max(60,interval*2,configured_stale))
    cutoff=datetime.now(timezone.utc)-timedelta(seconds=stale_seconds)

    conn=db()
    rows=conn.execute("""
        SELECT *
        FROM servers
        WHERE china_check_enabled=1
          AND status='ONLINE'
          AND china_outbound_status IN ('BLOCKED','SUSPECT','RECOVERING','OK')
          AND china_outbound_last_check IS NOT NULL
    """).fetchall()

    changed=[]
    for row in rows:
        try:
            dt=datetime.fromisoformat(row["china_outbound_last_check"])
            if dt.tzinfo is None:
                dt=dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if dt < cutoff:
            changed.append(row["id"])

    if changed:
        conn.executemany("""
            UPDATE servers
            SET china_outbound_status='STALE',
                china_outbound_fail_count=0,
                china_outbound_recover_count=0,
                china_outbound_note='Outbound China Check stale',
                updated_at=?
            WHERE id=?
        """,[(utcnow(),sid) for sid in changed])
        conn.commit()
    conn.close()

    for sid in changed:
        try:
            conn2=db()
            row=conn2.execute("SELECT * FROM servers WHERE id=?",(sid,)).fetchone()
            conn2.close()
            if row:
                log_activity("CHINA_OUTBOUND_STALE",f"{row['name']}: outbound China Check -> STALE","WARN",sid)
                # Re-evaluate DNS. If external China Probe is still BLOCKED,
                # combined china_dns_blocked() keeps DNS OFF.
                if str(row["status"] or "").upper()=="ONLINE" and cloudflare_ready(cfg):
                    sync_dns_for_server(sid)
        except Exception as e:
            try:
                set_dns_state(sid,"ERROR",str(e))
            except Exception:
                pass
    # IPv6 outbound stale is tracked independently.
    conn6=db()
    rows6=conn6.execute("""
        SELECT * FROM servers
        WHERE china_check_enabled=1 AND status='ONLINE'
          AND current_ipv6 IS NOT NULL AND current_ipv6!=''
          AND china_outbound_status_v6 IN ('BLOCKED','SUSPECT','RECOVERING','OK')
          AND china_outbound_last_check_v6 IS NOT NULL
    """).fetchall()
    changed6=[]
    for row in rows6:
        try:
            dt=datetime.fromisoformat(row["china_outbound_last_check_v6"])
            if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
        except Exception: continue
        if dt<cutoff: changed6.append(row["id"])
    if changed6:
        conn6.executemany("""
            UPDATE servers SET china_outbound_status_v6='STALE',
                china_outbound_fail_count_v6=0,china_outbound_recover_count_v6=0,
                china_outbound_note_v6='IPv6 outbound China Check stale',updated_at=?
            WHERE id=?
        """,[(utcnow(),sid) for sid in changed6])
        conn6.commit()
    conn6.close()
    for sid in changed6:
        try:
            conn2=db(); row=conn2.execute("SELECT * FROM servers WHERE id=?",(sid,)).fetchone(); conn2.close()
            if row and str(row["status"] or "").upper()=="ONLINE" and cloudflare_ready(cfg):
                log_activity("CHINA_OUTBOUND_V6_STALE",f"{row['name']}: IPv6 outbound China Check -> STALE","WARN",sid)
                sync_dns_for_server(sid)
        except Exception as e:
            try: _set_group_dns_state(sid,"AAAA","ERROR",str(e))
            except Exception: pass
    return changed + changed6


def refresh_china_stale():
    cfg = load_settings()
    if not cfg.get("china_probe_enabled"):
        return
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=120)
    conn = db()
    rows = conn.execute("""
        SELECT id, china_last_check
        FROM servers
        WHERE china_check_enabled=1
          AND status='ONLINE'
          AND china_status NOT IN ('DISABLED','UNKNOWN','NO_PORT')
    """).fetchall()
    changed = []
    for row in rows:
        last = row["china_last_check"]
        if not last:
            continue
        try:
            dt = datetime.fromisoformat(last)
        except Exception:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if dt < cutoff:
            changed.append(row["id"])
    if changed:
        conn.executemany(
            "UPDATE servers SET china_status='STALE', updated_at=? WHERE id=?",
            [(utcnow(), sid) for sid in changed]
        )
        conn.commit()
    conn.close()
    # IPv6 probe stale is independent from IPv4.
    conn6=db()
    rows6=conn6.execute("""
        SELECT id,china_last_check_v6 FROM servers
        WHERE china_check_enabled=1 AND status='ONLINE'
          AND current_ipv6 IS NOT NULL AND current_ipv6!=''
          AND china_status_v6 NOT IN ('DISABLED','UNKNOWN','NO_PORT','STALE')
    """).fetchall()
    changed6=[]
    for row in rows6:
        last=row["china_last_check_v6"]
        if not last: continue
        try: dt=datetime.fromisoformat(last)
        except Exception: continue
        if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
        if dt<cutoff: changed6.append(row["id"])
    if changed6:
        conn6.executemany("UPDATE servers SET china_status_v6='STALE',updated_at=? WHERE id=?",
                          [(utcnow(),sid) for sid in changed6])
        conn6.commit()
    conn6.close()

def cloudflare_configured(cfg=None):
    cfg = cfg or load_settings()
    return bool(cfg.get("cf_token") and cfg.get("cf_zone"))

def cloudflare_ready(cfg=None):
    cfg = cfg or load_settings()
    return bool(cfg.get("cf_auto_dns") and cloudflare_configured(cfg))

def set_dns_state(server_id, status, error=""):
    conn = db()
    try:
        conn.execute("""
            UPDATE servers
            SET dns_status=?, dns_last_check=?, dns_last_error=?, updated_at=?
            WHERE id=?
        """, (status, utcnow(), (error or "")[:500], utcnow(), server_id))
        conn.commit()
    finally:
        conn.close()


def verify_dns_record_for_server(server_id):
    cfg = load_settings()
    if not cloudflare_ready(cfg):
        set_dns_state(server_id, "DISABLED")
        return "DISABLED"

    conn = db()
    row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    if not row:
        return "NONE"

    rid = str(row["cloudflare_record_id"] or "").strip()
    if not rid:
        set_dns_state(server_id, "NONE")
        return "NONE"

    try:
        zid = cloudflare_zone_id(cfg)
        state, rec = cloudflare_get_record_state(cfg, zid, rid)
        if state == "ERROR":
            set_dns_state(server_id, "ERROR", str(rec))
            return "ERROR"
        if state == "NOT_FOUND":
            conn = db()
            conn.execute("""
                UPDATE servers
                SET cloudflare_record_id=NULL, dns_status='NONE',
                    dns_last_check=?, dns_last_error=NULL, updated_at=?
                WHERE id=?
            """, (utcnow(), utcnow(), server_id))
            conn.commit()
            conn.close()
            return "NONE"

        expected_name = server_dns_hostname(row, cfg)
        expected_ip = str(row["current_ip"] or "").strip()
        if rec.get("type") != "A" or rec.get("name") != expected_name or (expected_ip and rec.get("content") != expected_ip):
            set_dns_state(server_id, "MISMATCH", f"actual={rec.get('name')} {rec.get('content')}")
            return "MISMATCH"

        set_dns_state(server_id, "ACTIVE")
        return "ACTIVE"
    except Exception as e:
        set_dns_state(server_id, "ERROR", str(e))
        return "ERROR"


def _set_group_dns_state(server_id, family, state, error=None):
    now=utcnow()
    conn=db()
    if family=="AAAA":
        conn.execute("""UPDATE servers SET dns_status_v6=?,dns_last_error_v6=?,dns_last_check=?,updated_at=? WHERE id=?""",
                     (state,error,now,now,server_id))
    else:
        conn.execute("""UPDATE servers SET dns_status=?,dns_last_error=?,dns_last_check=?,updated_at=? WHERE id=?""",
                     (state,error,now,now,server_id))
    conn.commit(); conn.close()

def _sync_group_dns_family(row,cfg,profile,record_type):
    sid=row["id"]
    is_v6=record_type=="AAAA"
    rid_field="cloudflare_record_id_v6" if is_v6 else "cloudflare_record_id"
    state_field="dns_status_v6" if is_v6 else "dns_status"
    enabled=bool(profile.get("dns_ipv6_enabled" if is_v6 else "dns_ipv4_enabled"))
    content=str((row["current_ipv6"] if is_v6 else row["current_ip"]) or "").strip()
    rid=str(row[rid_field] or "").strip()
    hostname=server_dns_hostname(row,cfg)
    ttl=int(profile.get("dns_ttl") or cfg.get("dns_ttl",60) or 60)
    china_gate=china_dns_gate_family(row,"ipv6" if is_v6 else "ipv4",cfg)
    desired = bool(profile.get("dns_auto")) and enabled and row["status"]=="ONLINE" and bool(content) and china_gate=="ALLOW" and rotation_allows_server(row,profile)
    pending = bool(profile.get("dns_auto")) and enabled and row["status"]=="ONLINE" and china_gate=="PENDING"

    if not enabled:
        # Family toggle OFF means this group must not publish that record type.
        if rid and cloudflare_configured(cfg):
            zid=cloudflare_zone_id(cfg)
            conn=db(); owner=conn.execute(f"SELECT id FROM servers WHERE {rid_field}=? AND id<>? LIMIT 1",(rid,sid)).fetchone(); conn.close()
            if not owner:
                state,rec=cloudflare_get_record_state(cfg,zid,rid)
                if state=="FOUND":
                    cloudflare_delete_record(cfg,zid,rid)
            conn=db(); conn.execute(f"UPDATE servers SET {rid_field}=NULL WHERE id=?",(sid,)); conn.commit(); conn.close()
        _set_group_dns_state(sid,record_type,"DISABLED")
        return

    if not bool(profile.get("dns_auto")):
        # Auto DNS OFF freezes Cloudflare records rather than deleting them.
        _set_group_dns_state(sid,record_type,"DISABLED")
        return

    if not cloudflare_configured(cfg):
        _set_group_dns_state(sid,record_type,"ERROR","Cloudflare chưa cấu hình")
        return

    zid=cloudflare_zone_id(cfg)

    if desired:
        new_rid=rid or None
        if rid:
            state,rec=cloudflare_get_record_state(cfg,zid,rid)
            if state=="ERROR":
                raise CloudflareLookupError(f"Cloudflare GET {record_type} lỗi: {rec}")
            if state=="NOT_FOUND":
                new_rid=None
            elif rec.get("type")!=record_type or rec.get("name")!=hostname:
                # Never delete a record owned by another row.
                conn=db()
                owner=conn.execute(f"SELECT id FROM servers WHERE {rid_field}=? AND id<>? LIMIT 1",(rid,sid)).fetchone()
                conn.close()
                if owner:
                    new_rid=None
                else:
                    cloudflare_delete_record(cfg,zid,rid)
                    new_rid=None
            else:
                cloudflare_update_typed_record(cfg,zid,rid,record_type,content,hostname,ttl)
                new_rid=rid
        if not new_rid:
            exact=cloudflare_find_exact_typed_record(cfg,zid,record_type,hostname,content)
            exact_id=str(exact.get("id")) if exact else ""
            if exact_id:
                conn=db()
                owner=conn.execute(f"SELECT id FROM servers WHERE {rid_field}=? AND id<>? LIMIT 1",(exact_id,sid)).fetchone()
                conn.close()
                if not owner:
                    new_rid=exact_id
            if not new_rid:
                new_rid=cloudflare_create_typed_record(cfg,zid,record_type,content,hostname,ttl)
        conn=db()
        conn.execute(f"UPDATE servers SET {rid_field}=?,{state_field}='ACTIVE',dns_last_check=?,updated_at=? WHERE id=?",
                     (new_rid,utcnow(),utcnow(),sid))
        conn.commit(); conn.close()
        return

    # OFFLINE / BLOCKED / PENDING / missing address => keep this family's record out.
    next_state="PENDING" if pending else "NONE"
    if rid:
        conn=db()
        owner=conn.execute(f"SELECT id FROM servers WHERE {rid_field}=? AND id<>? LIMIT 1",(rid,sid)).fetchone()
        conn.close()
        if not owner:
            state,rec=cloudflare_get_record_state(cfg,zid,rid)
            if state=="ERROR":
                raise CloudflareLookupError(f"Cloudflare GET trước DELETE {record_type} lỗi: {rec}")
            if state=="FOUND":
                cloudflare_delete_record(cfg,zid,rid)
        conn=db()
        conn.execute(f"UPDATE servers SET {rid_field}=NULL,{state_field}=?,dns_last_check=?,updated_at=? WHERE id=?",
                     (next_state,utcnow(),utcnow(),sid))
        conn.commit(); conn.close()
    else:
        _set_group_dns_state(sid,record_type,next_state)

def sync_group_dns_for_server(server_id, force=False):
    cfg=load_settings()
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn.close()
    if not row:
        return
    if int(row["manual_dns_disabled"] or 0) if "manual_dns_disabled" in row.keys() else 0:
        return
    profile=get_group_dns_profile(row["group_name"],cfg)
    if profile.get("dns_mode")!="group":
        return
    if not str(profile.get("dns_hostname") or "").strip():
        _set_group_dns_state(server_id,"A","ERROR","Nhóm chưa có DNS hostname")
        _set_group_dns_state(server_id,"AAAA","ERROR","Nhóm chưa có DNS hostname")
        return
    _sync_group_dns_family(row,cfg,profile,"A")
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn.close()
    _sync_group_dns_family(row,cfg,profile,"AAAA")

def sync_dns_for_server(server_id, force=False):
    """Retired Legacy DNS compatibility stub. Never mutates DNS."""
    return

def enqueue_dns_resync_group(group_name):
    """Retired Legacy DNS resync queue compatibility stub. Never writes queue/DNS."""
    return 0

def enqueue_dns_resync_all():
    """Retired Legacy DNS resync queue compatibility stub. Never writes queue/DNS."""
    return 0


def process_dns_resync_queue(limit=5):
    """Legacy DNS resync queue is retired; DNS Pool Controller owns automation."""
    return 0

def sync_all_dns():
    cfg = load_settings()
    if not cloudflare_configured(cfg):
        return 0, ["Cloudflare chưa được cấu hình đầy đủ"]
    conn = db(); ids=[r[0] for r in conn.execute("SELECT id FROM servers").fetchall()]; conn.close()
    ok=0; errors=[]
    for sid in ids:
        try:
            sync_dns_for_server(sid, force=True); ok += 1
        except Exception as e:
            errors.append(f"VPS {sid}: {e}")
    return ok, errors

def reconcile_offline_dns():
    """
    Remove stale Cloudflare A records for servers that are already OFFLINE.

    This is intentionally a reconciliation pass instead of relying only on the
    ONLINE -> OFFLINE transition. It repairs the case where a web page marked a
    VPS OFFLINE before the background monitor got a chance to perform DNS sync.

    Safety:
    - runs only when Auto DNS + Cloudflare are configured;
    - only considers OFFLINE rows that still own cloudflare_record_id;
    - sync_dns_for_server() re-checks record ownership before DELETE;
    - shared DNS-pool records belonging to other VPS rows are never deleted.
    """
    cfg = load_settings()
    if not cloudflare_ready(cfg):
        return {"checked": 0, "deleted": 0, "errors": 0}

    conn = db()
    rows = conn.execute("""
        SELECT id,name,cloudflare_record_id
        FROM servers
        WHERE status='OFFLINE'
          AND cloudflare_record_id IS NOT NULL
          AND cloudflare_record_id<>''
        ORDER BY id ASC
    """).fetchall()
    conn.close()

    deleted = 0
    errors = 0
    for row in rows:
        try:
            sync_dns_for_server(row["id"])

            # Confirm local ownership was cleared before reporting success.
            conn = db()
            current = conn.execute(
                "SELECT cloudflare_record_id FROM servers WHERE id=?",
                (row["id"],)
            ).fetchone()
            conn.close()
            if current and not str(current["cloudflare_record_id"] or "").strip():
                deleted += 1
                log_activity(
                    "DNS_OFFLINE_REMOVE",
                    f"{row['name']}: đã gỡ DNS vì VPS OFFLINE",
                    "INFO",
                    row["id"]
                )
        except Exception as e:
            errors += 1
            log_activity(
                "DNS_SYNC_ERROR",
                f"{row['name']}: gỡ DNS OFFLINE lỗi: {str(e)[:220]}",
                "ERROR",
                row["id"]
            )

    return {"checked": len(rows), "deleted": deleted, "errors": errors}



def retry_dns_errors():
    """
    Retry only VPS rows whose last DNS operation failed.

    This keeps DNS event-driven:
    - normal ONLINE VPS are not queried every monitor cycle;
    - OFFLINE transition performs DNS delete;
    - ONLINE heartbeat performs DNS create/update;
    - China BLOCKED/OK transition performs its own DNS action;
    - only ERROR rows are retried by the monitor.
    """
    cfg = load_settings()
    if not cloudflare_ready(cfg):
        return {"checked": 0, "recovered": 0, "errors": 0}

    conn = db()
    ids = [r[0] for r in conn.execute("""
        SELECT id
        FROM servers
        WHERE dns_status='ERROR'
        ORDER BY id ASC
        LIMIT 100
    """).fetchall()]
    conn.close()

    recovered = 0
    errors = 0
    for sid in ids:
        try:
            sync_dns_for_server(sid)
            conn = db()
            row = conn.execute(
                "SELECT dns_status FROM servers WHERE id=?",
                (sid,)
            ).fetchone()
            conn.close()
            if row and str(row["dns_status"] or "").upper() != "ERROR":
                recovered += 1
        except Exception:
            errors += 1

    return {"checked": len(ids), "recovered": recovered, "errors": errors}


def reset_monthly_traffic_if_needed():
    cfg=load_settings()
    # "Check dữ liệu/Traffic" is the master for accounting-cycle reset only.
    # OFF means no automatic monthly reset. It never changes Cloudflare/DNS.
    if not bool(cfg.get("traffic_data_check_enabled", False)):
        return 0
    month, effective, now = _traffic_cycle_info(cfg)
    conn=db()
    rows=conn.execute("SELECT id FROM servers WHERE COALESCE(traffic_month_key,'')<>?",(month,)).fetchall()
    if rows:
        # Baseline on next heartbeat. Linux raw counters do not reset when the
        # provider resets its quota, so last_raw MUST be cleared at cycle change.
        conn.execute("UPDATE servers SET traffic_month_bytes=0,traffic_last_raw_bytes=NULL,traffic_month_key=?,traffic_updated_at=? WHERE COALESCE(traffic_month_key,'')<>?",
                     (month,utcnow(),month))
        conn.commit()
        log_activity("MONTHLY_TRAFFIC_RESET",
                     f"Đã reset traffic chu kỳ {month} cho {len(rows)} VPS theo giờ Việt Nam; mốc hiệu lực {effective.strftime('%d/%m %H:%M')}",
                     "INFO")
    conn.close()
    return len(rows)

def schedule_monthly_reboot_one():
    """Queue one monthly reboot batch with at most 5 VPS.

    Only one MONTHLY_REBOOT batch may be active at a time.
    Each VPS is marked for the month only after its REBOOT job was
    successfully created. The remote worker executes this special batch
    concurrently, while ordinary remote jobs remain sequential.
    """
    cfg=load_settings()
    if not bool(cfg.get("traffic_rotation_master_enabled", False)):
        return False
    if not bool(cfg.get("traffic_data_check_enabled", False)):
        return False

    month, effective, now = _traffic_cycle_info(cfg)
    if now < effective or now.date() != effective.date():
        return False

    conn=db()
    try:
        busy=conn.execute("""
            SELECT 1 FROM remote_jobs
            WHERE action='REBOOT'
              AND status IN ('PENDING','RUNNING')
              AND COALESCE(batch_id,'') LIKE 'MONTHLY_REBOOT:%'
            LIMIT 1
        """).fetchone()
        if busy:
            return False

        rows=conn.execute("""
            SELECT s.*
            FROM servers s
            WHERE COALESCE(s.monthly_reboot_key,'')<>?
              AND s.status='ONLINE'
              AND NOT EXISTS (
                  SELECT 1
                  FROM remote_jobs rj
                  WHERE rj.server_id=s.id
                    AND rj.status IN ('PENDING','RUNNING')
              )
            ORDER BY s.id
            LIMIT 5
        """,(month,)).fetchall()
    finally:
        conn.close()

    if not rows:
        return False

    batch_id=f"MONTHLY_REBOOT:{month}:{uuid.uuid4().hex}"

    queued=[]
    for row in rows:
        try:
            job_id,created=enqueue_remote_job(
                row["id"], "REBOOT", batch_id=batch_id
            )

            # A pre-existing unrelated job means this VPS was NOT queued
            # for this monthly reboot. Do not mark it completed.
            if not created:
                log_activity(
                    "MONTHLY_REBOOT_BUSY",
                    f"{row['name']}: đang có remote job khác; bỏ qua trong batch này.",
                    "WARNING", row["id"]
                )
                continue

            conn2=db()
            try:
                conn2.execute(
                    "UPDATE servers SET monthly_reboot_key=?,updated_at=? WHERE id=?",
                    (month,utcnow(),row["id"])
                )
                conn2.commit()
            finally:
                conn2.close()

            queued.append(row["id"])
            log_activity(
                "MONTHLY_REBOOT",
                f"Đã xếp reboot tháng {month}: {row['name']} / batch {batch_id}",
                "INFO", row["id"]
            )
        except Exception as e:
            log_activity(
                "MONTHLY_REBOOT_ERROR",
                f"{row['name']}: {str(e)[:220]}",
                "ERROR", row["id"]
            )

    return bool(queued)


def _monthly_reboot_dns_protected(conn, server_id):
    """Protect a VPS from OFFLINE DNS handoff during monthly reboot.

    The persistent server flag survives worker/service restarts. An active
    MONTHLY_REBOOT job is also accepted as protection.
    """
    row = conn.execute("""
        SELECT
            COALESCE(s.monthly_reboot_protected,0) AS protected,
            EXISTS(
                SELECT 1
                FROM remote_jobs rj
                WHERE rj.server_id=s.id
                  AND rj.action='REBOOT'
                  AND rj.status IN ('PENDING','RUNNING')
                  AND COALESCE(rj.batch_id,'') LIKE 'MONTHLY_REBOOT:%'
            ) AS active_job
        FROM servers s
        WHERE s.id=?
    """, (server_id,)).fetchone()

    return bool(row and (int(row["protected"] or 0)==1 or int(row["active_job"] or 0)==1))


def _pool_cf_runtime(conn, pool):
    if not pool["cf_domain_id"]:
        raise RuntimeError("DNS Pool chưa chọn tên miền Cloudflare.")
    row=conn.execute("SELECT * FROM cf_domains WHERE id=? AND enabled=1",(pool["cf_domain_id"],)).fetchone()
    if not row:
        raise RuntimeError("Tên miền Cloudflare của DNS Pool không tồn tại hoặc đang tắt.")
    sec=cf_domain_secret(row)
    zid=cloudflare_zone_id_for(sec["token"],sec["zone"])
    cfg={"cf_token":sec["token"],"cf_proxied":sec["proxied"],"dns_ttl":int(pool["ttl"] or sec["ttl"] or 60)}
    return cfg,zid

def _pool_quota_affects_dns(pool,cfg):
    """Traffic quota may influence DNS only when ALL three controls are ON.

    Traffic Check alone remains accounting/display only. The global Traffic
    Rotation master and this Pool's Rotation toggle are both required before
    quota can reject a standby or trigger/continue an EXHAUSTED handoff.
    """
    return bool(
        cfg.get("traffic_data_check_enabled", False)
        and cfg.get("traffic_rotation_master_enabled", False)
        and int(pool["rotation_enabled"] or 0)==1
    )

def _pool_server_eligible(row,pool,cfg,enforce_traffic=True):
    if not row or str(row["status"] or "").upper()!="ONLINE": return False,"OFFLINE"
    family=str(pool["dns_family"] or "A").upper()
    if family not in ("A","AAAA"): return False,"POOL_FAMILY_INVALID"
    if str(row["dns_family"] or "NONE").upper()!=family: return False,"FAMILY_MISMATCH"
    if int(row["manual_dns_disabled"] or 0) if "manual_dns_disabled" in row.keys() else 0: return False,"PAUSED"
    used=_bytes_to_gib(row["traffic_month_bytes"] or 0)
    override=row["traffic_limit_override_gb"] if "traffic_limit_override_gb" in row.keys() else None
    try: limit=float(override) if override not in (None,"") else float(pool["traffic_limit_gb"] or 0)
    except Exception: limit=float(pool["traffic_limit_gb"] or 0)
    # Traffic/quota is operational only when Traffic Check is enabled.
    # Offline, China Check, IP and family checks remain independent below.
    if enforce_traffic and bool(cfg.get("traffic_data_check_enabled",False)) and limit>0 and used>=limit:
        return False,"EXHAUSTED"
    if family=="A":
        if not str(row["current_ip"] or "").strip(): return False,"NO_IPV4"
        if china_dns_gate_family(row,"ipv4",cfg)!="ALLOW": return False,"IPV4_BLOCKED"
    else:
        if not str(row["current_ipv6"] or "").strip(): return False,"NO_IPV6"
        if china_dns_gate_family(row,"ipv6",cfg)!="ALLOW": return False,"IPV6_BLOCKED"
    return True,"OK"

def _pool_exact_records(cf_cfg,zid,pool,row,family):
    """List exact name/type/content matches; errors are explicit and fail closed."""
    content=str(row["current_ip"] or "").strip() if family=="A" else str(row["current_ipv6"] or "").strip()
    records=cloudflare_list_records_for_name(cf_cfg,zid,pool["name"],family)
    return [r for r in records if str(r.get("content") or "").strip()==content]

class PoolAmbiguousCreateError(RuntimeError):
    """Cloudflare POST outcome is ambiguous and more than one new exact record appeared.

    None of these record IDs can be proven to be ours. Callers must persist them as
    unproven ownership reservations and NEVER auto-delete them while they still exist.
    """
    def __init__(self, family, record_ids, message):
        super().__init__(message)
        self.family=str(family or "").upper()
        self.record_ids=[str(x).strip() for x in (record_ids or []) if str(x).strip()]


def _pool_create_family(cf_cfg,zid,pool,row,family):
    """Create one Pool-owned record with timeout/ambiguous-POST recovery.

    A Cloudflare POST may succeed remotely while the HTTP client times out. Before
    POST we snapshot exact matching record IDs; after an exception we LIST again.
    If exactly one new exact record appeared, recover its ID and keep ownership as
    ORPHAN until the normal verifier/reconciler confirms it.
    """
    content=str(row["current_ip"] or "").strip() if family=="A" else str(row["current_ipv6"] or "").strip()
    if not content:
        raise RuntimeError(f"{row['name']}: thiếu {family}")
    before=_pool_exact_records(cf_cfg,zid,pool,row,family)
    before_ids={str(r.get("id") or "").strip() for r in before if str(r.get("id") or "").strip()}
    # Pre-existing exact records are NOT automatically adopted: they may have
    # been created manually or by another system. Fail closed rather than later
    # deleting a record whose ownership Relay Manager cannot prove.
    if before_ids:
        raise RuntimeError(f"{family}: đã có record exact tồn tại trước ADD nhưng Relay Manager không chứng minh được ownership; dừng an toàn.")
    try:
        rid=cloudflare_create_typed_record(cf_cfg,zid,family,content,pool["name"],ttl=int(pool["ttl"] or 60))
    except Exception as create_exc:
        # Ambiguous POST: Cloudflare may have committed even though client failed.
        try:
            after=_pool_exact_records(cf_cfg,zid,pool,row,family)
            new_ids=[str(r.get("id") or "").strip() for r in after
                     if str(r.get("id") or "").strip() and str(r.get("id") or "").strip() not in before_ids]
        except Exception:
            raise create_exc
        if len(new_ids)==1:
            return new_ids[0],f"{family}: ADD trả lỗi/timeout nhưng phát hiện đúng một record mới; giữ ownership để verify/dọn an toàn."
        if len(new_ids)>1:
            raise PoolAmbiguousCreateError(
                family,new_ids,
                f"{family}: ADD lỗi/timeout và xuất hiện nhiều record exact mới; ownership không thể chứng minh tự động."
            ) from create_exc
        raise create_exc
    state,rec=cloudflare_get_record_state(cf_cfg,zid,rid)
    if (state=="FOUND" and rec
        and str(rec.get("content") or "").strip()==content
        and str(rec.get("type") or "").upper()==family
        and str(rec.get("name") or "").strip().lower().rstrip(".")==str(pool["name"] or "").strip().lower().rstrip(".")):
        return rid,None
    if state=="ERROR":
        return rid,f"{family}: ADD đã trả record_id nhưng verify Cloudflare lỗi; giữ ownership để dọn/retry an toàn."
    return rid,f"{family}: record mới không khớp/không tìm thấy sau ADD; giữ ownership để dọn/retry an toàn."

def _pool_create_required_records(cf_cfg,zid,pool,row):
    """Exactly one DNS family per DNS Pool; return tracked ID plus verify error."""
    family=str(pool["dns_family"] or "A").upper()
    if family not in ("A","AAAA"):
        raise RuntimeError("DNS Pool family không hợp lệ.")
    rid,err=_pool_create_family(cf_cfg,zid,pool,row,family)
    return (rid,None,err) if family=="A" else (None,rid,err)


def _pool_register_unattached_record(conn,pool,local_code,server_row,family,rid,reason):
    """Persist ownership when assignment INSERT cannot accept a created record."""
    rid=str(rid or "").strip()
    if not rid: return
    expected=str(server_row["current_ip"] or "").strip() if family=="A" else str(server_row["current_ipv6"] or "").strip()
    now=utcnow()
    conn.execute("""INSERT OR IGNORE INTO dns_pool_orphan_records(
        pool_id,local_code,server_id,family,record_id,expected_content,reason,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?)""",
        (pool["id"],local_code,server_row["id"],family,rid,expected,str(reason or "assignment insert failed"),now,now))
    conn.commit()

def _pool_finalize_created_assignment(conn,pool,local_code,candidate,ra,r6,cfg,handoff_id=None):
    """Atomically validate a just-created candidate and publish ACTIVE ownership.

    Cloudflare ADD is a network operation, so the VPS may change IP/eligibility
    while that request is in flight. Re-read under BEGIN IMMEDIATE and require
    Group, Local, family, eligibility and address to still match the exact
    candidate used for ADD before inserting ACTIVE. This DB-only critical section
    also serializes the final one-VPS-one-Pool decision with heartbeat/admin writes.
    """
    family=str(pool["dns_family"] or "A").upper()
    original_content=str(candidate["current_ip"] or "").strip() if family=="A" else str(candidate["current_ipv6"] or "").strip()
    conn.execute("BEGIN IMMEDIATE")
    try:
        fresh=conn.execute("SELECT * FROM servers WHERE id=?",(candidate["id"],)).fetchone()
        if not fresh:
            conn.rollback(); return False,"SERVER_DELETED"
        if str(fresh["group_name"] or "Default")!=str(pool["source_group"] or "Default"):
            conn.rollback(); return False,"GROUP_CHANGED"
        if str(fresh["local_code"] or "").strip().upper()!=str(local_code or "").strip().upper():
            conn.rollback(); return False,"LOCAL_CHANGED"
        current_content=str(fresh["current_ip"] or "").strip() if family=="A" else str(fresh["current_ipv6"] or "").strip()
        if not current_content or current_content!=original_content:
            conn.rollback(); return False,"IP_CHANGED_DURING_ADD"
        ok,reason=_pool_server_eligible(fresh,pool,cfg,enforce_traffic=_pool_quota_affects_dns(pool,cfg))
        if not ok:
            conn.rollback(); return False,reason
        if conn.execute("SELECT 1 FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(candidate["id"],)).fetchone():
            conn.rollback(); return False,"ALREADY_ASSIGNED"
        if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(candidate["id"],)).fetchone():
            conn.rollback(); return False,"ORPHAN_RESERVED"
        now=utcnow()
        exp_a=original_content if family=="A" else None
        exp_aaaa=original_content if family=="AAAA" else None
        conn.execute("""INSERT INTO dns_pool_assignments(pool_id,local_code,server_id,record_id_a,record_id_aaaa,expected_content_a,expected_content_aaaa,state,assigned_at,updated_at)
            VALUES(?,?,?,?,?,?,?,'ACTIVE',?,?)""",(pool["id"],local_code,candidate["id"],ra,r6,exp_a,exp_aaaa,now,now))
        # V8.9.9.47: for Make-Before-Break, publish the replacement assignment
        # and link it to the handoff in the SAME SQLite transaction. This closes
        # the crash window where an ACTIVE replacement could exist while
        # handoff.new_server_id was still NULL, causing another replacement ADD.
        if handoff_id is not None:
            h=conn.execute("""SELECT * FROM dns_pool_handoffs WHERE id=? AND pool_id=? AND local_code=?
                AND phase IN ('ADDING','ERROR')""",(int(handoff_id),pool["id"],local_code)).fetchone()
            if not h or h["new_server_id"] not in (None,0):
                conn.rollback(); return False,"HANDOFF_CHANGED_DURING_ADD"
            cur=conn.execute("""UPDATE dns_pool_handoffs SET new_server_id=?,phase='CONFIRMED',error=NULL,updated_at=?
                WHERE id=? AND new_server_id IS NULL""",(candidate["id"],now,int(handoff_id)))
            if cur.rowcount!=1:
                conn.rollback(); return False,"HANDOFF_LINK_FAILED"
        conn.commit(); return True,"OK"
    except Exception:
        try: conn.rollback()
        except Exception: pass
        raise


def _pool_discard_uncommitted_records(conn,cf_cfg,zid,pool,local_code,candidate,ra,r6,reason):
    """Delete records created for a candidate that failed final validation.

    If deletion/verification is uncertain, preserve exact ownership in the orphan
    registry so the controller can reconcile later instead of forgetting an ID.
    """
    for family,rid in (("A",ra),("AAAA",r6)):
        rid=str(rid or "").strip()
        if not rid:
            continue
        try:
            if not dns_delete_allowed():
                raise RuntimeError("DNS Freeze đang bật sau ADD")
            state,rec=cloudflare_get_record_state(cf_cfg,zid,rid)
            if state=="ERROR":
                raise RuntimeError("Không xác minh được record mới cần rollback")
            if state=="FOUND":
                expected_content=str(candidate["current_ip"] or "").strip() if family=="A" else str(candidate["current_ipv6"] or "").strip()
                rec_name=str(rec.get("name") or "").strip().lower().rstrip(".") if isinstance(rec,dict) else ""
                rec_type=str(rec.get("type") or "").upper() if isinstance(rec,dict) else ""
                rec_content=str(rec.get("content") or "").strip() if isinstance(rec,dict) else ""
                if rec_name!=str(pool["name"] or "").strip().lower().rstrip(".") or rec_type!=family or not expected_content or rec_content!=expected_content:
                    raise RuntimeError("Record mới đã đổi hostname/type/content trước rollback; không DELETE mù")
                cloudflare_delete_record(cf_cfg,zid,rid)
                state2,_=cloudflare_get_record_state(cf_cfg,zid,rid)
                if state2=="ERROR": raise RuntimeError("Không xác minh được sau rollback DELETE")
                if state2=="FOUND": raise RuntimeError("Record mới vẫn còn sau rollback DELETE")
        except Exception as e:
            _pool_register_unattached_record(conn,pool,local_code,candidate,family,rid,
                f"Candidate đổi trạng thái sau ADD ({reason}); rollback chưa chắc chắn: {e}")


def _pool_reconcile_unattached_records(conn,cf_cfg,zid,pool):
    """Safely remove registry-owned unattached records; return blocked Local set."""
    blocked=set()
    rows=conn.execute("SELECT * FROM dns_pool_orphan_records WHERE pool_id=? ORDER BY id",(pool["id"],)).fetchall()
    for r in rows:
        lc=str(r["local_code"] or "").strip()
        try:
            if not dns_delete_allowed():
                raise RuntimeError("DNS Freeze đang bật; không xóa unattached record.")
            state,rec=cloudflare_get_record_state(cf_cfg,zid,r["record_id"])
            if state=="ERROR":
                raise RuntimeError("Không xác minh được unattached record.")
            if state=="FOUND":
                rec_name=str(rec.get("name") or "").strip().lower().rstrip(".") if isinstance(rec,dict) else ""
                rec_type=str(rec.get("type") or "").upper() if isinstance(rec,dict) else ""
                rec_content=str(rec.get("content") or "").strip() if isinstance(rec,dict) else ""
                expected_name=str(pool["name"] or "").strip().lower().rstrip(".")
                expected_type=str(r["family"] or "").upper()
                expected_content=str(r["expected_content"] or "").strip()
                reason=str(r["reason"] or "")
                # Ambiguous multi-record POST recovery cannot prove which of the
                # concurrently-created exact records belongs to Relay Manager.
                # Preserve every candidate ID until an operator removes the extra
                # record(s) in Cloudflare; NOT_FOUND then releases the reservation.
                if reason.startswith("UNPROVEN_AMBIGUOUS_POST_MULTI"):
                    raise RuntimeError("Ambiguous POST có nhiều record mới; ownership chưa chứng minh, không tự DELETE. Hãy kiểm tra Cloudflare thủ công.")
                if rec_name!=expected_name or rec_type!=expected_type:
                    raise RuntimeError("Unattached record ID đã đổi hostname/type ngoài Relay Manager; giữ ownership, không DELETE mù.")
                if not expected_content:
                    raise RuntimeError("Unattached record thiếu expected_content; không đủ bằng chứng ownership để DELETE tự động.")
                if rec_content!=expected_content:
                    raise RuntimeError("Unattached record ID đã đổi content ngoài Relay Manager; giữ ownership, không DELETE mù.")
                cloudflare_delete_record(cf_cfg,zid,r["record_id"])
                state2,_=cloudflare_get_record_state(cf_cfg,zid,r["record_id"])
                if state2=="ERROR": raise RuntimeError("Không xác minh được sau DELETE unattached record.")
                if state2=="FOUND": raise RuntimeError("Unattached record vẫn còn sau DELETE.")
            conn.execute("DELETE FROM dns_pool_orphan_records WHERE id=?",(r["id"],)); conn.commit()
            log_activity("DNS_POOL_UNATTACHED_CLEANED",f"{pool['name']} / {lc}: đã dọn record ownership dự phòng {r['record_id']}.","INFO",r["server_id"])
        except Exception as e:
            conn.rollback(); blocked.add(lc)
            log_activity("DNS_POOL_UNATTACHED_RETRY",f"{pool['name']} / {lc}: giữ record ownership dự phòng: {e}","WARNING",r["server_id"])
    return blocked

def _pool_repair_active_content(conn,cf_cfg,zid,assignment,server_row,pool,cfg):
    """Repair genuine provider IP drift in place without overwriting repurposed DNS.

    The last proven Cloudflare content is the ownership boundary. We only PUT a
    new address if the record still contains exactly that proven old value and
    the freshly re-read VPS is still eligible for the same Pool/family.
    """
    family=str(pool["dns_family"] or "A").upper()
    rid=str(assignment["record_id_aaaa"] or "").strip() if family=="AAAA" else str(assignment["record_id_a"] or "").strip()
    exp_col="expected_content_aaaa" if family=="AAAA" else "expected_content_a"
    owned=str(assignment[exp_col] or "").strip() if exp_col in assignment.keys() else ""
    if not rid or not owned:
        return False,"OWNERSHIP_CONTENT_UNPROVEN"

    # Re-read the VPS immediately before touching Cloudflare. This closes the
    # local race where heartbeat/admin state changes after the caller's check.
    fresh=conn.execute("SELECT * FROM servers WHERE id=?",(server_row["id"],)).fetchone()
    if not fresh:
        return False,"SERVER_DELETED"
    ok,reason=_pool_server_eligible(fresh,pool,cfg,enforce_traffic=False)
    if not ok:
        return False,f"ELIGIBILITY_CHANGED:{reason}"
    expected=str(fresh["current_ipv6"] or "").strip() if family=="AAAA" else str(fresh["current_ip"] or "").strip()
    if not expected:
        return False,"MISSING_CURRENT_IP"

    # Fail closed if the stored record ID was edited/reused outside Relay Manager.
    state,before=cloudflare_get_record_state(cf_cfg,zid,rid)
    if state=="ERROR": return False,"PREUPDATE_VERIFY_ERROR"
    if state!="FOUND" or not before: return False,"PREUPDATE_RECORD_NOT_FOUND"
    bname=str(before.get("name") or "").strip().lower().rstrip(".")
    btype=str(before.get("type") or "").upper()
    bcontent=str(before.get("content") or "").strip()
    if bname!=str(pool["name"] or "").strip().lower().rstrip(".") or btype!=family:
        return False,"PREUPDATE_NAME_TYPE_MISMATCH"
    if bcontent!=owned:
        return False,"PREUPDATE_OWNERSHIP_CONTENT_MISMATCH"
    if expected==owned:
        return True,"ALREADY_CURRENT"

    try:
        cloudflare_update_typed_record(cf_cfg,zid,rid,family,expected,pool["name"],ttl=int(pool["ttl"] or 60))
    except Exception as e:
        return False,f"UPDATE_ERROR:{e}"
    state,rec=cloudflare_get_record_state(cf_cfg,zid,rid)
    if state=="ERROR": return False,"UPDATE_VERIFY_ERROR"
    if state!="FOUND" or not rec: return False,"UPDATE_RECORD_NOT_FOUND"
    if str(rec.get("content") or "").strip()!=expected or str(rec.get("type") or "").upper()!=family:
        return False,"UPDATE_CONTENT_MISMATCH"
    if str(rec.get("name") or "").strip().lower().rstrip(".")!=str(pool["name"] or "").strip().lower().rstrip("."):
        return False,"UPDATE_NAME_MISMATCH"
    # Cloudflare now definitely contains `expected`; persist that exact proof.
    conn.execute(f"UPDATE dns_pool_assignments SET {exp_col}=?,updated_at=? WHERE id=?",(expected,utcnow(),assignment["id"]))
    conn.commit()
    latest_row=conn.execute("SELECT current_ip,current_ipv6 FROM servers WHERE id=?",(server_row["id"],)).fetchone()
    latest=(str(latest_row["current_ipv6"] or "").strip() if family=="AAAA" else str(latest_row["current_ip"] or "").strip()) if latest_row else ""
    if latest!=expected:
        return False,"IP_CHANGED_AGAIN_DURING_UPDATE"
    return True,"OK"

def _pool_delete_assignment_records(conn,cf_cfg,zid,a):
    # Every controller-owned DELETE, including ORPHAN cleanup, obeys DNS Freeze.
    if not dns_delete_allowed():
        raise RuntimeError("DNS Freeze đang bật; không xóa record.")
    """Delete old assignment records family-by-family.
    Persist each confirmed deletion immediately, so a later family failure cannot
    leave SQLite claiming that an already-deleted Cloudflare record still exists.
    """
    mapping=(("record_id_a","A"),("record_id_aaaa","AAAA"))
    for col,fam in mapping:
        rid=str(a[col] or "").strip()
        if not rid: continue
        state,rec=cloudflare_get_record_state(cf_cfg,zid,rid)
        if state=="ERROR":
            raise RuntimeError(f"{fam}: không xác minh được record cũ; giữ trạng thái để thử lại.")
        if state=="FOUND":
            # Record IDs are owned, but an operator can edit a Cloudflare record
            # outside Relay Manager. Never delete by ID if it has been repurposed
            # to another hostname/type; retain ownership for explicit review.
            pool_row=conn.execute("SELECT name,dns_family FROM dns_pools WHERE id=?",(a["pool_id"],)).fetchone()
            expected_name=str(pool_row["name"] or "").strip().lower().rstrip(".") if pool_row else ""
            rec_name=str(rec.get("name") or "").strip().lower().rstrip(".") if isinstance(rec,dict) else ""
            rec_type=str(rec.get("type") or "").upper() if isinstance(rec,dict) else ""
            rec_content=str(rec.get("content") or "").strip() if isinstance(rec,dict) else ""
            if not pool_row or rec_name!=expected_name or rec_type!=fam:
                raise RuntimeError(f"{fam}: record ID đã đổi hostname/type ngoài Relay Manager; không DELETE mù.")
            exp_col="expected_content_aaaa" if fam=="AAAA" else "expected_content_a"
            expected_owned=str(a[exp_col] or "").strip() if exp_col in a.keys() else ""
            if not expected_owned:
                # Pre-.49 compatibility: establish provenance only when the live
                # Cloudflare content exactly equals the VPS's current address. If
                # provider IP already drifted, we cannot prove the old content and
                # therefore refuse destructive cleanup.
                srv=conn.execute("SELECT current_ip,current_ipv6 FROM servers WHERE id=?",(a["server_id"],)).fetchone()
                current=(str(srv["current_ipv6"] or "").strip() if fam=="AAAA" else str(srv["current_ip"] or "").strip()) if srv else ""
                if not current or rec_content!=current:
                    raise RuntimeError(f"{fam}: assignment cũ chưa có bằng chứng content ownership; không DELETE tự động.")
                expected_owned=rec_content
                conn.execute(f"UPDATE dns_pool_assignments SET {exp_col}=?,updated_at=? WHERE id=?",(expected_owned,utcnow(),a["id"]))
                conn.commit()
            if rec_content!=expected_owned:
                raise RuntimeError(f"{fam}: record ID vẫn cùng hostname/type nhưng content đã đổi ngoài ownership đã chứng minh; giữ record, không DELETE mù.")
            cloudflare_delete_record(cf_cfg,zid,rid)
            state2,_=cloudflare_get_record_state(cf_cfg,zid,rid)
            if state2=="ERROR": raise RuntimeError(f"{fam}: không xác minh được sau DELETE.")
            if state2=="FOUND": raise RuntimeError(f"{fam}: record vẫn còn sau DELETE.")
        # FOUND->deleted or already NOT_FOUND: DB can safely forget this family.
        conn.execute(f"UPDATE dns_pool_assignments SET {col}=NULL,updated_at=? WHERE id=?",(utcnow(),a["id"]))
        conn.commit()


def _pool_choose_standby(conn,pool,local_code,exclude_ids,cfg):
    rows=conn.execute("""SELECT * FROM servers
        WHERE COALESCE(group_name,'Default')=? AND UPPER(COALESCE(local_code,''))=?
        ORDER BY traffic_month_bytes ASC,id ASC""",(pool["source_group"],local_code)).fetchall()
    for r in rows:
        if str(r["dns_family"] or "NONE").upper()!=str(pool["dns_family"] or "A").upper(): continue
        if r["id"] in exclude_ids: continue
        # A VPS can belong to only one DNS Pool/ownership reservation at a time.
        if conn.execute("SELECT 1 FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(r["id"],)).fetchone(): continue
        if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(r["id"],)).fetchone(): continue
        ok,_=_pool_server_eligible(r,pool,cfg,enforce_traffic=_pool_quota_affects_dns(pool,cfg))
        if ok:return r
    return None

def _pool_verify_assignment_records(conn,cf_cfg,zid,assignment,server_row,pool):
    """Verify an assignment without confusing provider IP drift with external DNS edits.

    `expected_content_*` is the last content Relay Manager actually proved. If the
    Cloudflare record differs from that value, ownership is uncertain and we must
    never auto-repair/delete it. Old migrated assignments with NULL provenance are
    backfilled only when Cloudflare exactly matches the VPS's current address.
    """
    family=str(pool["dns_family"] or "A").upper()
    rid=str(assignment["record_id_aaaa"] or "").strip() if family=="AAAA" else str(assignment["record_id_a"] or "").strip()
    expected=str(server_row["current_ipv6"] or "").strip() if family=="AAAA" else str(server_row["current_ip"] or "").strip()
    if not rid or not expected: return False,"MISSING_RECORD_OR_IP"
    state,rec=cloudflare_get_record_state(cf_cfg,zid,rid)
    if state=="ERROR": return False,"CF_LOOKUP_ERROR"
    if state!="FOUND" or not rec: return False,"DNS_RECORD_NOT_FOUND"
    content=str(rec.get("content") or "").strip() if isinstance(rec,dict) else ""
    rtype=str(rec.get("type") or "").upper() if isinstance(rec,dict) else ""
    rname=str(rec.get("name") or "").strip().lower().rstrip(".") if isinstance(rec,dict) else ""
    expected_name=str(pool["name"] or "").strip().lower().rstrip(".")
    if rtype!=family: return False,"DNS_TYPE_MISMATCH"
    if rname!=expected_name: return False,"DNS_NAME_MISMATCH"
    exp_col="expected_content_aaaa" if family=="AAAA" else "expected_content_a"
    owned=str(assignment[exp_col] or "").strip() if exp_col in assignment.keys() else ""
    if not owned:
        if content!=expected:
            return False,"DNS_OWNERSHIP_UNPROVEN"
        # Safe compatibility path for pre-.49 assignments: the stored record ID,
        # hostname/type and current VPS value all agree, so record this observation
        # before any future destructive action.
        conn.execute(f"UPDATE dns_pool_assignments SET {exp_col}=?,updated_at=? WHERE id=?",(content,utcnow(),assignment["id"]))
        conn.commit()
        return True,"OWNERSHIP_BACKFILLED"
    if content!=owned:
        return False,"DNS_OWNERSHIP_CONTENT_MISMATCH"
    if content!=expected:
        return False,"DNS_CONTENT_MISMATCH"
    return True,"OK"


def _pid_alive(pid):
    try:
        pid=int(pid or 0)
        if pid<=0: return False
        os.kill(pid,0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False

def _proc_start_ticks(pid):
    """Linux process starttime (field 22 in /proc/<pid>/stat), or empty on failure."""
    try:
        raw=Path(f"/proc/{int(pid)}/stat").read_text(errors="replace")
        tail=raw.rsplit(")",1)[1].strip().split()
        return str(tail[19]) if len(tail)>19 else ""
    except Exception:
        return ""

def _lease_owner_alive(row):
    """True only when both PID and process incarnation match the lease owner."""
    try:
        pid=int(row["owner_pid"] or 0)
    except Exception:
        return False
    if not _pid_alive(pid):
        return False
    try:
        stored=str(row["owner_start_ticks"] or "").strip() if "owner_start_ticks" in row.keys() else ""
    except Exception:
        stored=""
    current=_proc_start_ticks(pid)
    # Old leases without an incarnation token are treated stale after upgrade.
    # New leases require an exact /proc starttime match, defeating PID reuse.
    return bool(stored and current and stored==current)

def _pool_cycle_lease_begin(conn,pool_id):
    """Atomically re-read Controller state and acquire the cycle lease.

    The old implementation iterated a stale snapshot of Pool rows. An admin could
    turn Controller OFF and edit Group/Local/family before this Pool reached the
    loop, after which the monitor would still process the stale pre-edit object.
    BEGIN IMMEDIATE makes the final ON-state check + lease publication one atomic
    SQLite write transaction. Structural admin writes then see the committed lease
    and fail closed until this cycle ends.
    """
    pool_id=int(pool_id); owner_pid=os.getpid()
    conn.execute("BEGIN IMMEDIATE")
    try:
        pool=conn.execute("SELECT * FROM dns_pools WHERE id=?",(pool_id,)).fetchone()
        if not pool or int(pool["enabled"] or 0)!=1 or int(pool["control_enabled"] or 0)!=1:
            conn.rollback(); return None,None
        existing=conn.execute("SELECT owner_pid,token,owner_start_ticks FROM dns_pool_cycle_leases WHERE pool_id=?",(pool_id,)).fetchone()
        if existing and _lease_owner_alive(existing):
            conn.rollback()
            raise RuntimeError(f"DNS Pool {pool_id} đang có thao tác DNS chưa hoàn tất; fail-closed.")
        if existing:
            conn.execute("DELETE FROM dns_pool_cycle_leases WHERE pool_id=?",(pool_id,))
        token=secrets.token_hex(12); now=utcnow()
        conn.execute("""INSERT INTO dns_pool_cycle_leases
            (pool_id,source_group,owner_pid,owner_start_ticks,token,started_at,updated_at) VALUES(?,?,?,?,?,?,?)""",
            (pool_id,str(pool["source_group"] or "Default"),owner_pid,_proc_start_ticks(owner_pid),token,now,now))
        conn.commit(); return token,pool
    except Exception:
        try: conn.rollback()
        except Exception: pass
        raise

def _pool_cycle_lease_end(conn,pool_id,token):
    try:
        conn.execute("DELETE FROM dns_pool_cycle_leases WHERE pool_id=? AND token=?",(int(pool_id),str(token))); conn.commit()
    except Exception:
        try: conn.rollback()
        except Exception: pass

def _active_pool_cycle_lease(conn, *, pool_id=None, source_group=None, cf_domain_id=None):
    clauses=[]; args=[]
    if pool_id is not None: clauses.append("l.pool_id=?"); args.append(int(pool_id))
    if source_group is not None: clauses.append("l.source_group=?"); args.append(str(source_group))
    if cf_domain_id is not None: clauses.append("p.cf_domain_id=?"); args.append(int(cf_domain_id))
    where=(" WHERE "+" AND ".join(clauses)) if clauses else ""
    caller_tx=bool(conn.in_transaction)
    rows=conn.execute("""SELECT l.pool_id,l.source_group,l.owner_pid,l.owner_start_ticks,l.token,l.started_at,l.updated_at
        FROM dns_pool_cycle_leases l LEFT JOIN dns_pools p ON p.id=l.pool_id"""+where,args).fetchall()
    removed_stale=False
    for row in rows:
        if _lease_owner_alive(row):
            return row
        conn.execute("DELETE FROM dns_pool_cycle_leases WHERE pool_id=? AND token=?",(row["pool_id"],row["token"]))
        removed_stale=True
    # Never commit a transaction opened by the caller merely because a stale
    # lease was cleaned. Structural routes use BEGIN IMMEDIATE so their lease
    # check and mutation remain one atomic SQLite decision.
    if removed_stale and not caller_tx:
        conn.commit()
    return None

def _server_group_cycle_busy(conn, server_row):
    """Return an active Controller lease for the VPS source Group, if any.

    A selected standby has no assignment row until Cloudflare ADD finishes. During
    that window assignment/handoff/orphan checks alone cannot protect it from an
    admin delete/Local/family/Group/traffic mutation. Group lease protection closes
    that gap without blocking normal heartbeats/China probes.
    """
    if not server_row:
        return None
    try:
        group=str(server_row["group_name"] or "Default")
    except Exception:
        group="Default"
    return _active_pool_cycle_lease(conn,source_group=group)

def dns_pool_controller_cycle():
    cfg=load_settings()
    active_verify_interval=max(60,int(cfg.get("dns_pool_active_verify_interval_seconds",300) or 300))
    handoff_retry_seconds=max(30,int(cfg.get("dns_pool_handoff_retry_seconds",60) or 60))
    if not bool(cfg.get("new_dns_pool_controller_enabled",True)): return
    conn=db()
    # Snapshot IDs only. Every Pool row is re-read atomically at lease acquire,
    # so a Controller OFF/edit completed after this query can never be processed
    # using stale hostname/Group/Local/family/domain configuration.
    pools=conn.execute("SELECT id FROM dns_pools WHERE enabled=1 AND control_enabled=1 ORDER BY id").fetchall()
    def active(pool_id,lc):
        return conn.execute("""SELECT a.*,s.name,s.status,s.current_ip,s.current_ipv6,s.traffic_month_bytes,
            s.traffic_limit_override_gb,s.manual_dns_disabled,s.china_check_enabled,s.china_status,s.china_status_v6,
            s.china_outbound_status,s.china_outbound_status_v6,s.group_name,s.local_code,s.dns_family
            FROM dns_pool_assignments a JOIN servers s ON s.id=a.server_id
            WHERE a.pool_id=? AND a.local_code=? AND a.state='ACTIVE' ORDER BY a.id""",(pool_id,lc)).fetchall()
    for pool_ref in pools:
        lease_token=None; pool=None
        try:
            lease_token,pool=_pool_cycle_lease_begin(conn,pool_ref["id"])
            if not lease_token or not pool:
                continue
            # V8.9.9.54: settings transitions that affect Traffic Rotation are
            # serialized against this lease. Reload AFTER lease acquisition so
            # this whole Pool cycle uses one stable master/check policy.
            cfg=load_settings()
            cf_cfg,zid=_pool_cf_runtime(conn,pool)

            # First reconcile records whose Cloudflare ID was obtained but whose
            # assignment INSERT failed. These rows are outside the one-VPS-one-Pool
            # table by design, so ownership can never be lost on a DB race.
            blocked_unattached_locals=_pool_reconcile_unattached_records(conn,cf_cfg,zid,pool)

            # Reconcile partial-create ORPHAN ownership before normal slot work.
            # ORPHAN never counts as ACTIVE and remains globally reserved until
            # every tracked Cloudflare record is safely confirmed absent.
            orphans=conn.execute("""SELECT a.*,s.name,s.local_code FROM dns_pool_assignments a
                JOIN servers s ON s.id=a.server_id
                WHERE a.pool_id=? AND a.state='ORPHAN' ORDER BY a.id""",(pool["id"],)).fetchall()
            blocked_orphan_locals=set(blocked_unattached_locals)
            for orphan in orphans:
                try:
                    _pool_delete_assignment_records(conn,cf_cfg,zid,orphan)
                    fresh=conn.execute("""SELECT record_id_a,record_id_aaaa FROM dns_pool_assignments
                        WHERE id=?""",(orphan["id"],)).fetchone()
                    if fresh and fresh["record_id_a"] is None and fresh["record_id_aaaa"] is None:
                        conn.execute("DELETE FROM dns_pool_assignments WHERE id=?",(orphan["id"],))
                        conn.commit()
                        log_activity("DNS_POOL_ORPHAN_CLEANED",
                            f"{pool['name']}: đã dọn DNS ORPHAN của {orphan['name']}; VPS được giải phóng.",
                            "INFO",orphan["server_id"])
                except Exception as e:
                    conn.rollback()
                    blocked_orphan_locals.add(str(orphan["local_code"] or "").strip())
                    log_activity("DNS_POOL_ORPHAN_RETRY",
                        f"{pool['name']}: chưa thể dọn ORPHAN {orphan['name']}: {e}; khóa Local để tránh tạo thêm record.",
                        "WARNING",orphan["server_id"])

            for lr in conn.execute("SELECT * FROM dns_pool_locals WHERE pool_id=? ORDER BY local_code",(pool["id"],)).fetchall():
                lc=lr["local_code"]
                if str(lc or "").strip() in blocked_orphan_locals:
                    continue
                family=str(pool["dns_family"] or "A").upper()
                slots=max(1,int(lr["active_slots"] or 1))
                h=conn.execute("""SELECT * FROM dns_pool_handoffs WHERE pool_id=? AND local_code=? AND family=?
                    AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') ORDER BY id LIMIT 1""",(pool["id"],lc,family)).fetchone()
                if h:
                    # Backoff only WAIT-like persisted states. ADDING/REMOVING resume immediately
                    # after a crash, while CONFIRMED/ERROR avoid retrying every monitor cycle.
                    if str(h["phase"] or "").upper() in ("CONFIRMED","ERROR"):
                        last_s=str(h["updated_at"] or "").strip()
                        if last_s:
                            try:
                                last_dt=datetime.fromisoformat(last_s.replace("Z","+00:00"))
                                if last_dt.tzinfo is None:
                                    last_dt=last_dt.replace(tzinfo=timezone.utc)
                                if (datetime.now(timezone.utc)-last_dt).total_seconds() < handoff_retry_seconds:
                                    continue
                            except Exception:
                                pass
                    old=conn.execute("""SELECT a.*,s.name FROM dns_pool_assignments a JOIN servers s ON s.id=a.server_id
                        WHERE a.pool_id=? AND a.server_id=?""",(pool["id"],h["old_server_id"])).fetchone()
                    newa=conn.execute("""SELECT a.*,s.name FROM dns_pool_assignments a JOIN servers s ON s.id=a.server_id
                        WHERE a.pool_id=? AND a.server_id=?""",(pool["id"],h["new_server_id"])).fetchone() if h["new_server_id"] else None

                    # Recover a stale handoff if the old assignment was removed manually.
                    if not old:
                        now=utcnow()
                        if newa:
                            conn.execute("UPDATE dns_pool_handoffs SET phase='DONE',error=?,updated_at=? WHERE id=?",
                                ("Assignment VPS cũ đã bị xóa ngoài handoff; VPS thay thế vẫn tồn tại.",now,h["id"]))
                            conn.commit()
                            log_activity("DNS_POOL_HANDOFF_RECOVERED",
                                f"{pool['name']} / {lc}: VPS cũ không còn; giữ VPS thay thế {newa['name']} và kết thúc handoff.",
                                "WARNING",newa["server_id"])
                        else:
                            conn.execute("UPDATE dns_pool_handoffs SET phase='CANCELLED',error=?,updated_at=? WHERE id=?",
                                ("Assignment VPS cũ và VPS thay thế đều không còn; hủy handoff cũ.",now,h["id"]))
                            conn.commit()
                            log_activity("DNS_POOL_HANDOFF_CANCELLED",
                                f"{pool['name']} / {lc}: VPS cũ không còn; hủy handoff để Pool tự cân bằng lại.",
                                "WARNING",h["old_server_id"])
                        continue

                    # V8.9.9.54: a handoff created ONLY because of quota must not
                    # advance while the global/pool Traffic Rotation policy is OFF.
                    # If no replacement was added yet, cancel immediately. If ADD
                    # already completed, remove ONLY the replacement (never the old
                    # DNS) and then cancel. Cleanup uncertainty fails closed with
                    # both records retained and is retried later. Non-traffic
                    # handoffs (OFFLINE/BLOCKED/etc.) are deliberately unaffected.
                    if str(h["trigger_reason"] or "").upper()=="EXHAUSTED" and not _pool_quota_affects_dns(pool,cfg):
                        now=utcnow()
                        if not newa:
                            conn.execute("UPDATE dns_pool_handoffs SET phase='CANCELLED',error=?,updated_at=? WHERE id=?",
                                ("Traffic Rotation đang TẮT; hủy handoff quota, giữ DNS VPS cũ.",now,h["id"]))
                            conn.commit()
                            log_activity("DNS_POOL_TRAFFIC_HANDOFF_CANCELLED",
                                f"{pool['name']} / {lc}: hủy handoff quota vì Traffic Rotation đang TẮT; giữ {old['name']}.",
                                "INFO",old["server_id"])
                            continue
                        try:
                            _pool_delete_assignment_records(conn,cf_cfg,zid,newa)
                            fresh_new=conn.execute("SELECT record_id_a,record_id_aaaa FROM dns_pool_assignments WHERE id=?",(newa["id"],)).fetchone()
                            if fresh_new and fresh_new["record_id_a"] is None and fresh_new["record_id_aaaa"] is None:
                                conn.execute("DELETE FROM dns_pool_assignments WHERE id=?",(newa["id"],))
                                conn.execute("UPDATE dns_pool_handoffs SET phase='CANCELLED',error=?,updated_at=? WHERE id=?",
                                    ("Traffic Rotation đang TẮT; đã tháo replacement và giữ DNS VPS cũ.",utcnow(),h["id"]))
                                conn.commit()
                                log_activity("DNS_POOL_TRAFFIC_HANDOFF_CANCELLED",
                                    f"{pool['name']} / {lc}: đã tháo replacement {newa['name']} và hủy handoff quota; giữ {old['name']}.",
                                    "INFO",newa["server_id"])
                            else:
                                conn.execute("UPDATE dns_pool_handoffs SET phase='CONFIRMED',error=?,updated_at=? WHERE id=?",
                                    ("Traffic Rotation đang TẮT nhưng replacement chưa xác nhận tháo xong; tuyệt đối giữ DNS VPS cũ.",utcnow(),h["id"]))
                                conn.commit()
                        except Exception as cleanup_exc:
                            conn.rollback()
                            conn.execute("UPDATE dns_pool_handoffs SET phase='CONFIRMED',error=?,updated_at=? WHERE id=?",
                                (f"Traffic Rotation đang TẮT; chưa tháo chắc chắn replacement: {cleanup_exc}; giữ DNS VPS cũ.",utcnow(),h["id"]))
                            conn.commit()
                        continue

                    if not newa:
                        reserved={a["server_id"] for a in active(pool["id"],lc)}
                        cand=_pool_choose_standby(conn,pool,lc,reserved,cfg)
                        if not cand:
                            conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",
                                         ("Không có VPS chờ; DNS cũ được giữ.",utcnow(),h["id"]));conn.commit();continue
                        try:
                            try:
                                ra,r6,oe=_pool_create_required_records(cf_cfg,zid,pool,cand)
                            except PoolAmbiguousCreateError as amb:
                                now=utcnow()
                                for rid in amb.record_ids:
                                    _pool_register_unattached_record(conn,pool,lc,cand,amb.family,rid,
                                        f"UNPROVEN_AMBIGUOUS_POST_MULTI: {amb}")
                                conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",
                                    (f"Cloudflare ADD ambiguous; {len(amb.record_ids)} record mới chưa chứng minh ownership. Kiểm tra Cloudflare thủ công; DNS cũ được giữ.",now,h["id"]))
                                conn.commit()
                                continue
                            now=utcnow()
                            if oe:
                                try:
                                    content=str(cand["current_ip"] or "").strip() if family=="A" else str(cand["current_ipv6"] or "").strip()
                                    conn.execute("""INSERT INTO dns_pool_assignments(pool_id,local_code,server_id,record_id_a,record_id_aaaa,expected_content_a,expected_content_aaaa,state,assigned_at,updated_at)
                                        VALUES(?,?,?,?,?,?,?,'ORPHAN',?,?)""",(pool["id"],lc,cand["id"],ra,r6,content if family=="A" else None,content if family=="AAAA" else None,now,now))
                                except Exception as ins_e:
                                    conn.rollback()
                                    rid=ra or r6; fam="A" if ra else "AAAA"
                                    _pool_register_unattached_record(conn,pool,lc,cand,fam,rid,f"ORPHAN assignment insert failed: {ins_e}")
                                conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",(oe,now,h["id"]));conn.commit();continue
                            try:
                                finalized,final_reason=_pool_finalize_created_assignment(conn,pool,lc,cand,ra,r6,cfg,handoff_id=h["id"])
                            except Exception as ins_e:
                                conn.rollback()
                                _pool_discard_uncommitted_records(conn,cf_cfg,zid,pool,lc,cand,ra,r6,f"FINALIZE_DB_ERROR:{ins_e}")
                                conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",(f"Assignment finalize lỗi; record mới đã rollback/giữ ownership dự phòng: {ins_e}",now,h["id"]));conn.commit();continue
                            if not finalized:
                                _pool_discard_uncommitted_records(conn,cf_cfg,zid,pool,lc,cand,ra,r6,final_reason)
                                conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",(f"VPS thay thế đổi trạng thái trong lúc ADD ({final_reason}); giữ DNS VPS cũ.",utcnow(),h["id"]));conn.commit();continue
                            # Assignment + handoff linkage were committed atomically by
                            # _pool_finalize_created_assignment(). Re-read the committed handoff.
                            h=conn.execute("SELECT * FROM dns_pool_handoffs WHERE id=?",(h["id"],)).fetchone()
                            newa=conn.execute("SELECT a.*,s.name FROM dns_pool_assignments a JOIN servers s ON s.id=a.server_id WHERE a.pool_id=? AND a.server_id=?",
                                              (pool["id"],cand["id"])).fetchone()
                        except Exception as e:
                            conn.rollback();conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",(str(e),utcnow(),h["id"]));conn.commit();continue
                    if old and newa:
                        # Last safety gate: replacement must STILL be healthy immediately
                        # before old DNS is removed. Offline/China blocked/missing IP/family
                        # mismatch/paused replacement means keep old DNS and retry later.
                        new_full=conn.execute("""SELECT a.*,s.name,s.status,s.current_ip,s.current_ipv6,
                            s.traffic_month_bytes,s.traffic_limit_override_gb,s.manual_dns_disabled,s.china_check_enabled,
                            s.china_status,s.china_status_v6,s.china_outbound_status,s.china_outbound_status_v6,
                            s.group_name,s.local_code,s.dns_family
                            FROM dns_pool_assignments a JOIN servers s ON s.id=a.server_id
                            WHERE a.id=?""",(newa["id"],)).fetchone()
                        replacement_ok,replacement_reason=_pool_server_eligible(new_full,pool,cfg,enforce_traffic=_pool_quota_affects_dns(pool,cfg))
                        if replacement_ok:
                            replacement_ok,replacement_reason=_pool_verify_assignment_records(conn,cf_cfg,zid,newa,new_full,pool)
                        if not replacement_ok:
                            # The old VPS remains live, but a replacement that has become
                            # Offline/Blocked/invalid must not remain in DNS indefinitely.
                            # Remove ONLY the replacement ownership, verify deletion, then
                            # reopen the handoff so another standby can be selected.
                            try:
                                _pool_delete_assignment_records(conn,cf_cfg,zid,newa)
                                fresh_new=conn.execute("SELECT record_id_a,record_id_aaaa FROM dns_pool_assignments WHERE id=?",(newa["id"],)).fetchone()
                                if fresh_new and fresh_new["record_id_a"] is None and fresh_new["record_id_aaaa"] is None:
                                    conn.execute("DELETE FROM dns_pool_assignments WHERE id=?",(newa["id"],))
                                    conn.execute("""UPDATE dns_pool_handoffs SET new_server_id=NULL,phase='ADDING',error=?,updated_at=? WHERE id=?""",
                                        (f"VPS thay thế không còn an toàn ({replacement_reason}); đã tháo replacement, giữ DNS VPS cũ và chọn lại.",utcnow(),h["id"]))
                                    conn.commit()
                                    log_activity("DNS_POOL_HANDOFF_RESELECT",
                                        f"{pool['name']} / {lc}: tháo VPS thay thế {newa['name']} ({replacement_reason}); giữ {old['name']} và chọn lại.",
                                        "WARNING",newa["server_id"])
                                else:
                                    conn.execute("""UPDATE dns_pool_handoffs SET phase='CONFIRMED',error=?,updated_at=? WHERE id=?""",
                                        (f"VPS thay thế chưa an toàn ({replacement_reason}) nhưng DNS replacement chưa xác nhận tháo xong; giữ DNS VPS cũ.",utcnow(),h["id"]))
                                    conn.commit()
                            except Exception as cleanup_exc:
                                conn.rollback()
                                conn.execute("""UPDATE dns_pool_handoffs SET phase='CONFIRMED',error=?,updated_at=? WHERE id=?""",
                                    (f"VPS thay thế chưa an toàn ({replacement_reason}); chưa tháo chắc chắn replacement: {cleanup_exc}; giữ DNS VPS cũ.",utcnow(),h["id"]))
                                conn.commit()
                                log_activity("DNS_POOL_HANDOFF_WAIT",
                                    f"{pool['name']} / {lc}: replacement {newa['name']} không an toàn và chưa dọn chắc chắn; giữ DNS {old['name']}.",
                                    "WARNING",newa["server_id"])
                            continue
                        try:
                            conn.execute("UPDATE dns_pool_handoffs SET phase='REMOVING',updated_at=? WHERE id=?",(utcnow(),h["id"]));conn.commit()
                            _pool_delete_assignment_records(conn,cf_cfg,zid,old)
                            cur=conn.execute("DELETE FROM dns_pool_assignments WHERE id=? AND record_id_a IS NULL AND record_id_aaaa IS NULL",(old["id"],));conn.commit()
                            if cur.rowcount==1:
                                conn.execute("UPDATE dns_pool_handoffs SET phase='DONE',error=NULL,updated_at=? WHERE id=?",(utcnow(),h["id"]));conn.commit()
                                log_activity("DNS_POOL_HANDOFF",f"{pool['name']} / {lc}: {old['name']} -> {newa['name']} hoàn tất.","INFO",newa["server_id"])
                            else:
                                conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",
                                             ("DNS cũ chưa xác nhận xóa xong.",utcnow(),h["id"]));conn.commit()
                        except Exception as e:
                            conn.rollback();conn.execute("UPDATE dns_pool_handoffs SET phase='ERROR',error=?,updated_at=? WHERE id=?",(str(e),utcnow(),h["id"]));conn.commit()
                    continue
                aa=active(pool["id"],lc)
                active_drift_local=False
                now_dt=datetime.now(timezone.utc)
                for tracked in list(aa):
                    # Throttle Cloudflare verification to avoid API amplification.
                    last_s=str(tracked["updated_at"] or "").strip()
                    due=True
                    if last_s:
                        try:
                            last_dt=datetime.fromisoformat(last_s.replace("Z","+00:00"))
                            if last_dt.tzinfo is None: last_dt=last_dt.replace(tzinfo=timezone.utc)
                            due=(now_dt-last_dt).total_seconds()>=active_verify_interval
                        except Exception:
                            due=True
                    if not due:
                        continue
                    srv=conn.execute("SELECT * FROM servers WHERE id=?",(tracked["server_id"],)).fetchone()
                    if not srv: continue
                    verified,vreason=_pool_verify_assignment_records(conn,cf_cfg,zid,tracked,srv,pool)
                    if verified:
                        conn.execute("UPDATE dns_pool_assignments SET updated_at=? WHERE id=?",(utcnow(),tracked["id"]))
                        conn.commit()
                        continue
                    if vreason=="CF_LOOKUP_ERROR":
                        # Control-plane uncertainty: keep ACTIVE and do not fail over.
                        log_activity("DNS_POOL_VERIFY_DEFERRED",
                            f"{pool['name']} / {lc}: Cloudflare lookup lỗi cho {srv['name']}; giữ ACTIVE/DNS hiện tại.",
                            "WARNING",tracked["server_id"])
                        continue
                    if vreason=="DNS_CONTENT_MISMATCH":
                        # Provider IP changed while the VPS remained Active. NEVER move
                        # live DNS to the new IP until that exact current IP/family is
                        # still eligible (including the fresh China gate). Heartbeat
                        # resets China state to UNKNOWN on IP change, so this keeps the
                        # previously-known DNS value until the new IP is ALLOW or a
                        # Make-Before-Break replacement is ready.
                        repair_ok,repair_gate=_pool_server_eligible(srv,pool,cfg,enforce_traffic=False)
                        if not repair_ok:
                            log_activity("DNS_POOL_IP_REPAIR_GATED",
                                f"{pool['name']} / {lc}: IP mới của {srv['name']} chưa an toàn ({repair_gate}); giữ DNS cũ và để handoff xử lý.",
                                "WARNING",tracked["server_id"])
                            continue
                        repaired,rreason=_pool_repair_active_content(conn,cf_cfg,zid,tracked,srv,pool,cfg)
                        if repaired:
                            conn.execute("UPDATE dns_pool_assignments SET updated_at=? WHERE id=?",(utcnow(),tracked["id"])); conn.commit()
                            log_activity("DNS_POOL_IP_REPAIRED",f"{pool['name']} / {lc}: cập nhật DNS {srv['name']} theo IP mới sau khi eligibility/China gate đã ALLOW.","INFO",tracked["server_id"])
                        else:
                            log_activity("DNS_POOL_IP_REPAIR_DEFERRED",f"{pool['name']} / {lc}: chưa cập nhật được IP mới ({rreason}); giữ ownership/DNS cũ.","WARNING",tracked["server_id"])
                        continue
                    conn.execute("UPDATE dns_pool_assignments SET state='ORPHAN',updated_at=? WHERE id=?",
                                 (utcnow(),tracked["id"]))
                    conn.commit()
                    active_drift_local=True
                    blocked_orphan_locals.add(str(lc or "").strip())
                    log_activity("DNS_POOL_ACTIVE_DRIFT",
                        f"{pool['name']} / {lc}: DNS {srv['name']} lệch/mất ({vreason}); chuyển ORPHAN và khóa Local chu kỳ này.",
                        "WARNING",tracked["server_id"])
                aa=active(pool["id"],lc)
                if active_drift_local:
                    continue
                while len(aa)<slots:
                    cand=_pool_choose_standby(conn,pool,lc,{a["server_id"] for a in aa},cfg)
                    if not cand: break
                    try:
                        ra,r6,oe=_pool_create_required_records(cf_cfg,zid,pool,cand)
                    except PoolAmbiguousCreateError as amb:
                        for rid in amb.record_ids:
                            _pool_register_unattached_record(conn,pool,lc,cand,amb.family,rid,
                                f"UNPROVEN_AMBIGUOUS_POST_MULTI: {amb}")
                        log_activity("DNS_POOL_ADD_AMBIGUOUS",
                            f"{pool['name']} / {lc}: Cloudflare ADD ambiguous; {len(amb.record_ids)} record mới chưa chứng minh ownership. Khóa Local và yêu cầu kiểm tra Cloudflare.",
                            "ERROR",cand["id"])
                        break
                    now=utcnow()
                    if oe:
                        try:
                            content=str(cand["current_ip"] or "").strip() if family=="A" else str(cand["current_ipv6"] or "").strip()
                            conn.execute("""INSERT INTO dns_pool_assignments(pool_id,local_code,server_id,record_id_a,record_id_aaaa,expected_content_a,expected_content_aaaa,state,assigned_at,updated_at)
                                VALUES(?,?,?,?,?,?,?,'ORPHAN',?,?)""",(pool["id"],lc,cand["id"],ra,r6,content if family=="A" else None,content if family=="AAAA" else None,now,now));conn.commit()
                        except Exception as ins_e:
                            conn.rollback(); rid=ra or r6; fam="A" if ra else "AAAA"
                            _pool_register_unattached_record(conn,pool,lc,cand,fam,rid,f"ORPHAN assignment insert failed: {ins_e}")
                        break
                    try:
                        finalized,final_reason=_pool_finalize_created_assignment(conn,pool,lc,cand,ra,r6,cfg)
                    except Exception as ins_e:
                        conn.rollback()
                        _pool_discard_uncommitted_records(conn,cf_cfg,zid,pool,lc,cand,ra,r6,f"FINALIZE_DB_ERROR:{ins_e}")
                        break
                    if not finalized:
                        _pool_discard_uncommitted_records(conn,cf_cfg,zid,pool,lc,cand,ra,r6,final_reason)
                        log_activity("DNS_POOL_ADD_ROLLBACK",
                            f"{pool['name']} / {lc}: VPS {cand['name']} đổi trạng thái trong lúc ADD ({final_reason}); record mới đã rollback/giữ ownership dự phòng.",
                            "WARNING",cand["id"])
                        break
                    aa=active(pool["id"],lc)
                for old in aa:
                    good,reason=_pool_server_eligible(old,pool,cfg,enforce_traffic=_pool_quota_affects_dns(pool,cfg))
                    if good: continue

                    # ACTIVE China hysteresis:
                    # A temporary China state (SUSPECT/UNKNOWN/RECOVERING/PENDING)
                    # must NOT rotate a VPS that is already serving DNS.
                    # Standby/replacement selection remains fail-closed through
                    # _pool_server_eligible(); only a confirmed BLOCKED China
                    # state may evict an otherwise healthy ACTIVE assignment.
                    if reason in ("IPV4_BLOCKED","IPV6_BLOCKED"):
                        fam_name="ipv6" if family=="AAAA" else "ipv4"
                        gate=china_dns_gate_family(old,fam_name,cfg)
                        if gate!="BLOCKED":
                            continue

                    # DNS Tự Động OFF suppresses only NEW handoffs caused by the
                    # currently assigned VPS being OFFLINE. Keep its assignment and
                    # Cloudflare record intact so a reboot/IP change can recover on
                    # the same VPS. China/IP/family safety and EXHAUSTED policy are
                    # intentionally unaffected. Any handoff already created before
                    # the switch changed is allowed to finish safely.
                    # Monthly reboot protection is per-VPS. A VPS intentionally
                    # rebooting must keep its current DNS assignment; unrelated
                    # OFFLINE VPS continue to use the normal failover policy.
                    if reason == "OFFLINE" and _monthly_reboot_dns_protected(conn, old["server_id"]):
                        continue

                    if reason == "OFFLINE" and not bool(cfg.get("dns_auto_failover_enabled", True)):
                        continue

                    now=utcnow()
                    try:
                        conn.execute("""INSERT INTO dns_pool_handoffs(pool_id,local_code,family,old_server_id,new_server_id,phase,trigger_reason,error,created_at,updated_at)
                            VALUES(?,?,?,?,NULL,'ADDING',?,NULL,?,?)""",(pool["id"],lc,family,old["server_id"],reason,now,now));conn.commit()
                    except Exception: conn.rollback()
                    break

            # Desired-topology reconcile.
            #
            # Normal Local processing above always performs ADD/fill work first.
            # Only after EVERY requested Local has reached its requested slot
            # count may we retire a surplus assignment. This gives configuration
            # changes Make-Before-Break semantics:
            #
            #   SG2 -> SG1 + JP1
            #
            # JP must be ACTIVE first. If JP has no eligible standby, both old SG
            # assignments remain and no serving DNS record is removed.
            #
            # Retire at most one surplus assignment per controller cycle. This
            # deliberately favors safety over convergence speed.
            desired_rows=conn.execute(
                "SELECT local_code,active_slots FROM dns_pool_locals WHERE pool_id=? ORDER BY local_code",
                (pool["id"],)
            ).fetchall()
            desired_slots={
                str(r["local_code"] or "").strip().upper():max(1,int(r["active_slots"] or 1))
                for r in desired_rows
            }

            topology_ready=True
            for desired_lc,desired_n in desired_slots.items():
                current_n=conn.execute("""SELECT COUNT(*) AS n
                    FROM dns_pool_assignments
                    WHERE pool_id=? AND UPPER(COALESCE(local_code,''))=?
                      AND state='ACTIVE'""",
                    (pool["id"],desired_lc)).fetchone()["n"]
                if int(current_n or 0) < desired_n:
                    topology_ready=False
                    break

            # Never retire topology while another ownership transition is
            # unresolved. Handoff/ORPHAN/unattached cleanup keeps precedence.
            pending_handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs
                WHERE pool_id=? AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR')
                LIMIT 1""",(pool["id"],)).fetchone()
            pending_orphan=conn.execute("""SELECT 1 FROM dns_pool_assignments
                WHERE pool_id=? AND state='ORPHAN' LIMIT 1""",(pool["id"],)).fetchone()
            pending_unattached=conn.execute("""SELECT 1 FROM dns_pool_orphan_records
                WHERE pool_id=? LIMIT 1""",(pool["id"],)).fetchone()

            if topology_ready and not pending_handoff and not pending_orphan and not pending_unattached:
                active_rows=conn.execute("""SELECT a.*,s.name,s.traffic_month_bytes
                    FROM dns_pool_assignments a
                    JOIN servers s ON s.id=a.server_id
                    WHERE a.pool_id=? AND a.state='ACTIVE'
                    ORDER BY COALESCE(s.traffic_month_bytes,0) DESC,a.id DESC""",
                    (pool["id"],)
                ).fetchall()

                counts={}
                for a in active_rows:
                    alc=str(a["local_code"] or "").strip().upper()
                    counts[alc]=counts.get(alc,0)+1

                surplus=None
                for a in active_rows:
                    alc=str(a["local_code"] or "").strip().upper()
                    wanted=desired_slots.get(alc,0)
                    if counts.get(alc,0) > wanted:
                        surplus=a
                        break

                if surplus:
                    surplus_lc=str(surplus["local_code"] or "").strip().upper()
                    try:
                        _pool_delete_assignment_records(conn,cf_cfg,zid,surplus)
                        fresh=conn.execute("""SELECT record_id_a,record_id_aaaa
                            FROM dns_pool_assignments WHERE id=?""",
                            (surplus["id"],)).fetchone()

                        if fresh and fresh["record_id_a"] is None and fresh["record_id_aaaa"] is None:
                            cur=conn.execute("""DELETE FROM dns_pool_assignments
                                WHERE id=? AND state='ACTIVE'
                                  AND record_id_a IS NULL AND record_id_aaaa IS NULL""",
                                (surplus["id"],))
                            conn.commit()

                            if cur.rowcount==1:
                                log_activity(
                                    "DNS_POOL_TOPOLOGY_RETIRE",
                                    f"{pool['name']} / {surplus_lc}: tháo VPS dư {surplus['name']} sau khi topology mới đã đủ Active.",
                                    "INFO",surplus["server_id"]
                                )
                        else:
                            log_activity(
                                "DNS_POOL_TOPOLOGY_RETIRE_WAIT",
                                f"{pool['name']} / {surplus_lc}: DNS VPS dư {surplus['name']} chưa xác nhận xóa hoàn toàn; giữ ownership để thử lại.",
                                "WARNING",surplus["server_id"]
                            )
                    except Exception as retire_exc:
                        conn.rollback()
                        log_activity(
                            "DNS_POOL_TOPOLOGY_RETIRE_ERROR",
                            f"{pool['name']} / {surplus_lc}: chưa thể tháo VPS dư {surplus['name']}: {retire_exc}; giữ DNS/ownership.",
                            "WARNING",surplus["server_id"]
                        )
        except Exception as e:
            try: conn.rollback();log_activity("DNS_POOL_ERROR",f"{pool['name']}: {e}","ERROR")
            except Exception: pass
        finally:
            if lease_token and pool:
                _pool_cycle_lease_end(conn,pool["id"],lease_token)
    conn.close()


def monitor_cycle():
    # Group DNS Pool Family convergence is metadata-only and safe even when
    # Cloudflare is frozen. It never touches protected Active/handoff/orphan VPS.
    converge_group_pool_families()

    # V8.9.2 DNS Fail-Safe: verify RM -> Cloudflare control plane BEFORE
    # processing any event that could remove DNS.
    cfg = load_settings()
    freeze_state = dns_failsafe_tick(cfg)

    # When frozen, skip all automatic DNS-changing work for this cycle.
    # Existing Cloudflare A/AAAA records remain untouched.
    if freeze_state.get("frozen"):
        refresh_offline_statuses(sync_dns=False)
        refresh_china_outbound_stale()
        refresh_china_stale()
        return

    # V8.9.9.26: new DNS Pool Controller is the sole automatic DNS owner.
    # Legacy group/server auto-sync and old rotation are retired in this mode.
    reset_monthly_traffic_if_needed()
    schedule_monthly_reboot_one()
    refresh_offline_statuses(sync_dns=False)
    dns_pool_controller_cycle()

    # Outbound target-pool stale protection prevents an old BLOCKED
    # state from holding DNS OFF forever if that sub-check stops reporting.
    refresh_china_outbound_stale()

    # External China Probe stale handling remains independent.
    refresh_china_stale()


ensure_schema()

@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "relay-manager"})

@app.get("/api/version")
def api_version():
    """Enhanced health endpoint with version/PID/started_at for updater verification.

    Bug 4 fix: Returns cached version + started_at. The old process never reports
    the new version just because VERSION file changed on disk. Health check can
    verify the process actually restarted by comparing started_at > restart_time.
    """
    return jsonify({
        "ok": True,
        "service": "relay-manager",
        "version": read_app_version(),
        "pid": os.getpid(),
        "started_at": _APP_STARTED_AT
    })

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if username == "admin" and check_password_hash(load_admin_password_hash(), password):
            login_user(AdminUser())
            return redirect(url_for("dashboard"))
        flash("Sai tài khoản hoặc mật khẩu.")
    return render_template("login.html")

@app.get("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.get("/")
@login_required
def dashboard():
    refresh_offline_statuses(sync_dns=False)
    refresh_china_outbound_stale()
    refresh_china_stale()

    conn=db(); cfg=load_settings()
    servers_raw=conn.execute("SELECT * FROM servers ORDER BY id ASC LIMIT 1000").fetchall()
    pool_active_ids={int(r["server_id"]) for r in conn.execute("SELECT server_id FROM dns_pool_assignments WHERE state='ACTIVE'").fetchall()}
    recent=conn.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 5").fetchall()
    unread_notifications=conn.execute("SELECT COUNT(*) FROM notifications WHERE is_read=0").fetchone()[0]
    pools=[dict(r) for r in conn.execute("""SELECT p.*,d.zone_name AS cf_zone_name
        FROM dns_pools p LEFT JOIN cf_domains d ON d.id=p.cf_domain_id
        ORDER BY p.enabled DESC,p.id DESC LIMIT 12""").fetchall()]

    def classify(row):
        fam=str(row["dns_family"] or "NONE").upper() if "dns_family" in row.keys() else "NONE"
        gate=china_dns_gate_family(row,"ipv6" if fam=="AAAA" else "ipv4",cfg) if fam in ("A","AAAA") else "ALLOW"
        if gate=="BLOCKED": return "BLOCKED"
        if str(row["status"] or "").upper()!="ONLINE": return "OFFLINE"
        used=_bytes_to_gib(row["traffic_month_bytes"] or 0)
        limit,_limit_source=_server_effective_pool_limit_gb(conn,row)
        if bool(cfg.get("traffic_data_check_enabled",False)) and limit>0 and used>=limit: return "EXHAUSTED"
        has_dns=bool(str(row["cloudflare_record_id"] or "").strip()) or bool(str(row["cloudflare_record_id_v6"] or "").strip())
        if int(row["id"]) in pool_active_ids or int(row["rotation_selected"] or 0)==1 or has_dns: return "ACTIVE"
        return "STANDBY"

    servers=[]; counts={"ACTIVE":0,"STANDBY":0,"EXHAUSTED":0,"OFFLINE":0,"BLOCKED":0}
    family_local_maps={"A":{},"AAAA":{},"NONE":{}}
    for row in servers_raw:
        item=dict(row); state=classify(row); item["resource_state"]=state
        item["traffic_gb"]=_bytes_to_gib(row["traffic_month_bytes"] or 0)
        item["traffic_limit_gb"],item["traffic_limit_source"]=_server_effective_pool_limit_gb(conn,row)
        item["traffic_pct"]=min(100,round(item["traffic_gb"]*100/item["traffic_limit_gb"])) if item["traffic_limit_gb"]>0 else 0
        item["china_blocked"]=state=="BLOCKED"
        item["dns_name"]=server_dns_hostname(row,cfg)
        counts[state]+=1
        lc=(str(row["local_code"] or "").strip().upper() or "CHUA-XAC-DINH")
        fam=str(row["dns_family"] or "NONE").upper() if "dns_family" in row.keys() else "NONE"
        if fam not in ("A","AAAA"): fam="NONE"
        item["dns_family_display"]=fam
        box=family_local_maps[fam].setdefault(lc,{"local_code":lc,"dns_family":fam,"total":0,"ACTIVE":0,"STANDBY":0,"EXHAUSTED":0,"OFFLINE":0,"BLOCKED":0,"traffic_gb":0.0})
        box["total"]+=1; box[state]+=1; box["traffic_gb"]+=item["traffic_gb"]
        servers.append(item)

    # Enrich DNS Pools using the existing safe inventory calculator. It reads
    # current records only; it does not create/delete Cloudflare records.
    for pool in pools:
        pool["allocations"]=_dns_pool_stats(conn,pool)
        pool["active_total"]=sum(x["active_count"] for x in pool["allocations"])
        pool["standby_total"]=sum(x["standby_count"] for x in pool["allocations"])
        pool["unavailable_total"]=sum(x["unavailable_count"] for x in pool["allocations"])
        pool["slot_total"]=sum(x["slots"] for x in pool["allocations"])

    def _sorted_dashboard_locals(m):
        return sorted(m.values(),key=lambda x:(x["local_code"]=="CHUA-XAC-DINH",x["local_code"]))
    locals_v4=_sorted_dashboard_locals(family_local_maps["A"])
    locals_v6=_sorted_dashboard_locals(family_local_maps["AAAA"])
    locals_none=_sorted_dashboard_locals(family_local_maps["NONE"])
    locals_overview=locals_v4+locals_v6+locals_none
    selected_local=(request.args.get("local") or "").strip().upper()
    selected_family=(request.args.get("family") or "").strip().upper()
    if selected_family not in ("A","AAAA","NONE"): selected_family=""
    if not selected_local and locals_overview:
        selected_local=locals_overview[0]["local_code"]; selected_family=locals_overview[0]["dns_family"]
    elif selected_local and not selected_family:
        matches=[x for x in locals_overview if x["local_code"]==selected_local]
        if matches: selected_family=matches[0]["dns_family"]
    local_servers=[x for x in servers if (str(x.get("local_code") or "").strip().upper() or "CHUA-XAC-DINH")==selected_local and str(x.get("dns_family_display") or "NONE").upper()==selected_family]
    conn.close()
    total=len(servers); stats=system_stats()
    return render_template("dashboard.html", total=total, online=sum(1 for s in servers if s["status"]=="ONLINE"),
        offline=counts["OFFLINE"], new_count=sum(1 for s in servers if s["status"]=="NEW"),
        blocked_count=counts["BLOCKED"], dns_active=sum(1 for s in servers if int(s["id"]) in pool_active_ids or str(s["cloudflare_record_id"] or "").strip() or str(s["cloudflare_record_id_v6"] or "").strip()),
        servers=servers,recent=recent,unread_notifications=unread_notifications,stats=stats,
        dns_deleted=counts["BLOCKED"],dns_uncreated=max(0,total-counts["ACTIVE"]),
        resource_counts=counts,locals_overview=locals_overview,locals_v4=locals_v4,locals_v6=locals_v6,locals_none=locals_none,
        selected_local=selected_local,selected_family=selected_family,local_servers=local_servers,pools=pools)


def create_server_record(name, group_name="Default", ssh_host="", ssh_user="root",
                         ssh_port=22, ssh_key_id=None, ssh_auth_type="key",
                         ssh_password="", dns_hostname=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("Tên VPS không được để trống.")

    group_name = (group_name or "").strip() or "Default"
    ssh_host = (ssh_host or "").strip()
    ssh_user = (ssh_user or "").strip() or "root"
    ssh_auth_type = (ssh_auth_type or "none").strip().lower()
    if ssh_auth_type not in ("none", "key", "password"):
        ssh_auth_type = "none"

    try:
        ssh_port = int(ssh_port or 22)
    except Exception:
        ssh_port = 22
    ssh_port = max(1, min(65535, ssh_port))

    if ssh_key_id in ("", None):
        ssh_key_id = None
    else:
        ssh_key_id = int(ssh_key_id)
        conn = db()
        key_exists = conn.execute("SELECT id FROM ssh_keys WHERE id=?", (ssh_key_id,)).fetchone()
        conn.close()
        if not key_exists:
            raise ValueError("SSH Key đã chọn không tồn tại.")

    # "Bỏ qua SSH" means the VPS is managed only by Agent/DNS until SSH is
    # configured later. If Key/Password is selected but its credential is
    # missing, also downgrade to none rather than accidentally using the wrong mode.
    if ssh_auth_type == "key":
        if not ssh_key_id:
            ssh_auth_type = "none"
        ssh_password = ""
    elif ssh_auth_type == "password":
        if not ssh_password:
            ssh_auth_type = "none"
        ssh_key_id = None
    else:
        ssh_auth_type = "none"
        ssh_key_id = None
        ssh_password = ""

    ssh_password_enc = encrypt_text(ssh_password) if ssh_auth_type == "password" and ssh_password else None
    dns_hostname = (dns_hostname or "").strip()

    # New VPS inherits the CURRENT global China Check state.
    #
    # Global China OFF  -> new VPS china_check_enabled=0 (normal DNS logic).
    # Global China ON   -> new VPS china_check_enabled=1 and starts UNKNOWN,
    #                      so China-first DNS gate requires a real OK before DNS.
    #
    # This is only the creation default. The per-VPS toggle remains editable
    # afterwards and existing VPS preferences are not overwritten here.
    cfg_now = load_settings()
    china_default_enabled = 1 if cfg_now.get("china_target_pool_enabled") else 0
    china_default_status = "UNKNOWN" if china_default_enabled else "DISABLED"

    server_uuid = str(uuid.uuid4())
    token = secrets.token_hex(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    token_enc = encrypt_agent_token(token)
    now = utcnow()

    conn = db()
    try:
        _grp_policy = conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?", (group_name,)).fetchone()
        inherited_dns_family = str((_grp_policy["pool_dns_family"] if (_grp_policy and int(_grp_policy["pool_dns_family_managed"] or 0)==1) else "NONE") or "NONE").upper()
        if inherited_dns_family not in ("A","AAAA","NONE"):
            inherited_dns_family = "NONE"
        conn.execute("""
            INSERT INTO servers (
                server_uuid, name, relay_port, status,
                fail_count, success_count, agent_token_hash,
                agent_token_enc, created_at, updated_at
            ) VALUES (?, ?, 443, 'NEW', 0, 0, ?, ?, ?, ?)
        """, (server_uuid, name, token_hash, token_enc, now, now))
        new_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("""
            UPDATE servers SET
                group_name=?, ssh_host=?, ssh_user=?, ssh_port=?,
                ssh_key_id=?, ssh_auth_type=?, ssh_password_enc=?,
                dns_hostname=?,
                dns_family=?,
                china_check_enabled=?,
                china_status=?,
                china_outbound_status=?,
                china_fail_count=0,
                china_success_count=0,
                china_recover_count=0,
                china_outbound_fail_count=0,
                china_outbound_recover_count=0,
                china_last_check=NULL,
                china_outbound_last_check=NULL,
                china_probe_note=?,
                china_outbound_note=?
            WHERE id=?
        """, (
            group_name, ssh_host, ssh_user, ssh_port,
            ssh_key_id, ssh_auth_type, ssh_password_enc,
            dns_hostname,
            inherited_dns_family,
            china_default_enabled,
            china_default_status,
            china_default_status,
            "China Check mặc định theo hệ thống: BẬT" if china_default_enabled else "China Check mặc định theo hệ thống: TẮT",
            "China outbound mặc định theo hệ thống: BẬT" if china_default_enabled else "China outbound mặc định theo hệ thống: TẮT",
            new_id
        ))
        conn.commit()
    finally:
        conn.close()

    log_activity(
        "VPS_CREATE",
        f"Đã tạo VPS {name} · China mặc định: {'BẬT' if china_default_enabled else 'TẮT'}",
        "INFO",
        new_id
    )
    return new_id


@app.route("/servers", methods=["GET", "POST"])
@login_required
def servers_page():
    refresh_offline_statuses()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Vui lòng nhập tên VPS.")
            return redirect(url_for("servers_page") + "#add-single")
        try:
            create_server_record(
                name=name,
                group_name=request.form.get("group_name", "Default"),
                ssh_host=request.form.get("ssh_host", ""),
                ssh_user=request.form.get("ssh_user", "root"),
                ssh_port=request.form.get("ssh_port", "22"),
                ssh_key_id=request.form.get("ssh_key_id", "") or None,
                ssh_auth_type=request.form.get("ssh_auth_type", "none"),
                ssh_password=request.form.get("ssh_password", ""),
                dns_hostname=request.form.get("dns_hostname", "")
            )
            flash("Đã tạo VPS. Bấm ‘Sao chép lệnh’ để cài Agent.")
        except Exception as e:
            flash("Không thể tạo VPS: " + str(e))
        return redirect(url_for("servers_page"))

    conn = db()
    rows = conn.execute("SELECT * FROM servers ORDER BY id DESC").fetchall()
    groups = conn.execute("SELECT * FROM vps_groups ORDER BY name").fetchall()
    group_pool_policy={str(g["name"]): {"family":str(g["pool_dns_family"] or "NONE").upper(), "managed":bool(int(g["pool_dns_family_managed"] or 0))} for g in groups}
    ssh_keys = conn.execute("SELECT * FROM ssh_keys ORDER BY name").fetchall()
    latest_install_logs = {
        r["server_id"]: dict(r) for r in conn.execute("""
            SELECT ril.*
            FROM remote_install_logs ril
            JOIN (
                SELECT server_id, MAX(id) AS max_id
                FROM remote_install_logs
                GROUP BY server_id
            ) x ON x.max_id = ril.id
        """).fetchall()
    }
    active_jobs = {}
    for r in conn.execute("""
        SELECT * FROM remote_jobs
        WHERE status IN ('PENDING','RUNNING')
        ORDER BY id DESC
    """).fetchall():
        active_jobs.setdefault(r["server_id"], dict(r))

    latest_jobs = {}
    for r in conn.execute("""
        SELECT * FROM remote_jobs
        ORDER BY id DESC
    """).fetchall():
        latest_jobs.setdefault(r["server_id"], dict(r))
    cfg = load_settings()
    global_china_enabled = bool(cfg.get("china_target_pool_enabled"))
    pool_dns_by_server = {
        int(r["server_id"]): str(r["hostname"] or "").strip()
        for r in conn.execute("""
            SELECT a.server_id,p.name AS hostname
            FROM dns_pool_assignments a
            JOIN dns_pools p ON p.id=a.pool_id
            WHERE a.state IN ('ACTIVE','ORPHAN')
        """).fetchall()
    }
    servers = []
    for row in rows:
        item = dict(row)
        item["can_install"] = bool(decrypt_agent_token(row["agent_token_enc"]))
        legacy_has_dns = (
            bool(row["cloudflare_record_id"] or row["cloudflare_record_id_v6"])
            or str(row["dns_status"] or "").upper() not in ("","NONE","DISABLED")
            or str(row["dns_status_v6"] or "").upper() not in ("","NONE","DISABLED")
        )
        item["dns_name"] = pool_dns_by_server.get(int(row["id"])) or (
            server_dns_hostname(row, cfg) if legacy_has_dns else "-"
        )
        item["group_dns_profile"] = get_group_dns_profile(row["group_name"],cfg)
        _gpp=group_pool_policy.get(str(row["group_name"] or "Default"), {"family":"NONE","managed":False})
        item["group_pool_family"]=_gpp["family"]
        item["group_pool_family_managed"]=_gpp["managed"]
        item["dns_state"] = str(row["dns_status"] or "UNKNOWN").upper()
        item["dns_state_v6"] = str(row["dns_status_v6"] or "UNKNOWN").upper() if "dns_status_v6" in row.keys() else "UNKNOWN"
        item["china_blocked"] = china_dns_blocked(row, cfg)
        item["china_gate"] = china_dns_gate(row, cfg)
        item["china_effective_enabled"] = bool(row["china_check_enabled"]) and global_china_enabled
        item["china_outbound_status"] = str(row["china_outbound_status"] or "UNKNOWN").upper()

        # Compact China UI follows the DNS family of this group.
        families=china_check_families_for_server(row,cfg)
        item["china_check_families"]=families
        if families==("ipv6",):
            item["china_display_family"]="V6"
            item["china_display_status"]=str(row["china_status_v6"] or "UNKNOWN").upper()
        elif families==("ipv4",):
            item["china_display_family"]="V4"
            item["china_display_status"]=str(row["china_status"] or "UNKNOWN").upper()
        elif "ipv4" in families and "ipv6" in families:
            item["china_display_family"]="V4+V6"
            s4=str(row["china_status"] or "UNKNOWN").upper()
            s6=str(row["china_status_v6"] or "UNKNOWN").upper()
            if "BLOCKED" in (s4,s6):
                item["china_display_status"]="BLOCKED"
            elif s4=="OK" and s6=="OK":
                item["china_display_status"]="OK"
            elif "SUSPECT" in (s4,s6):
                item["china_display_status"]="SUSPECT"
            elif "RECOVERING" in (s4,s6):
                item["china_display_status"]="RECOVERING"
            else:
                item["china_display_status"]="UNKNOWN"
        else:
            item["china_display_family"]="-"
            item["china_display_status"]="OFF"
        item["latest_install_log"] = latest_install_logs.get(row["id"])
        item["active_job"] = active_jobs.get(row["id"])
        item["latest_job"] = latest_jobs.get(row["id"])
        servers.append(item)
    # V8.9.9.59: presentation-only grouping. Each VPS Group gets its own table.
    # Membership remains sourced from servers.group_name; no DNS/Controller logic changes.
    servers_by_group = {}
    for item in servers:
        group_name = str(item.get("group_name") or "Default").strip() or "Default"
        servers_by_group.setdefault(group_name, []).append(item)
    ordered_group_names = [str(g["name"]) for g in groups if str(g["name"]) in servers_by_group]
    for group_name in servers_by_group:
        if group_name not in ordered_group_names:
            ordered_group_names.append(group_name)
    server_groups = [{"name": name, "servers": servers_by_group[name]} for name in ordered_group_names]
    conn.close()
    return render_template("servers.html", servers=servers, server_groups=server_groups, groups=groups, ssh_keys=ssh_keys)


@app.get("/vps-status")
@login_required
def vps_status_page():
    # Presentation only: use the same ordering rules as the existing VPS page.
    # This call never performs DNS synchronization.
    refresh_offline_statuses(sync_dns=False)
    conn = db()
    rows = conn.execute("SELECT * FROM servers ORDER BY id DESC").fetchall()
    groups = conn.execute("SELECT * FROM vps_groups ORDER BY name").fetchall()

    servers_by_group = {}
    for row in rows:
        item = dict(row)
        # Do not present an old resource snapshot as current. Heartbeat is ~20s,
        # so three missed metric samples (60s) are enough to mark metrics stale
        # while leaving the existing ONLINE/OFFLINE mechanism untouched.
        item["resource_fresh"] = False
        resource_ts = str(item.get("resource_updated_at") or "").strip()
        if resource_ts:
            try:
                resource_dt = datetime.fromisoformat(resource_ts)
                if resource_dt.tzinfo is None:
                    resource_dt = resource_dt.replace(tzinfo=timezone.utc)
                item["resource_fresh"] = resource_dt >= (datetime.now(timezone.utc) - timedelta(seconds=60))
            except Exception:
                pass
        group_name = str(item.get("group_name") or "Default").strip() or "Default"
        servers_by_group.setdefault(group_name, []).append(item)

    ordered_group_names = [str(g["name"]) for g in groups if str(g["name"]) in servers_by_group]
    for group_name in servers_by_group:
        if group_name not in ordered_group_names:
            ordered_group_names.append(group_name)

    server_groups = []
    for name in ordered_group_names:
        items = servers_by_group[name]
        server_groups.append({
            "name": name,
            "servers": items,
            "online": sum(1 for x in items if str(x.get("status") or "").upper() == "ONLINE"),
            "offline": sum(1 for x in items if str(x.get("status") or "").upper() != "ONLINE"),
        })
    conn.close()
    return render_template("vps_status.html", server_groups=server_groups)


@app.post("/servers/bulk")
@login_required
def servers_bulk_add():
    raw = request.form.get("bulk_rows", "")
    common_name = request.form.get("common_name", "").strip()
    group_name = request.form.get("group_name", "").strip() or "Default"
    ssh_auth_type = request.form.get("ssh_auth_type", "none").strip().lower()
    if ssh_auth_type not in ("none", "key", "password"):
        ssh_auth_type = "none"
    ssh_key_id = request.form.get("ssh_key_id", "").strip() or None
    ssh_password = request.form.get("ssh_password", "")
    default_user = request.form.get("ssh_user", "").strip() or "root"
    default_port = request.form.get("ssh_port", "22")
    dns_hostname = request.form.get("dns_hostname", "").strip()

    lines = []
    for line_no, original in enumerate(raw.splitlines(), start=1):
        line = original.strip()
        if not line or line.startswith("#"):
            continue
        lines.append((line_no, line))

    if not lines:
        flash("Danh sách VPS hàng loạt đang trống.")
        return redirect(url_for("servers_page") + "#add-bulk")

    if len(lines) > 500:
        flash("Mỗi lần chỉ thêm tối đa 500 VPS.")
        return redirect(url_for("servers_page") + "#add-bulk")

    created = 0
    errors = []

    # Continue numbering from existing VPS names so a second import with the
    # same common name does not create AWS IN 01 / 02 again.
    common_seq = 1
    if common_name:
        conn = db()
        existing_names = [
            str(r[0] or "") for r in conn.execute(
                "SELECT name FROM servers WHERE name LIKE ?",
                (common_name + " %",)
            ).fetchall()
        ]
        conn.close()
        rx = re.compile(r"^" + re.escape(common_name) + r"\s+(\d+)$")
        used_numbers = []
        for existing_name in existing_names:
            m = rx.match(existing_name)
            if m:
                try:
                    used_numbers.append(int(m.group(1)))
                except Exception:
                    pass
        common_seq = (max(used_numbers) + 1) if used_numbers else 1

    for line_no, line in lines:
        # Supported formats:
        # With common_name:
        #   IP/Host
        #   IP/Host|SSH User|SSH Port
        # Without common_name (legacy):
        #   Tên VPS|IP/Host
        #   Tên VPS|IP/Host|SSH User|SSH Port
        parts = [p.strip() for p in line.split("|")]
        user = default_user
        port = default_port

        if common_name:
            if len(parts) == 1:
                host = parts[0]
            elif len(parts) == 3:
                host = parts[0]
                user = parts[1] or default_user
                port = parts[2] or default_port
            else:
                errors.append(f"Dòng {line_no}: khi dùng Tên VPS chung, nhập IP hoặc IP|SSH User|SSH Port")
                continue
            name = f"{common_name} {common_seq + created:02d}"
        else:
            if len(parts) not in (2, 4):
                errors.append(f"Dòng {line_no}: chưa có Tên VPS chung nên cần Tên VPS|IP hoặc Tên VPS|IP|SSH User|SSH Port")
                continue
            name = parts[0]
            host = parts[1]
            if len(parts) == 4:
                user = parts[2] or default_user
                port = parts[3] or default_port

        if not name:
            errors.append(f"Dòng {line_no}: thiếu tên VPS")
            continue
        if not host:
            errors.append(f"Dòng {line_no}: thiếu IP/Host SSH")
            continue

        try:
            create_server_record(
                name=name,
                group_name=group_name,
                ssh_host=host,
                ssh_user=user,
                ssh_port=port,
                ssh_key_id=ssh_key_id,
                ssh_auth_type=ssh_auth_type,
                ssh_password=ssh_password,
                dns_hostname=dns_hostname
            )
            created += 1
        except Exception as e:
            errors.append(f"Dòng {line_no}: {e}")

    if errors:
        preview = "; ".join(errors[:5])
        more = len(errors) - 5
        if more > 0:
            preview += f"; và {more} lỗi khác"
        flash(f"Đã thêm {created} VPS. Có {len(errors)} lỗi: {preview}")
    else:
        flash(f"Đã thêm thành công {created} VPS.")

    log_activity(
        "VPS_BULK_CREATE",
        f"Thêm hàng loạt: {created} thành công, {len(errors)} lỗi",
        "INFO" if not errors else "WARN"
    )
    return redirect(url_for("servers_page"))




def manual_remove_dns_for_server(server_id):
    """Explicit admin action: remove only Cloudflare records owned by this VPS.
    A and AAAA are handled independently. The VPS itself is never deleted.
    A DB record ID is cleared only after Cloudflare confirms the record is gone.
    """
    cfg=load_settings()
    # Resolve Pool ownership before consulting retired/legacy global Cloudflare
    # settings. A Pool can use its own cf_domain registry even when legacy CF is
    # intentionally unconfigured.
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn.close()
    if not row:
        raise RuntimeError("Không tìm thấy VPS.")

    # Pool ownership remains authoritative even when the global Pool Controller
    # master is OFF.  Never fall through to legacy record IDs while an assignment
    # still owns Cloudflare DNS.
    conn=db()
    unattached=conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone()
    if unattached:
        conn.close()
        return {"name":row["name"],"removed":[],"skipped":[],"errors":["VPS còn DNS ownership dự phòng đang chờ reconcile; không dùng DNS− để tránh xóa/đổi nhầm Zone."]}
    handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs
        WHERE (old_server_id=? OR new_server_id=?)
          AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone()
    if handoff:
        conn.close()
        return {"name":row["name"],"removed":[],"skipped":[],"errors":["VPS đang trong DNS handoff; hãy chờ handoff hoàn tất rồi mới dùng DNS−."]}
    assn=conn.execute("SELECT * FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(server_id,)).fetchone()
    if assn:
        pool=conn.execute("SELECT * FROM dns_pools WHERE id=?",(assn["pool_id"],)).fetchone()
        if not pool:
            conn.close()
            return {"name":row["name"],"removed":[],"skipped":[],"errors":["Assignment DNS Pool không còn Pool cha; không xóa DNS mù."]}
        # Manual DNS- and an automatic Controller must never delete/rebalance the
        # same ownership concurrently. Require Controller OFF, then also wait for
        # any already-started cycle lease to finish.
        if int(pool["control_enabled"] or 0)==1:
            conn.close()
            return {"name":row["name"],"removed":[],"skipped":[],"errors":["Hãy tắt DNS Pool Controller trước khi dùng DNS− cho VPS Active."]}
        if _active_pool_cycle_lease(conn,pool_id=pool["id"]):
            conn.close()
            return {"name":row["name"],"removed":[],"skipped":[],"errors":["Controller vừa được tắt nhưng chu kỳ DNS trước vẫn đang kết thúc; hãy chờ rồi dùng DNS−."]}
        conn.execute("UPDATE servers SET manual_dns_disabled=1,updated_at=? WHERE id=?",(utcnow(),server_id))
        conn.commit()
        try:
            cf_cfg,zid=_pool_cf_runtime(conn,pool)
            _pool_delete_assignment_records(conn,cf_cfg,zid,assn)
            fresh=conn.execute("SELECT record_id_a,record_id_aaaa FROM dns_pool_assignments WHERE id=?",(assn["id"],)).fetchone()
            if fresh and fresh["record_id_a"] is None and fresh["record_id_aaaa"] is None:
                conn.execute("DELETE FROM dns_pool_assignments WHERE id=?",(assn["id"],))
                conn.commit();conn.close()
                return {"name":row["name"],"removed":[str(pool["dns_family"] or "A").upper()],"skipped":[],"errors":[]}
            conn.close()
            return {"name":row["name"],"removed":[],"skipped":[],"errors":["DNS Pool record chưa được xác nhận xóa hoàn toàn."]}
        except Exception as ex:
            conn.rollback();conn.close()
            return {"name":row["name"],"removed":[],"skipped":[],"errors":[str(ex)]}
    conn.close()

    # Only the retired/legacy ownership path below needs global Cloudflare
    # configuration. DNS Pool assignments above use their linked cf_domain.
    if not cloudflare_configured(cfg):
        raise RuntimeError("Cloudflare legacy/global chưa được cấu hình và VPS không có DNS Pool assignment.")
    zid=cloudflare_zone_id(cfg)

    # Persist the administrator's intent before touching Cloudflare so a
    # concurrent heartbeat/monitor pass cannot recreate the record.
    conn=db()
    conn.execute("UPDATE servers SET manual_dns_disabled=1,updated_at=? WHERE id=?",(utcnow(),server_id))
    conn.commit(); conn.close()

    removed=[]; skipped=[]; errors=[]
    families=(
        ("A","cloudflare_record_id","dns_status","dns_last_error"),
        ("AAAA","cloudflare_record_id_v6","dns_status_v6","dns_last_error_v6"),
    )
    for family,rid_field,state_field,error_field in families:
        rid=str(row[rid_field] or "").strip() if rid_field in row.keys() else ""
        if not rid:
            skipped.append(family)
            continue
        # Never delete a record ID still referenced by another VPS. In that
        # unusual legacy/shared case, detach only this VPS from the shared ID.
        conn=db()
        owner=conn.execute(f"SELECT id FROM servers WHERE {rid_field}=? AND id<>? LIMIT 1",(rid,server_id)).fetchone()
        conn.close()
        if owner:
            conn=db()
            conn.execute(f"UPDATE servers SET {rid_field}=NULL,{state_field}='NONE',{error_field}=NULL,dns_last_check=?,updated_at=? WHERE id=?",
                         (utcnow(),utcnow(),server_id))
            conn.commit(); conn.close()
            removed.append(family+" (tách shared)")
            continue
        try:
            state,rec=cloudflare_get_record_state(cfg,zid,rid)
            if state=="ERROR":
                raise CloudflareLookupError(str(rec))
            if state=="FOUND":
                cloudflare_delete_record(cfg,zid,rid)
                # Verify before clearing the local record ID.
                state2,rec2=cloudflare_get_record_state(cfg,zid,rid)
                if state2=="ERROR":
                    raise CloudflareLookupError(str(rec2))
                if state2=="FOUND":
                    raise RuntimeError(f"Cloudflare vẫn còn record {family} sau DELETE.")
            conn=db()
            conn.execute(f"UPDATE servers SET {rid_field}=NULL,{state_field}='NONE',{error_field}=NULL,dns_last_check=?,updated_at=? WHERE id=?",
                         (utcnow(),utcnow(),server_id))
            conn.commit(); conn.close()
            removed.append(family)
        except Exception as e:
            errors.append(f"{family}: {str(e)[:180]}")
            conn=db()
            conn.execute(f"UPDATE servers SET {state_field}='ERROR',{error_field}=?,dns_last_check=?,updated_at=? WHERE id=?",
                         (str(e)[:500],utcnow(),utcnow(),server_id))
            conn.commit(); conn.close()

    log_activity("DNS_MANUAL_REMOVE",
                 f"{row['name']}: removed={','.join(removed) or '-'}; errors={' | '.join(errors) or '-'}",
                 "ERROR" if errors else "INFO",server_id)
    return {"name":row["name"],"removed":removed,"skipped":skipped,"errors":errors}

@app.post("/servers/<int:server_id>/remove-dns")
@login_required
def server_remove_dns(server_id):
    try:
        r=manual_remove_dns_for_server(server_id)
        if r["errors"]:
            flash(f"Gỡ DNS {r['name']}: " + " | ".join(r["errors"]))
        elif r["removed"]:
            flash(f"Đã gỡ DNS {r['name']}: {', '.join(r['removed'])}. VPS vẫn được giữ trên Relay Manager.")
        else:
            flash(f"{r['name']} hiện không có record DNS do Relay Manager quản lý.")
    except Exception as e:
        flash(f"Gỡ DNS lỗi: {e}")
    return redirect(url_for("servers_page"))

@app.post("/servers/remove-dns-bulk")
@login_required
def servers_remove_dns_bulk():
    rows=resolve_server_targets(request.form)
    if not rows:
        flash("Chưa chọn VPS để gỡ DNS.")
        return redirect(url_for("servers_page"))
    ok=0; partial=0; failed=0; removed_records=0
    for row in rows:
        try:
            r=manual_remove_dns_for_server(row["id"])
            removed_records += len(r["removed"])
            if r["errors"]:
                partial += 1 if r["removed"] else 0
                failed += 0 if r["removed"] else 1
            else:
                ok += 1
        except Exception:
            failed += 1
    flash(f"Gỡ DNS đã chọn: {ok} VPS xử lý OK, {partial} VPS một phần, {failed} VPS lỗi; đã gỡ/tách {removed_records} record A/AAAA.")
    return redirect(url_for("servers_page"))



def manual_resume_dns_for_server(server_id):
    """Clear a temporary manual DNS pause and immediately request normal DNS convergence."""
    conn=db(); row=conn.execute("SELECT id,name FROM servers WHERE id=?",(server_id,)).fetchone()
    if not row:
        conn.close()
        raise RuntimeError("Không tìm thấy VPS.")
    conn.execute("UPDATE servers SET manual_dns_disabled=0,updated_at=? WHERE id=?",(utcnow(),server_id))
    conn.commit(); conn.close()
    # Reuse the existing DNS rules. This does not bypass ONLINE, China Check,
    # group A/AAAA settings, DNS Freeze/readiness, or rotation rules.
    sync_dns_for_server(server_id,force=True)
    log_activity("DNS_MANUAL_RESUME",f"{row['name']}: bỏ tạm gỡ DNS; đồng bộ lại theo quy tắc hiện tại","INFO",server_id)
    return row["name"]

@app.post("/servers/<int:server_id>/resume-dns")
@login_required
def server_resume_dns(server_id):
    try:
        name=manual_resume_dns_for_server(server_id)
        flash(f"Đã bật lại DNS cho {name}. Hệ thống đồng bộ theo trạng thái VPS/China Check/A-AAAA hiện tại.")
    except Exception as e:
        flash(f"Bật lại DNS lỗi: {e}")
    return redirect(url_for("servers_page"))

@app.post("/servers/resume-dns-bulk")
@login_required
def servers_resume_dns_bulk():
    rows=resolve_server_targets(request.form)
    if not rows:
        flash("Chưa chọn VPS để bật lại DNS.")
        return redirect(url_for("servers_page"))
    ok=0; failed=0
    for row in rows:
        try:
            manual_resume_dns_for_server(row["id"]); ok+=1
        except Exception:
            failed+=1
    flash(f"Bật lại DNS đã chọn: {ok} VPS OK, {failed} VPS lỗi.")
    return redirect(url_for("servers_page"))


@app.post("/servers/update-agent-bulk")
@login_required
def servers_update_agent_bulk():
    rows=resolve_server_targets(request.form)
    if not rows:
        flash("Chưa chọn VPS hoặc Nhóm VPS.")
        return redirect(url_for("servers_page"))

    created=0
    existing=0
    skipped=0
    batch_id=uuid.uuid4().hex

    for row in rows:
        if (row["ssh_auth_type"] or "none")=="none" or not (row["ssh_host"] or row["current_ip"]):
            skipped+=1
            continue
        try:
            _,is_new=enqueue_remote_job(row["id"],"UPDATE_AGENT",batch_id=batch_id)
            created+=1 if is_new else 0
            existing+=0 if is_new else 1
        except Exception:
            skipped+=1

    total_visible=created+existing
    flash(
        f"Cập nhật Agent: {total_visible} VPS được theo dõi "
        f"({created} job mới, {existing} job đã có), {skipped} bỏ qua. Không chạy Nyanpass."
    )
    if total_visible:
        return redirect(url_for("servers_page",batch=batch_id))
    return redirect(url_for("servers_page"))


@app.post("/servers/install-remote-bulk")
@login_required
def servers_install_remote_bulk():
    rows=resolve_server_targets(request.form)
    if not rows:
        flash("Chưa chọn VPS hoặc Nhóm VPS.")
        return redirect(url_for("servers_page"))

    created=0
    existing=0
    skipped=0
    batch_id=uuid.uuid4().hex

    for row in rows:
        if (row["ssh_auth_type"] or "none")=="none" or not (row["ssh_host"] or row["current_ip"]):
            skipped+=1
            continue
        try:
            _,is_new=enqueue_remote_job(row["id"],"INSTALL",batch_id=batch_id)
            created+=1 if is_new else 0
            existing+=0 if is_new else 1
        except Exception:
            skipped+=1

    total_visible=created+existing
    flash(
        f"Cài từ xa: {total_visible} VPS được theo dõi "
        f"({created} job mới, {existing} job đã có), {skipped} bỏ qua."
    )
    if total_visible:
        return redirect(url_for("servers_page",batch=batch_id))
    return redirect(url_for("servers_page"))


@app.post("/servers/test-ssh-bulk")
@login_required
def servers_test_ssh_bulk():
    rows=resolve_server_targets(request.form)
    if not rows:
        flash("Chưa chọn VPS hoặc Nhóm VPS.")
        return redirect(url_for("servers_page"))

    created=0
    existing=0
    skipped=0
    batch_id=uuid.uuid4().hex

    for row in rows:
        if (row["ssh_auth_type"] or "none")=="none" or not (row["ssh_host"] or row["current_ip"]):
            skipped+=1
            continue
        try:
            _,is_new=enqueue_remote_job(row["id"],"TEST_SSH",batch_id=batch_id)
            created+=1 if is_new else 0
            existing+=0 if is_new else 1
        except Exception:
            skipped+=1

    total_visible=created+existing
    flash(
        f"Test SSH: {total_visible} VPS được theo dõi "
        f"({created} job mới, {existing} job đã có), {skipped} bỏ qua."
    )
    if total_visible:
        return redirect(url_for("servers_page",batch=batch_id))
    return redirect(url_for("servers_page"))


@app.post("/servers/<int:server_id>/china-config")
@login_required
def server_china_config(server_id):
    enabled = request.form.get("china_check_enabled") == "1"
    port_raw = str(request.form.get("china_probe_port", "0")).strip().lower()

    if port_raw in ("", "auto", "0"):
        probe_port = 0
    else:
        probe_port = clamp_int(port_raw, 0, 1, 65535)

    conn = db()
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    if row is None:
        conn.close()
        flash("Không tìm thấy VPS.")
        return redirect(url_for("servers_page"))
    if _server_group_cycle_busy(conn,row):
        conn.close()
        flash("Chưa thể đổi China Check: Controller của Group đang ở giữa chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(url_for("servers_page"))

    new_status = "UNKNOWN" if enabled else "DISABLED"
    conn.execute("""
        UPDATE servers
        SET china_check_enabled=?,
            china_probe_port=?,
            china_status=?,
            china_fail_count=0,
            china_success_count=0,
            china_recover_count=0,
            china_last_check=NULL,
            china_last_latency_ms=NULL,
            china_probe_note=?,
            china_outbound_status=?,
            china_outbound_fail_count=0,
            china_outbound_recover_count=0,
            china_outbound_last_check=NULL,
            china_outbound_latency_ms=NULL,
            china_outbound_target=NULL,
            china_outbound_note=?,
            china_status_v6=?,
            china_fail_count_v6=0,china_success_count_v6=0,china_recover_count_v6=0,
            china_last_check_v6=NULL,china_last_latency_ms_v6=NULL,china_good_port_v6=NULL,
            china_probe_note_v6=?,
            china_outbound_status_v6=?,
            china_outbound_fail_count_v6=0,china_outbound_recover_count_v6=0,
            china_outbound_last_check_v6=NULL,china_outbound_latency_ms_v6=NULL,
            china_outbound_target_v6=NULL,china_outbound_note_v6=?,
            updated_at=?
        WHERE id=?
    """, (
        1 if enabled else 0,
        probe_port,
        new_status,
        "China Check bật" if enabled else "China Check tắt",
        "UNKNOWN" if enabled else "DISABLED",
        "China outbound chờ kiểm tra" if enabled else "China outbound đã tắt",
        "UNKNOWN" if enabled else "DISABLED",
        "IPv6 China Check bật" if enabled else "IPv6 China Check tắt",
        "UNKNOWN" if enabled else "DISABLED",
        "IPv6 China outbound chờ kiểm tra" if enabled else "IPv6 China outbound đã tắt",
        utcnow(),
        server_id
    ))
    conn.commit()
    conn.close()

    # Khi tắt check nội địa, DNS quay về logic ONLINE/OFFLINE bình thường ngay.
    try:
        if cloudflare_ready():
            sync_dns_for_server(server_id)
    except Exception:
        pass

    flash(
        "Đã bật China Check cho VPS." if enabled
        else "Đã tắt China Check. DNS không còn phụ thuộc kiểm tra nội địa."
    )
    return redirect(url_for("servers_page"))

def cleanup_server_legacy_dns_before_delete(server_id):
    """Fail-closed cleanup for any legacy A/AAAA IDs before deleting a VPS row."""
    cfg=load_settings()
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn.close()
    if not row: return
    fields=(("cloudflare_record_id","A"),("cloudflare_record_id_v6","AAAA"))
    owned=[(field,fam,str(row[field] or "").strip()) for field,fam in fields if field in row.keys() and str(row[field] or "").strip()]
    if not owned: return
    if not cloudflare_configured(cfg):
        raise RuntimeError("VPS còn legacy DNS record ID nhưng Cloudflare global chưa cấu hình; giữ VPS để tránh orphan DNS.")
    zid=cloudflare_zone_id(cfg)
    for field,fam,rid in owned:
        conn=db(); shared=conn.execute(f"SELECT id FROM servers WHERE {field}=? AND id<>? LIMIT 1",(rid,server_id)).fetchone(); conn.close()
        if shared:
            continue
        state,rec=cloudflare_get_record_state(cfg,zid,rid)
        if state=="ERROR":
            raise CloudflareLookupError(f"{fam}: không xác minh được legacy record trước khi xóa VPS: {rec}")
        if state=="FOUND":
            cloudflare_delete_record(cfg,zid,rid)
            state2,rec2=cloudflare_get_record_state(cfg,zid,rid)
            if state2=="ERROR":
                raise CloudflareLookupError(f"{fam}: verify sau DELETE legacy lỗi: {rec2}")
            if state2=="FOUND":
                raise RuntimeError(f"{fam}: legacy record vẫn còn sau DELETE.")
        # The record is confirmed absent. Clear local ownership immediately so
        # a later fail-closed abort of the VPS delete cannot leave a stale ID.
        status_field="dns_status" if fam=="A" else "dns_status_v6"
        error_field="dns_last_error" if fam=="A" else "dns_last_error_v6"
        conn=db()
        conn.execute(f"UPDATE servers SET {field}=NULL,{status_field}='NONE',{error_field}=NULL,updated_at=? WHERE id=?",
                     (utcnow(),server_id))
        conn.commit(); conn.close()

@app.post("/servers/<int:server_id>/delete")
@login_required
def delete_server(server_id):
    conn = db()
    row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    if not row:
        flash("Không tìm thấy VPS.")
        return redirect(url_for("servers_page"))

    conn=db(); cycle=_server_group_cycle_busy(conn,row); conn.close()
    if cycle:
        flash("Chưa thể xóa VPS: DNS Pool Controller của Group đang ở giữa chu kỳ. Hãy chờ chu kỳ kết thúc rồi thử lại.")
        return redirect(url_for("servers_page"))

    # V8.9.9.38: DNS Pool ownership is a hard safety boundary.
    # Never delete a VPS row while an assignment still owns Cloudflare DNS.
    conn = db()
    pool_assignment = conn.execute("""SELECT a.id,p.name AS pool_name
        FROM dns_pool_assignments a JOIN dns_pools p ON p.id=a.pool_id
        WHERE a.server_id=? LIMIT 1""", (server_id,)).fetchone()
    conn.close()
    if pool_assignment:
        flash(f"Không thể xóa VPS: đang thuộc DNS Pool {pool_assignment['pool_name']}. Hãy thay/tháo VPS khỏi Pool an toàn trước.")
        return redirect(url_for("servers_page"))
    conn=db(); unattached=conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone(); conn.close()
    if unattached:
        flash("Không thể xóa VPS: còn DNS ownership dự phòng đang chờ reconcile an toàn.")
        return redirect(url_for("servers_page"))
    conn=db(); handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs
        WHERE (old_server_id=? OR new_server_id=?) AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",
        (server_id,server_id)).fetchone(); conn.close()
    if handoff:
        flash("Không thể xóa VPS: VPS đang tham gia DNS Pool handoff. Hãy chờ/tháo handoff an toàn trước.")
        return redirect(url_for("servers_page"))

    # Any legacy A/AAAA ownership must also be reconciled before the VPS row
    # disappears. Missing Cloudflare configuration is an error, never a reason
    # to forget record IDs.
    try:
        cleanup_server_legacy_dns_before_delete(server_id)
    except Exception as e:
        flash("Không thể xóa VPS vì legacy DNS chưa được xác minh/dọn an toàn: " + str(e)[:180])
        return redirect(url_for("servers_page"))

    conn = db()
    conn.execute("BEGIN IMMEDIATE")
    fresh=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    if not fresh:
        conn.rollback(); conn.close(); flash("VPS đã không còn tồn tại.")
        return redirect(url_for("servers_page"))
    if _server_group_cycle_busy(conn,fresh):
        conn.rollback(); conn.close(); flash("Chưa thể xóa VPS: Controller vừa bắt đầu chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(url_for("servers_page"))
    if conn.execute("SELECT 1 FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(server_id,)).fetchone() or        conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone() or        conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
           AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone():
        conn.rollback(); conn.close(); flash("Không thể xóa VPS: ownership DNS vừa thay đổi trong lúc thao tác. Hãy thử lại sau khi Pool ổn định.")
        return redirect(url_for("servers_page"))
    conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.execute("DELETE FROM dns_resync_queue WHERE server_id=?", (server_id,))
    conn.commit()
    conn.close()

    log_activity("VPS_DELETE", f"Đã xóa VPS {row['name']} (ID {server_id})", "WARN", server_id)
    flash("Đã xóa VPS.")
    return redirect(url_for("servers_page"))

@app.get("/servers/<int:server_id>/install-command")
@login_required
def get_install_command(server_id):
    conn = db()
    row = conn.execute("SELECT * FROM servers WHERE id = ?", (server_id,)).fetchone()
    conn.close()
    if row is None:
        return Response("VPS not found", status=404, mimetype="text/plain")
    command = make_install_command(row)
    if not command:
        return Response("Không thể tạo lệnh cài đặt cho VPS này.", status=400, mimetype="text/plain")
    return Response(command, mimetype="text/plain; charset=utf-8")


def resolve_server_targets(form):
    mode=(form.get("target_mode") or "selected").strip().lower()
    selected=form.getlist("server_ids")
    group_name=(form.get("target_group") or "").strip()

    conn=db()
    try:
        if mode=="group":
            if not group_name:
                return []
            rows=conn.execute(
                "SELECT * FROM servers WHERE COALESCE(group_name,'Default')=? ORDER BY id ASC",
                (group_name,)
            ).fetchall()
        elif mode=="all":
            rows=conn.execute("SELECT * FROM servers ORDER BY id ASC").fetchall()
        else:
            ids=[]
            for x in selected:
                try:
                    ids.append(int(x))
                except Exception:
                    pass
            if not ids:
                return []
            placeholders=",".join("?" for _ in ids)
            rows=conn.execute(
                f"SELECT * FROM servers WHERE id IN ({placeholders}) ORDER BY id ASC",
                ids
            ).fetchall()
        return rows
    finally:
        conn.close()


@app.post("/servers/<int:server_id>/install-remote")
@login_required
def server_install_remote(server_id):
    batch_id=uuid.uuid4().hex
    try:
        job_id,created=enqueue_remote_job(server_id,"INSTALL",batch_id=batch_id)
        flash(("Đã tạo" if created else "Đã có") + f" job cài từ xa #{job_id}. Theo dõi tiến độ ngay bên dưới.")
        return redirect(url_for("servers_page",batch=batch_id))
    except Exception as e:
        flash("Không tạo được job cài từ xa: "+str(e)[:180])
        return redirect(url_for("servers_page"))



@app.post("/servers/<int:server_id>/update-agent")
@login_required
def server_update_agent(server_id):
    batch_id=uuid.uuid4().hex
    try:
        job_id,created=enqueue_remote_job(server_id,"UPDATE_AGENT",batch_id=batch_id)
        flash(("Đã tạo" if created else "Đã có") + f" job cập nhật Agent #{job_id}. Không chạy Nyanpass.")
        return redirect(url_for("servers_page",batch=batch_id))
    except Exception as e:
        flash("Không tạo được job cập nhật Agent: "+str(e)[:180])
        return redirect(url_for("servers_page"))

@app.get("/install-agent.sh")
def install_agent():
    script = r"""#!/bin/bash
set -e

if [ -z "$SERVER_UUID" ] || [ -z "$AGENT_TOKEN" ]; then
    echo "Missing SERVER_UUID or AGENT_TOKEN"
    exit 1
fi

MANAGER_URL="${MANAGER_URL:-https://rm.cocozf.com}"
# Install dependencies without assuming Debian/Ubuntu.
# Existing Debian/Ubuntu behavior is preserved; Amazon Linux/RHEL-family
# automatically use dnf/yum instead.
if command -v apt-get >/dev/null 2>&1; then
    apt-get update >/dev/null 2>&1 || true
    apt-get install -y curl ca-certificates python3 iputils-ping >/dev/null 2>&1 || true
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl ca-certificates python3 iputils >/dev/null 2>&1 || true
elif command -v yum >/dev/null 2>&1; then
    yum install -y curl ca-certificates python3 iputils >/dev/null 2>&1 || true
else
    echo "WARNING: Không tìm thấy apt-get/dnf/yum. Sẽ tiếp tục nếu dependency đã có sẵn."
fi

# Verify required runtime pieces explicitly. Do not silently install a broken agent.
missing=""
command -v curl >/dev/null 2>&1 || missing="$missing curl"
command -v python3 >/dev/null 2>&1 || missing="$missing python3"
command -v ping >/dev/null 2>&1 || missing="$missing ping"
if [ -n "$missing" ]; then
    echo "ERROR: Thiếu dependency:$missing"
    exit 1
fi

mkdir -p /opt/relay-agent
chmod 700 /opt/relay-agent

# V8.7.3 uses agent.py. Remove the legacy shell agent so operators do not
# accidentally inspect or run obsolete code after an upgrade.
rm -f /opt/relay-agent/agent.sh

cat > /opt/relay-agent/config <<EOF
SERVER_UUID='$SERVER_UUID'
AGENT_TOKEN='$AGENT_TOKEN'
MANAGER_URL='$MANAGER_URL'
EOF
chmod 600 /opt/relay-agent/config

cat > /opt/relay-agent/agent.py <<'PY'
import json, os, socket, subprocess, time, urllib.request, urllib.parse, threading, sys

def load_config():
    vals={}
    for line in open("/opt/relay-agent/config","r",encoding="utf-8"):
        if "=" in line:
            k,v=line.rstrip().split("=",1)
            vals[k]=v.strip().strip("'").strip('"')
    return vals

CFG=load_config()
SERVER_UUID=CFG["SERVER_UUID"]
TOKEN=CFG["AGENT_TOKEN"]
MANAGER_URL=CFG["MANAGER_URL"].rstrip("/")
IP_CACHE_FILE="/opt/relay-agent/last_ip"
IP6_CACHE_FILE="/opt/relay-agent/last_ipv6"

def load_cached_ip():
    try:
        value=open(IP_CACHE_FILE,"r",encoding="utf-8").read().strip()
        return value
    except Exception:
        return ""

def save_cached_ip(ip):
    if not ip:
        return
    try:
        tmp=IP_CACHE_FILE+".tmp"
        with open(tmp,"w",encoding="utf-8") as f:
            f.write(ip+"\n")
        os.replace(tmp,IP_CACHE_FILE)
    except Exception:
        pass


def load_cached_ipv6():
    try:
        return open(IP6_CACHE_FILE,"r",encoding="utf-8").read().strip()
    except Exception:
        return ""

def save_cached_ipv6(ip):
    if not ip:
        return
    try:
        tmp=IP6_CACHE_FILE+".tmp"
        with open(tmp,"w",encoding="utf-8") as f:
            f.write(ip+"\n")
        os.replace(tmp,IP6_CACHE_FILE)
    except Exception:
        pass

def api(path,payload=None,timeout=15):
    headers={
        "Authorization":"Bearer "+TOKEN,
        "Content-Type":"application/json",
        "User-Agent":"RelayManager-Agent/8.8.3"
    }
    data=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request(MANAGER_URL+path,data=data,headers=headers)
    with urllib.request.urlopen(req,timeout=timeout) as r:
        return json.loads(r.read().decode())

def public_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org",timeout=10) as r:
            return r.read().decode().strip()
    except Exception:
        return ""


def public_ipv6():
    try:
        with urllib.request.urlopen("https://api6.ipify.org",timeout=7) as r:
            value=r.read().decode().strip()
            return value if ":" in value else ""
    except Exception:
        return ""

def tcp_check(ip,port,timeout):
    started=time.time()
    try:
        with socket.create_connection((ip,int(port)),timeout=float(timeout)):
            return True,int((time.time()-started)*1000),"tcp_ok"
    except Exception as e:
        return False,None,str(e)[:120]

def icmp_check(ip,timeout):
    started=time.time()
    try:
        sec=max(1,int(timeout))
        p=subprocess.run(
            ["ping","-6" if ":" in ip else "-4","-n","-c","1","-W",str(sec),ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=sec+2
        )
        if p.returncode==0:
            return True,int((time.time()-started)*1000),"icmp_ok"
        return False,None,"icmp_fail"
    except Exception as e:
        return False,None,("icmp_error:"+str(e))[:120]

def check_one_target(ip,port,timeout,mode):
    mode=(mode or "auto").lower()
    if mode=="icmp":
        return icmp_check(ip,timeout), "icmp"
    if mode=="tcp":
        return tcp_check(ip,port,timeout), "tcp"

    # AUTO: try ICMP first. Some providers block ICMP, so fall back to TCP.
    icmp, _ = icmp_check(ip,timeout), "icmp"
    if icmp[0]:
        return icmp, "icmp"
    tcp = tcp_check(ip,port,timeout)
    if tcp[0]:
        return tcp, "tcp"
    note=f"icmp={icmp[2]};tcp={tcp[2]}"
    return (False,None,note[:120]), "auto"

def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, file=sys.stderr, flush=True)

def _default_route_ifaces():
    # Count only default-route interfaces. Summing tun/docker/veth can count
    # the same relay packet multiple times and inflate provider-style RX+TX.
    found=[]
    for cmd in (["ip","-o","route","show","default"], ["ip","-o","-6","route","show","default"]):
        try:
            out=subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=2)
            for line in out.splitlines():
                parts=line.split()
                if "dev" in parts:
                    i=parts.index("dev")
                    if i+1 < len(parts):
                        name=parts[i+1].strip()
                        if name and name!="lo" and name not in found:
                            found.append(name)
        except Exception:
            pass
    return found

def traffic_raw_bytes():
    try:
        wanted=set(_default_route_ifaces())
        total=0
        seen=0
        with open("/proc/net/dev","r",encoding="utf-8") as f:
            for line in f:
                if ":" not in line: continue
                name,data=line.split(":",1)
                name=name.strip()
                if name=="lo": continue
                if wanted and name not in wanted: continue
                if not wanted and name.startswith(("tun","tap","veth","docker","br-","wg","tailscale","zt")):
                    continue
                parts=data.split()
                if len(parts)>=9:
                    total += int(parts[0]) + int(parts[8])
                    seen += 1
                    if not wanted: break
        return total if seen else None
    except Exception:
        return None

def detect_local_hint():
    # Lightweight AWS-only detection via link-local IMDSv2.
    # Runs once at agent startup; no public GeoIP lookup or recurring task.
    try:
        token_req=urllib.request.Request(
            "http://169.254.169.254/latest/api/token", data=b"", method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds":"21600"})
        with urllib.request.urlopen(token_req,timeout=0.35) as r:
            imds_token=r.read().decode().strip()
        if not imds_token:
            return ""
        doc_req=urllib.request.Request(
            "http://169.254.169.254/latest/dynamic/instance-identity/document",
            headers={"X-aws-ec2-metadata-token":imds_token})
        with urllib.request.urlopen(doc_req,timeout=0.35) as r:
            region=str(json.loads(r.read().decode()).get("region") or "").strip().lower()
        return {"ap-northeast-1":"JP","ap-east-1":"HK","ap-southeast-1":"SG"}.get(region,"")
    except Exception:
        return ""

LOCAL_HINT=detect_local_hint()

def read_cpu_sample():
    # /proc/stat first line: aggregate CPU counters since boot.
    try:
        with open("/proc/stat","r",encoding="utf-8") as f:
            parts=f.readline().split()
        if not parts or parts[0] != "cpu" or len(parts) < 5:
            return None
        values=[int(x) for x in parts[1:]]
        total=sum(values)
        idle=values[3] + (values[4] if len(values) > 4 else 0)
        return total,idle
    except Exception:
        return None

def resource_snapshot(previous_cpu):
    # Read only kernel pseudo-files/syscall; no subprocess, package or extra request.
    # CPU is calculated from the delta between consecutive heartbeat samples.
    current_cpu=read_cpu_sample()
    if previous_cpu is None or current_cpu is None:
        return None,current_cpu
    try:
        total_delta=current_cpu[0]-previous_cpu[0]
        idle_delta=current_cpu[1]-previous_cpu[1]
        if total_delta <= 0 or idle_delta < 0:
            return None,current_cpu
        cpu=max(0.0,min(100.0,100.0*(total_delta-idle_delta)/total_delta))

        mem={}
        with open("/proc/meminfo","r",encoding="utf-8") as f:
            for line in f:
                if line.startswith(("MemTotal:","MemAvailable:")):
                    key,value=line.split(":",1)
                    mem[key]=int(value.split()[0])*1024
        ram_total=mem.get("MemTotal")
        ram_available=mem.get("MemAvailable")
        if not ram_total or ram_available is None or not (0 <= ram_available <= ram_total):
            return None,current_cpu
        ram_used=ram_total-ram_available

        fs=os.statvfs("/")
        disk_total=int(fs.f_blocks)*int(fs.f_frsize)
        disk_available=int(fs.f_bavail)*int(fs.f_frsize)
        if disk_total <= 0 or not (0 <= disk_available <= disk_total):
            return None,current_cpu
        disk_used=disk_total-disk_available

        return {
            "cpu_percent":round(cpu,1),
            "ram_used_bytes":ram_used,
            "ram_total_bytes":ram_total,
            "disk_used_bytes":disk_used,
            "disk_total_bytes":disk_total,
        },current_cpu
    except Exception:
        return None,current_cpu

def heartbeat_loop():
    # Keep heartbeat independent from China target checks. A slow/unreachable
    # target pool must never delay the 90-second offline detector on the panel.
    #
    # IP policy:
    # 1) use fresh public IP when api.ipify.org works;
    # 2) persist it locally;
    # 3) if ipify is temporarily unavailable, keep sending heartbeat with the
    #    last known IP instead of skipping heartbeat completely.
    cached_ip=load_cached_ip()
    cached_ipv6=load_cached_ipv6()
    previous_cpu=read_cpu_sample()
    while True:
        started=time.time()
        try:
            fresh_ip=public_ip()
            if fresh_ip:
                cached_ip=fresh_ip
                save_cached_ip(fresh_ip)
            elif cached_ip:
                log("heartbeat: public_ip unavailable, using cached IP "+cached_ip)
            else:
                log("heartbeat: public_ip unavailable and no cached IP yet")

            fresh_ipv6=public_ipv6()
            if fresh_ipv6:
                cached_ipv6=fresh_ipv6
                save_cached_ipv6(fresh_ipv6)

            if cached_ip:
                payload={"server_uuid":SERVER_UUID,"ip":cached_ip,"ipv6":cached_ipv6,"traffic_raw_bytes":traffic_raw_bytes(),"local_hint":LOCAL_HINT}
                metrics,previous_cpu=resource_snapshot(previous_cpu)
                if metrics is not None:
                    payload.update(metrics)
                result=api("/api/v1/heartbeat",payload)
                if not result.get("ok", True):
                    log("heartbeat: panel returned non-ok: "+str(result)[:220])
        except Exception as e:
            log("heartbeat error: "+repr(e))
        elapsed=time.time()-started
        time.sleep(max(1,20-elapsed))

threading.Thread(target=heartbeat_loop,name="relay-heartbeat",daemon=True).start()

last_cfg=0.0
last_check={"ipv4":0.0,"ipv6":0.0}
china_cfg={"enabled":False,"mode":"auto","interval":15,"timeout":3,"targets_v4":[],"targets_v6":[]}
preferred={"ipv4":"","ipv6":""}

while True:
    now=time.time()
    if now-last_cfg>=60:
        try:
            q=urllib.parse.urlencode({"server_uuid":SERVER_UUID})
            result=api("/api/v1/china-target/config?"+q)
            if result.get("ok"):
                china_cfg=result
                preferred["ipv4"]=result.get("preferred") or preferred["ipv4"]
                preferred["ipv6"]=result.get("preferred_v6") or preferred["ipv6"]
        except Exception as e:
            log("china config error: "+repr(e))
        last_cfg=now

    interval=max(5,int(china_cfg.get("interval") or 15))
    for family in ("ipv4","ipv6"):
        enabled=bool(china_cfg.get(family+"_enabled"))
        if not enabled or now-last_check[family]<interval:
            continue
        targets=list(china_cfg.get("targets_v6" if family=="ipv6" else "targets_v4") or [])
        pref=preferred[family]
        if pref:
            targets.sort(key=lambda t:0 if f"{t.get('ip')}|{t.get('port')}"==pref else 1)
        reachable=False; latency=None; selected=""; notes=[]
        timeout=max(1,min(10,int(china_cfg.get("timeout") or 3)))
        mode=str(china_cfg.get("mode") or "auto").lower()
        if mode not in ("auto","icmp","tcp"): mode="auto"
        for t in targets:
            ip=str(t.get("ip") or ""); port=int(t.get("port") or 443)
            (ok,ms,note),used_mode=check_one_target(ip,port,timeout,mode)
            key=f"{ip}|{port}"
            if ok:
                reachable=True; latency=ms; selected=key; preferred[family]=key
                notes.append(f"{key}={used_mode}_ok"); break
            notes.append(f"{key}={used_mode}_fail:{note}")
        try:
            api("/api/v1/china-target/report",{
                "server_uuid":SERVER_UUID,"family":family,"reachable":reachable,
                "latency_ms":latency,"target":selected or preferred[family],
                "note":"; ".join(notes)[:300],
            })
        except Exception as e:
            log("china "+family+" report error: "+repr(e))
        last_check[family]=now
    time.sleep(2)
PY
chmod 700 /opt/relay-agent/agent.py

cat > /etc/systemd/system/relay-agent.service <<'EOF'
[Unit]
Description=Relay Manager Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/relay-agent/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now relay-agent
systemctl restart relay-agent

echo "Relay Agent installed successfully"
systemctl --no-pager --full status relay-agent | head -15
"""
    return Response(script, mimetype="text/plain; charset=utf-8")


def clamp_int(value, default, minimum, maximum):
    try:
        number = int(str(value).strip())
    except Exception:
        number = default
    return max(minimum, min(maximum, number))


@app.route("/ssh-keys", methods=["GET","POST"])
@login_required
def ssh_keys_page():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        note=request.form.get("note","").strip()
        key_file=request.files.get("key_file")
        private_text=request.form.get("key_text","")
        public_text=request.form.get("public_key","").strip()
        if not name:
            flash("Vui lòng nhập tên key."); return redirect(url_for("ssh_keys_page"))
        raw=b""
        if key_file and key_file.filename:
            raw=key_file.read()
        elif private_text.strip():
            raw=private_text.encode("utf-8")
        raw=normalize_private_key_bytes(raw)
        if not raw:
            flash("Vui lòng chọn file key hoặc dán Private Key."); return redirect(url_for("ssh_keys_page"))

        filename=uuid.uuid4().hex+".key"
        path=ssh_key_path(filename)
        with open(path,"wb") as f: f.write(raw)
        os.chmod(path,0o600)

        derived,key_error=ssh_public_from_private(path, with_error=True)
        if not derived:
            try: os.remove(path)
            except Exception: pass
            detail=(key_error or "ssh-keygen không đọc được key").replace("\n"," ")[:180]
            flash("Private Key không hợp lệ: "+detail)
            return redirect(url_for("ssh_keys_page"))

        if public_text and normalize_public_key(public_text)!=normalize_public_key(derived):
            try: os.remove(path)
            except Exception: pass
            flash("Public Key không khớp với Private Key."); return redirect(url_for("ssh_keys_page"))

        final_public=public_text or derived
        fp=ssh_fingerprint(path)
        key_type=normalize_public_key(derived).split()[0] if normalize_public_key(derived) else ""
        conn=db()
        try:
            conn.execute("""INSERT INTO ssh_keys(name,filename,fingerprint,note,created_at,public_key,key_type)
                            VALUES(?,?,?,?,?,?,?)""",
                         (name,filename,fp,note,utcnow(),final_public,key_type))
            conn.commit(); log_activity("SSH_KEY_ADD",f"Đã thêm SSH key {name}")
            flash("Đã lưu và xác minh SSH Key.")
        except sqlite3.IntegrityError:
            try: os.remove(path)
            except Exception: pass
            flash("Tên key đã tồn tại.")
        conn.close()
        return redirect(url_for("ssh_keys_page"))

    conn=db()
    keys=conn.execute("""SELECT k.*, (SELECT COUNT(*) FROM servers s WHERE s.ssh_key_id=k.id) used_count
                         FROM ssh_keys k ORDER BY id DESC""").fetchall()
    conn.close()
    return render_template("ssh_keys.html", ssh_keys=keys)

@app.get("/ssh-keys/<int:key_id>/public")
@login_required
def ssh_key_public(key_id):
    conn=db(); row=conn.execute("SELECT public_key FROM ssh_keys WHERE id=?",(key_id,)).fetchone(); conn.close()
    if not row or not row["public_key"]: return "Not found",404
    return Response(row["public_key"]+"\n",mimetype="text/plain")

@app.post("/ssh-keys/<int:key_id>/delete")
@login_required
def ssh_key_delete(key_id):
    conn=db()
    row=conn.execute("SELECT * FROM ssh_keys WHERE id=?",(key_id,)).fetchone()
    used=conn.execute("SELECT COUNT(*) FROM servers WHERE ssh_key_id=?",(key_id,)).fetchone()[0]
    if used:
        conn.close(); flash("Key đang được VPS sử dụng."); return redirect(url_for("ssh_keys_page"))
    if row:
        conn.execute("DELETE FROM ssh_keys WHERE id=?",(key_id,)); conn.commit()
    conn.close()
    if row:
        try: os.remove(ssh_key_path(row["filename"]))
        except Exception: pass
        log_activity("SSH_KEY_DELETE",f"Đã xóa SSH key {row['name']}")
    return redirect(url_for("ssh_keys_page"))

def _clean_local_code(value):
    value=(value or "").strip().upper()
    value=re.sub(r"[^A-Z0-9._-]+","-",value).strip("-._")
    return value[:24]

@app.get("/locals")
@login_required
def locals_page():
    conn=db(); cfg=load_settings()
    raw=conn.execute("SELECT * FROM servers ORDER BY COALESCE(local_code,''),name").fetchall()
    pool_active_ids={int(r["server_id"]) for r in conn.execute("SELECT server_id FROM dns_pool_assignments WHERE state='ACTIVE'").fetchall()}
    family_maps={"A":{},"AAAA":{},"NONE":{}}; family_servers={"A":[],"AAAA":[],"NONE":[]}
    for row in raw:
        d=dict(row); lc=(str(row['local_code'] or '').strip().upper() or 'CHUA-XAC-DINH')
        used=_bytes_to_gib(row['traffic_month_bytes'] or 0)
        limit,limit_source=_server_effective_pool_limit_gb(conn,row)
        fam=str(row['dns_family'] or 'NONE').upper() if 'dns_family' in row.keys() else 'NONE'
        if fam not in ("A","AAAA"): fam="NONE"
        gate=china_dns_gate_family(row,'ipv6' if fam=='AAAA' else 'ipv4',cfg) if fam in ('A','AAAA') else 'ALLOW'
        if gate=='BLOCKED': state='BLOCKED'
        elif str(row['status'] or '').upper()!='ONLINE': state='OFFLINE'
        elif bool(cfg.get('traffic_data_check_enabled',False)) and limit>0 and used>=limit: state='EXHAUSTED'
        elif int(row['id']) in pool_active_ids or int(row['rotation_selected'] or 0)==1 or str(row['cloudflare_record_id'] or '').strip() or str(row['cloudflare_record_id_v6'] or '').strip(): state='ACTIVE'
        else: state='STANDBY'
        d.update(resource_state=state,traffic_gb=used,traffic_limit_gb=limit,traffic_limit_source=limit_source,traffic_pct=min(100,round(used*100/limit)) if limit>0 else 0,local_display=lc,dns_family_display=fam)
        family_servers[fam].append(d)
        b=family_maps[fam].setdefault(lc,{'local_code':lc,'dns_family':fam,'total_count':0,'ACTIVE':0,'STANDBY':0,'EXHAUSTED':0,'OFFLINE':0,'BLOCKED':0,'traffic_gb':0.0})
        b['total_count']+=1;b[state]+=1;b['traffic_gb']+=used
    def _sorted_local_rows(m):
        return sorted(m.values(),key=lambda x:(x['local_code']=='CHUA-XAC-DINH',x['local_code']))
    locals_v4=_sorted_local_rows(family_maps["A"]); locals_v6=_sorted_local_rows(family_maps["AAAA"]); locals_none=_sorted_local_rows(family_maps["NONE"])
    conn.close()
    return render_template("locals.html",locals_v4=locals_v4,locals_v6=locals_v6,locals_none=locals_none,servers_v4=family_servers["A"],servers_v6=family_servers["AAAA"],servers_none=family_servers["NONE"])

@app.post("/servers/<int:server_id>/dns-family")
@login_required
def server_dns_family(server_id):
    family=str(request.form.get("dns_family") or "NONE").upper().strip()
    if family not in ("A","AAAA","NONE"):
        flash("Loại DNS không hợp lệ.")
        return redirect(request.referrer or url_for("servers_page"))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    srv=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    if not srv:
        conn.close(); abort(404)
    old=str(srv["dns_family"] or "NONE").upper()
    if _server_group_cycle_busy(conn,srv):
        conn.close(); flash("Chưa thể đổi DNS Family: Controller của Group đang ở giữa chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(request.referrer or url_for("servers_page"))
    grp=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(srv["group_name"] or "Default",)).fetchone()
    if grp and int(grp["pool_dns_family_managed"] or 0)==1:
        managed_family=str(grp["pool_dns_family"] or "NONE").upper()
        conn.close()
        flash(f"DNS Pool Family của VPS này đang do Group {srv['group_name'] or 'Default'} quản lý ({managed_family}). Hãy đổi tại Nhóm VPS.")
        return redirect(request.referrer or url_for("servers_page"))
    assignment=conn.execute("SELECT a.*,p.name pool_name FROM dns_pool_assignments a JOIN dns_pools p ON p.id=a.pool_id WHERE a.server_id=? LIMIT 1",(server_id,)).fetchone()
    if assignment:
        conn.close()
        flash("VPS đang được DNS Pool sử dụng. Hãy thay VPS khỏi Pool trước rồi mới chuyển IPv4/IPv6.")
        return redirect(request.referrer or url_for("servers_page"))
    if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone():
        conn.close(); flash("VPS còn DNS ownership dự phòng đang chờ reconcile; chưa thể đổi A/AAAA/NONE.")
        return redirect(request.referrer or url_for("servers_page"))
    handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
        AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone()
    if handoff:
        conn.close(); flash("VPS đang tham gia DNS Pool handoff. Hãy chờ handoff hoàn tất trước khi đổi A/AAAA/NONE.")
        return redirect(request.referrer or url_for("servers_page"))
    _update_server_dns_family(conn,server_id,family,"DNS family vừa đổi thủ công - chờ China Check mới")
    conn.commit(); conn.close()
    log_activity("DNS_FAMILY_CHANGE",f"{srv['name']}: {old} -> {family}","INFO",server_id)
    flash(f"Đã chuyển {srv['name']} sang {family}.")
    return redirect(request.referrer or url_for("servers_page"))

@app.post("/servers/<int:server_id>/traffic-limit")
@login_required
def set_server_traffic_limit(server_id):
    raw=(request.form.get("traffic_limit_override_gb") or "").strip()
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    if not row:
        conn.close(); flash("VPS không tồn tại."); return redirect(request.referrer or url_for("servers_page"))
    if _server_group_cycle_busy(conn,row):
        conn.close(); flash("Chưa thể đổi ngưỡng Traffic: Controller của Group đang ở giữa chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(request.referrer or url_for("servers_page"))
    value=None
    if raw:
        try:
            value=float(raw)
            if value<=0 or value>100000: raise ValueError()
        except Exception:
            conn.close(); flash("Ngưỡng traffic VPS không hợp lệ."); return redirect(request.referrer or url_for("servers_page"))
    conn.execute("UPDATE servers SET traffic_limit_override_gb=?,updated_at=? WHERE id=?",(value,utcnow(),server_id))
    conn.commit(); conn.close()
    log_activity("TRAFFIC_LIMIT",f"{row['name']}: traffic limit -> {value if value is not None else 'INHERIT'} GB","INFO",server_id)
    flash(f"Đã cập nhật ngưỡng traffic cho {row['name']}.")
    return redirect(request.referrer or url_for("servers_page"))


@app.post("/servers/<int:server_id>/local")
@login_required
def server_set_local(server_id):
    code=_clean_local_code(request.form.get("local_code"))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    if not row:
        conn.close(); flash("VPS không tồn tại."); return redirect(url_for("locals_page"))
    if _server_group_cycle_busy(conn,row):
        conn.close(); flash("Chưa thể đổi Local: Controller của Group đang ở giữa chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(request.referrer or url_for("locals_page"))
    assignment=conn.execute("""SELECT p.name AS pool_name FROM dns_pool_assignments a
        JOIN dns_pools p ON p.id=a.pool_id WHERE a.server_id=? LIMIT 1""",(server_id,)).fetchone()
    if assignment:
        conn.close()
        flash(f"Không thể đổi Local: VPS đang thuộc DNS Pool {assignment['pool_name']}. Hãy thay/tháo VPS khỏi Pool trước.")
        return redirect(request.referrer or url_for("locals_page"))
    if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone():
        conn.close(); flash("Không thể đổi Local: VPS còn DNS ownership dự phòng đang chờ reconcile.")
        return redirect(request.referrer or url_for("locals_page"))
    handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
        AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone()
    if handoff:
        conn.close(); flash("Không thể đổi Local: VPS đang tham gia DNS Pool handoff.")
        return redirect(request.referrer or url_for("locals_page"))
    conn.execute("UPDATE servers SET local_code=?,local_source='manual',local_updated_at=?,updated_at=? WHERE id=?",
                 (code or None,utcnow(),utcnow(),server_id))
    conn.commit(); conn.close()
    log_activity("LOCAL_SET",f"{row['name']}: Local -> {code or 'CHƯA XÁC ĐỊNH'}","INFO",server_id)
    flash(f"Đã cập nhật Local cho {row['name']}.")
    return redirect(request.referrer or url_for("locals_page"))


def _dns_pool_stats(conn,pool):
    """UI stats derived only from new DNS Pool ownership, never legacy record IDs."""
    selected=[r["local_code"] for r in conn.execute("SELECT local_code FROM dns_pool_locals WHERE pool_id=? ORDER BY local_code",(pool["id"],)).fetchall()]
    settings=load_settings()
    allocations=[]
    globally_assigned={int(r["server_id"]) for r in conn.execute("SELECT server_id FROM dns_pool_assignments").fetchall()}
    unattached_reserved={int(r["server_id"]) for r in conn.execute("SELECT server_id FROM dns_pool_orphan_records WHERE server_id IS NOT NULL").fetchall()}
    for lc in selected:
        slot_row=conn.execute("SELECT active_slots FROM dns_pool_locals WHERE pool_id=? AND local_code=?",(pool["id"],lc)).fetchone()
        slots=max(1,int(slot_row["active_slots"] or 1)) if slot_row else 1
        rows=conn.execute("""SELECT * FROM servers WHERE COALESCE(group_name,'Default')=? AND UPPER(COALESCE(local_code,''))=? ORDER BY id""",
                          (pool["source_group"],lc)).fetchall()
        total=len(rows); online=sum(1 for r in rows if r["status"]=='ONLINE')
        active_ids={int(r["server_id"]) for r in conn.execute("""SELECT server_id FROM dns_pool_assignments
            WHERE pool_id=? AND local_code=? AND state='ACTIVE'""",(pool["id"],lc)).fetchall()}
        active=[r for r in rows if int(r["id"]) in active_ids]
        unavailable=[]; standby=[]; quota_exhausted=[]; offline=[]; blocked=[]
        for r in rows:
            sid=int(r["id"]); ok,reason=_pool_server_eligible(r,pool,settings)
            if reason=="OFFLINE": offline.append(r)
            elif reason=="EXHAUSTED": quota_exhausted.append(r)
            elif reason in ("IPV4_BLOCKED","IPV6_BLOCKED"): blocked.append(r)
            reserved=(sid in globally_assigned or sid in unattached_reserved)
            if not ok or (reserved and sid not in active_ids):
                unavailable.append(r)
            elif sid not in active_ids:
                standby.append(r)
        allocations.append({"local_code":lc,"slots":slots,"total":total,"online":online,
                            "active_count":len(active),"standby_count":len(standby),
                            "quota_exhausted_count":len(quota_exhausted),"offline_count":len(offline),
                            "blocked_count":len(blocked),"unavailable_count":len(unavailable),
                            "active":active,"standby":standby[:5]})
    return allocations

@app.route("/dns-pools",methods=["GET","POST"])
@login_required
def dns_pools_page():
    conn=db()
    if request.method=='POST':
        group=request.form.get('source_group','Default').strip() or 'Default'
        try: ttl=max(60,min(86400,int(request.form.get('ttl','60') or 60)))
        except Exception: ttl=60
        try: limit=max(0.1,float(request.form.get('traffic_limit_gb','2000') or 2000))
        except Exception: limit=980.0
        try: cf_domain_id=int(request.form.get('cf_domain_id') or 0) or None
        except Exception: cf_domain_id=None
        domain=None
        if cf_domain_id:
            domain=conn.execute("SELECT * FROM cf_domains WHERE id=? AND enabled=1",(cf_domain_id,)).fetchone()
            if not domain:
                conn.close(); flash('Tên miền Cloudflare không tồn tại hoặc đang tắt.'); return redirect(url_for('dns_pools_page'))
        try:
            name=_pool_hostname_for_domain(request.form.get('name',''), domain['zone_name'] if domain else '')
        except ValueError as e:
            conn.close(); flash(str(e)); return redirect(url_for('dns_pools_page'))
        grp_row=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(group,)).fetchone()
        if not grp_row:
            conn.close(); flash('Nhóm nguồn không tồn tại.'); return redirect(url_for('dns_pools_page'))
        now=utcnow()
        dns_family=str(request.form.get("dns_family") or "A").upper()
        if dns_family not in ("A","AAAA"): dns_family="A"
        if int(grp_row["pool_dns_family_managed"] or 0)==1:
            group_family=str(grp_row["pool_dns_family"] or "NONE").upper()
            if group_family!=dns_family:
                conn.close(); flash(f'Không thể tạo Pool {dns_family}: Group {group} đang quản lý DNS Pool Family={group_family}.')
                return redirect(url_for('dns_pools_page'))
        try:
            cur=conn.execute("""INSERT INTO dns_pools(name,source_group,enabled,ipv4_enabled,ipv6_enabled,ttl,traffic_limit_gb,rotation_enabled,control_enabled,note,created_at,updated_at,cf_domain_id,dns_family)
                               VALUES(?,?,?,?,?,?,?,?,0,?,?,?,?,?)""",
                (name,group,1,1 if dns_family=="A" else 0,1 if dns_family=="AAAA" else 0,
                 ttl,limit,1 if request.form.get('rotation_enabled')=='on' else 0,request.form.get('note','').strip(),now,now,cf_domain_id,dns_family))
            pool_id=cur.lastrowid
            for raw in request.form.getlist('locals'):
                lc=_clean_local_code(raw)
                if lc:
                    try: slots=max(1,min(100,int(request.form.get(f'slots_{lc}','2') or 2)))
                    except Exception: slots=2
                    conn.execute("INSERT OR REPLACE INTO dns_pool_locals(pool_id,local_code,active_slots) VALUES(?,?,?)",(pool_id,lc,slots))
            conn.commit(); flash('Đã tạo DNS Pool. Cấu hình Cloudflare đã liên kết nhưng Controller vẫn TẮT an toàn.')
        except sqlite3.IntegrityError:
            flash('Hostname DNS Pool đã tồn tại.')
        finally: conn.close()
        return redirect(url_for('dns_pools_page'))
    pools=[dict(r) for r in conn.execute("""SELECT p.*,d.zone_name AS cf_zone_name,d.last_test_status AS cf_test_status
        FROM dns_pools p LEFT JOIN cf_domains d ON d.id=p.cf_domain_id ORDER BY p.enabled DESC,p.id DESC""").fetchall()]
    groups=conn.execute("SELECT name FROM vps_groups ORDER BY name").fetchall()
    cf_domains=[dict(r) for r in conn.execute("SELECT id,zone_name,enabled,is_default,last_test_status FROM cf_domains WHERE enabled=1 ORDER BY is_default DESC,zone_name").fetchall()]
    local_rows=conn.execute("""SELECT COALESCE(group_name,'Default') group_name,UPPER(local_code) local_code,COUNT(*) cnt
                               FROM servers WHERE local_code IS NOT NULL AND TRIM(local_code)<>''
                               GROUP BY COALESCE(group_name,'Default'),UPPER(local_code) ORDER BY group_name,local_code""").fetchall()
    group_locals={}
    for r in local_rows: group_locals.setdefault(r['group_name'],[]).append(dict(r))
    for p in pools:
        p['allocations']=_dns_pool_stats(conn,p)
        p['local_count']=len(p['allocations'])
        p['active_total']=sum(x['active_count'] for x in p['allocations'])
        p['standby_total']=sum(x['standby_count'] for x in p['allocations'])
        p['error_total']=sum(x['unavailable_count'] for x in p['allocations'])
        p['slot_total']=sum(x['slots'] for x in p['allocations'])
    selected_id=request.args.get('pool',type=int)
    selected=next((p for p in pools if p['id']==selected_id),None) if selected_id else None
    overview={'total_pools':len(pools),'enabled_pools':sum(1 for p in pools if int(p.get('enabled') or 0)),
              'rotation_pools':sum(1 for p in pools if int(p.get('rotation_enabled') or 0)),
              'active_total':sum(int(p.get('active_total') or 0) for p in pools),
              'standby_total':sum(int(p.get('standby_total') or 0) for p in pools)}
    overview['enabled_percent']=round((overview['enabled_pools']*100/overview['total_pools']) if overview['total_pools'] else 0)
    conn.close()
    return render_template('dns_pools.html',pools=pools,selected=selected,groups=groups,group_locals=group_locals,overview=overview,cf_domains=cf_domains)

@app.post("/dns-pools/<int:pool_id>/edit")
@login_required
def dns_pool_edit(pool_id):
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    row=conn.execute("SELECT * FROM dns_pools WHERE id=?",(pool_id,)).fetchone()
    if not row:
        conn.close(); flash('DNS Pool không tồn tại.'); return redirect(url_for('dns_pools_page'))
    if int(row['control_enabled'] or 0):
        conn.close(); flash('Hãy tắt DNS Pool Controller trước khi đổi cấu hình Pool.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    if _active_pool_cycle_lease(conn,pool_id=pool_id):
        conn.close(); flash('Controller vừa được tắt nhưng chu kỳ DNS trước vẫn đang kết thúc. Hãy chờ rồi sửa Pool.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    group=request.form.get('source_group','Default').strip() or 'Default'
    if not conn.execute("SELECT 1 FROM vps_groups WHERE name=?",(group,)).fetchone():
        conn.close(); flash('Nhóm nguồn không tồn tại.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    try: cf_domain_id=int(request.form.get('cf_domain_id') or 0) or None
    except Exception: cf_domain_id=None
    domain=conn.execute("SELECT * FROM cf_domains WHERE id=? AND enabled=1",(cf_domain_id,)).fetchone() if cf_domain_id else None
    if cf_domain_id and not domain:
        conn.close(); flash('Tên miền Cloudflare không tồn tại hoặc đang tắt.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    try:
        name=_pool_hostname_for_domain(request.form.get('name',''),domain['zone_name'] if domain else '')
        ttl=max(60,min(86400,int(request.form.get('ttl','60') or 60)))
        limit=max(0.1,float(request.form.get('traffic_limit_gb','2000') or 2000))
    except (ValueError,TypeError) as e:
        conn.close(); flash(str(e)); return redirect(url_for('dns_pools_page',pool=pool_id))
    dns_family=str(request.form.get("dns_family") or row["dns_family"] or "A").upper().strip()
    if dns_family not in ("A","AAAA"):
        conn.close(); flash('Loại DNS Pool không hợp lệ.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    grp_policy=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(group,)).fetchone()
    if grp_policy and int(grp_policy["pool_dns_family_managed"] or 0)==1:
        group_family=str(grp_policy["pool_dns_family"] or "NONE").upper()
        if group_family!=dns_family:
            conn.close(); flash(f'Không thể lưu Pool {dns_family}: Group {group} đang quản lý DNS Pool Family={group_family}.'); return redirect(url_for('dns_pools_page',pool=pool_id))
    old_locals={str(r['local_code']).upper() for r in conn.execute("SELECT local_code FROM dns_pool_locals WHERE pool_id=?",(pool_id,)).fetchall()}
    requested_locals=set()
    requested_slots={}
    for raw in request.form.getlist('locals'):
        lc=_clean_local_code(raw)
        if not lc: continue
        requested_locals.add(lc)
        try: requested_slots[lc]=max(1,min(100,int(request.form.get(f'slots_{lc}','2') or 2)))
        except Exception: requested_slots[lc]=2
    assigned=conn.execute("SELECT 1 FROM dns_pool_assignments WHERE pool_id=? LIMIT 1",(pool_id,)).fetchone()
    unattached=conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE pool_id=? LIMIT 1",(pool_id,)).fetchone()
    handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE pool_id=?
        AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(pool_id,)).fetchone()
    # Hostname / Zone / Group / family remain structural and cannot change while
    # Relay Manager still owns DNS. Local membership and slot counts are different:
    # they are desired-state configuration and are reconciled safely by the
    # controller.
    structural_changed=(
        name!=str(row['name'] or '') or group!=str(row['source_group'] or 'Default') or
        (cf_domain_id or None)!=(row['cf_domain_id'] or None) or
        dns_family!=str(row['dns_family'] or 'A').upper()
    )
    if (assigned or unattached or handoff) and structural_changed:
        conn.close()
        flash('Pool đang có VPS assignment/handoff. Không được đổi Hostname, Cloudflare Domain, Group hoặc A/AAAA cho tới khi Pool được tháo sạch an toàn.')
        return redirect(url_for('dns_pools_page',pool=pool_id))

    # Do not edit Local/slot topology while an unfinished handoff or unattached
    # ownership exists. This prevents the desired topology from moving underneath
    # an in-flight Make-Before-Break operation.
    if (unattached or handoff) and requested_locals!=old_locals:
        conn.close()
        flash('Pool đang có DNS handoff/ownership chờ xử lý. Hãy chờ hoàn tất trước khi đổi Local.')
        return redirect(url_for('dns_pools_page',pool=pool_id))
    try:
        conn.execute("""UPDATE dns_pools SET name=?,source_group=?,ipv4_enabled=?,ipv6_enabled=?,ttl=?,traffic_limit_gb=?,
                     rotation_enabled=?,note=?,cf_domain_id=?,dns_family=?,updated_at=? WHERE id=?""",
                     (name,group,1 if dns_family=='A' else 0,1 if dns_family=='AAAA' else 0,
                      ttl,limit,1 if request.form.get('rotation_enabled')=='on' else 0,request.form.get('note','').strip(),cf_domain_id,dns_family,utcnow(),pool_id))
        conn.execute("DELETE FROM dns_pool_locals WHERE pool_id=?",(pool_id,))
        for lc in sorted(requested_locals):
            conn.execute("INSERT INTO dns_pool_locals(pool_id,local_code,active_slots) VALUES(?,?,?)",(pool_id,lc,requested_slots[lc]))
        conn.commit(); flash('Đã cập nhật DNS Pool. Không có bản ghi Cloudflare nào bị thay đổi.')
    except sqlite3.IntegrityError:
        flash('Hostname DNS Pool đã được Pool khác sử dụng.')
    finally: conn.close()
    return redirect(url_for('dns_pools_page',pool=pool_id))

@app.post("/dns-pools/<int:pool_id>/controller")
@login_required
def dns_pool_controller_toggle(pool_id):
    action=str(request.form.get("action") or "").strip().lower()
    if action not in ("enable","disable"):
        flash("Thao tác Controller không hợp lệ.")
        return redirect(url_for("dns_pools_page",pool=pool_id))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    pool=conn.execute("SELECT * FROM dns_pools WHERE id=?",(pool_id,)).fetchone()
    if not pool:
        conn.rollback(); conn.close(); abort(404)
    if action=="enable":
        if _active_pool_cycle_lease(conn, pool_id=pool_id):
            conn.rollback()
            conn.close()
            flash("Pool đang được xử lý DNS; chưa thể bật Controller.")
            return redirect(url_for("dns_pools_page", pool=pool_id))
        if not pool["cf_domain_id"]:
            conn.close(); flash("Không thể bật Controller: DNS Pool chưa chọn Cloudflare Domain.")
            return redirect(url_for("dns_pools_page",pool=pool_id))
        if str(pool["dns_family"] or "").upper() not in ("A","AAAA"):
            conn.close(); flash("Không thể bật Controller: family của Pool không hợp lệ.")
            return redirect(url_for("dns_pools_page",pool=pool_id))
        grp_policy=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(pool["source_group"] or "Default",)).fetchone()
        if grp_policy and int(grp_policy["pool_dns_family_managed"] or 0)==1:
            group_family=str(grp_policy["pool_dns_family"] or "NONE").upper()
            if group_family not in ("A","AAAA") or group_family!=str(pool["dns_family"] or "A").upper():
                conn.close(); flash(f"Không thể bật Controller: Group {pool['source_group'] or 'Default'} đang quản lý DNS Pool Family={group_family}, không khớp Pool {str(pool['dns_family'] or 'A').upper()}.")
                return redirect(url_for("dns_pools_page",pool=pool_id))
        if not conn.execute("SELECT 1 FROM dns_pool_locals WHERE pool_id=? LIMIT 1",(pool_id,)).fetchone():
            conn.close(); flash("Không thể bật Controller: DNS Pool chưa chọn Local.")
            return redirect(url_for("dns_pools_page",pool=pool_id))
        domain=conn.execute("SELECT 1 FROM cf_domains WHERE id=? AND enabled=1",(pool["cf_domain_id"],)).fetchone()
        if not domain:
            conn.close(); flash("Không thể bật Controller: Cloudflare Domain đang tắt hoặc không tồn tại.")
            return redirect(url_for("dns_pools_page",pool=pool_id))
        conn.execute("UPDATE dns_pools SET control_enabled=1,updated_at=? WHERE id=?",(utcnow(),pool_id))
        conn.commit(); conn.close()
        log_activity("DNS_POOL_CONTROLLER",f"{pool['name']}: Controller ON","INFO")
        flash(f"Đã bật Controller cho {pool['name']}.")
    else:
        conn.execute("UPDATE dns_pools SET control_enabled=0,updated_at=? WHERE id=?",(utcnow(),pool_id))
        conn.commit(); conn.close()
        log_activity("DNS_POOL_CONTROLLER",f"{pool['name']}: Controller OFF","INFO")
        flash(f"Đã tắt Controller cho {pool['name']}. DNS hiện có được giữ nguyên.")
    return redirect(url_for("dns_pools_page",pool=pool_id))


@app.post("/dns-pools/<int:pool_id>/family")
@login_required
def dns_pool_family(pool_id):
    family=str(request.form.get("dns_family") or "").upper().strip()
    if family not in ("A","AAAA"):
        flash("Loại DNS Pool không hợp lệ.")
        return redirect(url_for("dns_pools_page",pool=pool_id))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    pool=conn.execute("SELECT * FROM dns_pools WHERE id=?",(pool_id,)).fetchone()
    if not pool:
        conn.close()
        abort(404)
    if int(pool["control_enabled"] or 0):
        conn.close(); flash("Hãy tắt Controller trước khi đổi IPv4/IPv6 của DNS Pool.")
        return redirect(url_for("dns_pools_page",pool=pool_id))
    if _active_pool_cycle_lease(conn,pool_id=pool_id):
        conn.close(); flash("Controller vừa được tắt nhưng chu kỳ DNS trước vẫn đang kết thúc. Hãy chờ rồi thử lại.")
        return redirect(url_for("dns_pools_page",pool=pool_id))
    grp_policy=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(pool["source_group"] or "Default",)).fetchone()
    if grp_policy and int(grp_policy["pool_dns_family_managed"] or 0)==1:
        group_family=str(grp_policy["pool_dns_family"] or "NONE").upper()
        if group_family!=family:
            conn.close(); flash(f"Không thể đổi Pool sang {family}: Group đang quản lý DNS Pool Family={group_family}.")
            return redirect(url_for("dns_pools_page",pool=pool_id))
    active_handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs
        WHERE pool_id=? AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(pool_id,)).fetchone()
    if active_handoff:
        conn.close()
        flash("DNS Pool đang thay VPS. Hãy chờ handoff hoàn tất rồi mới đổi IPv4/IPv6.","error")
        return redirect(url_for("dns_pools_page"))
    assigned=conn.execute(
        "SELECT COUNT(*) AS c FROM dns_pool_assignments WHERE pool_id=?",
        (pool_id,)
    ).fetchone()["c"]
    unattached=conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE pool_id=? LIMIT 1",(pool_id,)).fetchone()
    if assigned or unattached:
        conn.close()
        flash("DNS Pool còn VPS assignment hoặc DNS ownership dự phòng. Hãy reconcile/tháo sạch trước khi đổi IPv4/IPv6.")
        return redirect(url_for("dns_pools_page",pool=pool_id))
    conn.execute("""UPDATE dns_pools
        SET dns_family=?,ipv4_enabled=?,ipv6_enabled=?,updated_at=? WHERE id=?""",
        (family,1 if family=="A" else 0,1 if family=="AAAA" else 0,utcnow(),pool_id))
    conn.commit()
    conn.close()
    log_activity("DNS_POOL_FAMILY",f"{pool['name']}: -> {family}","INFO")
    flash(f"Đã chuyển DNS Pool {pool['name']} sang {family}.")
    return redirect(url_for("dns_pools_page",pool=pool_id))

@app.post("/dns-pools/<int:pool_id>/delete")
@login_required
def dns_pool_delete(pool_id):
    # Delete only records whose ownership is proven by this Pool.
    # Never hold a SQLite write transaction across Cloudflare requests.
    conn = db()
    delete_token = None
    try:
        # Serialize delete with Controller/edit routes.
        conn.execute("BEGIN IMMEDIATE")
        pool = conn.execute(
            "SELECT * FROM dns_pools WHERE id=?", (pool_id,)
        ).fetchone()

        if not pool:
            flash("DNS Pool không tồn tại.")
            return redirect(url_for("dns_pools_page"))

        if int(pool["control_enabled"] or 0):
            flash("Hãy tắt Controller trước khi xóa Pool.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        if _active_pool_cycle_lease(conn, pool_id=pool_id):
            flash("Controller vẫn đang kết thúc chu kỳ; hãy thử lại.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        # Reject duplicate deletion requests, including same-process requests.
        existing_lease = conn.execute(
            "SELECT token FROM dns_pool_cycle_leases WHERE pool_id=?",
            (pool_id,)
        ).fetchone()
        if existing_lease:
            conn.rollback()
            flash("Pool đang có thao tác DNS khác; không thể xóa đồng thời.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        # Publish an exclusive Pool lease before any Cloudflare call.
        delete_token = secrets.token_hex(12)
        now = utcnow()
        conn.execute(
            """INSERT INTO dns_pool_cycle_leases
               (pool_id,source_group,owner_pid,owner_start_ticks,
                token,started_at,updated_at)
               VALUES(?,?,?,?,?,?,?)""",
            (pool_id, str(pool["source_group"] or "Default"),
             os.getpid(), _proc_start_ticks(os.getpid()),
             delete_token, now, now)
        )
        conn.commit()

        if not dns_delete_allowed():
            flash("DNS Freeze đang bật; không thể xóa Pool.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        pending = conn.execute(
            """SELECT 1 FROM dns_pool_handoffs
               WHERE pool_id=?
               AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR')
               LIMIT 1""", (pool_id,)
        ).fetchone()

        if pending:
            flash("Pool còn handoff chưa hoàn tất; không thể xóa an toàn.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        orphan = conn.execute(
            "SELECT 1 FROM dns_pool_orphan_records WHERE pool_id=? LIMIT 1",
            (pool_id,)
        ).fetchone()

        if orphan:
            flash("Pool còn DNS orphan chưa xử lý; không thể xóa an toàn.")
            return redirect(url_for("dns_pools_page", pool=pool_id))

        assignments = conn.execute(
            "SELECT * FROM dns_pool_assignments WHERE pool_id=? ORDER BY id",
            (pool_id,)
        ).fetchall()

        cf_cfg, zid = (None, None)
        if any(a["record_id_a"] or a["record_id_aaaa"] for a in assignments):
            cf_cfg, zid = _pool_cf_runtime(conn, pool)

        for assignment in assignments:
            # This helper verifies hostname, type, content and CF deletion.
            _pool_delete_assignment_records(conn, cf_cfg, zid, assignment)

            fresh = conn.execute(
                """SELECT record_id_a,record_id_aaaa
                   FROM dns_pool_assignments WHERE id=? AND pool_id=?""",
                (assignment["id"], pool_id)
            ).fetchone()

            if not fresh or fresh["record_id_a"] is not None or fresh["record_id_aaaa"] is not None:
                raise RuntimeError(
                    "DNS assignment chưa xác nhận tháo hoàn toàn."
                )

            conn.execute(
                """DELETE FROM dns_pool_assignments
                   WHERE id=? AND pool_id=?
                   AND record_id_a IS NULL
                   AND record_id_aaaa IS NULL""",
                (assignment["id"], pool_id)
            )
            conn.commit()

        # Final structural check and deletion.
        conn.execute("BEGIN IMMEDIATE")
        latest = conn.execute(
            "SELECT * FROM dns_pools WHERE id=?", (pool_id,)
        ).fetchone()

        if not latest or int(latest["control_enabled"] or 0):
            raise RuntimeError("Trạng thái Pool đã thay đổi; dừng xóa.")

        lease = conn.execute(
            "SELECT token FROM dns_pool_cycle_leases WHERE pool_id=?",
            (pool_id,)
        ).fetchone()
        if not lease or lease["token"] != delete_token:
            raise RuntimeError("Đã mất khóa xóa Pool; dừng thao tác.")

        remaining = conn.execute(
            "SELECT 1 FROM dns_pool_assignments WHERE pool_id=? LIMIT 1",
            (pool_id,)
        ).fetchone()
        orphan = conn.execute(
            "SELECT 1 FROM dns_pool_orphan_records WHERE pool_id=? LIMIT 1",
            (pool_id,)
        ).fetchone()
        pending = conn.execute(
            """SELECT 1 FROM dns_pool_handoffs
               WHERE pool_id=?
               AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR')
               LIMIT 1""", (pool_id,)
        ).fetchone()

        if remaining or orphan or pending:
            raise RuntimeError("Pool vẫn còn ownership hoặc handoff.")

        conn.execute(
            "DELETE FROM dns_pool_locals WHERE pool_id=?", (pool_id,)
        )
        conn.execute(
            "DELETE FROM dns_pools WHERE id=?", (pool_id,)
        )
        conn.execute(
            "DELETE FROM dns_pool_cycle_leases WHERE pool_id=? AND token=?",
            (pool_id, delete_token)
        )
        conn.commit()
        delete_token = None

        log_activity(
            "DNS_POOL_DELETE",
            f"Đã tháo DNS Cloudflare và xóa DNS Pool {pool['name']}"
        )
        flash("Đã xóa DNS Cloudflare thuộc Pool và xóa cấu hình Pool.")

    except Exception as e:
        conn.rollback()
        flash(f"Không thể xóa DNS Pool an toàn: {e}")
    finally:
        if delete_token:
            try:
                conn.rollback()
                conn.execute(
                    "DELETE FROM dns_pool_cycle_leases WHERE pool_id=? AND token=?",
                    (pool_id, delete_token)
                )
                conn.commit()
            except Exception:
                conn.rollback()
        conn.close()

    return redirect(url_for("dns_pools_page"))

# ---------------- Cloudflare multi-domain registry (V8.9.9.26) ----------------

def cloudflare_list_records_for_name(cfg, zid, hostname, record_type, timeout=15):
    """List every exact A/AAAA record for one hostname; errors fail closed."""
    hostname=str(hostname or "").strip().rstrip(".")
    record_type=str(record_type or "").strip().upper()
    if record_type not in ("A","AAAA"):
        raise ValueError("record_type chỉ hỗ trợ A/AAAA")
    if not hostname:
        return []
    out=[]
    page=1
    while True:
        try:
            r=requests.get(
                f"https://api.cloudflare.com/client/v4/zones/{zid}/dns_records",
                headers=cf_headers(cfg["cf_token"]),
                params={"type":record_type,"name":hostname,"per_page":100,"page":page},
                timeout=timeout
            )
        except requests.RequestException as exc:
            raise CloudflareLookupError(f"Cloudflare LIST network lỗi: {exc}")
        try:
            data=r.json()
        except Exception as exc:
            raise CloudflareLookupError(f"Cloudflare LIST JSON lỗi: {exc}")
        if not r.ok or not data.get("success"):
            raise CloudflareLookupError(f"Cloudflare LIST lỗi: {data}")
        batch=[
            rec for rec in (data.get("result") or [])
            if str(rec.get("type") or "").upper()==record_type
            and str(rec.get("name") or "").rstrip(".").lower()==hostname.lower()
        ]
        out.extend(batch)
        info=data.get("result_info") or {}
        total_pages=int(info.get("total_pages") or 1)
        if page>=total_pages:
            break
        page+=1
        if page>10000:
            raise CloudflareLookupError("Cloudflare LIST pagination vượt giới hạn an toàn")
    return out




@app.route('/cloudflare-domains',methods=['GET','POST'])
@login_required
def cloudflare_domains_page():
    if request.method=='POST':
        try:
            zone=_clean_zone_name(request.form.get('zone_name',''))
            token=request.form.get('api_token','').strip()
            if not token: raise ValueError('Vui lòng nhập Cloudflare API Token.')
            zid=cloudflare_zone_id_for(token,zone)
            ttl=max(60,min(86400,int(request.form.get('ttl','60') or 60)))
            conn=db(); has_default=conn.execute("SELECT 1 FROM cf_domains WHERE is_default=1 LIMIT 1").fetchone()
            now=utcnow()
            conn.execute("""INSERT INTO cf_domains(zone_name,api_token_enc,proxied,ttl,enabled,is_default,last_test_status,last_test_message,last_test_at,created_at,updated_at)
                          VALUES(?,?,?, ?,1,?,'OK',?,?,?,?)""",
                         (zone,encrypt_text(token),1 if request.form.get('proxied')=='on' else 0,ttl,0 if has_default else 1,
                          f'Kết nối OK - Zone ID {zid}',now,now,now))
            conn.commit(); conn.close(); flash(f'Đã thêm {zone} và kiểm tra API Cloudflare thành công.')
        except sqlite3.IntegrityError:
            try: conn.close()
            except Exception: pass
            flash('Tên miền này đã tồn tại trong Relay Manager.')
        except Exception as e:
            flash(f'Không thêm tên miền: {e}')
        return redirect(url_for('cloudflare_domains_page'))
    conn=db(); rows=[dict(r) for r in conn.execute("""SELECT d.*,
        (SELECT COUNT(*) FROM dns_pools p WHERE p.cf_domain_id=d.id) AS pool_count
        FROM cf_domains d ORDER BY d.is_default DESC,d.enabled DESC,d.zone_name""").fetchall()]; conn.close()
    for r in rows:
        r['token_saved']=bool(r.get('api_token_enc')); r.pop('api_token_enc',None)
    return render_template('cloudflare_domains.html',domains=rows)

@app.post('/cloudflare-domains/<int:domain_id>/edit')
@login_required
def cloudflare_domain_edit(domain_id):
    conn=db(); row=conn.execute("SELECT * FROM cf_domains WHERE id=?",(domain_id,)).fetchone()
    if not row:
        conn.close(); flash('Tên miền không tồn tại.'); return redirect(url_for('cloudflare_domains_page'))
    try:
        zone=_clean_zone_name(request.form.get('zone_name',''))
        old_zone=str(row['zone_name'] or '').strip().lower().rstrip('.')
        token=request.form.get('api_token','').strip() or decrypt_text(row['api_token_enc'])
        if not token: raise ValueError('API Token không hợp lệ.')
        zid=cloudflare_zone_id_for(token,zone)
        ttl=max(60,min(86400,int(request.form.get('ttl','60') or 60)))

        # Zone rename is configuration-only Make-Safe: linked Pool hostnames are
        # rewritten by suffix, but Cloudflare records are never touched here.
        # Serialize the final linked-Pool safety checks with Controller enable.
        conn.execute("BEGIN IMMEDIATE")
        linked=conn.execute("SELECT id,name,control_enabled FROM dns_pools WHERE cf_domain_id=? ORDER BY id",(domain_id,)).fetchall()
        rename_plan=[]
        linked_ids=[int(x['id']) for x in linked]
        requested_enabled=(request.form.get('enabled')=='on')
        if linked_ids and (not requested_enabled or zone!=old_zone):
            active_cycle=_active_pool_cycle_lease(conn,cf_domain_id=domain_id)
            if active_cycle:
                raise ValueError('Không thể tắt/đổi Zone: một DNS Pool liên kết vẫn đang ở giữa chu kỳ Controller. Hãy chờ chu kỳ kết thúc.')
        if linked_ids and not requested_enabled:
            marks=','.join('?' for _ in linked_ids)
            if any(int(x['control_enabled'] or 0) for x in linked) or \
               conn.execute(f"SELECT 1 FROM dns_pool_assignments WHERE pool_id IN ({marks}) LIMIT 1",linked_ids).fetchone() or \
               conn.execute(f"SELECT 1 FROM dns_pool_orphan_records WHERE pool_id IN ({marks}) LIMIT 1",linked_ids).fetchone() or \
               conn.execute(f"""SELECT 1 FROM dns_pool_handoffs WHERE pool_id IN ({marks})
                   AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",linked_ids).fetchone():
                raise ValueError('Không thể tắt Cloudflare Domain: DNS Pool liên kết vẫn còn Controller/assignment/ownership/handoff.')
        if zone!=old_zone:
            if any(int(x['control_enabled'] or 0) for x in linked):
                raise ValueError('Có DNS Pool Controller đang bật. Hãy tắt Controller trước khi đổi Zone.')
            if linked_ids:
                marks=','.join('?' for _ in linked_ids)
                if conn.execute(f"SELECT 1 FROM dns_pool_assignments WHERE pool_id IN ({marks}) LIMIT 1",linked_ids).fetchone():
                    raise ValueError('Không thể đổi Zone: DNS Pool liên kết vẫn còn VPS assignment. Hãy tháo Pool an toàn trước.')
                if conn.execute(f"SELECT 1 FROM dns_pool_orphan_records WHERE pool_id IN ({marks}) LIMIT 1",linked_ids).fetchone():
                    raise ValueError('Không thể đổi Zone: DNS Pool liên kết còn DNS ownership dự phòng đang chờ reconcile.')
                if conn.execute(f"""SELECT 1 FROM dns_pool_handoffs WHERE pool_id IN ({marks})
                    AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",linked_ids).fetchone():
                    raise ValueError('Không thể đổi Zone: DNS Pool liên kết vẫn còn handoff đang hoạt động.')
            for pool in linked:
                host=str(pool['name'] or '').strip().lower().rstrip('.')
                if host==old_zone:
                    new_host=zone
                elif host.endswith('.'+old_zone):
                    new_host=host[:-(len(old_zone)+1)]+'.'+zone
                else:
                    raise ValueError(f"Pool {host} không thuộc Zone cũ {old_zone}; hãy sửa Pool trước.")
                clash=conn.execute("SELECT id FROM dns_pools WHERE name=? AND id<>?",(new_host,pool['id'])).fetchone()
                if clash: raise ValueError(f"Hostname mới {new_host} đã được DNS Pool khác sử dụng.")
                rename_plan.append((new_host,pool['id']))

        now=utcnow(); conn.execute("""UPDATE cf_domains SET zone_name=?,api_token_enc=?,proxied=?,ttl=?,enabled=?,
                    last_test_status='OK',last_test_message=?,last_test_at=?,updated_at=? WHERE id=?""",
                    (zone,encrypt_text(token),1 if request.form.get('proxied')=='on' else 0,ttl,1 if request.form.get('enabled')=='on' else 0,
                     f'Kết nối OK - Zone ID {zid}',now,now,domain_id))
        for new_host,pool_id in rename_plan:
            conn.execute("UPDATE dns_pools SET name=?,updated_at=? WHERE id=?",(new_host,now,pool_id))
        conn.commit()
        if rename_plan:
            flash(f'Đã đổi Zone {old_zone} → {zone} và cập nhật {len(rename_plan)} hostname DNS Pool. Không thay/xóa record Cloudflare.')
        else:
            flash(f'Đã cập nhật {zone}. Các DNS Pool liên kết giữ nguyên.')
    except sqlite3.IntegrityError:
        flash('Tên miền này đã tồn tại.')
    except Exception as e:
        flash(f'Không cập nhật được tên miền: {e}')
    finally: conn.close()
    return redirect(url_for('cloudflare_domains_page'))

@app.post('/cloudflare-domains/<int:domain_id>/test')
@login_required
def cloudflare_domain_test(domain_id):
    conn=db(); row=conn.execute("SELECT * FROM cf_domains WHERE id=?",(domain_id,)).fetchone()
    if not row:
        conn.close(); flash('Tên miền không tồn tại.'); return redirect(url_for('cloudflare_domains_page'))
    now=utcnow()
    try:
        zid=cf_domain_test_row(row); status='OK'; msg=f'Kết nối OK - Zone ID {zid}'; flash(f"{row['zone_name']}: {msg}")
    except Exception as e:
        status='ERROR'; msg=str(e)[:500]; flash(f"{row['zone_name']}: Cloudflare lỗi - {e}")
    conn.execute("UPDATE cf_domains SET last_test_status=?,last_test_message=?,last_test_at=?,updated_at=? WHERE id=?",(status,msg,now,now,domain_id)); conn.commit(); conn.close()
    return redirect(url_for('cloudflare_domains_page'))

@app.post('/cloudflare-domains/<int:domain_id>/default')
@login_required
def cloudflare_domain_default(domain_id):
    conn=db(); row=conn.execute("SELECT * FROM cf_domains WHERE id=? AND enabled=1",(domain_id,)).fetchone()
    if row:
        conn.execute("UPDATE cf_domains SET is_default=0")
        conn.execute("UPDATE cf_domains SET is_default=1,updated_at=? WHERE id=?",(utcnow(),domain_id)); conn.commit()
        flash(f"Đã đặt {row['zone_name']} làm tên miền mặc định cho DNS Pool MỚI. DNS legacy không thay đổi.")
    else: flash('Tên miền không tồn tại hoặc đang tắt.')
    conn.close(); return redirect(url_for('cloudflare_domains_page'))

@app.post('/cloudflare-domains/<int:domain_id>/delete')
@login_required
def cloudflare_domain_delete(domain_id):
    conn=db(); row=conn.execute("SELECT * FROM cf_domains WHERE id=?",(domain_id,)).fetchone()
    if not row:
        conn.close(); return redirect(url_for('cloudflare_domains_page'))
    used=conn.execute("SELECT COUNT(*) FROM dns_pools WHERE cf_domain_id=?",(domain_id,)).fetchone()[0]
    if used:
        conn.close(); flash(f"Không thể xóa {row['zone_name']}: còn {used} DNS Pool đang liên kết."); return redirect(url_for('cloudflare_domains_page'))
    conn.execute("DELETE FROM cf_domains WHERE id=?",(domain_id,)); conn.commit()
    if int(row['is_default'] or 0):
        nxt=conn.execute("SELECT id FROM cf_domains WHERE enabled=1 ORDER BY id LIMIT 1").fetchone()
        if nxt: conn.execute("UPDATE cf_domains SET is_default=1 WHERE id=?",(nxt['id'],)); conn.commit()
    conn.close(); log_activity('CF_DOMAIN_DELETE',f"Đã xóa cấu hình Cloudflare Domain {row['zone_name']}")
    flash('Đã xóa cấu hình tên miền khỏi Relay Manager. Không xóa Zone hoặc DNS record trên Cloudflare.')
    return redirect(url_for('cloudflare_domains_page'))

@app.route("/groups", methods=["GET","POST"])
@login_required
def groups_page():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        note=request.form.get("note","").strip()
        dns_hostname=request.form.get("dns_hostname","").strip().rstrip(".")
        dns_auto=1 if request.form.get("dns_auto")=="on" else 0
        ipv4=1 if request.form.get("dns_ipv4_enabled")=="on" else 0
        ipv6=1 if request.form.get("dns_ipv6_enabled")=="on" else 0
        nyanpass_command=request.form.get("nyanpass_command","").strip()
        rotation_enabled=1 if request.form.get("rotation_enabled")=="on" else 0
        monthly_reboot_enabled=1 if request.form.get("monthly_reboot_enabled")=="on" else 0
        try:
            rotation_slots=max(1,min(500,int(request.form.get("rotation_slots","2") or 2)))
        except Exception:
            rotation_slots=2
        try:
            traffic_limit_gb=max(0.1,float(request.form.get("traffic_limit_gb","950") or 950))
        except Exception:
            traffic_limit_gb=950.0
        try:
            ttl=max(60,min(86400,int(request.form.get("dns_ttl","60") or 60)))
        except Exception:
            ttl=60
        if not name:
            flash("Vui lòng nhập tên nhóm.")
            return redirect(url_for("groups_page"))
        if name=="Default":
            flash("Default là nhóm legacy đang bảo vệ hệ thống hiện tại.")
            return redirect(url_for("groups_page"))
        if not dns_hostname:
            flash("Nhóm DNS riêng cần hostname DNS.")
            return redirect(url_for("groups_page"))
        conn=db()
        try:
            conn.execute("""INSERT INTO vps_groups(
                name,note,created_at,dns_mode,dns_hostname,dns_auto,dns_ipv4_enabled,dns_ipv6_enabled,dns_ttl,nyanpass_command,rotation_enabled,rotation_slots,traffic_limit_gb,monthly_reboot_enabled
            ) VALUES(?,?,?,'group',?,?,?,?,?,?,?,?,?,?)""",
            (name,note,utcnow(),dns_hostname,dns_auto,ipv4,ipv6,ttl,nyanpass_command,rotation_enabled,rotation_slots,traffic_limit_gb,monthly_reboot_enabled))
            conn.commit(); log_activity("GROUP_ADD",f"Đã tạo nhóm DNS độc lập {name} -> {dns_hostname}")
        except sqlite3.IntegrityError:
            flash("Tên nhóm đã tồn tại.")
        finally:
            conn.close()
        return redirect(url_for("groups_page"))
    conn=db()
    groups=conn.execute("""SELECT g.*,
        (SELECT COUNT(*) FROM servers s WHERE COALESCE(s.group_name,'Default')=g.name) server_count,
        (SELECT COUNT(*) FROM servers s WHERE COALESCE(s.group_name,'Default')=g.name AND s.status='ONLINE') online_count
        FROM vps_groups g ORDER BY CASE WHEN g.name='Default' THEN 0 ELSE 1 END,g.name""").fetchall()
    conn.close()
    return render_template("groups.html",groups=groups)

def _update_server_dns_family(conn,server_id,family,reason="DNS Pool Family vừa đổi"):
    """Change eligibility family and invalidate only the newly-selected family's
    IP-scoped China results in the same SQLite transaction. This prevents an old
    historical ALLOW from another policy period being reused immediately.
    """
    family=str(family or "NONE").upper()
    if family not in ("A","AAAA","NONE"):
        family="NONE"
    row=conn.execute("SELECT dns_family FROM servers WHERE id=?",(int(server_id),)).fetchone()
    old=str(row["dns_family"] or "NONE").upper() if row else "NONE"
    if not row or old==family:
        return False
    if family=="A":
        conn.execute("""UPDATE servers SET dns_family=?,updated_at=?,
            china_status='UNKNOWN',china_fail_count=0,china_success_count=0,china_recover_count=0,
            china_last_check=NULL,china_last_latency_ms=NULL,china_probe_note=?,china_good_port=NULL,
            china_outbound_status='UNKNOWN',china_outbound_fail_count=0,china_outbound_recover_count=0,
            china_outbound_last_check=NULL,china_outbound_latency_ms=NULL,china_outbound_target=NULL,china_outbound_note=?
            WHERE id=?""",(family,utcnow(),reason,reason,int(server_id)))
    elif family=="AAAA":
        conn.execute("""UPDATE servers SET dns_family=?,updated_at=?,
            china_status_v6='UNKNOWN',china_fail_count_v6=0,china_success_count_v6=0,china_recover_count_v6=0,
            china_last_check_v6=NULL,china_last_latency_ms_v6=NULL,china_probe_note_v6=?,china_good_port_v6=NULL,
            china_outbound_status_v6='UNKNOWN',china_outbound_fail_count_v6=0,china_outbound_recover_count_v6=0,
            china_outbound_last_check_v6=NULL,china_outbound_latency_ms_v6=NULL,china_outbound_target_v6=NULL,china_outbound_note_v6=?
            WHERE id=?""",(family,utcnow(),reason,reason,int(server_id)))
    else:
        conn.execute("UPDATE servers SET dns_family=?,updated_at=? WHERE id=?",(family,utcnow(),int(server_id)))
    return True

def _server_pool_family_protected(conn,server_id):
    if conn.execute("SELECT 1 FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(server_id,)).fetchone():
        return True
    if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone():
        return True
    if conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
        AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone():
        return True
    return False

def converge_group_pool_families():
    """Converge safe VPS to an explicitly-managed Group DNS Pool Family.

    This is metadata-only: it never calls Cloudflare and never changes an
    Active/handoff/orphan VPS. Once a protected VPS is released, the next
    monitor cycle automatically applies its Group policy.
    """
    conn=db(); changed=[]
    try:
        groups=conn.execute("""SELECT name,pool_dns_family FROM vps_groups
            WHERE COALESCE(pool_dns_family_managed,0)=1 ORDER BY id""").fetchall()
        for grp in groups:
            family=str(grp["pool_dns_family"] or "NONE").upper()
            if family not in ("A","AAAA","NONE"):
                family="NONE"
            rows=conn.execute("""SELECT id,name,dns_family FROM servers
                WHERE COALESCE(group_name,'Default')=? AND UPPER(COALESCE(dns_family,'NONE'))<>?
                ORDER BY id""",(grp["name"],family)).fetchall()
            for srv in rows:
                sid=int(srv["id"] )
                if _server_pool_family_protected(conn,sid):
                    continue
                _update_server_dns_family(conn,sid,family,"Group policy vừa hội tụ - chờ China Check mới")
                changed.append((str(grp["name"]),str(srv["name"]),family,sid))
        conn.commit()
    finally:
        conn.close()
    if changed:
        log_activity("GROUP_POOL_FAMILY_CONVERGE",f"Tự đồng bộ DNS Pool Family theo Group cho {len(changed)} VPS an toàn.")
    return len(changed)

@app.post("/groups/<int:group_id>/pool-family")
@login_required
def group_pool_family(group_id):
    family=str(request.form.get("pool_dns_family") or "NONE").upper().strip()
    if family not in ("A","AAAA","NONE"):
        flash("DNS Pool Family không hợp lệ.")
        return redirect(url_for("groups_page"))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    grp=conn.execute("SELECT * FROM vps_groups WHERE id=?",(group_id,)).fetchone()
    if not grp:
        conn.rollback(); conn.close(); abort(404)
    name=str(grp["name"] or "Default")
    old_family=str(grp["pool_dns_family"] or "NONE").upper()
    was_managed=bool(int(grp["pool_dns_family_managed"] or 0))
    active_cycle=_active_pool_cycle_lease(conn,source_group=name)
    if active_cycle:
        conn.rollback(); conn.close(); flash("Chưa thể đổi DNS Pool Family: Controller của Group đang ở giữa một chu kỳ DNS. Hãy chờ chu kỳ hiện tại kết thúc rồi thử lại.")
        return redirect(url_for("groups_page"))
    # A live Controller may be between candidate selection / Cloudflare CREATE
    # and assignment persistence, where no DB ownership row exists yet. Never
    # apply a Group policy that conflicts with a live Pool family -- including
    # the very first (previously unmanaged) Group apply. Same-family apply is
    # safe and may simply add more Standby candidates.
    live_conflict=conn.execute("""SELECT name,dns_family FROM dns_pools
        WHERE source_group=? AND enabled=1 AND control_enabled=1
          AND UPPER(COALESCE(dns_family,'A'))<>? LIMIT 1""",(name,family)).fetchone()
    if live_conflict:
        conn.rollback(); conn.close()
        flash(f"Không áp dụng {family}: Controller {live_conflict['name']} đang ON với family {str(live_conflict['dns_family'] or 'A').upper()}. Hãy tắt Controller trước.")
        return redirect(url_for("groups_page"))
    # Store the group policy first. Legacy DNS columns are deliberately untouched.
    conn.execute("UPDATE vps_groups SET pool_dns_family=?,pool_dns_family_managed=1 WHERE id=?",(family,group_id))
    rows=conn.execute("SELECT id,name,dns_family FROM servers WHERE COALESCE(group_name,'Default')=? ORDER BY id",(name,)).fetchall()
    changed=0; skipped=0
    for srv in rows:
        sid=int(srv["id"])
        busy=_server_pool_family_protected(conn,sid)
        if busy:
            skipped+=1
            continue
        old=str(srv["dns_family"] or "NONE").upper()
        if old!=family:
            _update_server_dns_family(conn,sid,family,"Group policy vừa áp dụng - chờ China Check mới"); changed+=1
    conn.commit(); conn.close()
    log_activity("GROUP_POOL_FAMILY",f"{name}: DNS Pool Family={family}; changed={changed}; protected={skipped}")
    msg=f"Đã đặt DNS Pool Family của nhóm {name} = {family}. Cập nhật {changed} VPS."
    if skipped:
        msg+=f" Bảo vệ {skipped} VPS đang Active/handoff/orphan; hệ thống sẽ tự đồng bộ chúng sau khi rời Pool."
    flash(msg)
    return redirect(url_for("groups_page"))

@app.post("/groups/<int:group_id>/save")
@login_required
def group_save(group_id):
    conn=db(); row=conn.execute("SELECT * FROM vps_groups WHERE id=?",(group_id,)).fetchone()
    if not row:
        conn.close(); return redirect(url_for("groups_page"))
    if str(row["dns_mode"] or "legacy")=="legacy":
        conn.close(); flash("Nhóm legacy hiện tại được khóa DNS để không ảnh hưởng hệ thống đang chạy.")
        return redirect(url_for("groups_page"))
    hostname=request.form.get("dns_hostname","").strip().rstrip(".")
    if not hostname:
        conn.close(); flash("Hostname DNS không được trống."); return redirect(url_for("groups_page"))
    try: ttl=max(60,min(86400,int(request.form.get("dns_ttl","60") or 60)))
    except Exception: ttl=60
    try: rotation_slots=max(1,min(500,int(request.form.get("rotation_slots","2") or 2)))
    except Exception: rotation_slots=2
    try: traffic_limit_gb=max(0.01,float(request.form.get("traffic_limit_gb","950") or 950))
    except Exception: traffic_limit_gb=950.0
    rotation_enabled=1 if request.form.get("rotation_enabled")=="on" else 0
    monthly_reboot_enabled=1 if request.form.get("monthly_reboot_enabled")=="on" else 0
    conn.execute("""UPDATE vps_groups SET note=?,dns_hostname=?,dns_auto=?,dns_ipv4_enabled=?,dns_ipv6_enabled=?,dns_ttl=?,nyanpass_command=?,rotation_enabled=?,rotation_slots=?,traffic_limit_gb=?,monthly_reboot_enabled=? WHERE id=?""",(
        request.form.get("note","").strip(),hostname,
        1 if request.form.get("dns_auto")=="on" else 0,
        1 if request.form.get("dns_ipv4_enabled")=="on" else 0,
        1 if request.form.get("dns_ipv6_enabled")=="on" else 0,ttl,
        request.form.get("nyanpass_command","").strip(),rotation_enabled,rotation_slots,traffic_limit_gb,monthly_reboot_enabled,group_id))
    conn.commit(); name=row["name"]; conn.close()
    rebalance_rotation_group(name)
    n=enqueue_dns_resync_group(name)
    flash(f"Đã lưu nhóm {name}. DNS nền chỉ xếp {n} VPS của nhóm này.")
    return redirect(url_for("groups_page"))

@app.post("/groups/<int:group_id>/sync-dns")
@login_required
def group_sync_dns(group_id):
    conn=db(); row=conn.execute("SELECT * FROM vps_groups WHERE id=?",(group_id,)).fetchone(); conn.close()
    if not row: return redirect(url_for("groups_page"))
    if str(row["dns_mode"] or "legacy")=="legacy":
        flash("Nhóm legacy dùng đồng bộ DNS hiện tại; không chạy lệnh nhóm mới.")
        return redirect(url_for("groups_page"))
    n=enqueue_dns_resync_group(row["name"])
    flash(f"Đã xếp đồng bộ DNS nền {n} VPS riêng nhóm {row['name']}.")
    return redirect(url_for("groups_page"))

@app.post("/groups/<int:group_id>/delete")
@login_required
def group_delete(group_id):
    conn=db(); row=conn.execute("SELECT * FROM vps_groups WHERE id=?",(group_id,)).fetchone()
    if not row:
        conn.close(); return redirect(url_for("groups_page"))
    used=conn.execute("SELECT COUNT(*) FROM servers WHERE COALESCE(group_name,'Default')=?",(row["name"],)).fetchone()[0]
    if used:
        conn.close(); flash(f"Không thể xóa: nhóm {row['name']} còn {used} VPS.")
        return redirect(url_for("groups_page"))
    pool_used=conn.execute("SELECT COUNT(*) FROM dns_pools WHERE source_group=?",(row["name"],)).fetchone()[0]
    if pool_used:
        conn.close(); flash(f"Không thể xóa: nhóm {row['name']} đang là nguồn của {pool_used} DNS Pool.")
        return redirect(url_for("groups_page"))
    if row["name"]=="Default":
        conn.close(); flash("Không thể xóa nhóm Default legacy."); return redirect(url_for("groups_page"))
    conn.execute("DELETE FROM vps_groups WHERE id=?",(group_id,)); conn.commit(); conn.close()
    log_activity("GROUP_DELETE",f"Đã xóa nhóm VPS {row['name']}")
    return redirect(url_for("groups_page"))

def cleanup_isolated_group_dns(server_id):
    """Delete A/AAAA owned by an isolated-group VPS before it leaves that group."""
    cfg=load_settings()
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn.close()
    if not row or not group_dns_isolated(row,cfg):
        return
    has_ids=any(str(row[f] or "").strip() for f in ("cloudflare_record_id","cloudflare_record_id_v6") if f in row.keys())
    if not has_ids:
        return
    if not cloudflare_configured(cfg):
        raise RuntimeError("VPS còn DNS nhóm cũ nhưng Cloudflare global chưa cấu hình; không chuyển Group để tránh orphan DNS.")
    zid=cloudflare_zone_id(cfg)
    for field in ("cloudflare_record_id","cloudflare_record_id_v6"):
        rid=str(row[field] or "").strip() if field in row.keys() else ""
        if not rid: continue
        conn=db(); owner=conn.execute(f"SELECT id FROM servers WHERE {field}=? AND id<>? LIMIT 1",(rid,server_id)).fetchone(); conn.close()
        if owner: continue
        state,rec=cloudflare_get_record_state(cfg,zid,rid)
        if state=="ERROR":
            raise CloudflareLookupError(f"Cloudflare GET lỗi khi dọn DNS nhóm ({field}): {rec}")
        if state=="FOUND":
            cloudflare_delete_record(cfg,zid,rid)
            state2,rec2=cloudflare_get_record_state(cfg,zid,rid)
            if state2=="ERROR":
                raise CloudflareLookupError(f"Cloudflare verify sau DELETE lỗi ({field}): {rec2}")
            if state2=="FOUND":
                raise RuntimeError(f"Cloudflare vẫn còn record sau DELETE ({field}).")
    conn=db()
    conn.execute("""UPDATE servers SET cloudflare_record_id=NULL,cloudflare_record_id_v6=NULL,
                    dns_status='NONE',dns_status_v6='NONE',updated_at=? WHERE id=?""",(utcnow(),server_id))
    conn.commit(); conn.close()

@app.post("/servers/<int:server_id>/move-group")
@login_required
def server_move_group(server_id):
    target=request.form.get("group_name","").strip() or "Default"
    conn=db(); srv=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    grp=conn.execute("SELECT * FROM vps_groups WHERE name=?",(target,)).fetchone()
    if not srv or not grp:
        conn.close(); flash("VPS hoặc nhóm không tồn tại."); return redirect(url_for("servers_page"))
    old=srv["group_name"] or "Default"
    if old==target:
        conn.close(); return redirect(url_for("servers_page"))
    if _server_group_cycle_busy(conn,srv):
        conn.close(); flash("Chưa thể chuyển Group: Controller của Group hiện tại đang ở giữa chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(url_for("servers_page"))
    assignment=conn.execute("""SELECT p.name AS pool_name FROM dns_pool_assignments a
        JOIN dns_pools p ON p.id=a.pool_id WHERE a.server_id=? LIMIT 1""",(server_id,)).fetchone()
    if assignment:
        conn.close()
        flash(f"Không thể chuyển Group: VPS đang thuộc DNS Pool {assignment['pool_name']}. Hãy thay/tháo VPS khỏi Pool trước.")
        return redirect(url_for("servers_page"))
    if conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone():
        conn.close(); flash("Không thể chuyển Group: VPS còn DNS ownership dự phòng đang chờ reconcile.")
        return redirect(url_for("servers_page"))
    handoff=conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
        AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone()
    if handoff:
        conn.close(); flash("Không thể chuyển Group: VPS đang tham gia DNS Pool handoff.")
        return redirect(url_for("servers_page"))
    conn.close()
    try:
        cleanup_isolated_group_dns(server_id)
    except Exception as e:
        flash(f"Không chuyển nhóm vì chưa dọn được DNS nhóm cũ: {e}")
        return redirect(url_for("servers_page"))
    conn=db()
    conn.execute("BEGIN IMMEDIATE")
    fresh_srv=conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    if not fresh_srv:
        conn.rollback(); conn.close(); flash("VPS đã không còn tồn tại.")
        return redirect(url_for("servers_page"))
    if _server_group_cycle_busy(conn,fresh_srv):
        conn.rollback(); conn.close(); flash("Chưa thể chuyển Group: Controller vừa bắt đầu chu kỳ DNS. Hãy chờ rồi thử lại.")
        return redirect(url_for("servers_page"))
    if conn.execute("SELECT 1 FROM dns_pool_assignments WHERE server_id=? LIMIT 1",(server_id,)).fetchone() or        conn.execute("SELECT 1 FROM dns_pool_orphan_records WHERE server_id=? LIMIT 1",(server_id,)).fetchone() or        conn.execute("""SELECT 1 FROM dns_pool_handoffs WHERE (old_server_id=? OR new_server_id=?)
           AND phase IN ('ADDING','CONFIRMED','REMOVING','ERROR') LIMIT 1""",(server_id,server_id)).fetchone():
        conn.rollback(); conn.close(); flash("Không thể chuyển Group: ownership DNS vừa thay đổi trong lúc thao tác. Hãy chờ Pool ổn định rồi thử lại.")
        return redirect(url_for("servers_page"))
    _policy=conn.execute("SELECT pool_dns_family,pool_dns_family_managed FROM vps_groups WHERE name=?",(target,)).fetchone()
    _managed=bool(_policy and int(_policy["pool_dns_family_managed"] or 0)==1)
    _family=str((_policy["pool_dns_family"] if _policy else srv["dns_family"] or "NONE") or "NONE").upper() if _managed else str(srv["dns_family"] or "NONE").upper()
    if _family not in ("A","AAAA","NONE"): _family="NONE"
    conn.execute("UPDATE servers SET group_name=?,updated_at=? WHERE id=?",(target,utcnow(),server_id))
    _update_server_dns_family(conn,server_id,_family,"VPS vừa kế thừa DNS family Group mới - chờ China Check mới")
    conn.commit(); conn.close()
    enqueue_dns_resync_group(old); enqueue_dns_resync_group(target)
    log_activity("GROUP_MOVE",f"{srv['name']}: {old} -> {target}","INFO",server_id)
    flash(f"Đã chuyển {srv['name']} sang {target}. Chỉ DNS hai nhóm liên quan được xếp đồng bộ nền.")
    return redirect(url_for("servers_page"))


@app.get("/api/remote-jobs/batch/<batch_id>")
@login_required
def remote_jobs_batch_status(batch_id):
    conn=db()
    rows=conn.execute("""
        SELECT j.id,j.server_id,j.action,j.status,j.message,j.log_id,
               j.created_at,j.started_at,j.finished_at,
               b.requested_action,
               s.name AS server_name,s.group_name
        FROM remote_job_batches b
        JOIN remote_jobs j ON j.id=b.job_id
        LEFT JOIN servers s ON s.id=j.server_id
        WHERE b.batch_id=?
        ORDER BY b.job_id ASC
    """,(batch_id,)).fetchall()
    conn.close()

    jobs=[]
    counts={"total":0,"pending":0,"running":0,"success":0,"error":0,"busy":0}
    for row in rows:
        j=dict(row)
        requested=(j.get("requested_action") or j.get("action") or "").upper()
        actual=(j.get("action") or "").upper()
        j["requested_action"]=requested
        j["actual_action"]=actual

        if requested and actual and requested != actual:
            j["effective_status"]="BUSY"
            j["busy_by_action"]=actual
            j["busy_job_active"]=str(j.get("status") or "").upper() in ("PENDING","RUNNING")
            counts["busy"]+=1
        else:
            st=str(j.get("status") or "").upper()
            j["effective_status"]=st
            j["busy_by_action"]=None
            j["busy_job_active"]=False
            if st=="PENDING": counts["pending"]+=1
            elif st=="RUNNING": counts["running"]+=1
            elif st=="SUCCESS": counts["success"]+=1
            elif st=="ERROR": counts["error"]+=1

        jobs.append(j)

    counts["total"]=len(jobs)
    done=counts["success"]+counts["error"]+counts["busy"]
    watch_busy=any(bool(j.get("busy_job_active")) for j in jobs)
    return jsonify({
        "ok":True,
        "batch_id":batch_id,
        "counts":counts,
        "done":done,
        "complete": bool(jobs) and done==len(jobs),
        "watch_busy": watch_busy,
        "jobs":jobs,
    })


@app.get("/api/remote-jobs/server/<int:server_id>")
@login_required
def remote_job_server_status(server_id):
    conn=db()
    active=conn.execute("""
        SELECT * FROM remote_jobs
        WHERE server_id=? AND status IN ('PENDING','RUNNING')
        ORDER BY id DESC LIMIT 1
    """,(server_id,)).fetchone()
    latest=conn.execute("""
        SELECT * FROM remote_jobs
        WHERE server_id=?
        ORDER BY id DESC LIMIT 1
    """,(server_id,)).fetchone()
    conn.close()

    def pack(row):
        if not row:
            return None
        d=dict(row)
        action=str(d.get("action") or "").upper()
        status=str(d.get("status") or "").upper()
        if status=="PENDING":
            label="CHỜ"
        elif status=="RUNNING":
            label="ĐANG TEST" if action=="TEST_SSH" else "ĐANG CÀI"
        elif status=="SUCCESS":
            label="SSH OK" if action=="TEST_SSH" else "CÀI OK"
        elif status=="ERROR":
            label="SSH LỖI" if action=="TEST_SSH" else "CÀI LỖI"
        else:
            label=status
        d["label"]=label
        return d

    return jsonify({"ok":True,"active":pack(active),"latest":pack(latest)})


@app.get("/remote-jobs")
@login_required
def remote_jobs_page():
    conn=db()
    jobs=conn.execute("""
        SELECT j.*, s.name AS server_name, s.group_name
        FROM remote_jobs j
        LEFT JOIN servers s ON s.id=j.server_id
        ORDER BY j.id DESC
        LIMIT 500
    """).fetchall()
    conn.close()
    return render_template("remote_jobs.html", jobs=jobs)


@app.get("/remote-installs")
@login_required
def remote_install_logs_page():
    conn=db()
    logs=conn.execute("""
        SELECT * FROM remote_install_logs
        ORDER BY id DESC
        LIMIT 500
    """).fetchall()
    conn.close()
    return render_template("remote_install_logs.html", logs=logs)

@app.get("/remote-installs/<int:log_id>")
@login_required
def remote_install_log_detail(log_id):
    conn=db()
    row=conn.execute("SELECT * FROM remote_install_logs WHERE id=?",(log_id,)).fetchone()
    conn.close()
    if not row:
        return "Not found",404
    return render_template("remote_install_log_detail.html", log=row)


@app.get("/history")
@login_required
def history_page():
    conn=db()
    logs=conn.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 500").fetchall()
    conn.close()
    return render_template("history.html", logs=logs)

@app.get("/notifications")
@login_required
def notifications_page():
    conn=db()
    notes=conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 200").fetchall()
    conn.execute("UPDATE notifications SET is_read=1")
    conn.commit(); conn.close()
    return render_template("notifications.html", notes=notes)

@app.get("/system-logs")
@login_required
def system_logs_page():
    def tail(path, n=200):
        try:
            p=subprocess.run(["tail","-n",str(n),path],capture_output=True,text=True,timeout=5)
            return p.stdout
        except Exception as e:
            return str(e)
    return render_template("system_logs.html",
                           error_log=tail(os.path.join(APP_DIR,"logs","error.log")),
                           access_log=tail(os.path.join(APP_DIR,"logs","access.log")))

@app.route("/backups", methods=["GET","POST"])
@login_required
def backups_page():
    backup_dir=os.path.join(APP_DIR,"backups")
    os.makedirs(backup_dir,exist_ok=True)
    if request.method=="POST":
        ts=datetime.now().strftime("%Y%m%d-%H%M%S")
        filename=f"relay-backup-{ts}.tar.gz"
        path=os.path.join(backup_dir,filename)
        cmd=["tar","-czf",path,
             "-C",APP_DIR,"app","templates","static","config","data"]
        p=subprocess.run(cmd,capture_output=True,text=True)
        if p.returncode==0:
            size=os.path.getsize(path)
            conn=db()
            conn.execute("INSERT INTO system_backups(filename,path,size_bytes,created_at) VALUES(?,?,?,?)",
                         (filename,path,size,utcnow()))
            conn.commit(); conn.close()
            log_activity("BACKUP_CREATE",f"Đã tạo backup {filename}")
            flash("Đã tạo backup.")
        else:
            flash("Tạo backup thất bại.")
        return redirect(url_for("backups_page"))
    conn=db()
    backups=conn.execute("SELECT * FROM system_backups ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("backups.html", backups=backups)

@app.get("/backups/<int:backup_id>/download")
@login_required
def backup_download(backup_id):
    from flask import send_file
    conn=db(); row=conn.execute("SELECT * FROM system_backups WHERE id=?",(backup_id,)).fetchone(); conn.close()
    if not row or not os.path.exists(row["path"]):
        return "Not found",404
    return send_file(row["path"],as_attachment=True,download_name=row["filename"])

@app.post("/servers/<int:server_id>/test-ssh")
@login_required
def server_test_ssh(server_id):
    batch_id=uuid.uuid4().hex
    try:
        job_id,created=enqueue_remote_job(server_id,"TEST_SSH",batch_id=batch_id)
        flash(("Đã tạo" if created else "Đã có") + f" job Test SSH #{job_id}. Theo dõi tiến độ ngay bên dưới.")
        return redirect(url_for("servers_page",batch=batch_id))
    except Exception as e:
        flash("Không tạo được job Test SSH: "+str(e)[:180])
        return redirect(url_for("servers_page"))


@app.route("/run-command", methods=["GET", "POST"])
@login_required
def run_command_page():
    conn = db()
    servers = conn.execute("SELECT * FROM servers ORDER BY id ASC").fetchall()
    conn.close()

    output = ""
    selected_id = ""
    if request.method == "POST":
        selected_id = request.form.get("server_id", "").strip()
        command = request.form.get("command", "").strip()
        if not selected_id or not command:
            flash("Vui lòng chọn VPS và nhập lệnh.")
        else:
            row = next((r for r in servers if str(r["id"]) == selected_id), None)
            if not row:
                flash("Không tìm thấy VPS.")
            else:
                code, stdout, stderr = ssh_exec_server(row, command, timeout=60)
                output = (stdout or "") + (("\n" + stderr) if stderr else "")
                log_activity(
                    "REMOTE_COMMAND",
                    f"Chạy lệnh trên {row['name']} - exit={code}",
                    "INFO" if code == 0 else "ERROR",
                    row["id"]
                )
    return render_template(
        "run_command.html", servers=servers,
        output=output, selected_id=selected_id
    )

@app.get("/docs")
@login_required
def docs_page():
    return render_template("docs.html")

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "save":
            save_nyanpass_command(request.form.get("nyanpass_command", "").strip())
            cfg = load_settings()
            new_traffic_rotation_master = request.form.get("traffic_rotation_master_enabled") == "on"
            old_traffic_rotation_master = bool(cfg.get("traffic_rotation_master_enabled", False))
            new_dns_auto_failover = request.form.get("dns_auto_failover_enabled") == "on"
            old_dns_auto_failover = bool(cfg.get("dns_auto_failover_enabled", True))
            new_traffic_data_check = request.form.get("traffic_data_check_enabled") == "on"
            old_traffic_data_check = bool(cfg.get("traffic_data_check_enabled", False))
            # V8.9.9.55: OFF -> ON must start from a fresh raw RX+TX baseline.
            # Clear it BEFORE publishing the ON setting. While the old setting is
            # still OFF, concurrent heartbeats cannot account a stale delta; the
            # first heartbeat after ON stores raw_traffic as baseline only.
            if new_traffic_data_check and not old_traffic_data_check:
                baseline_conn=db()
                baseline_conn.execute("UPDATE servers SET traffic_last_raw_bytes=NULL,traffic_updated_at=?",(utcnow(),))
                baseline_conn.commit(); baseline_conn.close()
            traffic_policy_guard_conn = None
            if (new_traffic_rotation_master != old_traffic_rotation_master
                    or new_dns_auto_failover != old_dns_auto_failover):
                # Serialize DNS-affecting policy transitions with Pool cycle
                # leases. Holding BEGIN IMMEDIATE closes the race where settings
                # could change between Controller lease-check and cfg reload.
                traffic_policy_guard_conn=db()
                traffic_policy_guard_conn.execute("BEGIN IMMEDIATE")
                busy=_active_pool_cycle_lease(traffic_policy_guard_conn)
                if busy:
                    traffic_policy_guard_conn.rollback(); traffic_policy_guard_conn.close()
                    flash("Controller DNS Pool đang chạy. Chưa đổi DNS Tự Động/Traffic Rotation để tránh cắt ngang handoff; hãy bấm Lưu lại sau vài giây.","error")
                    return redirect(url_for("settings_page"))
            old_china_probe_enabled = bool(cfg.get("china_probe_enabled"))
            old_china_target_pool_enabled = bool(cfg.get("china_target_pool_enabled"))
            save_settings({
                "panel_name": request.form.get("panel_name", "").strip() or "Relay Manager",
                "panel_url": request.form.get("panel_url", "").strip().rstrip("/") or MANAGER_URL,
                # V8.9.9.26: Legacy DNS settings retired from Settings UI.
                # Keep historical values only until explicit legacy cleanup completes.
                "cf_zone": cfg.get("cf_zone", ""),
                "cf_hostname": cfg.get("cf_hostname", ""),
                "cf_proxied": bool(cfg.get("cf_proxied", False)),
                "cf_auto_dns": False,
                "dns_ttl": int(cfg.get("dns_ttl", 60) or 60),
                "china_probe_enabled": request.form.get("china_probe_enabled") == "on",
                "china_probe_fail_threshold": clamp_int(request.form.get("china_probe_fail_threshold", "3"), 3, 1, 10),
                "china_probe_recover_threshold": clamp_int(request.form.get("china_probe_recover_threshold", "3"), 3, 1, 10),
                "china_probe_port": 0,
                "china_probe_auto_ports": request.form.get("china_probe_auto_ports", "443,80,22").strip() or "443,80,22",
                "china_target_pool_enabled": request.form.get("china_target_pool_enabled") == "on",
                "dns_auto_failover_enabled": new_dns_auto_failover,
                "traffic_rotation_master_enabled": new_traffic_rotation_master,
                "traffic_data_check_enabled": new_traffic_data_check,
                "traffic_reset_day": clamp_int(request.form.get("traffic_reset_day", "1"), 1, 1, 31),
                "traffic_reset_time": _clean_hhmm(request.form.get("traffic_reset_time", "11:00")),
                "traffic_reset_grace_minutes": clamp_int(request.form.get("traffic_reset_grace_minutes", "30"), 30, 0, 1440),
                "china_target_mode": (
                    request.form.get("china_target_mode", "auto").strip().lower()
                    if request.form.get("china_target_mode", "auto").strip().lower() in ("auto","icmp","tcp")
                    else "auto"
                ),
                "china_target_pool_v4": request.form.get("china_target_pool_v4", "").strip(),
                "china_target_pool_v6": request.form.get("china_target_pool_v6", "").strip(),
                # Compatibility key for older agents/builds; generated from the two
                # dedicated inputs and never edited directly in the UI.
                "china_target_pool": "\n".join(x for x in (
                    request.form.get("china_target_pool_v4", "").strip(),
                    request.form.get("china_target_pool_v6", "").strip()
                ) if x),
                "china_target_interval": clamp_int(request.form.get("china_target_interval", "15"), 15, 5, 300),
                "china_target_timeout": clamp_int(request.form.get("china_target_timeout", "3"), 3, 1, 10),
                "china_target_fail_threshold": clamp_int(request.form.get("china_target_fail_threshold", "3"), 3, 1, 10),
                "china_target_recover_threshold": clamp_int(request.form.get("china_target_recover_threshold", "2"), 2, 1, 10),
                "china_target_stale_seconds": min(
                    600,
                    max(
                        60,
                        clamp_int(request.form.get("china_target_interval", "15"), 15, 5, 300) * 2,
                        clamp_int(request.form.get("china_target_stale_seconds", "120"), 120, 60, 600)
                    )
                ),
                "cf_token_enc": cfg.get("cf_token_enc", ""),
            }, "")
            if traffic_policy_guard_conn is not None:
                traffic_policy_guard_conn.commit(); traffic_policy_guard_conn.close()
                traffic_policy_guard_conn=None
            new_cfg = load_settings()

            # V8.8.6: "Bật VPS tự kiểm tra kết nối nội địa" is the MASTER
            # switch for every VPS. Changing it immediately synchronizes all
            # existing VPS, while optional external China Probe remains a
            # separate secondary checker and does not decide the per-VPS master flag.
            new_china_master_enabled = bool(new_cfg.get("china_target_pool_enabled"))
            if old_china_target_pool_enabled != new_china_master_enabled:
                conn_master = db()
                if new_china_master_enabled:
                    conn_master.execute("""
                        UPDATE servers
                        SET china_check_enabled=1,
                            china_status='UNKNOWN',
                            china_outbound_status='UNKNOWN',
                            china_fail_count=0,
                            china_success_count=0,
                            china_recover_count=0,
                            china_outbound_fail_count=0,
                            china_outbound_recover_count=0,
                            china_last_check=NULL,
                            china_outbound_last_check=NULL,
                            china_outbound_latency_ms=NULL,
                            china_outbound_target=NULL,
                            china_probe_note='China Check toàn hệ thống vừa BẬT - chờ kiểm tra',
                            china_outbound_note='China Check toàn hệ thống vừa BẬT - chờ kiểm tra',
                            updated_at=?
                    """, (utcnow(),))
                else:
                    conn_master.execute("""
                        UPDATE servers
                        SET china_check_enabled=0,
                            china_status='DISABLED',
                            china_outbound_status='DISABLED',
                            china_status_v6='DISABLED',
                            china_outbound_status_v6='DISABLED',
                            china_fail_count=0,
                            china_success_count=0,
                            china_recover_count=0,
                            china_outbound_fail_count=0,
                            china_outbound_recover_count=0,
                            china_probe_note='China Check toàn hệ thống đã TẮT',
                            china_outbound_note='China Check toàn hệ thống đã TẮT',
                            china_status_v6='DISABLED',
                            china_outbound_status_v6='DISABLED',
                            china_fail_count_v6=0,china_success_count_v6=0,china_recover_count_v6=0,
                            china_outbound_fail_count_v6=0,china_outbound_recover_count_v6=0,
                            china_probe_note_v6='China Check toàn hệ thống đã TẮT',
                            china_outbound_note_v6='China Check toàn hệ thống đã TẮT',
                            updated_at=?
                    """, (utcnow(),))
                conn_master.commit()
                conn_master.close()
                log_activity(
                    "CHINA_MASTER_SYNC",
                    f"China Check toàn hệ thống -> {'BẬT' if new_china_master_enabled else 'TẮT'} cho toàn bộ VPS",
                    "INFO"
                )

            # When VPS outbound China Check is globally enabled, all VPS that
            # have per-VPS China Check enabled must be re-qualified from UNKNOWN.
            # This guarantees an already-ACTIVE VPS becomes CHỜ CHECK / DNS OFF
            # immediately instead of keeping its old OK/BLOCKED state forever.
            if (
                not old_china_target_pool_enabled
                and bool(new_cfg.get("china_target_pool_enabled"))
            ):
                conn_reset = db()
                conn_reset.execute("""
                    UPDATE servers
                    SET china_outbound_status='UNKNOWN',
                        china_outbound_fail_count=0,
                        china_outbound_recover_count=0,
                        china_outbound_last_check=NULL,
                        china_outbound_latency_ms=NULL,
                        china_outbound_target=NULL,
                        china_outbound_note='China target pool vừa bật - chờ kiểm tra',
                        china_outbound_status_v6=CASE WHEN current_ipv6 IS NOT NULL AND current_ipv6!='' THEN 'UNKNOWN' ELSE china_outbound_status_v6 END,
                        china_outbound_fail_count_v6=0,
                        china_outbound_recover_count_v6=0,
                        china_outbound_last_check_v6=NULL,
                        china_outbound_note_v6='IPv6 China target pool vừa bật - chờ kiểm tra',
                        updated_at=?
                    WHERE china_check_enabled=1
                """, (utcnow(),))
                conn_reset.commit()
                conn_reset.close()

            china_gate_changed = (
                old_china_probe_enabled != bool(new_cfg.get("china_probe_enabled"))
                or old_china_target_pool_enabled != bool(new_cfg.get("china_target_pool_enabled"))
            )
            if (
                old_china_target_pool_enabled
                and not bool(new_cfg.get("china_target_pool_enabled"))
            ):
                conn_reset = db()
                conn_reset.execute("""
                    UPDATE servers
                    SET china_outbound_status='DISABLED',
                        china_outbound_fail_count=0,
                        china_outbound_recover_count=0,
                        china_outbound_note='China target pool đã tắt',
                        china_outbound_status_v6='DISABLED',
                        china_outbound_fail_count_v6=0,
                        china_outbound_recover_count_v6=0,
                        china_outbound_note_v6='IPv6 China target pool đã tắt',
                        updated_at=?
                    WHERE china_check_enabled=1
                """, (utcnow(),))
                conn_reset.commit()
                conn_reset.close()

            dns_resync_queued = 0
            if china_gate_changed and new_cfg.get("cf_auto_dns"):
                try:
                    dns_resync_queued = enqueue_dns_resync_all()
                    log_activity(
                        "DNS_SYNC_QUEUE",
                        f"Đã xếp {dns_resync_queued} VPS đồng bộ DNS nền sau đổi China Check",
                        "INFO"
                    )
                except Exception as e:
                    log_activity(
                        "DNS_SYNC_ERROR",
                        f"Không xếp được hàng đợi DNS sau đổi China Check: {str(e)[:220]}",
                        "ERROR"
                    )

            if dns_resync_queued:
                flash(f"Đã lưu cấu hình. DNS đang đồng bộ nền cho {dns_resync_queued} VPS.")
            else:
                flash("Đã lưu cấu hình.")
        elif action == "test_cf":
            try:
                zid = cloudflare_test(); flash(f"Cloudflare OK - Zone ID: {zid}")
            except Exception as e:
                flash(f"Cloudflare lỗi: {e}")
        elif action == "sync_cf":
            try:
                ok, errors = sync_all_dns()
                flash(f"Đã đồng bộ {ok} VPS" + (f"; lỗi: {' | '.join(errors[:2])}" if errors else ""))
            except Exception as e:
                flash(f"Đồng bộ DNS lỗi: {e}")
        return redirect(url_for("settings_page"))
    cfg = load_settings()
    return render_template(
        "settings.html", settings=cfg,
        nyanpass_command=load_nyanpass_command(),
        token_saved=bool(cfg.get("cf_token"))
    )

def authorized_agent_row(server_uuid):
    server_uuid=str(server_uuid or "").strip()
    supplied_token=get_bearer_token()
    if not server_uuid or not supplied_token:
        return None
    conn=db()
    row=conn.execute("SELECT * FROM servers WHERE server_uuid=?",(server_uuid,)).fetchone()
    conn.close()
    if not row:
        return None
    stored_hash=row["agent_token_hash"]
    supplied_hash=hashlib.sha256(supplied_token.encode()).hexdigest()
    if not stored_hash or not hmac.compare_digest(supplied_hash,stored_hash):
        return None
    return row


@app.get("/api/v1/china-target/config")
def china_target_config():
    server_uuid=request.args.get("server_uuid","")
    row=authorized_agent_row(server_uuid)
    if not row:
        return jsonify({"ok":False,"error":"unauthorized"}),401

    cfg=load_settings()
    raw_v4=str(cfg.get("china_target_pool_v4") or "")
    raw_v6=str(cfg.get("china_target_pool_v6") or "")
    targets_v4=[
        t for t in parse_china_target_pool(raw_v4)
        if ipaddress.ip_address(t["ip"]).version==4
    ]
    targets_v6=[
        t for t in parse_china_target_pool(raw_v6)
        if ipaddress.ip_address(t["ip"]).version==6
    ]
    selected=set(china_check_families_for_server(row,cfg))
    enabled=bool(cfg.get("china_target_pool_enabled")) and bool(row["china_check_enabled"]) and bool(targets_v4 or targets_v6)
    preferred=str(row["china_outbound_target"] or "").strip()
    preferred_v6=str(row["china_outbound_target_v6"] or "").strip()
    if preferred: targets_v4.sort(key=lambda t:0 if f"{t['ip']}|{t['port']}"==preferred else 1)
    if preferred_v6: targets_v6.sort(key=lambda t:0 if f"{t['ip']}|{t['port']}"==preferred_v6 else 1)

    return jsonify({
        "ok":True,
        "enabled":enabled,
        "mode":str(cfg.get("china_target_mode") or "auto").lower(),
        "interval":max(5,min(300,int(cfg.get("china_target_interval",15) or 15))),
        "timeout":max(1,min(10,int(cfg.get("china_target_timeout",3) or 3))),
        "stale_seconds":min(
            600,
            max(
                60,
                max(5,min(300,int(cfg.get("china_target_interval",15) or 15))) * 2,
                max(60,min(600,int(cfg.get("china_target_stale_seconds",120) or 120)))
            )
        ),
        "targets":targets_v4,
        "targets_v4":targets_v4,
        "targets_v6":targets_v6,
        "ipv4_enabled":bool(enabled and "ipv4" in selected and targets_v4 and str(row["current_ip"] or "").strip()),
        "ipv6_enabled":bool(enabled and "ipv6" in selected and targets_v6 and str(row["current_ipv6"] or "").strip()),
        "preferred":preferred,
        "preferred_v6":preferred_v6,
    })


@app.post("/api/v1/china-target/report")
def china_target_report():
    data=request.get_json(silent=True) or {}
    server_uuid=str(data.get("server_uuid","")).strip()
    row=authorized_agent_row(server_uuid)
    if not row: return jsonify({"ok":False,"error":"unauthorized"}),401
    cfg=load_settings()
    if not cfg.get("china_target_pool_enabled") or not row["china_check_enabled"]:
        return jsonify({"ok":True,"ignored":True})

    family=str(data.get("family","ipv4")).lower()
    is_v6=family in ("ipv6","v6","6","aaaa")
    if not china_family_enabled_for_server(row,"ipv6" if is_v6 else "ipv4",cfg):
        return jsonify({"ok":True,"ignored":True,"family":"ipv6" if is_v6 else "ipv4","reason":"family_not_used_by_group"})
    if is_v6 and not str(row["current_ipv6"] or "").strip():
        return jsonify({"ok":True,"ignored":True,"family":"ipv6","status":"NO_IP"})
    reachable=bool(data.get("reachable"))
    target=str(data.get("target","")).strip()[:100]
    note=str(data.get("note","")).strip()[:300]
    try: latency=int(data.get("latency_ms")) if data.get("latency_ms") is not None else None
    except Exception: latency=None

    fail_threshold=max(1,min(10,int(cfg.get("china_target_fail_threshold",3) or 3)))
    recover_threshold=max(1,min(10,int(cfg.get("china_target_recover_threshold",2) or 2)))
    suffix="_v6" if is_v6 else ""
    status_field="china_outbound_status"+suffix
    fail_field="china_outbound_fail_count"+suffix
    recover_field="china_outbound_recover_count"+suffix
    last_field="china_outbound_last_check"+suffix
    latency_field="china_outbound_latency_ms"+suffix
    target_field="china_outbound_target"+suffix
    note_field="china_outbound_note"+suffix
    old_status=str(row[status_field] or "UNKNOWN").upper()
    old_fail=int(row[fail_field] or 0); old_recover=int(row[recover_field] or 0)

    if reachable:
        new_fail=0; new_recover=old_recover+1
        if old_status=="BLOCKED":
            new_status="OK" if new_recover>=recover_threshold else "RECOVERING"
        else:
            new_status="OK"; new_recover=min(new_recover,recover_threshold)
    else:
        new_recover=0; new_fail=old_fail+1
        new_status="BLOCKED" if new_fail>=fail_threshold else "SUSPECT"

    now=utcnow(); conn=db()
    conn.execute(f"""UPDATE servers SET {status_field}=?,{fail_field}=?,{recover_field}=?,
                     {last_field}=?,{latency_field}=?,{target_field}=?,{note_field}=?,updated_at=? WHERE id=?""",
                 (new_status,new_fail,new_recover,now,latency,target,note,now,row["id"]))
    conn.commit(); fresh=conn.execute("SELECT * FROM servers WHERE id=?",(row["id"],)).fetchone(); conn.close()
    if new_status!=old_status:
        fam="IPv6" if is_v6 else "IPv4"
        log_activity("CHINA_OUTBOUND_V6" if is_v6 else "CHINA_OUTBOUND",
                     f"{row['name']} {fam}: outbound {old_status} → {new_status}"+(f" ({target})" if target else ""),
                     "WARN" if new_status=="BLOCKED" else "INFO",row["id"])
        try:
            if cloudflare_configured(cfg): sync_dns_for_server(row["id"],force=True)
        except Exception as e:
            try: _set_group_dns_state(row["id"],"AAAA" if is_v6 else "A","ERROR",str(e))
            except Exception: pass
    return jsonify({"ok":True,"family":"ipv6" if is_v6 else "ipv4","status":new_status,
                    "fail_count":new_fail,"recover_count":new_recover,"target":target})



@app.post("/api/v1/heartbeat")
def heartbeat():
    data = request.get_json(silent=True) or {}
    server_uuid = str(data.get("server_uuid", "")).strip()
    current_ip = str(data.get("ip", "")).strip()
    current_ipv6 = str(data.get("ipv6", "")).strip()
    local_hint = str(data.get("local_hint", "")).strip().upper()
    if local_hint not in ("JP","HK","SG"):
        local_hint = ""
    if not server_uuid:
        return jsonify({"ok": False, "error": "server_uuid required"}), 400
    if not current_ip:
        return jsonify({"ok": False, "error": "ip required"}), 400
    try:
        ipaddress.ip_address(current_ip)
    except ValueError:
        return jsonify({"ok": False, "error": "invalid ip"}), 400
    if current_ipv6:
        try:
            parsed6=ipaddress.ip_address(current_ipv6)
            if parsed6.version != 6:
                return jsonify({"ok": False, "error": "invalid ipv6"}), 400
        except ValueError:
            return jsonify({"ok": False, "error": "invalid ipv6"}), 400

    supplied_token = get_bearer_token()
    if not supplied_token:
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    conn = db()
    row = conn.execute("SELECT * FROM servers WHERE server_uuid = ?", (server_uuid,)).fetchone()
    if row is None:
        conn.close()
        return jsonify({"ok": False, "error": "unknown_server"}), 403

    stored_hash = row["agent_token_hash"]
    supplied_hash = hashlib.sha256(supplied_token.encode()).hexdigest()
    if not stored_hash or not hmac.compare_digest(supplied_hash, stored_hash):
        conn.close()
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    previous_ip = row["current_ip"]
    ip_changed = bool(previous_ip and previous_ip != current_ip)
    previous_ipv6 = row["current_ipv6"] if "current_ipv6" in row.keys() else None
    ipv6_changed = bool(current_ipv6 and current_ipv6 != str(previous_ipv6 or ""))
    server_id = row["id"]
    now = utcnow()
    # Monthly traffic is accumulated in DB and survives VPS reboot. Raw Linux
    # counters may reset after reboot; a lower raw value is treated as a new baseline.
    raw_traffic=data.get("traffic_raw_bytes")
    traffic_cfg=load_settings()
    traffic_check_enabled=bool(traffic_cfg.get("traffic_data_check_enabled", False))
    traffic_month=_traffic_cycle_info(traffic_cfg)[0]
    traffic_used=int(row["traffic_month_bytes"] or 0) if "traffic_month_bytes" in row.keys() else 0
    last_raw=row["traffic_last_raw_bytes"] if "traffic_last_raw_bytes" in row.keys() else None
    try: raw_traffic=max(0,int(raw_traffic)) if raw_traffic is not None else None
    except Exception: raw_traffic=None

    # Optional resource metrics ride on the existing heartbeat. Invalid or
    # missing values never reject a heartbeat and never affect status/traffic.
    def _metric_float(key, low=0.0, high=None):
        try:
            value=float(data.get(key))
            if value != value or value < low or (high is not None and value > high):
                return None
            return value
        except Exception:
            return None

    def _metric_int(key):
        try:
            value=int(data.get(key))
            return value if 0 <= value <= (1 << 60) else None
        except Exception:
            return None

    resource_keys=("cpu_percent","ram_used_bytes","ram_total_bytes","disk_used_bytes","disk_total_bytes")
    if any(key in data for key in resource_keys):
        resource_cpu=_metric_float("cpu_percent",0.0,100.0)
        resource_ram_used=_metric_int("ram_used_bytes")
        resource_ram_total=_metric_int("ram_total_bytes")
        resource_disk_used=_metric_int("disk_used_bytes")
        resource_disk_total=_metric_int("disk_total_bytes")
        if resource_ram_total is not None and resource_ram_total <= 0:
            resource_ram_total=None
        if resource_ram_used is not None and resource_ram_total is not None and resource_ram_used > resource_ram_total:
            resource_ram_used=None
        if resource_disk_total is not None and resource_disk_total <= 0:
            resource_disk_total=None
        if resource_disk_used is not None and resource_disk_total is not None and resource_disk_used > resource_disk_total:
            resource_disk_used=None
        # A snapshot is atomic: only replace it when all five values are valid.
        # This prevents one fresh field from making retained/stale RAM or disk
        # values look fresh under the shared resource_updated_at timestamp.
        if all(v is not None for v in (resource_cpu,resource_ram_used,resource_ram_total,resource_disk_used,resource_disk_total)):
            conn.execute("""UPDATE servers SET
                resource_cpu_pct=?,resource_ram_used_bytes=?,resource_ram_total_bytes=?,
                resource_disk_used_bytes=?,resource_disk_total_bytes=?,resource_updated_at=?
                WHERE id=?""",
                (resource_cpu,resource_ram_used,resource_ram_total,resource_disk_used,resource_disk_total,now,server_id))

    if raw_traffic is not None and traffic_check_enabled:
        old_month=str(row["traffic_month_key"] or "") if "traffic_month_key" in row.keys() else ""
        if old_month!=traffic_month:
            # Provider quota cycle just changed. The Linux NIC counter itself
            # normally does NOT reset, so use the first raw value only as the
            # new baseline and start this provider cycle at 0.
            traffic_used=0
        elif last_raw is not None:
            # Counter rollback/reset (reboot, interface recreation, agent source change):
            # do NOT add the new lifetime counter to this month. Treat it only as
            # the new baseline; the next heartbeat will resume delta accounting.
            if raw_traffic >= int(last_raw):
                traffic_used += raw_traffic - int(last_raw)
        conn.execute("UPDATE servers SET traffic_month_bytes=?,traffic_last_raw_bytes=?,traffic_month_key=?,traffic_updated_at=? WHERE id=?",
                     (traffic_used,raw_traffic,traffic_month,utcnow(),server_id))
    conn.execute("""
        UPDATE servers
        SET previous_ip = CASE WHEN current_ip IS NOT NULL AND current_ip != ? THEN current_ip ELSE previous_ip END,
            current_ip = ?,
            previous_ipv6 = CASE WHEN ?<>'' AND current_ipv6 IS NOT NULL AND current_ipv6<>? THEN current_ipv6 ELSE previous_ipv6 END,
            current_ipv6 = CASE WHEN ?<>'' THEN ? ELSE current_ipv6 END,
            status = 'ONLINE', success_count = success_count + 1,
            fail_count = 0, last_seen = ?, updated_at = ?
        WHERE server_uuid = ?
    """, (current_ip,current_ip,current_ipv6,current_ipv6,current_ipv6,current_ipv6,now,now,server_uuid))
    # IP-scoped China results must never carry over to a different address.
    # Reset in the SAME heartbeat transaction as current_ip/current_ipv6 so the
    # DNS Pool controller cannot observe "new IP + old ALLOW" between commits.
    if ip_changed:
        conn.execute("""UPDATE servers SET
            china_status='UNKNOWN',china_fail_count=0,china_success_count=0,china_recover_count=0,
            china_last_check=NULL,china_last_latency_ms=NULL,china_probe_note='IP vừa đổi - chờ China Check',china_good_port=NULL,
            china_outbound_status='UNKNOWN',china_outbound_fail_count=0,china_outbound_recover_count=0,
            china_outbound_last_check=NULL,china_outbound_latency_ms=NULL,china_outbound_target=NULL,
            china_outbound_note='IP vừa đổi - chờ China outbound check'
            WHERE id=?""",(server_id,))
    if ipv6_changed:
        conn.execute("""UPDATE servers SET
            china_status_v6='UNKNOWN',china_fail_count_v6=0,china_success_count_v6=0,china_recover_count_v6=0,
            china_last_check_v6=NULL,china_last_latency_ms_v6=NULL,china_probe_note_v6='IPv6 vừa đổi - chờ China Check',china_good_port_v6=NULL,
            china_outbound_status_v6='UNKNOWN',china_outbound_fail_count_v6=0,china_outbound_recover_count_v6=0,
            china_outbound_last_check_v6=NULL,china_outbound_latency_ms_v6=NULL,china_outbound_target_v6=NULL,
            china_outbound_note_v6='IPv6 vừa đổi - chờ China outbound check'
            WHERE id=?""",(server_id,))
    current_local=str(row["local_code"] or "").strip().upper() if "local_code" in row.keys() else ""
    local_source=str(row["local_source"] or "").strip().lower() if "local_source" in row.keys() else ""
    # Auto Local is metadata-only and must stay lightweight: do not rewrite the
    # same value on every heartbeat. The WHERE clause re-checks ownership at
    # write time so a concurrent manual admin change cannot be overwritten.
    if local_hint and local_hint != current_local and (not current_local or local_source=="auto"):
        conn.execute("""UPDATE servers SET local_code=?,local_source='auto',local_updated_at=?,updated_at=?
                        WHERE id=? AND (TRIM(COALESCE(local_code,''))='' OR LOWER(TRIM(COALESCE(local_source,'')))='auto')""",
                     (local_hint,now,now,server_id))
    conn.commit()
    conn.close()
    try:
        rebalance_rotation_group(row["group_name"] or "Default")
    except Exception:
        pass
    if row["status"] != "ONLINE":
        log_activity("VPS_ONLINE", f"{row['name']} đã online - {current_ip}", "INFO", server_id)
        create_notification("VPS online", f"{row['name']} đã online với IP {current_ip}", "success")
    elif ip_changed:
        log_activity("IP_CHANGE", f"{row['name']} đổi IP {previous_ip} → {current_ip}", "INFO", server_id)
        create_notification("IP VPS thay đổi", f"{row['name']}: {previous_ip} → {current_ip}", "info")
    try:
        conn_profile=db(); profile_row=conn_profile.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone(); conn_profile.close()
        isolated = bool(profile_row and group_dns_isolated(profile_row))
        if isolated or cloudflare_ready():
            # China BLOCKED has higher DNS priority than heartbeat ONLINE.
            # Heartbeat may update VPS status/IP, but must NEVER recreate DNS
            # while China Check is actively blocking this VPS.
            # Re-read the current row so heartbeat cannot revive DNS from a
            # stale China state if either external or outbound check just BLOCKED.
            conn_guard = db()
            guard_row = conn_guard.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
            conn_guard.close()
            china_gate = china_dns_gate(guard_row) if guard_row else "ALLOW"

            # Event-driven DNS. For PENDING/BLOCKED, sync only when an existing
            # record needs to be removed/kept off. For ALLOW, normal create/update
            # behavior is enabled.
            dns_state = str(row["dns_status"] or "UNKNOWN").upper() if "dns_status" in row.keys() else "UNKNOWN"
            has_record = bool(str(row["cloudflare_record_id"] or "").strip())
            dns_state_v6 = str(row["dns_status_v6"] or "UNKNOWN").upper() if "dns_status_v6" in row.keys() else "UNKNOWN"
            has_record_v6 = bool(str(row["cloudflare_record_id_v6"] or "").strip()) if "cloudflare_record_id_v6" in row.keys() else False
            profile_now = get_group_dns_profile(row["group_name"]) if isolated else {"dns_ipv6_enabled":0}
            wants_v6 = bool(profile_now.get("dns_ipv6_enabled")) and bool(current_ipv6 or previous_ipv6)

            if china_gate == "ALLOW":
                needs_dns_sync = (
                    row["status"] != "ONLINE"
                    or ip_changed
                    or ipv6_changed
                    or dns_state != "ACTIVE"
                    or not has_record
                    or (isolated and wants_v6 and (dns_state_v6 != "ACTIVE" or not has_record_v6))
                )
            else:
                needs_dns_sync = has_record or dns_state not in ("PENDING","NONE")

            if needs_dns_sync:
                sync_dns_for_server(server_id)
    except Exception as e:
        try:
            set_dns_state(server_id, "ERROR", str(e))
            log_activity("DNS_SYNC_ERROR", f"{row['name']}: DNS ONLINE lỗi: {str(e)[:220]}", "ERROR", server_id)
        except Exception:
            pass
    return jsonify({"ok": True, "server_uuid": server_uuid, "current_ip": current_ip,
                    "current_ipv6": current_ipv6 or previous_ipv6 or "",
                    "previous_ip": previous_ip, "ip_changed": ip_changed,
                    "ipv6_changed": ipv6_changed, "status": "ONLINE"})


@app.get("/api/v1/probe/targets")
def probe_targets():
    if not probe_api_authorized():
        return jsonify({"ok":False,"error":"unauthorized"}),401
    cfg=load_settings()
    if not cfg.get("china_probe_enabled"):
        return jsonify({"ok":True,"enabled":False,"targets":[]})
    default_ports=parse_probe_ports(cfg.get("china_probe_auto_ports","443,80,22"))
    conn=db()
    rows=conn.execute("""SELECT * FROM servers
                         WHERE status='ONLINE' AND china_check_enabled=1
                           AND ((current_ip IS NOT NULL AND current_ip!='')
                             OR (current_ipv6 IS NOT NULL AND current_ipv6!=''))
                         ORDER BY id ASC""").fetchall()
    conn.close()
    targets=[]
    for row in rows:
        manual=int(row["china_probe_port"] or 0)
        selected=set(china_check_families_for_server(row,cfg))
        for family,ip_field,good_field in (
            ("ipv4","current_ip","china_good_port"),
            ("ipv6","current_ipv6","china_good_port_v6"),
        ):
            if family not in selected:
                continue
            ip=str(row[ip_field] or "").strip()
            if not ip:
                continue
            good=int(row[good_field] or 0)
            if manual>0:
                ports=[manual]; mode="manual"
            else:
                ports=[]
                if good>0: ports.append(good)
                for p in default_ports:
                    if p not in ports: ports.append(p)
                mode="auto"
            targets.append({"server_uuid":row["server_uuid"],"name":row["name"],
                            "ip":ip,"family":family,"mode":mode,"ports":ports})
    return jsonify({"ok":True,"enabled":True,"targets":targets})


@app.post("/api/v1/probe/report")
def probe_report():
    if not probe_api_authorized():
        return jsonify({"ok":False,"error":"unauthorized"}),401
    cfg=load_settings()
    data=request.get_json(silent=True) or {}
    server_uuid=str(data.get("server_uuid","")).strip()
    family=str(data.get("family","ipv4")).lower()
    is_v6=family in ("ipv6","v6","6","aaaa")
    reachable=bool(data.get("reachable"))
    latency_ms=data.get("latency_ms")
    selected_port=data.get("selected_port")
    no_port_confirmed=bool(data.get("no_port_confirmed"))
    note=str(data.get("note","")).strip()[:300]
    if not server_uuid:
        return jsonify({"ok":False,"error":"server_uuid required"}),400
    try: latency_ms=int(latency_ms) if latency_ms is not None else None
    except Exception: latency_ms=None
    try: selected_port=int(selected_port) if selected_port else None
    except Exception: selected_port=None

    fail_threshold=max(1,min(10,int(cfg.get("china_probe_fail_threshold",3) or 3)))
    recover_threshold=max(1,min(10,int(cfg.get("china_probe_recover_threshold",3) or 3)))
    conn=db(); row=conn.execute("SELECT * FROM servers WHERE server_uuid=?",(server_uuid,)).fetchone()
    if row is None:
        conn.close(); return jsonify({"ok":False,"error":"unknown_server"}),404
    if not bool(row["china_check_enabled"]):
        conn.close(); return jsonify({"ok":True,"ignored":True,"china_status":"DISABLED"})
    if not china_family_enabled_for_server(row,"ipv6" if is_v6 else "ipv4",cfg):
        conn.close(); return jsonify({"ok":True,"ignored":True,"family":"ipv6" if is_v6 else "ipv4","reason":"family_not_used_by_group"})
    if is_v6 and not str(row["current_ipv6"] or "").strip():
        conn.close(); return jsonify({"ok":True,"ignored":True,"family":"ipv6","china_status":"NO_IP"})

    suffix="_v6" if is_v6 else ""
    status_field="china_status"+suffix
    fail_field="china_fail_count"+suffix
    success_field="china_success_count"+suffix
    recover_field="china_recover_count"+suffix
    last_field="china_last_check"+suffix
    latency_field="china_last_latency_ms"+suffix
    good_field="china_good_port"+suffix
    note_field="china_probe_note"+suffix
    old_status=str(row[status_field] or "UNKNOWN").upper()
    old_good=int(row[good_field] or 0)

    if reachable:
        new_fail=0
        new_success=int(row[success_field] or 0)+1
        new_recover=int(row[recover_field] or 0)+1
        new_good=selected_port or old_good or None
        if old_status in ("BLOCKED","RECOVERING"):
            new_status="OK" if new_recover>=recover_threshold else "RECOVERING"
        else:
            new_status="OK"; new_recover=min(new_recover,recover_threshold)
    else:
        new_success=0; new_recover=0; new_good=old_good or None
        if no_port_confirmed and not old_good and int(row["china_probe_port"] or 0)==0:
            new_fail=0; new_status="NO_PORT"
        else:
            new_fail=int(row[fail_field] or 0)+1
            new_status="BLOCKED" if new_fail>=fail_threshold else "SUSPECT"

    now=utcnow()
    conn.execute(f"""UPDATE servers SET {status_field}=?,{fail_field}=?,{success_field}=?,
                     {recover_field}=?,{last_field}=?,{latency_field}=?,{good_field}=?,
                     {note_field}=?,updated_at=? WHERE server_uuid=?""",
                 (new_status,new_fail,new_success,new_recover,now,latency_ms,new_good,note,now,server_uuid))
    sid=row["id"]; conn.commit(); fresh=conn.execute("SELECT * FROM servers WHERE id=?",(sid,)).fetchone(); conn.close()

    if new_status!=old_status:
        fam="IPv6" if is_v6 else "IPv4"
        log_activity("CHINA_STATUS_V6" if is_v6 else "CHINA_STATUS",
                     f"{row['name']} {fam}: {old_status} → {new_status}",
                     "WARN" if new_status=="BLOCKED" else "INFO",sid)
        if new_status=="BLOCKED":
            ip=row["current_ipv6"] if is_v6 else row["current_ip"]
            create_notification(f"{fam} bị chặn nội địa",f"{row['name']} ({ip}) bị China Probe đánh dấu BLOCKED","error")
        try:
            if cloudflare_configured(cfg):
                sync_dns_for_server(sid,force=True)
        except Exception as e:
            try:
                _set_group_dns_state(sid,"AAAA" if is_v6 else "A","ERROR",str(e))
            except Exception: pass
    return jsonify({"ok":True,"server_uuid":server_uuid,"family":"ipv6" if is_v6 else "ipv4",
                    "china_status":new_status,"fail_count":new_fail,
                    "recover_count":new_recover,"good_port":new_good})


@app.get("/probe-install.sh")
@login_required
def probe_install_script():
    try:
        token = load_probe_token()
    except Exception:
        return Response("probe token missing", status=500, mimetype="text/plain")

    panel_url = get_panel_url()
    script = f"""#!/bin/bash
set -e
MANAGER_URL='{panel_url}'
PROBE_TOKEN='{token}'
mkdir -p /opt/relay-china-probe
chmod 700 /opt/relay-china-probe
cat > /opt/relay-china-probe/probe.py <<'PY'
import json, socket, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

MANAGER_URL = {panel_url!r}
TOKEN = {token!r}

def api(path, payload=None):
    headers = {{"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}}
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(MANAGER_URL + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())

def tcp_check(ip, port, timeout=4):
    start = time.time()
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return True, int((time.time() - start) * 1000), "tcp_ok"
    except Exception as e:
        return False, None, str(e)[:160]

def check_target(target):
    ip = target["ip"]
    ports = target.get("ports") or []
    mode = target.get("mode", "auto")
    notes = []

    for port in ports:
        ok, latency, note = tcp_check(ip, port)
        if ok:
            return {{
                "server_uuid": target["server_uuid"],
                "reachable": True,
                "latency_ms": latency,
                "selected_port": int(port),
                "no_port_confirmed": False,
                "note": f"{{mode}} port {{port}} ok"
            }}
        notes.append(f"{{port}}:{{note}}")

    return {{
        "server_uuid": target["server_uuid"],
        "reachable": False,
        "latency_ms": None,
        "selected_port": None,
        "no_port_confirmed": True if mode == "auto" else False,
        "note": ("; ".join(notes))[:280]
    }}

while True:
    started = time.time()
    try:
        result = api("/api/v1/probe/targets")
        if result.get("enabled"):
            targets = result.get("targets", [])
            with ThreadPoolExecutor(max_workers=min(20, max(1, len(targets)))) as pool:
                futures = {{pool.submit(check_target, t): t for t in targets}}
                for future in as_completed(futures):
                    try:
                        report = future.result()
                        api("/api/v1/probe/report", report)
                    except Exception:
                        pass
    except Exception:
        pass

    elapsed = time.time() - started
    time.sleep(max(5, 30 - elapsed))
PY
cat > /etc/systemd/system/relay-china-probe.service <<'EOF'
[Unit]
Description=Relay Manager China Probe
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/relay-china-probe/probe.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now relay-china-probe
systemctl --no-pager --full status relay-china-probe | head -15
"""
    return Response(script, mimetype="text/plain; charset=utf-8")

@app.get("/api/v1/servers")
def servers_api():
    if not admin_api_authorized():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    refresh_offline_statuses()
    conn = db()
    rows = conn.execute("""
        SELECT id, server_uuid, name, current_ip, previous_ip, relay_port, status,
               fail_count, success_count, last_seen, cloudflare_record_id,
            china_status, china_fail_count, china_success_count, china_last_check,
            china_last_latency_ms, china_probe_note, china_check_enabled,
            china_probe_port, china_good_port, china_recover_count,
            created_at, updated_at
        FROM servers ORDER BY id ASC
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])
