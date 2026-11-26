import secrets
import hashlib
import uuid
import sys

from app.main import db, utcnow, encrypt_agent_token, load_settings

name = sys.argv[1] if len(sys.argv) > 1 else "Relay VPS"
try:
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
except Exception:
    port = 443

server_uuid = str(uuid.uuid4())
token = secrets.token_hex(32)
token_hash = hashlib.sha256(token.encode()).hexdigest()
token_enc = encrypt_agent_token(token)
now = utcnow()

cfg_now = load_settings()
china_default_enabled = 1 if cfg_now.get("china_target_pool_enabled") else 0
china_default_status = "UNKNOWN" if china_default_enabled else "DISABLED"

conn = db()
conn.execute("""
INSERT INTO servers (
    server_uuid, name, relay_port, status,
    fail_count, success_count, agent_token_hash, agent_token_enc,
    created_at, updated_at
)
VALUES (?, ?, ?, 'NEW', 0, 0, ?, ?, ?, ?)
""", (
    server_uuid, name, port, token_hash, token_enc, now, now
))
server_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
conn.execute(
    """
    UPDATE servers SET
        group_name='Default',
        ssh_user='root',
        ssh_port=22,
        china_check_enabled=?,
        china_status=?,
        china_outbound_status=?,
        china_probe_note=?,
        china_outbound_note=?
    WHERE id=?
    """,
    (
        china_default_enabled,
        china_default_status,
        china_default_status,
        "China Check mặc định theo hệ thống: BẬT" if china_default_enabled else "China Check mặc định theo hệ thống: TẮT",
        "China outbound mặc định theo hệ thống: BẬT" if china_default_enabled else "China outbound mặc định theo hệ thống: TẮT",
        server_id,
    )
)
conn.commit()
conn.close()

print()
print("========================================")
print("SERVER CREATED")
print("========================================")
print("SERVER_UUID=" + server_uuid)
print("AGENT_TOKEN=" + token)
print("RELAY_PORT=" + str(port))
print("CHINA_CHECK_DEFAULT=" + ("ON" if china_default_enabled else "OFF"))
print("========================================")
print("Token đã được lưu mã hóa trong Relay Manager.")
print()
