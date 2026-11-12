from pathlib import Path
import sqlite3

connection = sqlite3.connect(":memory:")
connection.execute("PRAGMA foreign_keys = ON")

migration_dir = Path(__file__).resolve().parents[1] / "migrations"
for migration in sorted(migration_dir.glob("*.sql")):
    connection.executescript(migration.read_text(encoding="utf-8"))

tables = {
    row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    )
}
required = {"users", "devices", "conversations", "conversation_members",
            "messages", "e2ee_device_keys", "e2ee_one_time_keys"}
missing = required - tables
if missing:
    raise SystemExit(f"Missing migrated tables: {sorted(missing)}")

device_key_columns = {
    row[1] for row in connection.execute("PRAGMA table_info(e2ee_device_keys)")
}
otk_columns = {
    row[1] for row in connection.execute("PRAGMA table_info(e2ee_one_time_keys)")
}
if not {"device_id", "user_id", "ed25519_identity_key", "curve25519_identity_key"} <= device_key_columns:
    raise SystemExit("E2EE device identity schema is incomplete.")
if not {"device_id", "key_id", "public_key", "signature", "claimed_at"} <= otk_columns:
    raise SystemExit("E2EE one-time prekey schema is incomplete.")

connection.execute(
    "INSERT INTO users (id, username, identity_public_key) VALUES ('u1', 'testuser', 'auth-key')"
)
connection.execute(
    "INSERT INTO devices (id, user_id, public_key) VALUES ('d1', 'u1', 'auth-device-key')"
)
connection.execute(
    "INSERT INTO e2ee_device_keys (device_id, user_id, ed25519_identity_key, curve25519_identity_key) VALUES ('d1', 'u1', 'ed-key', 'curve-key')"
)
connection.execute(
    "INSERT INTO e2ee_one_time_keys (id, device_id, key_id, public_key, signature) VALUES ('otk-row', 'd1', 'otk-1', 'otk-public', 'otk-signature')"
)
connection.execute(
    "UPDATE e2ee_one_time_keys SET claimed_at = CURRENT_TIMESTAMP WHERE id = 'otk-row'"
)
if connection.execute(
    "SELECT claimed_at FROM e2ee_one_time_keys WHERE id = 'otk-row'"
).fetchone()[0] is None:
    raise SystemExit("One-time prekey claim did not persist.")

print("PASS: all SQL migrations apply; E2EE schema, foreign keys and prekey claim update work.")
