"""
Accounts, invites and sessions on Turso (libSQL).

One file, standard library only: it talks to the Turso HTTP pipeline API with
urllib. Configure with two environment variables:

    TURSO_DATABASE_URL   libsql://<db>-<org>.turso.io   (or https://...)
    TURSO_AUTH_TOKEN     token from `turso db tokens create <db>`

Tables are created on first use (CREATE TABLE IF NOT EXISTS), so there is no
migration step:

    users      id, email (unique, lower-case), name, password_hash, role
               ('admin' | 'user'), status ('active' | 'disabled'), created_at
    sessions   token_hash (primary key), user_id, created_at, expires_at
    invites    code (primary key), role, note, created_by, created_at,
               used_by, used_at, expires_at

Only SHA-256 hashes of session tokens are stored. Passwords are hashed with
PBKDF2-HMAC-SHA256 (600k iterations, per-user salt).
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request

TURSO_URL_ENV = "TURSO_DATABASE_URL"
TURSO_TOKEN_ENV = "TURSO_AUTH_TOKEN"

SESSION_DAYS = 30
PBKDF2_ITERATIONS = 600_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class DbError(Exception):
    """The database is not configured or the call failed."""


# ---------------------------------------------------------------------------
# HTTP pipeline client
# ---------------------------------------------------------------------------

def _endpoint():
    url = os.environ.get(TURSO_URL_ENV, "").strip()
    token = os.environ.get(TURSO_TOKEN_ENV, "").strip()
    if not url or not token:
        raise DbError("Accounts are switched off: set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN.")
    if url.startswith("libsql://"):
        url = "https://" + url[len("libsql://"):]
    return url.rstrip("/") + "/v2/pipeline", token


def configured():
    return bool(os.environ.get(TURSO_URL_ENV, "").strip() and os.environ.get(TURSO_TOKEN_ENV, "").strip())


def _arg(value):
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "integer", "value": "1" if value else "0"}
    if isinstance(value, int):
        return {"type": "integer", "value": str(value)}
    if isinstance(value, float):
        return {"type": "float", "value": value}
    return {"type": "text", "value": str(value)}


def _value(cell):
    if cell is None:
        return None
    kind = cell.get("type")
    raw = cell.get("value")
    if kind == "null" or raw is None:
        return None
    if kind == "integer":
        return int(raw)
    if kind == "float":
        return float(raw)
    return raw


def _pipeline(stmts):
    """Run [(sql, params), ...] in one round trip. Returns list of (columns, rows)."""
    endpoint, token = _endpoint()
    payload = {
        "requests": [
            {"type": "execute", "stmt": {"sql": sql, "args": [_arg(p) for p in params or []]}}
            for sql, params in stmts
        ] + [{"type": "close"}],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raise DbError("Database call failed (%s)." % exc.code)
    except urllib.error.URLError as exc:
        raise DbError("Database unreachable: %s" % exc.reason)
    out = []
    for result in body.get("results", []):
        if result.get("type") == "error":
            raise DbError("Database error: %s" % result.get("error", {}).get("message", "unknown"))
        response = result.get("response", {}).get("result", {})
        cols = [c.get("name") for c in response.get("cols", [])]
        rows = [[_value(cell) for cell in row] for row in response.get("rows", [])]
        out.append((cols, rows))
    return out


def query(sql, params=None):
    cols, rows = _pipeline([(sql, params)])[0]
    return [dict(zip(cols, row)) for row in rows]


def _write(sql, params=None):
    """Run one write. Returns (rows_affected, last_insert_rowid)."""
    endpoint, token = _endpoint()
    payload = {
        "requests": [
            {"type": "execute", "stmt": {"sql": sql, "args": [_arg(p) for p in params or []]}},
            {"type": "close"},
        ]
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raise DbError("Database call failed (%s)." % exc.code)
    except urllib.error.URLError as exc:
        raise DbError("Database unreachable: %s" % exc.reason)
    result = body["results"][0]
    if result.get("type") == "error":
        raise DbError("Database error: %s" % result.get("error", {}).get("message", "unknown"))
    r = result.get("response", {}).get("result", {})
    last = r.get("last_insert_rowid")
    return int(r.get("affected_row_count", 0)), (int(last) if last else None)


SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL DEFAULT '',
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        status TEXT NOT NULL DEFAULT 'active',
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)""",
    """CREATE TABLE IF NOT EXISTS invites (
        code TEXT PRIMARY KEY,
        role TEXT NOT NULL DEFAULT 'user',
        note TEXT NOT NULL DEFAULT '',
        created_by INTEGER,
        created_at INTEGER NOT NULL,
        used_by INTEGER,
        used_at INTEGER,
        expires_at INTEGER
    )""",
]

_schema_ready = False


def ensure_schema():
    global _schema_ready
    if _schema_ready:
        return
    _pipeline([(sql, []) for sql in SCHEMA])
    _schema_ready = True


# ---------------------------------------------------------------------------
# Passwords and tokens
# ---------------------------------------------------------------------------

def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITERATIONS, salt.hex(), digest.hex())


def verify_password(password, stored):
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, AttributeError):
        return False


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def normalise_email(email):
    return (email or "").strip().lower()


def valid_email(email):
    return bool(EMAIL_RE.fullmatch(email or ""))


def valid_password(password):
    return isinstance(password, str) and len(password) >= 8


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def _public_user(row):
    if not row:
        return None
    return {
        "id": row["id"],
        "email": row["email"],
        "name": row.get("name") or "",
        "role": row["role"],
        "status": row["status"],
        "createdAt": row["created_at"],
    }


def create_user(email, password, name="", role="user"):
    email = normalise_email(email)
    if not valid_email(email):
        raise ValueError("Enter a valid email address.")
    if not valid_password(password):
        raise ValueError("Password must be at least 8 characters.")
    now = int(time.time())
    try:
        _write(
            "INSERT INTO users (email, name, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)",
            [email, (name or "").strip(), hash_password(password), role, now],
        )
    except DbError as exc:
        if "UNIQUE" in str(exc).upper():
            raise ValueError("An account with that email already exists.")
        raise
    return get_user_by_email(email)


def get_user_by_email(email):
    rows = query("SELECT * FROM users WHERE email = ?", [normalise_email(email)])
    return rows[0] if rows else None


def get_user(user_id):
    rows = query("SELECT * FROM users WHERE id = ?", [user_id])
    return rows[0] if rows else None


def list_users():
    return [_public_user(r) for r in query("SELECT * FROM users ORDER BY created_at DESC")]


def set_user_status(user_id, status):
    if status not in ("active", "disabled"):
        raise ValueError("status must be active or disabled.")
    _write("UPDATE users SET status = ? WHERE id = ?", [status, user_id])
    if status == "disabled":
        _write("DELETE FROM sessions WHERE user_id = ?", [user_id])


def set_user_role(user_id, role):
    if role not in ("admin", "user"):
        raise ValueError("role must be admin or user.")
    _write("UPDATE users SET role = ? WHERE id = ?", [role, user_id])


def change_password(user_id, current_password, new_password, days=SESSION_DAYS):
    """Change your own password. Signs out every existing session and returns
    a fresh token, so the caller keeps exactly one (the new) session."""
    user = get_user(user_id)
    if not user or not verify_password(current_password, user["password_hash"]):
        raise ValueError("Your current password is wrong.")
    if not valid_password(new_password):
        raise ValueError("The new password must be at least 8 characters.")
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    # password change + session rotation go in one batch so they cannot half-apply
    _pipeline([
        ("UPDATE users SET password_hash = ? WHERE id = ?", [hash_password(new_password), user_id]),
        ("DELETE FROM sessions WHERE user_id = ?", [user_id]),
        ("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
         [_token_hash(token), user_id, now, now + days * 86400]),
    ])
    return token


def admin_reset_password(user_id, new_password):
    """Admin sets a new password for a user and signs that user out everywhere."""
    if not valid_password(new_password):
        raise ValueError("Password must be at least 8 characters.")
    if not get_user(user_id):
        raise ValueError("No such user.")
    _write("UPDATE users SET password_hash = ? WHERE id = ?", [hash_password(new_password), user_id])
    _write("DELETE FROM sessions WHERE user_id = ?", [user_id])
    return True


# ---------------------------------------------------------------------------
# Login sessions
# ---------------------------------------------------------------------------

def create_session(user_id, days=SESSION_DAYS):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    _write(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        [_token_hash(token), user_id, now, now + days * 86400],
    )
    return token


def user_for_token(token):
    if not token:
        return None
    rows = query(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?",
        [_token_hash(token), int(time.time())],
    )
    if not rows:
        return None
    user = rows[0]
    if user["status"] != "active":
        return None
    return user


def delete_session(token):
    if token:
        _write("DELETE FROM sessions WHERE token_hash = ?", [_token_hash(token)])


# ---------------------------------------------------------------------------
# Invites
# ---------------------------------------------------------------------------

def create_invite(created_by, role="user", note="", days=14):
    code = "-".join(secrets.token_hex(3).upper() for _ in range(2))
    now = int(time.time())
    _write(
        "INSERT INTO invites (code, role, note, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        [code, role, (note or "")[:120], created_by, now, now + days * 86400],
    )
    return get_invite(code)


def get_invite(code):
    rows = query("SELECT * FROM invites WHERE code = ?", [(code or "").strip().upper()])
    return rows[0] if rows else None


def list_invites():
    return query(
        "SELECT i.*, u.email AS used_by_email FROM invites i "
        "LEFT JOIN users u ON u.id = i.used_by ORDER BY i.created_at DESC LIMIT 200"
    )


def invite_usable(invite):
    if not invite or invite.get("used_by"):
        return False
    expires = invite.get("expires_at")
    return not expires or expires > int(time.time())


def revoke_invite(code):
    _write("DELETE FROM invites WHERE code = ?", [(code or "").strip().upper()])


def register_with_invite(code, email, password, name=""):
    """Create a user from an invite. The invite is single-use."""
    invite = get_invite(code)
    if not invite:
        raise ValueError("Unknown invite code.")
    if invite.get("used_by"):
        raise ValueError("That invite code has already been used.")
    if not invite_usable(invite):
        raise ValueError("That invite code has expired.")
    user = create_user(email, password, name, role=invite["role"])
    now = int(time.time())
    _write(
        "UPDATE invites SET used_by = ?, used_at = ? WHERE code = ? AND used_by IS NULL",
        [user["id"], now, invite["code"]],
    )
    return user


def bootstrap_admin(email, password, name="Admin"):
    """Create the first admin account if no admin exists yet (idempotent)."""
    rows = query("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
    if rows:
        return None
    return create_user(email, password, name, role="admin")
