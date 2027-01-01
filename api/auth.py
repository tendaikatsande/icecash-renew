"""
Accounts, sign-in and the admin API.

Mounted under /api by insurance.py. Auth is a signed-in user (session cookie
or Authorization: Bearer <token>), or — for machines — the X-Api-Key header
(API_KEY env var). The old ADMIN_TOKEN header still works for the request log.

Endpoints
    POST /api/auth/register   {invite, email, password, name}  -> creates account, signs in
    POST /api/auth/login      {email, password}                -> sets session cookie
    POST /api/auth/logout
    GET  /api/auth/me                                          -> current user
    POST /api/auth/password   {currentPassword, newPassword}   -> change own password
    GET  /api/auth/invite/<code>                               -> is this invite usable?

    GET  /api/admin/users                                      admin
    POST /api/admin/users     {email, password, name, role}    admin: create account directly
    PATCH /api/admin/users/<id> {status?, role?, password?}    admin: disable/enable, role, reset password
    GET  /api/admin/invites                                    admin
    POST /api/admin/invites   {role?, note?, days?}            admin
    DELETE /api/admin/invites/<code>                           admin
"""

import os
import time

from flask import Blueprint, g, jsonify, request

try:
    from . import db
except ImportError:  # pragma: no cover - when imported as a top-level module
    import db

auth_bp = Blueprint("auth", __name__)

COOKIE_NAME = "icecash_session"
API_KEY_ENV = "API_KEY"
ADMIN_TOKEN_ENV = "ADMIN_TOKEN"


def _fail(message, status=400, **extra):
    body = {"error": message}
    body.update(extra)
    return jsonify(body), status


def _user_json(user):
    return {
        "id": user["id"],
        "email": user["email"],
        "name": user.get("name") or "",
        "role": user["role"],
        "status": user["status"],
    }


def _session_token():
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _set_cookie(response, token):
    response.set_cookie(
        COOKIE_NAME, token, max_age=db.SESSION_DAYS * 86400, httponly=True,
        samesite="Lax", secure=request.is_secure or request.headers.get("X-Forwarded-Proto") == "https",
        path="/",
    )
    return response


def current_user():
    """The signed-in user for this request, or None. Cached on flask.g."""
    if hasattr(g, "_user"):
        return g._user
    user = None
    token = _session_token()
    if token and db.configured():
        try:
            user = db.user_for_token(token)
        except db.DbError:
            user = None
    g._user = user
    return user


def _api_key_ok():
    expected = os.environ.get(API_KEY_ENV, "")
    supplied = request.headers.get("X-Api-Key", "")
    if not expected or not supplied:
        return False
    import hmac
    return hmac.compare_digest(supplied.encode(), expected.encode())


def _admin_token_ok():
    expected = os.environ.get(ADMIN_TOKEN_ENV, "")
    supplied = request.headers.get("X-Admin-Token", "")
    if not expected or not supplied:
        return False
    import hmac
    return hmac.compare_digest(supplied.encode(), expected.encode())


def is_admin():
    user = current_user()
    return bool(user and user["role"] == "admin")


# ---------------------------------------------------------------------------
# Auth endpoints
# ---------------------------------------------------------------------------

@auth_bp.post("/auth/register")
def register():
    if not db.configured():
        return _fail("Accounts are switched off on this deployment.", 503)
    data = request.get_json(silent=True) or {}
    try:
        user = db.register_with_invite(data.get("invite"), data.get("email"), data.get("password"), data.get("name"))
    except ValueError as exc:
        return _fail(str(exc), 400)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    token = db.create_session(user["id"])
    response = jsonify({"user": _user_json(user), "token": token})
    return _set_cookie(response, token)


@auth_bp.post("/auth/login")
def login():
    if not db.configured():
        return _fail("Accounts are switched off on this deployment.", 503)
    data = request.get_json(silent=True) or {}
    email = db.normalise_email(data.get("email"))
    password = data.get("password") or ""
    try:
        user = db.get_user_by_email(email)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    if not user or not db.verify_password(password, user["password_hash"]):
        return _fail("Wrong email or password.", 401)
    if user["status"] != "active":
        return _fail("This account has been disabled.", 403)
    token = db.create_session(user["id"])
    response = jsonify({"user": _user_json(user), "token": token})
    return _set_cookie(response, token)


@auth_bp.post("/auth/logout")
def logout():
    token = _session_token()
    if token and db.configured():
        try:
            db.delete_session(token)
        except db.DbError:
            pass
    response = jsonify({"ok": True})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@auth_bp.post("/auth/password")
def change_password():
    """Change your own password: {currentPassword, newPassword}. Keeps this session, signs out the others."""
    user = current_user()
    if not user:
        return _fail("Sign in first.", 401)
    data = request.get_json(silent=True) or {}
    try:
        new_token = db.change_password(user["id"], data.get("currentPassword") or "", data.get("newPassword") or "")
    except ValueError as exc:
        return _fail(str(exc), 400)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    response = jsonify({"ok": True, "token": new_token})
    return _set_cookie(response, new_token)


@auth_bp.get("/auth/me")
def me():
    user = current_user()
    if not user:
        return _fail("Not signed in.", 401)
    return jsonify({"user": _user_json(user)})


@auth_bp.get("/auth/invite/<code>")
def check_invite(code):
    if not db.configured():
        return _fail("Accounts are switched off on this deployment.", 503)
    try:
        invite = db.get_invite(code)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    if not invite or not db.invite_usable(invite):
        return jsonify({"usable": False})
    return jsonify({"usable": True, "role": invite["role"], "note": invite["note"]})


# ---------------------------------------------------------------------------
# Admin endpoints
# ---------------------------------------------------------------------------

def _require_admin():
    user = current_user()
    if not user:
        return _fail("Sign in as an admin first.", 401)
    if user["role"] != "admin":
        return _fail("Admin only.", 403)
    return None


@auth_bp.get("/admin/users")
def admin_users():
    denied = _require_admin()
    if denied:
        return denied
    try:
        return jsonify({"users": db.list_users()})
    except db.DbError as exc:
        return _fail(str(exc), 503)


@auth_bp.post("/admin/users")
def admin_create_user():
    denied = _require_admin()
    if denied:
        return denied
    data = request.get_json(silent=True) or {}
    try:
        user = db.create_user(data.get("email"), data.get("password"), data.get("name"),
                              role=data.get("role") or "user")
    except ValueError as exc:
        return _fail(str(exc), 400)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    return jsonify({"user": _user_json(user)}), 201


@auth_bp.patch("/admin/users/<int:user_id>")
def admin_update_user(user_id):
    denied = _require_admin()
    if denied:
        return denied
    data = request.get_json(silent=True) or {}
    me_id = current_user()["id"]
    try:
        if "password" in data:
            if not data["password"]:
                return _fail("Password must be at least 8 characters.", 400)
            db.admin_reset_password(user_id, data["password"])
        if "status" in data:
            if user_id == me_id and data["status"] == "disabled":
                return _fail("You cannot disable your own account.", 400)
            db.set_user_status(user_id, data["status"])
        if "role" in data:
            if user_id == me_id and data["role"] != "admin":
                return _fail("You cannot remove your own admin role.", 400)
            db.set_user_role(user_id, data["role"])
    except ValueError as exc:
        return _fail(str(exc), 400)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    user = db.get_user(user_id)
    if not user:
        return _fail("No such user.", 404)
    return jsonify({"user": _user_json(user)})


@auth_bp.get("/admin/invites")
def admin_invites():
    denied = _require_admin()
    if denied:
        return denied
    try:
        invites = db.list_invites()
    except db.DbError as exc:
        return _fail(str(exc), 503)
    now = int(time.time())
    return jsonify({"invites": [{
        "code": i["code"], "role": i["role"], "note": i["note"],
        "createdAt": i["created_at"], "expiresAt": i["expires_at"],
        "usedBy": i.get("used_by_email"), "usedAt": i.get("used_at"),
        "usable": bool(not i.get("used_by") and (not i.get("expires_at") or i["expires_at"] > now)),
    } for i in invites]})


@auth_bp.post("/admin/invites")
def admin_create_invite():
    denied = _require_admin()
    if denied:
        return denied
    data = request.get_json(silent=True) or {}
    role = data.get("role") or "user"
    if role not in ("user", "admin"):
        return _fail("role must be user or admin.", 400)
    try:
        days = int(data.get("days") or 14)
        days = max(1, min(days, 90))
        invite = db.create_invite(current_user()["id"], role=role, note=data.get("note") or "", days=days)
    except (TypeError, ValueError):
        return _fail("days must be a number.", 400)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    return jsonify({"invite": {"code": invite["code"], "role": invite["role"], "note": invite["note"],
                               "expiresAt": invite["expires_at"]}}), 201


@auth_bp.delete("/admin/invites/<code>")
def admin_revoke_invite(code):
    denied = _require_admin()
    if denied:
        return denied
    try:
        db.revoke_invite(code)
    except db.DbError as exc:
        return _fail(str(exc), 503)
    return jsonify({"ok": True})
