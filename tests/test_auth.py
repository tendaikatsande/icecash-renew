"""Accounts, sign-in, invites and admin — against a fake Turso database."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api import db, insurance  # noqa: E402


class FakeDb:
    """In-memory stand-in for api.db used by the auth blueprint."""

    SESSION_DAYS = 30

    def __init__(self):
        self.users = []
        self.sessions = {}
        self.invites = {}
        self.next_id = 1

    def configured(self):
        return True

    # users
    def create_user(self, email, password, name="", role="user"):
        email = self.normalise_email(email)
        if not self.valid_email(email):
            raise ValueError("Enter a valid email address.")
        if not self.valid_password(password):
            raise ValueError("Password must be at least 8 characters.")
        if any(u["email"] == email for u in self.users):
            raise ValueError("An account with that email already exists.")
        user = {"id": self.next_id, "email": email, "name": name, "password_hash": self.hash_password(password),
                "role": role, "status": "active", "created_at": 0}
        self.next_id += 1
        self.users.append(user)
        return user

    def get_user_by_email(self, email):
        email = self.normalise_email(email)
        return next((u for u in self.users if u["email"] == email), None)

    def get_user(self, user_id):
        return next((u for u in self.users if u["id"] == user_id), None)

    def list_users(self):
        return [{"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"],
                 "status": u["status"], "createdAt": u["created_at"]} for u in self.users]

    def set_user_status(self, user_id, status):
        if status not in ("active", "disabled"):
            raise ValueError("status must be active or disabled.")
        self.get_user(user_id)["status"] = status
        if status == "disabled":
            self.sessions = {t: s for t, s in self.sessions.items() if s["user_id"] != user_id}

    def set_user_role(self, user_id, role):
        if role not in ("admin", "user"):
            raise ValueError("role must be admin or user.")
        self.get_user(user_id)["role"] = role

    def change_password(self, user_id, current_password, new_password, days=30):
        user = self.get_user(user_id)
        if not user or not self.verify_password(current_password, user["password_hash"]):
            raise ValueError("Your current password is wrong.")
        if not self.valid_password(new_password):
            raise ValueError("The new password must be at least 8 characters.")
        user["password_hash"] = self.hash_password(new_password)
        self.sessions = {t: s for t, s in self.sessions.items() if s["user_id"] != user_id}
        return self.create_session(user_id)

    def admin_reset_password(self, user_id, new_password):
        if not self.valid_password(new_password):
            raise ValueError("Password must be at least 8 characters.")
        if not self.get_user(user_id):
            raise ValueError("No such user.")
        self.get_user(user_id)["password_hash"] = self.hash_password(new_password)
        self.sessions = {t: s for t, s in self.sessions.items() if s["user_id"] != user_id}
        return True

    # sessions
    def create_session(self, user_id, days=30):
        self.session_seq = getattr(self, "session_seq", 0) + 1
        token = "tok%d" % self.session_seq
        self.sessions[token] = {"user_id": user_id}
        return token

    def user_for_token(self, token):
        s = self.sessions.get(token)
        if not s:
            return None
        u = self.get_user(s["user_id"])
        return u if u and u["status"] == "active" else None

    def delete_session(self, token):
        self.sessions.pop(token, None)

    # invites
    def create_invite(self, created_by, role="user", note="", days=14):
        code = "CODE-%d" % (len(self.invites) + 1)
        inv = {"code": code, "role": role, "note": note, "created_by": created_by, "created_at": 0,
               "used_by": None, "used_at": None, "expires_at": None}
        self.invites[code] = inv
        return inv

    def get_invite(self, code):
        return self.invites.get((code or "").strip().upper())

    def list_invites(self):
        out = []
        for i in self.invites.values():
            i = dict(i)
            u = self.get_user(i["used_by"]) if i.get("used_by") else None
            i["used_by_email"] = u["email"] if u else None
            out.append(i)
        return out

    def invite_usable(self, invite):
        return bool(invite) and not invite.get("used_by")

    def revoke_invite(self, code):
        self.invites.pop((code or "").strip().upper(), None)

    def register_with_invite(self, code, email, password, name=""):
        inv = self.get_invite(code)
        if not inv:
            raise ValueError("Unknown invite code.")
        if inv.get("used_by"):
            raise ValueError("That invite code has already been used.")
        user = self.create_user(email, password, name, role=inv["role"])
        inv["used_by"] = user["id"]
        return user

    # static helpers (reuse the real ones)
    normalise_email = staticmethod(db.normalise_email)
    valid_email = staticmethod(db.valid_email)
    valid_password = staticmethod(db.valid_password)
    hash_password = staticmethod(db.hash_password)
    verify_password = staticmethod(db.verify_password)


class AuthTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDb()
        admin = self.fake.create_user("admin@example.com", "admin-password", "Admin", role="admin")
        self.admin_id = admin["id"]
        patches = [
            mock.patch.object(insurance._auth, "db", self.fake),
            mock.patch.object(insurance, "db", self.fake),
            mock.patch.dict(os.environ, {"API_KEY": "machine-key", "ADMIN_TOKEN": ""}, clear=False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("ADMIN_TOKEN", None)
        self.client = insurance.app.test_client()

    def post(self, path, body, **kw):
        return self.client.post(path, json=body, **kw)

    def sign_in(self, email, password):
        r = self.post("/api/auth/login", {"email": email, "password": password})
        self.assertEqual(200, r.status_code, r.get_json())
        return r

    # ---- gate -------------------------------------------------------------
    def test_anonymous_is_refused_everywhere_except_health(self):
        self.assertEqual(200, self.client.get("/api/health").status_code)
        self.assertEqual(401, self.post("/api/start", {"vrn": "ABC1234"}).status_code)
        self.assertEqual(401, self.client.get("/api/auth/me").status_code)

    def test_api_key_still_works_for_machines(self):
        self.assertEqual(401, self.post("/api/start", {"vrn": "ABC1234"}, headers={"X-Api-Key": "nope"}).status_code)
        # the key gets past the gate (the fake VRN then fails validation against ICEcash)
        r = self.post("/api/start", {"vrn": "ABC1234"}, headers={"X-Api-Key": "machine-key"})
        self.assertNotEqual(401, r.status_code)

    # ---- signup + login ---------------------------------------------------
    def test_invite_signup_and_login(self):
        invite = self.fake.create_invite(self.admin_id, note="new user")
        self.assertTrue(self.client.get("/api/auth/invite/" + invite["code"]).get_json()["usable"])

        r = self.post("/api/auth/register", {"invite": invite["code"], "email": "New@Example.com",
                                             "password": "a-good-password", "name": "Newbie"})
        self.assertEqual(200, r.status_code, r.get_json())
        self.assertEqual("user", r.get_json()["user"]["role"])
        self.assertIn("icecash_session", r.headers.get("Set-Cookie", ""))

        # the invite is single use
        r2 = self.post("/api/auth/register", {"invite": invite["code"], "email": "other@example.com",
                                              "password": "a-good-password"})
        self.assertEqual(400, r2.status_code)

        # wrong password, then right password
        self.assertEqual(401, self.post("/api/auth/login", {"email": "new@example.com", "password": "wrong-password"}).status_code)
        r3 = self.sign_in("new@example.com", "a-good-password")
        self.assertEqual("new@example.com", r3.get_json()["user"]["email"])

    def test_register_needs_a_valid_invite_and_password(self):
        self.assertEqual(400, self.post("/api/auth/register", {"invite": "NOPE", "email": "a@b.co", "password": "longenough"}).status_code)
        invite = self.fake.create_invite(self.admin_id)
        self.assertEqual(400, self.post("/api/auth/register", {"invite": invite["code"], "email": "a@b.co", "password": "short"}).status_code)
        self.assertEqual(400, self.post("/api/auth/register", {"invite": invite["code"], "email": "not-an-email", "password": "longenough"}).status_code)

    def test_me_and_logout(self):
        self.sign_in("admin@example.com", "admin-password")
        me = self.client.get("/api/auth/me").get_json()["user"]
        self.assertEqual("admin", me["role"])
        self.post("/api/auth/logout", {})
        self.assertEqual(401, self.client.get("/api/auth/me").status_code)

    def test_disabled_account_is_cut_off(self):
        self.sign_in("admin@example.com", "admin-password")
        # admin creates a user directly, then disables them
        r = self.post("/api/admin/users", {"email": "u@example.com", "password": "password-123"})
        self.assertEqual(201, r.status_code)
        uid = r.get_json()["user"]["id"]
        self.client.post("/api/auth/logout", json={})
        self.sign_in("u@example.com", "password-123")
        self.assertEqual(200, self.client.get("/api/auth/me").status_code)
        self.client.post("/api/auth/logout", json={})
        self.sign_in("admin@example.com", "admin-password")
        self.assertEqual(200, self.client.patch("/api/admin/users/%d" % uid, json={"status": "disabled"}).status_code)
        self.client.post("/api/auth/logout", json={})
        self.assertEqual(403, self.post("/api/auth/login", {"email": "u@example.com", "password": "password-123"}).status_code)

    # ---- admin ------------------------------------------------------------
    def test_admin_endpoints_need_an_admin(self):
        self.assertEqual(401, self.client.get("/api/admin/users").status_code)
        self.sign_in("admin@example.com", "admin-password")
        self.assertEqual(200, self.client.get("/api/admin/users").status_code)
        self.client.post("/api/auth/logout", json={})
        # a regular user is refused
        inv = self.fake.create_invite(self.admin_id)
        self.post("/api/auth/register", {"invite": inv["code"], "email": "u@example.com", "password": "password-123"})
        self.assertEqual(403, self.client.get("/api/admin/users").status_code)
        self.assertEqual(403, self.client.get("/api/sessions").status_code)

    def test_admin_creates_and_revokes_invites(self):
        self.sign_in("admin@example.com", "admin-password")
        r = self.post("/api/admin/invites", {"role": "user", "note": "tester", "days": 7})
        self.assertEqual(201, r.status_code)
        code = r.get_json()["invite"]["code"]
        self.assertEqual(1, len(self.client.get("/api/admin/invites").get_json()["invites"]))
        self.assertEqual(200, self.client.delete("/api/admin/invites/" + code).status_code)
        self.assertEqual(0, len(self.client.get("/api/admin/invites").get_json()["invites"]))

    def test_admin_cannot_disable_themselves(self):
        self.sign_in("admin@example.com", "admin-password")
        r = self.client.patch("/api/admin/users/%d" % self.admin_id, json={"status": "disabled"})
        self.assertEqual(400, r.status_code)
        r = self.client.patch("/api/admin/users/%d" % self.admin_id, json={"role": "user"})
        self.assertEqual(400, r.status_code)

    # ---- passwords --------------------------------------------------------
    def test_change_own_password(self):
        # anonymous cannot
        self.assertEqual(401, self.post("/api/auth/password", {"currentPassword": "x", "newPassword": "y" * 10}).status_code)

        # sign in twice: cookie session in self.client, plus a second Bearer session
        self.sign_in("admin@example.com", "admin-password")
        second = self.post("/api/auth/login", {"email": "admin@example.com", "password": "admin-password"}).get_json()["token"]
        other = insurance.app.test_client()
        auth = {"Authorization": "Bearer " + second}
        self.assertEqual(200, other.get("/api/auth/me", headers=auth).status_code)

        # wrong current password is refused and nothing changes
        r = self.post("/api/auth/password", {"currentPassword": "nope", "newPassword": "brand-new-password"})
        self.assertEqual(400, r.status_code)
        self.assertEqual("Your current password is wrong.", r.get_json()["error"])
        # too short is refused too
        r = self.post("/api/auth/password", {"currentPassword": "admin-password", "newPassword": "short"})
        self.assertEqual(400, r.status_code)
        # the second session is still valid
        self.assertEqual(200, other.get("/api/auth/me", headers=auth).status_code)

        # the real change: this client stays signed in, the other session is cut off
        r = self.post("/api/auth/password", {"currentPassword": "admin-password", "newPassword": "brand-new-password"})
        self.assertEqual(200, r.status_code, r.get_json())
        self.assertTrue(r.get_json()["ok"])
        self.assertIn("icecash_session", r.headers.get("Set-Cookie", ""))
        self.assertEqual(200, self.client.get("/api/auth/me").status_code)
        self.assertEqual(401, other.get("/api/auth/me", headers=auth).status_code)

        # old password no longer works, new one does
        self.client.post("/api/auth/logout", json={})
        self.assertEqual(401, self.post("/api/auth/login", {"email": "admin@example.com", "password": "admin-password"}).status_code)
        self.sign_in("admin@example.com", "brand-new-password")

    def test_admin_resets_a_users_password(self):
        inv = self.fake.create_invite(self.admin_id)
        # a regular user signs up in their own browser session (separate client)
        user_client = insurance.app.test_client()
        r = user_client.post("/api/auth/register", json={"invite": inv["code"], "email": "u@example.com", "password": "password-123"})
        uid = r.get_json()["user"]["id"]
        user_token = r.get_json()["token"]
        user_auth = {"Authorization": "Bearer " + user_token}

        # a non-admin cannot reset anyone (or themselves) through the admin endpoint
        self.assertEqual(403, user_client.patch("/api/admin/users/%d" % uid, json={"password": "whatever-123"}, headers=user_auth).status_code)
        self.assertEqual(401, insurance.app.test_client().patch("/api/admin/users/%d" % uid, json={"password": "whatever-123"}).status_code)

        self.sign_in("admin@example.com", "admin-password")
        # too short / empty is refused
        self.assertEqual(400, self.client.patch("/api/admin/users/%d" % uid, json={"password": "short"}).status_code)
        self.assertEqual(400, self.client.patch("/api/admin/users/%d" % uid, json={"password": ""}).status_code)
        # no such user
        self.assertEqual(400, self.client.patch("/api/admin/users/9999", json={"password": "whatever-123"}).status_code)

        r = self.client.patch("/api/admin/users/%d" % uid, json={"password": "reset-by-admin"})
        self.assertEqual(200, r.status_code, r.get_json())
        self.assertEqual("u@example.com", r.get_json()["user"]["email"])
        self.assertNotIn("password", r.get_json()["user"])

        # the user's existing session is signed out
        self.assertEqual(401, user_client.get("/api/auth/me", headers=user_auth).status_code)
        # old password fails, the reset one works
        self.client.post("/api/auth/logout", json={})
        self.assertEqual(401, self.post("/api/auth/login", {"email": "u@example.com", "password": "password-123"}).status_code)
        self.sign_in("u@example.com", "reset-by-admin")

    def test_admin_token_still_opens_the_request_log(self):
        os.environ["ADMIN_TOKEN"] = "legacy-token"
        self.assertEqual(401, self.client.get("/api/sessions").status_code)
        self.assertEqual(200, self.client.get("/api/sessions", headers={"X-Admin-Token": "legacy-token"}).status_code)


if __name__ == "__main__":
    unittest.main()
