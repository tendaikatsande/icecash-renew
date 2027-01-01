# ICEcash Insurance API

A JSON API around the ICEcash consumer flow for motor insurance and licence renewal
(Zimbabwe): check a vehicle registration, send and verify a one-time code, get an
itemised renewal quote. It never starts a payment.

Live: **https://icecash-renew.vercel.app**
Docs: **https://icecash-renew.vercel.app/docs**

## Endpoints

| Method | Path | Body | Returns |
|---|---|---|---|
| `GET` | `/api/health` | — | Service status |
| `POST` | `/api/start` | `{vrn}` | `sessionId`, `maskedMobile`, `vehicle` |
| `POST` | `/api/verify-otp` | `{sessionId, otp}` | `vehicleDetails` |
| `POST` | `/api/quote` | `{sessionId, type, duration}` | `quote {items, total, otherCharges}` |
| `POST` | `/api/flow` | `{vrn, otp, type, duration, …}` | Whole flow in one call |
| `GET` | `/api/session/<id>/log` | — (admin) | Outbound ICEcash requests for a session |
| `GET` | `/api/sessions` | — (admin) | Live sessions and request counts |
| `POST` | `/api/auth/register` | `{invite, email, password, name}` | Create account from an invite, sign in |
| `POST` | `/api/auth/login` | `{email, password}` | Session cookie + bearer token |
| `POST` | `/api/auth/logout` | — | End the session |
| `GET` | `/api/auth/me` | — | Current user |
| `POST` | `/api/auth/password` | `{currentPassword, newPassword}` | Change your own password; other sessions signed out |
| `GET` | `/api/auth/invite/<code>` | — | Is this invite usable |
| `GET/POST` | `/api/admin/users` | — / `{email, password, name, role}` | List / create accounts (admin) |
| `PATCH` | `/api/admin/users/<id>` | `{status}`, `{role}` or `{password}` | Disable/enable, promote/demote, reset password (admin) |
| `GET/POST` | `/api/admin/invites` | — / `{role, note, days}` | List / create invite codes (admin) |
| `DELETE` | `/api/admin/invites/<code>` | — | Revoke an invite (admin) |

`type` is 1–5 (1 insurance, 2 insurance + licensing, 3 + ZBC, 4 licensing, 5 licensing + ZBC)
and `duration` is 4–12 months.
The `otp` is 4 alphanumeric characters, all uppercase (e.g. `A1B2`); lowercase input is converted.

### Accounts, invites and the API key

There are two ways in: a **signed-in account** (people, via `/login`) or the shared
**`X-Api-Key`** header (servers, the `API_KEY` env var). Every endpoint except `/api/health`
and `/api/auth/*` needs one of them.

Accounts are **invite-only**. An admin creates a code on `/admin` and shares
`/login?invite=CODE`; the invitee signs up with email + password (8+ chars) and is signed in.
Invites are single use and expire (14 days by default). A signed-in user only sees the quote
sessions they started. Admins (role `admin`) manage users and invites on `/admin`, and see
every live session and its request log there.

**Passwords.** A signed-in user changes their own password at `/login` (the "Password" link in
the nav) or with `POST /api/auth/password`; other sessions are signed out and the current one
is kept. There is no email-based "forgot password" — an admin resets a forgotten password with
the "Reset password" button on `/admin` (or `PATCH /api/admin/users/<id>` with `{password}`),
which signs that user out everywhere.

Accounts live in **Turso** (libSQL). Set two environment variables on the deployment:

```
TURSO_DATABASE_URL   libsql://<db>-<org>.turso.io
TURSO_AUTH_TOKEN     from `turso db tokens create <db>`
```

Tables (`users`, `sessions`, `invites`) are created on first use. The first admin is created
with `db.bootstrap_admin(email, password)` (see `api/db.py`), or with the admin page once one
exists. Passwords are PBKDF2-SHA256 (600k iterations); only SHA-256 hashes of session tokens
are stored.

### Quick start

Signed-in (browser) usage: sign in at `/login`, then run quotes from the playground — it uses
the session cookie. For scripts, send the token from the login response:

```bash
TOKEN=$(curl -s -X POST https://icecash-renew.vercel.app/api/auth/login \
  -H "Content-Type: application/json" -d '{"email":"you@example.com","password":"…"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

curl -X POST https://icecash-renew.vercel.app/api/start \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"vrn":"AFW5432"}'
```

Or with the machine key (`X-Api-Key: $API_KEY`):

```bash
curl -X POST https://icecash-renew.vercel.app/api/start \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"vrn":"AFW5432"}'
# -> { "sessionId": "…", "maskedMobile": "263XXXXXXX03", "stage": "awaiting_otp" }

curl -X POST https://icecash-renew.vercel.app/api/verify-otp \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"sessionId":"<id>","otp":"A1B2"}'

curl -X POST https://icecash-renew.vercel.app/api/quote \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"sessionId":"<id>","type":2,"duration":4}'
```

## How it works

- The flow pauses for an OTP, so `POST /api/start` returns a `sessionId` that ties the
  ICEcash cookie jar and the flow state together across requests. Sessions live in memory
  on the serverless instance and expire after 15 minutes.
- The OTP goes to the mobile number registered on the vehicle and is single use.
- The quote page is parsed into labelled lines (`Insurance Premium`, `Licence Fee`,
  `ZBC Levy`, `Total Due`), with `total` and `otherCharges` derived.

## Project layout

```
api/insurance.py      Flask API (Vercel serverless function): quote flow + request log
api/auth.py           Auth blueprint: register/login/logout/me/password + admin users & invites
api/db.py             Turso (libSQL) client, schema, password hashing, sessions, invites
icecash_renew.py      Shared ICEcash client and HTML parsers (CLI + helpers)
IceCashRenew.java     Java prototype of the same flow
public/index.html     Welcome page + playground (uses the signed-in session)
public/login.html     Sign in / create account with an invite code / change password
public/admin.html     Admin: invites, users (reset password), live sessions and request logs
public/docs.html      API documentation
tests/                Unit tests (no network)
vercel.json           Vercel build + routes
requirements.txt      flask (standard library only for Turso)
```

## Run locally

```bash
pip install flask
API_KEY=dev flask --app api.insurance run --port 5000
curl http://localhost:5000/api/health

# tests (they contact nobody)
python -m unittest discover -s tests
```

For accounts locally, export `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` (from
`turso db show icecash-renew --url` and `turso db tokens create icecash-renew`). Without
them only the API key works and the account endpoints answer `503`.

## Deploy

```bash
vercel --prod
```

## Request log (admin)

Each session records the outbound ICEcash calls (method, path, form, status, response size)
with the OTP redacted: `Verify[OTP]` -> `****`. It is admin-only: sign in as an admin and
open `/admin`, or call the API with the session cookie / bearer token / `X-Admin-Token: $ADMIN_TOKEN`:

```bash
curl https://icecash-renew.vercel.app/api/session/<sessionId>/log -b cookies.txt
curl https://icecash-renew.vercel.app/api/sessions -b cookies.txt
```

The homepage playground shows a **Request log** tab to signed-in admins.

## Notes

This drives the consumer site (`https://core-api.icecash.mobi/mobi/insurance`), not a
partner API. Do not log OTPs or session ids.
