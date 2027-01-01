#!/usr/bin/env python3
"""
ICEcash insurance & licence renewal — Flask API.

Wraps the same consumer flow as icecash_renew.py
(https://core-api.icecash.mobi/mobi/insurance) and exposes it as JSON
endpoints. Because Vercel is serverless, the ICEcash session (cookie jar +
what the flow has learned so far) is kept in a small in-memory store keyed by
an API session id returned to the caller. Each call takes the session id back
and the flow continues where it stopped.

    POST /api/start        {"vrn": "AFW5432"}          -> sessionId + masked mobile
    POST /api/verify-otp   {"sessionId", "otp"}        -> vehicle details
    POST /api/quote        {"sessionId", "type", "duration"} -> quote + amounts
    POST /api/flow         {"vrn", "otp", "type", "duration", ...}
                                                        -> whole flow in one call

Every call except /api/health needs the API_KEY environment variable's value in
the X-Api-Key header. Without API_KEY on the deployment those calls are refused.

The API only quotes. It never starts a payment.

Deploy on Vercel:
    vercel --prod

Run locally:
    pip install flask
    flask --app api.insurance run --port 5000
"""

import hmac
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import http.cookiejar

from flask import Flask, jsonify, request

# The scraper lives next to this file in the project root; when deployed as a
# Vercel function the whole project is bundled, so this import still resolves.
try:
    from icecash_renew import (
        BASE,
        Client,
        decode_entities,
        find_masked_mobile,
        find_vehicle,
        parse_quote,
        parse_vehicle_details,
        quote_amounts,
        strip_tags,
    )
except ImportError:  # pragma: no cover - only when run outside the project
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from icecash_renew import (
        BASE,
        Client,
        decode_entities,
        find_masked_mobile,
        find_vehicle,
        parse_quote,
        parse_vehicle_details,
        quote_amounts,
        strip_tags,
    )

app = Flask(__name__)

try:
    from . import auth as _auth
    from . import db
except ImportError:  # pragma: no cover - when run as a top-level module
    import auth as _auth
    import db

app.register_blueprint(_auth.auth_bp, url_prefix="/api")

# ---------------------------------------------------------------------------
# Session store
# ---------------------------------------------------------------------------
# A serverless function may be recycled between requests, so this is
# best-effort: it holds sessions for the life of the warm instance. The
# client sends the session id back on every call and the flow resumes.

_SESSIONS = {}
_SESSIONS_LOCK = threading.Lock()
SESSION_TTL_SECONDS = 15 * 60
MAX_SESSIONS = 500


class IcecashSession:
    """One ICEcash consumer session: a cookie jar plus what the flow learned."""

    def __init__(self, vrn, owner_id=None):
        self.owner_id = owner_id
        self.vrn = vrn
        self.masked_mobile = ""
        self.vehicle = vrn
        self.vehicle_details = []
        self.stage = "started"
        self.quote = None
        self.quote_amounts = []
        self.created_at = time.time()
        self.updated_at = self.created_at
        # Audit trail of the outbound ICEcash requests (already redacted).
        self.requests = []
        self.client = Client(on_request=self._record)

    def _record(self, entry):
        self.requests.append(redact_request(entry))

    def touch(self):
        self.updated_at = time.time()

    def expired(self, now=None):
        return ((now or time.time()) - self.updated_at) > SESSION_TTL_SECONDS


def _prune_sessions():
    now = time.time()
    with _SESSIONS_LOCK:
        for sid in [s for s, sess in _SESSIONS.items() if sess.expired(now)]:
            _SESSIONS.pop(sid, None)
        while len(_SESSIONS) > MAX_SESSIONS:
            oldest = min(_SESSIONS, key=lambda s: _SESSIONS[s].updated_at)
            _SESSIONS.pop(oldest, None)


def _new_session_id():
    return os.urandom(16).hex()


def _save_session(session):
    _prune_sessions()
    with _SESSIONS_LOCK:
        _SESSIONS[session_id_of(session)] = session


def session_id_of(session):
    """The id is stored on the session object so _save_session can find it."""
    return session.__dict__.setdefault("_id", _new_session_id())


def _get_session(session_id):
    with _SESSIONS_LOCK:
        session = _SESSIONS.get(session_id)
    if session is None:
        return None, ("Unknown or expired session. Start again with /api/start.", 404)
    if session.expired():
        with _SESSIONS_LOCK:
            _SESSIONS.pop(session_id, None)
        return None, ("Session expired. Start again with /api/start.", 410)
    return session, None


# ---------------------------------------------------------------------------
# Request audit trail
# ---------------------------------------------------------------------------
# Every outbound call to ICEcash goes through Client._request, which hands the
# call to IcecashSession._record. Secrets never enter the log:
#   Verify[OTP]       -> "****"  (the OTP is single-use; still not kept)
# The log is only readable with the admin token (env ADMIN_TOKEN).

SECRET_FIELDS = {"Verify[OTP]"}
ADMIN_TOKEN_ENV = "ADMIN_TOKEN"


def redact_request(entry):
    form = {}
    for key, value in (entry.get("form") or {}).items():
        if key in SECRET_FIELDS:
            form[key] = "****"
        else:
            form[key] = value
    out = dict(entry)
    out["form"] = form
    out["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(entry.get("at", time.time())))
    return out


def _admin_token():
    return os.environ.get(ADMIN_TOKEN_ENV, "")


def _is_admin(req):
    """The old shared token (for scripts) or a signed-in admin account."""
    expected = _admin_token()
    supplied = req.headers.get("X-Admin-Token", "")
    if not supplied:
        auth = req.headers.get("Authorization", "")
        if auth.lower().startswith("bearer ") and not _auth.current_user():
            supplied = auth[7:].strip()
    if expected and supplied and hmac.compare_digest(supplied, expected):
        return True
    return _auth.is_admin()


def _require_admin():
    if _is_admin(request):
        return None
    user = _auth.current_user()
    if user:
        return _fail("Admin only.", 403)
    if _admin_token():
        return _fail("Unauthorized.", 401)
    return _fail("Sign in as an admin to use this.", 401)


def _ok(session, **extra):
    _save_session(session)
    session.touch()
    body = {
        "sessionId": session_id_of(session),
        "vrn": session.vrn,
        "stage": session.stage,
        "maskedMobile": session.masked_mobile,
        "vehicle": session.vehicle,
        "vehicleDetails": [
            {"label": label, "value": value} for label, value in session.vehicle_details
        ],
    }
    body.update(extra)
    return jsonify(body)


def _fail(message, status=400, **extra):
    body = {"error": message}
    body.update(extra)
    return jsonify(body), status


# ---------------------------------------------------------------------------
# Flow steps (all return (session, payload) or raise FlowError)
# ---------------------------------------------------------------------------

class FlowError(Exception):
    def __init__(self, message, status=400, **extra):
        super().__init__(message)
        self.message = message
        self.status = status
        self.extra = extra


def _owner_id():
    """The signed-in user's id, or None for API-key callers."""
    user = _auth.current_user()
    return user["id"] if user else None


def _can_use(session):
    """A signed-in user only sees sessions they started; API-key callers see all."""
    user = _auth.current_user()
    if user is None:
        return True
    return session.owner_id == user["id"] or user["role"] == "admin"


def step_start(vrn):
    """verify-vehicle + request OTP. The OTP goes to the registered mobile."""
    vrn = (vrn or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{3,12}", vrn):
        raise FlowError("Enter the registration number as it is on the registration book.")

    session = IcecashSession(vrn, owner_id=_owner_id())
    _, html = session.client.post("/mobi/insurance/verify-vehicle", {"Verify[VRN]": vrn})
    if "Request OTP" not in html:
        raise FlowError("Vehicle registration was not accepted.", 422,
                        detail=strip_tags(html)[:400])

    session.masked_mobile = find_masked_mobile(html)
    session.vehicle = find_vehicle(html) or vrn

    _, html = session.client.get("/mobi/insurance/verify-otp")
    if "Verify OTP" not in html:
        raise FlowError("Could not request the OTP.", 502, detail=strip_tags(html)[:400])

    session.stage = "awaiting_otp"
    return session


OTP_RE = re.compile(r"^[A-Z0-9]{4}$")


def normalise_otp(otp):
    """OTPs are 4 alphanumeric characters, uppercase — accept lowercase input."""
    return re.sub(r"\s+", "", (otp or "")).upper()


def step_verify_otp(session, otp):
    """verify-otp. On success the Request Quote page carries the vehicle details."""
    otp = normalise_otp(otp)
    if not otp:
        raise FlowError("Enter the OTP from the SMS.")
    if not OTP_RE.fullmatch(otp):
        raise FlowError("The OTP is 4 letters or digits, e.g. A1B2.", 422)
    if session.stage not in ("awaiting_otp",):
        raise FlowError("This session is not waiting for an OTP (stage: %s)." % session.stage)

    _, html = session.client.post("/mobi/insurance/verify-otp", {"Verify[OTP]": otp})
    # The Request Quote page may carry no <h5> heading; its "Current Details"
    # block (or the renewal-type prompt) is the reliable sign the OTP worked.
    if "Current Details" not in html and "Please choose renewal type" not in html:
        raise FlowError("OTP rejected or expired. Start again for a fresh code.", 422,
                        detail=strip_tags(html)[:400])

    session.vehicle_details = parse_vehicle_details(html)
    session.stage = "quoted_ready"
    return session


def step_quote(session, renewal_type, duration):
    """confirm-quote for the chosen renewal type and duration."""
    if session.stage != "quoted_ready":
        raise FlowError("Verify the OTP before requesting a quote (stage: %s)." % session.stage)

    try:
        renewal_type = int(renewal_type)
        duration = int(duration)
    except (TypeError, ValueError):
        raise FlowError("type and duration must be integers.")
    if renewal_type not in range(1, 6):
        raise FlowError("type must be 1-5.")
    if duration not in range(4, 13):
        raise FlowError("duration must be 4-12 months.")

    _, html = session.client.post(
        "/mobi/insurance/confirm-quote",
        {"Quote[Type]": str(renewal_type), "Quote[Duration]": str(duration)},
    )
    # Same as verify-otp: the Confirm Quote page may have no heading; the
    # quotation block or the payment prompt is what proves the quote arrived.
    if ("Please find your quotation details" not in html and "Total Due" not in html
            and "Confirm Quote" not in html):
        raise FlowError("Could not get a quote.", 502, detail=strip_tags(html)[:400])

    block = parse_quote(html)
    amounts = quote_items(block)
    total = None
    itemised = 0.0
    for item in amounts:
        value = _money(item["amount"])
        if item["label"].strip().lower() == "total due":
            total = value
        elif "total" not in item["label"].lower():
            itemised += value
    other = round(total - itemised, 2) if total is not None and abs(total - itemised) > 0.01 else None

    session.quote = block
    session.quote_amounts = amounts
    session.stage = "quoted"
    session.quote_details = {
        "type": renewal_type,
        "duration": duration,
        "items": amounts,
        "total": total,
        "otherCharges": other,
    }
    return session


def _money(text):
    try:
        return float(re.sub(r"[^0-9.]", "", text))
    except ValueError:
        return 0.0


_AMOUNT_RE = re.compile(r"(ZWG[\d,]+\.\d{2}|US\$[\d,]+\.\d{2})")


def quote_items(block):
    """
    The quote page is rendered as 'Label' then 'ZWG1,234.56'. Walk the text
    left to right, pairing each amount with the text between it and the
    previous amount, and keep the tail of that text as the label.

    The first pair is glued to the page heading ("Please find your quotation
    details below Insurance Premium"), so strip any known heading wording.
    """
    items = []
    previous_end = 0
    for m in _AMOUNT_RE.finditer(block):
        label = block[previous_end:m.start()].strip()
        # Split on colons, ignoring the heading wording ("Please find your
        # quotation details below" / "Details below"). The last real piece is
        # the label: "Insurance Premium:", "Licence Fee:", "Total Due".
        # Sentence dots end a segment too ("...Premium: ZWG985.76. Licence
        # Fee: ZWG...").
        parts = [p.strip(" .") for p in re.split(r"[:.]\s*", label)]
        parts = [p for p in parts if p]
        label = parts[-1] if parts else ""
        # Drop heading wording glued in front of the first label ("...details
        # below Insurance Premium" -> "Insurance Premium"). "below" has no
        # word boundary before it, so match it as a standalone token.
        label = re.sub(
            r"^.*?\b(?:quotation details|details below|details)\b\s*:?\s*",
            "", label, flags=re.S | re.I,
        )
        label = re.sub(r"^below\s+", "", label, flags=re.I)
        label = re.sub(r"\s+", " ", label).strip(" :.")
        items.append({"label": label, "amount": m.group(1)})
        previous_end = m.end()
    return items


# ---------------------------------------------------------------------------
# HTTP endpoints
# ---------------------------------------------------------------------------

@app.get("/api/sessions")
def api_sessions():
    """List live sessions (admin only)."""
    denied = _require_admin()
    if denied:
        return denied
    _prune_sessions()
    now = time.time()
    with _SESSIONS_LOCK:
        items = sorted(_SESSIONS.values(), key=lambda s: s.updated_at, reverse=True)
    return jsonify({
        "sessions": [{
            "sessionId": session_id_of(s),
            "ownerId": s.owner_id,
            "vrn": s.vrn,
            "stage": s.stage,
            "maskedMobile": s.masked_mobile,
            "requests": len(s.requests),
            "updatedAgoSeconds": round(now - s.updated_at, 1),
        } for s in items],
    })


@app.get("/api/session/<session_id>/log")
def api_session_log(session_id):
    """The outbound ICEcash requests made for one session (admin only)."""
    denied = _require_admin()
    if denied:
        return denied
    session, error = _get_session(session_id)
    if error:
        return _fail(error[0], error[1])
    if not _can_use(session):
        return _fail("That session belongs to another account.", 403)
    return jsonify({
        "sessionId": session_id,
        "vrn": session.vrn,
        "stage": session.stage,
        "base": BASE,
        "requests": session.requests,
    })


# The admin endpoints check their own token; the auth endpoints are open
# (they are how you get in) and check passwords themselves.
OPEN_ENDPOINTS = {"health", "api_sessions", "api_session_log", "_options", "static"}


def _auth_prefixes():
    return ("/api/auth/", "/api/admin/")


@app.before_request
def _require_api_key():
    """Callers need either a signed-in account or the API key (for machines)."""
    if request.method == "OPTIONS" or request.endpoint in OPEN_ENDPOINTS:
        return None
    if request.path.startswith(_auth_prefixes()):
        return None
    if _auth.current_user() is not None:
        return None
    expected = os.environ.get("API_KEY", "")
    supplied = request.headers.get("X-Api-Key", "")
    if expected and supplied and hmac.compare_digest(supplied.encode(), expected.encode()):
        return None
    if not expected and not _auth.db.configured():
        return _fail("The API is switched off. Sign in, or set the API_KEY environment variable "
                     "on the deployment.", 503)
    return _fail("Sign in, or send a valid API key in the X-Api-Key header.", 401)


@app.get("/api/health")
def health():
    return jsonify({
        "ok": True, "service": "icecash-insurance", "base": BASE,
        "accounts": db.configured(), "apiKey": bool(os.environ.get("API_KEY")),
    })


@app.post("/api/start")
def api_start():
    data = request.get_json(silent=True) or {}
    try:
        session = step_start(data.get("vrn"))
    except FlowError as exc:
        return _fail(exc.message, exc.status, **exc.extra)
    return _ok(session, message="OTP sent to the registered mobile.")


@app.post("/api/verify-otp")
def api_verify_otp():
    data = request.get_json(silent=True) or {}
    session, error = _get_session(data.get("sessionId"))
    if error:
        return _fail(error[0], error[1])
    if not _can_use(session):
        return _fail("That session belongs to another account.", 403)
    try:
        step_verify_otp(session, data.get("otp"))
    except FlowError as exc:
        return _fail(exc.message, exc.status, **exc.extra)
    return _ok(session, message="OTP verified.")


@app.post("/api/quote")
def api_quote():
    data = request.get_json(silent=True) or {}
    session, error = _get_session(data.get("sessionId"))
    if error:
        return _fail(error[0], error[1])
    if not _can_use(session):
        return _fail("That session belongs to another account.", 403)
    try:
        step_quote(session, data.get("type"), data.get("duration"))
    except FlowError as exc:
        return _fail(exc.message, exc.status, **exc.extra)
    return _ok(session, quote=session.quote_details)


@app.post("/api/flow")
def api_flow():
    """Whole flow in one call (for scripts/tests). No pause for the OTP."""
    data = request.get_json(silent=True) or {}
    if data.get("pay"):
        return _fail("This API does not take payments.")
    try:
        session = step_start(data.get("vrn"))
        step_verify_otp(session, data.get("otp"))
        step_quote(session, data.get("type"), data.get("duration"))
    except FlowError as exc:
        return _fail(exc.message, exc.status, **exc.extra)
    return _ok(session, quote=session.quote_details)


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Not found"}), 404


# ---------------------------------------------------------------------------
# CORS — lets the playground page and other browser clients call the API
# ---------------------------------------------------------------------------

@app.after_request
def _cors(response):
    # Reflect the caller's origin so credentials (the session cookie) work
    # from any site; never combine a wildcard with credentials.
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin") or "*"
    response.headers["Vary"] = "Origin"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Api-Key, X-Admin-Token, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


@app.route("/api/<path:_rest>", methods=["OPTIONS"])
def _options(_rest):
    return ("", 204)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=True)
