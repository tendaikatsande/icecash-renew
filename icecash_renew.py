#!/usr/bin/env python3
"""
ICEcash consumer flow prototype (Insurance & Licence Renewal).

Walks the /mobi/insurance form flow on core-api.icecash.mobi:

    verify-vehicle  ->  request OTP  ->  [you type OTP]  ->  verify-otp
    ->  confirm-quote (quote + totals)  ->  process-payment

Stops before payment by default (--pay to go further; the wallet will
then prompt the phone holder for a PIN).

Uses only the Python standard library.

Usage:
    python3 icecash_renew.py --vrn AFW5432
    python3 icecash_renew.py --vrn AFW5432 --type 2 --duration 4 --pay
"""

import argparse
import http.cookiejar
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://core-api.icecash.mobi"

HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-GB,en-US;q=0.9,en;q=0.8",
    "Content-Type": "application/x-www-form-urlencoded",
    "Origin": BASE,
    "Referer": BASE + "/mobi/insurance",
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ),
}

TAG_RE = re.compile(r"<[^>]+>")


class Client:
    """One persistent session (cookie jar) across the whole flow."""

    def __init__(self, base=BASE, on_request=None):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        # Optional hook called after every request with a dict describing it
        # (used by the API to keep a per-session audit trail).
        self.on_request = on_request

    def _request(self, method, path, data=None):
        url = self.base + path
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, headers=HEADERS, method=method)
        started = time.time()
        status = 0
        error = None
        try:
            with self.opener.open(req, timeout=30) as resp:
                status = resp.status
                final_url, html = resp.geturl(), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status = e.code
            final_url, html = e.geturl(), e.read().decode("utf-8", "replace")
        except Exception as exc:
            error = "%s: %s" % (type(exc).__name__, exc)
            final_url, html = url, ""
        if self.on_request:
            self.on_request({
                "at": started,
                "method": method,
                "path": path,
                "form": dict(data or {}),
                "status": status,
                "finalUrl": final_url,
                "bytes": len(html),
                "error": error,
            })
        if error:
            raise RuntimeError(error)
        return final_url, html

    def get(self, path):
        return self._request("GET", path)

    def post(self, path, data):
        return self._request("POST", path, data)


# ---------- tiny HTML scrapers (the pages are server-rendered) ----------

def strip_tags(html):
    text = TAG_RE.sub(" ", html)
    text = text.replace("&amp;", "&").replace("&nbsp;", " ")
    return re.sub(r"\s+", " ", text).strip()


def find_heading(html):
    m = re.search(r"<h5[^>]*>(.*?)</h5>", html, re.S | re.I)
    return strip_tags(m.group(1)) if m else ""


def find_masked_mobile(html):
    m = re.search(r"263X+[\dX]*\d", html)
    return m.group(0) if m else "(unknown)"


def find_vehicle(html):
    m = re.search(r"Vehicle Registration Number\s*\"?<b>([^<]+)", html, re.I)
    return m.group(1).strip() if m else ""


def parse_vehicle_details(html):
    """
    The Request Quote page shows the vehicle's current details as
    <strong>Label:</strong></div><div>Value</div> pairs inside
    "Current Details". Returns [(label, value), ...] in page order.
    """
    start = html.find("Current Details")
    if start == -1:
        return []
    end = html.find("Please choose renewal type", start)
    section = html[start:] if end == -1 else html[start:end]
    return [
        (decode_entities(m.group(1).strip()), decode_entities(m.group(2).strip()))
        for m in re.finditer(
            r"<strong>([^<]+?):</strong>\s*</div>\s*<div>([^<]*)</div>", section)
    ]


def decode_entities(s):
    return (s.replace("&amp;", "&").replace("&nbsp;", " ").replace("&quot;", "\"")
            .replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">"))


def parse_quote(html):
    """Pull the quotation block out of the Confirm Quote page."""
    # Only look inside the <div class="bg-light">...quotation details...</div>
    # that sits above the payment section.
    text = strip_tags(html)
    start = text.find("Please find your quotation details below")
    if start == -1:
        start = text.find("Total Due")
    end = text.find("Please select your payment method")
    if end == -1 or end < start:
        end = text.find("Payment Method")
    block = text[start:end] if start != -1 and end != -1 else text
    return block.strip()


def quote_amounts(block):
    """Extract 'Label: ZWG1,234.56' pairs from the quote text."""
    pairs = re.findall(r"([A-Za-z][A-Za-z ]+?):\s*(ZWG[\d,]+\.\d{2}|US\$[\d,]+\.\d{2})", block)
    return [(k.strip(), v) for k, v in pairs]


def main():
    ap = argparse.ArgumentParser(description="ICEcash insurance & licence renewal prototype")
    ap.add_argument("--vrn", required=True, help="Vehicle registration number, e.g. AFW5432")
    ap.add_argument("--type", type=int, default=None, choices=range(1, 6),
                    help="1=Insurance 2=Insurance+Licensing 3=Insurance+Licensing+ZBC "
                         "4=Licensing 5=Licensing+ZBC (omit to choose interactively)")
    ap.add_argument("--duration", type=int, default=None, choices=range(4, 13),
                    help="Months, 4-12 (omit to choose interactively)")
    ap.add_argument("--pay", action="store_true",
                    help="Skip the payment confirmation prompt")
    ap.add_argument("--method", default=None,
                    choices=["ecocash", "icecash", "onemoney", "copynpay"],
                    help="Payment method (omit to choose interactively)")
    ap.add_argument("--mobile", default="", help="Wallet mobile number for payment")
    args = ap.parse_args()

    c = Client()
    vrn = args.vrn.strip().upper()

    # 1. submit VRN
    url, html = c.post("/mobi/insurance/verify-vehicle", {"Verify[VRN]": vrn})
    if "Request OTP" not in html:
        print("Unexpected response at verify-vehicle:")
        print(strip_tags(html)[:400])
        sys.exit(1)

    masked = find_masked_mobile(html)
    veh = find_vehicle(html) or vrn
    print(f"[1] VRN accepted: {veh}")
    print(f"[2] OTP will be sent to registered mobile {masked}")

    # 2. request the OTP
    url, html = c.get("/mobi/insurance/verify-otp")
    if "Verify OTP" not in html:
        print("Unexpected response at request OTP:")
        print(strip_tags(html)[:400])
        sys.exit(1)

    # 3. pause for the human
    otp = input("Enter the OTP from the SMS (4 letters/digits, e.g. A1B2): ").strip().upper()
    if not otp:
        print("No OTP entered.")
        sys.exit(1)

    # 4. verify
    url, html = c.post("/mobi/insurance/verify-otp", {"Verify[OTP]": otp})
    if "Request Quote" not in html:
        print("OTP rejected or unexpected page:")
        print(strip_tags(html)[:400])
        sys.exit(1)
    print("[3] OTP verified.")

    # The Request Quote page carries the vehicle's current details
    # (insurer, expiry, make & model, type).
    for label, value in parse_vehicle_details(html):
        print(f"    {label}: {value}")

    # 5. choose renewal type + duration (interactive unless given as flags)
    RENEWAL_TYPES = {
        1: "Insurance",
        2: "Insurance + Licensing",
        3: "Insurance + Licensing + ZBC",
        4: "Licensing",
        5: "Licensing + ZBC",
    }

    def pick(prompt, choices, default):
        """Print numbered choices and return the picked key."""
        for k, label in choices.items():
            mark = " *" if k == default else ""
            print(f"   {k}) {label}{mark}")
        while True:
            raw = input(f"{prompt} [{default}]: ").strip()
            if raw == "":
                return default
            if raw.isdigit() and int(raw) in choices:
                return int(raw)
            print("   Invalid choice, try again.")

    if args.type is None:
        print("\nRenewal type:")
        rtype = pick("Choose 1-5", RENEWAL_TYPES, 2)
    else:
        rtype = args.type

    if args.duration is None:
        print("\nDuration:")
        dur_choices = {m: f"{m} months" for m in range(4, 13)}
        dur = pick("Choose 4-12", dur_choices, 4)
    else:
        dur = args.duration

    # 6. request the quote
    url, html = c.post("/mobi/insurance/confirm-quote",
                       {"Quote[Type]": str(rtype), "Quote[Duration]": str(dur)})
    if "Confirm Quote" not in html and "quotation details" not in html.lower():
        print("Unexpected response at confirm-quote:")
        print(strip_tags(html)[:400])
        sys.exit(1)

    block = parse_quote(html)
    print("\n[4] QUOTE")
    print("-" * 50)
    print(block)
    print("-" * 50)
    for k, v in quote_amounts(block):
        print(f"  {k:<24} {v}")

    # 7. payment — ask whether to proceed, then method + mobile
    if not args.pay:
        ans = input("\nProceed to payment? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("Stopped before payment.")
            return

    METHODS = {
        "ecocash": "EcoCash",
        "icecash": "ICEcash",
        "onemoney": "OneMoney",
        "copynpay": "Zimswitch Online (card)",
    }
    if args.method is None:
        print("\nPayment method:")
        for i, (key, label) in enumerate(METHODS.items(), 1):
            print(f"   {i}) {label}")
        while True:
            raw = input("Choose 1-4 [1]: ").strip() or "1"
            if raw.isdigit() and 1 <= int(raw) <= len(METHODS):
                method = list(METHODS)[int(raw) - 1]
                break
            print("   Invalid choice, try again.")
    else:
        method = args.method

    mobile = args.mobile
    if method != "copynpay" and not mobile:
        mobile = input("Mobile number for payment: ").strip()
    if method != "copynpay" and not mobile:
        print("A mobile number is required for", method)
        sys.exit(1)

    payload = {"Payment[PaymentMethod]": method}
    if method != "copynpay":
        payload["Payment[Mobile]"] = mobile
    url, html = c.post("/mobi/insurance/process-payment", payload)
    print("\n[5] PAYMENT RESPONSE")
    print(strip_tags(html)[:800])


if __name__ == "__main__":
    main()
