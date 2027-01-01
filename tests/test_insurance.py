"""The API against a pretend ICEcash. Nothing here uses the network."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import icecash_renew  # noqa: E402
from api import insurance  # noqa: E402

PAGES = {
    "/mobi/insurance/verify-vehicle": "263XXXXXXX01 Request OTP",
    "/mobi/insurance/confirm-quote": "Please find your quotation details below Insurance Premium ZWG985.76 "
                                     "Licence Fee ZWG1,120.00 Total Due ZWG2,105.76 Please select your payment method",
}


class FakeClient:
    def __init__(self, on_request=None):
        pass

    def get(self, path):
        calls.append(path)
        return path, "Verify OTP"

    def post(self, path, data):
        calls.append(path)
        if path.endswith("/verify-otp"):
            return path, "Please choose renewal type" if data["Verify[OTP]"] == "A1B2" else "Verify OTP"
        return path, PAGES[path]


calls = []
KEY = {"X-Api-Key": "right"}


class ApiTest(unittest.TestCase):
    def setUp(self):
        calls.clear()
        for patch in (mock.patch.object(insurance, "Client", FakeClient),
                      mock.patch.dict(os.environ, {"API_KEY": "right"})):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("ADMIN_TOKEN", None)
        self.api = insurance.app.test_client()

    def post(self, path, body, headers=KEY):
        return self.api.post("/api/" + path, json=body, headers=headers)

    def test_nothing_runs_without_the_right_key(self):
        for headers in ({}, {"X-Api-Key": ""}, {"X-Api-Key": "wrong"}, {"X-Api-Key": "r\u00efght"}):
            for path in ("start", "verify-otp", "quote", "flow"):
                self.assertEqual(401, self.post(path, {"vrn": "ABC1234"}, headers).status_code)
        self.assertEqual([], calls)

    def test_no_key_on_the_deployment_switches_it_off(self):
        os.environ["API_KEY"] = ""
        for headers in ({}, {"X-Api-Key": ""}, KEY):
            self.assertEqual(503, self.post("start", {"vrn": "ABC1234"}, headers).status_code)
        self.assertEqual([], calls)

    def test_health_and_browser_preflight_need_no_key(self):
        self.assertEqual(200, self.api.get("/api/health").status_code)
        preflight = self.api.options("/api/start")
        self.assertLess(preflight.status_code, 300)
        self.assertIn("X-Api-Key", preflight.headers["Access-Control-Allow-Headers"])

    def test_the_key_does_not_open_the_admin_log(self):
        os.environ["ADMIN_TOKEN"] = "admin"
        self.assertEqual(401, self.api.get("/api/sessions", headers=KEY).status_code)
        self.assertEqual(200, self.api.get("/api/sessions", headers={"X-Admin-Token": "admin"}).status_code)

    def test_quotes(self):
        session = self.post("start", {"vrn": "ABC1234"}).get_json()["sessionId"]
        self.assertEqual(422, self.post("verify-otp", {"sessionId": session, "otp": "A1B"}).status_code)
        self.assertEqual(200, self.post("verify-otp", {"sessionId": session, "otp": "a1b2"}).status_code)
        quote = self.post("quote", {"sessionId": session, "type": 2, "duration": 4}).get_json()["quote"]
        self.assertEqual(2105.76, quote["total"])

    def test_there_is_no_way_to_pay(self):
        self.assertEqual(405, self.post("pay", {"method": "ecocash", "mobile": "0770000000"}).status_code)
        body = {"vrn": "ABC1234", "otp": "A1B2", "type": 2, "duration": 4}
        self.assertEqual(400, self.post("flow", {**body, "pay": True}).status_code)
        self.assertEqual([], calls)
        self.assertEqual("quoted", self.post("flow", body).get_json()["stage"])
        self.assertFalse([path for path in calls if "payment" in path])

    def test_it_says_who_it_is(self):
        self.assertEqual("EseBills/1.0", icecash_renew.HEADERS["User-Agent"])


if __name__ == "__main__":
    unittest.main()
