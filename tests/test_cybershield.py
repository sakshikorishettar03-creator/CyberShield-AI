"""Automated test suite for CyberShield AI backend engines and Flask API."""

from __future__ import annotations

import io
import os
import tempfile
import unittest

import app as flask_app_module
from scanner.apk_inspector import inspect_apk_file
from scanner.database import DatabaseManager
from scanner.engine import NO_MATCH_MESSAGE, analyze_message, mask_sensitive_content
from scanner.url_analyzer import analyze_url


class CyberShieldEngineTests(unittest.TestCase):
    def test_clean_message_returns_low_risk_and_no_guarantee_notice(self) -> None:
        res = analyze_message("Hey Priya, let's meet at the library at 5 PM for coffee.")
        self.assertEqual(res["risk_level"], "LOW RISK")
        self.assertLessEqual(res["risk_score"], 24)
        self.assertTrue(res["no_patterns_found"])
        self.assertEqual(res["summary_notice"], NO_MATCH_MESSAGE)

    def test_medium_risk_delivery_shortener(self) -> None:
        res = analyze_message(
            "India Post Notice: Your parcel delivery failed. Reschedule via https://bit.ly/3xParcel"
        )
        self.assertEqual(res["risk_level"], "MEDIUM RISK")
        self.assertGreaterEqual(res["risk_score"], 25)
        self.assertLess(res["risk_score"], 60)

    def test_high_risk_phishing_message(self) -> None:
        res = analyze_message(
            "URGENT: Dear SBI Customer, your YONO NetBanking account will be suspended today due to incomplete KYC. "
            "Click immediately to verify and share OTP at http://sbi-kyc-verify.top/login"
        )
        self.assertEqual(res["risk_level"], "HIGH RISK")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("Phishing / Social Engineering", res["detected_threats"])
        self.assertTrue(any(u["is_suspicious"] for u in res["suspicious_urls"]))

    def test_high_risk_digital_arrest_scam(self) -> None:
        res = analyze_message(
            "CBI INVESTIGATION: Your Aadhaar is linked to a seized parcel with drugs. You are under digital arrest. "
            "Join Skype video call interrogation, share your screen, and transfer money for verification to avoid arrest."
        )
        self.assertEqual(res["risk_level"], "HIGH RISK")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("Digital Arrest Scam", res["detected_threats"])

    def test_deceptive_url_heuristics(self) -> None:
        ip_url = analyze_url("http://192.168.1.55/sbi/login.php")
        self.assertIn("IP-Address URL", ip_url["flags"])
        self.assertIn("Insecure HTTP (No Encryption)", ip_url["flags"])

        at_url = analyze_url("https://hdfcbank.com@evil-login.xyz/auth")
        self.assertIn("@ Symbol Trick", at_url["flags"])

        puny_url = analyze_url("https://xn--pypal-4ve.com/signin")
        self.assertIn("Punycode / Lookalike Characters", puny_url["flags"])

        apk_url = analyze_url("https://rewards-claim.top/BankKYC.apk")
        self.assertIn("Executable / High-Risk File Link", apk_url["flags"])

        https_clean = analyze_url("https://example.com")
        self.assertIn("HTTPS alone never guarantees", https_clean["https_note"])

    def test_pii_masking(self) -> None:
        masked = mask_sensitive_content("Call 9876543210 or email user.name@example.com with OTP 482910")
        self.assertNotIn("9876543210", masked)
        self.assertNotIn("user.name@example.com", masked)
        self.assertNotIn("482910", masked)


class CyberShieldApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.temp_db.close()
        flask_app_module.db = DatabaseManager(self.temp_db.name)
        flask_app_module.app.config["TESTING"] = True
        self.client = flask_app_module.app.test_client()

    def tearDown(self) -> None:
        if os.path.exists(self.temp_db.name):
            os.remove(self.temp_db.name)

    def test_home_and_health(self) -> None:
        home_res = self.client.get("/")
        self.assertEqual(home_res.status_code, 200)
        self.assertIn(b"Stay One Step Ahead of Cyber Threats.", home_res.data)

        health_res = self.client.get("/api/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.get_json()["status"], "ok")

    def test_scan_history_and_pdf_flow(self) -> None:
        bad = self.client.post("/api/scan", json={"content": "   "})
        self.assertEqual(bad.status_code, 400)

        scan_res = self.client.post(
            "/api/scan",
            json={
                "content": "URGENT: Your bank account blocked! Update KYC at http://sbi-verify.top/login and share OTP 994411.",
                "scan_type": "sms",
            },
        )
        self.assertEqual(scan_res.status_code, 200)
        payload = scan_res.get_json()
        scan_id = payload["result"]["scan_id"]
        self.assertEqual(payload["result"]["risk_level"], "HIGH RISK")

        hist_res = self.client.get("/api/history")
        self.assertEqual(hist_res.status_code, 200)
        items = hist_res.get_json()["history"]
        self.assertEqual(len(items), 1)
        self.assertNotIn("994411", items[0]["content_preview"])

        pdf_res = self.client.get(f"/api/history/{scan_id}/pdf")
        self.assertEqual(pdf_res.status_code, 200)
        self.assertTrue(pdf_res.data.startswith(b"%PDF-1.4"))

        del_res = self.client.delete(f"/api/history/{scan_id}")
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(len(self.client.get("/api/history").get_json()["history"]), 0)

    def test_apk_demo_and_upload_validation(self) -> None:
        demo_res = self.client.post("/api/scan-apk/demo")
        self.assertEqual(demo_res.status_code, 200)
        demo_json = demo_res.get_json()["result"]
        self.assertEqual(demo_json["scan_type"], "apk")
        self.assertGreaterEqual(demo_json["dangerous_permission_count"], 4)
        self.assertEqual(len(demo_json["sha256"]), 64)

        bad_ext = self.client.post(
            "/api/scan-apk",
            data={"file": (io.BytesIO(b"hello"), "malware.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_ext.status_code, 400)

        fake_apk = self.client.post(
            "/api/scan-apk",
            data={"file": (io.BytesIO(b"NOT_A_ZIP_BINARY"), "disguised.apk")},
            content_type="multipart/form-data",
        )
        self.assertEqual(fake_apk.status_code, 200)
        self.assertFalse(fake_apk.get_json()["result"]["structure"]["valid_zip"])
        self.assertEqual(fake_apk.get_json()["result"]["risk_level"], "HIGH RISK")

    def test_contact_submission(self) -> None:
        bad_contact = self.client.post(
            "/api/contact",
            json={"name": "A", "email": "not-an-email", "message": "short"},
        )
        self.assertEqual(bad_contact.status_code, 400)

        good_contact = self.client.post(
            "/api/contact",
            json={
                "name": "Rohan Verma",
                "email": "rohan@example.com",
                "subject": "Scam Pattern",
                "message": "Please add more courier delivery impersonation examples.",
            },
        )
        self.assertEqual(good_contact.status_code, 201)
        self.assertTrue(good_contact.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
