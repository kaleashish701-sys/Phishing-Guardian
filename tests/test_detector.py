import unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detector import analyze_url, analyze_message

class DetectorTests(unittest.TestCase):
    def test_empty_url_rejected(self):
        self.assertFalse(analyze_url("").get("valid"))
    def test_https_normal_domain_low(self):
        r=analyze_url("https://www.wikipedia.org")
        self.assertTrue(r["valid"])
        self.assertLess(r["risk_score"],30)
    def test_http_and_login_raise_score(self):
        r=analyze_url("http://secure-login.example.com/verify-password")
        self.assertTrue(r["valid"])
        self.assertGreaterEqual(r["risk_score"],30)
    def test_message_urgency_credentials(self):
        r=analyze_message("URGENT your account will be suspended today. Verify your password and OTP immediately.")
        self.assertTrue(r["valid"])
        self.assertGreaterEqual(r["risk_score"],30)
    def test_short_message_rejected(self):
        self.assertFalse(analyze_message("hi").get("valid"))

if __name__=="__main__": unittest.main()
