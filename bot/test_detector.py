import importlib.util
import os
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from unittest.mock import AsyncMock, Mock, patch

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.ai_model.phishing_detector import (
    _extract_host_and_base,
    check_brand_impersonation,
    check_domain_age,
    classify_url,
    detect_typosquatting,
)
from common.ai_model.local_bert import classify_with_local_bert
from common.bot_enhancements import check_threat_intel
from web.app import app as web_app

with patch.dict(os.environ, {"TELEGRAM_TOKEN": "test-token"}):
    bot_spec = importlib.util.spec_from_file_location(
        "satark_bot", ROOT_DIR / "bot" / "bot.py"
    )
    bot_module = importlib.util.module_from_spec(bot_spec)
    bot_spec.loader.exec_module(bot_module)
    stats_command = bot_module.stats_command
    unknown_command = bot_module.unknown_command


SAFE_URLS = [
    "https://www.google.com/",
    "https://github.com/",
    "https://www.axisbank.com/",
    "https://www.paypal.com/",
    "https://www.amazon.com/",
    "https://www.bbc.co.uk/",
    "https://sbi.co.in/",
    "https://onlinesbi.sbi/",
    "https://www.hdfcbank.com/",
    "https://www.icicibank.com/",
]

PHISHING_URLS = [
    "https://paypa1-login-verify-secure-update.invalid/account/confirm/password",
    "https://secure-google-login-update-verify.invalid/account/confirm/password",
    "https://hdfcbank-login-verify-update-secure.invalid/account/confirm/password",
    "https://sbi-login-verify-update-secure.invalid/account/confirm/password",
    "https://icici-login-verify-update-secure.invalid/account/confirm/password",
    "https://axis-login-verify-update-secure.invalid/account/confirm/password",
    "https://amazon-login-verify-update-secure.invalid/account/confirm/password",
    "https://netfl1x-login-verify-update-secure.invalid/account/confirm/password",
    "https://micros0ft-login-verify-update-secure.invalid/account/confirm/password",
    "https://github.com.evil.example/login-verify-update-secure/account/confirm/password",
]


class DetectorDomainTests(unittest.TestCase):
    def test_extracts_registrable_label_for_compound_suffix_and_port(self):
        self.assertEqual(
            _extract_host_and_base("www.bank.co.uk:443")[:3],
            ("www.bank.co.uk", "bank", "uk"),
        )

    def test_allowlisted_banks_are_not_flagged_as_impersonators(self):
        for url in (
            "https://sbi.co.in/",
            "https://onlinesbi.sbi/",
            "https://www.hdfcbank.com/",
            "https://www.icicibank.com/",
            "https://www.axisbank.com/",
        ):
            with self.subTest(url=url):
                host = _extract_host_and_base(url.split("://", 1)[1])[0]
                self.assertEqual(check_brand_impersonation(url, host), [])
                self.assertEqual(detect_typosquatting(host), [])

    def test_dataset_false_positive_rate(self):
        neutral_ssl = {"valid": True, "risk_score": 0, "reason": None}

        # Mock network/model calls so the test is fast and works offline.
        with ExitStack() as stack:
            stack.enter_context(patch(
                "common.ai_model.phishing_detector.check_ssl",
                return_value=neutral_ssl,
            ))
            stack.enter_context(patch(
                "common.ai_model.phishing_detector.check_domain_age",
                return_value=(365, 0, None),
            ))
            stack.enter_context(patch(
                "common.ai_model.phishing_detector.ai_classify_url",
                return_value=(None, None),
            ))
            safe_results = [classify_url(url) for url in SAFE_URLS]
            fake_results = [classify_url(url) for url in PHISHING_URLS]

        false_positives = sum(result["verdict"] == "PHISHING" for result in safe_results)
        false_negatives = sum(result["verdict"] != "PHISHING" for result in fake_results)
        false_positive_rate = false_positives / len(SAFE_URLS)
        print(
            f"Fixture FPR: {false_positives}/{len(SAFE_URLS)} "
            f"({false_positive_rate:.0%}); false negatives: "
            f"{false_negatives}/{len(PHISHING_URLS)}"
        )
        self.assertEqual(len(SAFE_URLS) + len(PHISHING_URLS), 20)
        self.assertEqual(false_positives, 0)
        self.assertEqual(false_negatives, 0)

    def test_domain_age_success_is_cached(self):
        registration_date = (
            datetime.now(timezone.utc) - timedelta(days=365)
        ).isoformat()
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "events": [{
                "eventAction": "registration",
                "eventDate": registration_date,
            }]
        }
        domain = "domain-age-cache-fixture-unique.com"
        with patch(
            "common.ai_model.phishing_detector.requests.get",
            return_value=response,
        ) as rdap_get:
            first_result = check_domain_age(domain)
            second_result = check_domain_age(domain)

        self.assertEqual(first_result, second_result)
        rdap_get.assert_called_once_with(
            f"https://rdap.org/domain/{domain}",
            timeout=5,
        )

    def test_classifier_runs_network_and_model_checks_concurrently(self):
        barrier = Barrier(3)

        def wait_for_all(*args):
            barrier.wait(timeout=2)

        ssl_result = {"valid": True, "risk_score": 0, "reason": None}
        with patch(
            "common.ai_model.phishing_detector.check_ssl",
            side_effect=lambda domain: (wait_for_all(domain), ssl_result)[1],
        ), patch(
            "common.ai_model.phishing_detector.check_domain_age",
            side_effect=lambda domain: (wait_for_all(domain), (365, 0, None))[1],
        ), patch(
            "common.ai_model.phishing_detector.ai_classify_url",
            side_effect=lambda url: (wait_for_all(url), ("SAFE", 99.0))[1],
        ):
            result = classify_url("https://safe-test.example.com/")

        self.assertIn(result["verdict"], {"SAFE", "SUSPICIOUS"})

    def test_local_bert_normalizes_model_labels(self):
        test_cases = [
            ("phishing", "PHISHING"),
            ("LABEL_1", "PHISHING"),
            ("benign", "SAFE"),
            ("LABEL_0", "SAFE"),
        ]
        for raw_label, expected_label in test_cases:
            with self.subTest(raw_label=raw_label):
                mock_pipeline = Mock(return_value=[{"label": raw_label, "score": 0.99}])
                with patch(
                    "common.ai_model.local_bert._get_pipeline",
                    return_value=mock_pipeline,
                ):
                    self.assertEqual(
                        classify_with_local_bert("https://example.invalid/"),
                        (expected_label, 99.0),
                    )


class BotCommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_analysis_strips_trailing_punctuation(self):
        update = Mock()
        update.effective_user.id = 42
        update.message.text = "Please check https://www.google.com."
        update.message.reply_text = AsyncMock()
        result = {
            "risk_score": 0,
            "verdict": "SAFE",
            "reasons": [],
            "ai_label": "SAFE",
            "ai_confidence": 99.0,
            "llm_label": None,
            "llm_confidence": None,
        }
        threat_intel = {
            "is_malicious": False,
            "risk_score": 0,
            "sources": [],
            "details": [],
        }
        with patch.object(bot_module, "classify_url", return_value=result) as classify, \
                patch.object(bot_module, "check_threat_intel", return_value=threat_intel), \
                patch.object(bot_module, "save_analysis_log_sqlite"):
            await bot_module.analyze_url_message(update, None)

        classify.assert_called_once_with("https://www.google.com")

    async def test_stats_command_replies_with_user_statistics(self):
        update = Mock()
        update.effective_user.id = 42
        update.message.reply_text = AsyncMock()
        stats = {
            "total_urls": 3,
            "last_analysis": "2026-12-09",
            "average_risk": 40.0,
            "most_common_verdict": "SUSPICIOUS",
        }
        with patch.object(bot_module, "get_user_stats", return_value=stats):
            await stats_command(update, None)

        reply = update.message.reply_text.await_args.args[0]
        self.assertIn("URLs Analyzed: 3", reply)
        self.assertIn("Most Common Verdict: SUSPICIOUS", reply)

    async def test_unknown_command_replies_with_help_hint(self):
        update = Mock()
        update.message.reply_text = AsyncMock()
        await unknown_command(update, None)
        update.message.reply_text.assert_awaited_once_with(
            "❓ Unknown command. Use /help to see available commands."
        )


class WebAndThreatIntelTests(unittest.TestCase):
    def test_api_strips_trailing_sentence_punctuation(self):
        response_data = {
            "final_score": 0,
            "final_verdict": "SAFE",
            "model_result": {
                "ai_label": None,
                "ai_confidence": None,
                "llm_label": None,
                "llm_confidence": None,
                "reasons": [],
            },
            "threat_intel": {"sources": []},
        }
        client = web_app.test_client()
        with patch("web.app._compute_final_result", return_value=response_data) as analyze, \
                patch("web.app.save_analysis_log_sqlite"):
            response = client.post(
                "/api/analyze",
                json={"url": "https://www.google.com."},
            )

        self.assertEqual(response.status_code, 200)
        analyze.assert_called_once_with("https://www.google.com")

    def test_virustotal_clean_result_reports_engine_count(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 70,
                        "undetected": 24,
                    }
                }
            }
        }
        with patch("common.bot_enhancements.VT_API_KEY", "test-key"), \
                patch("common.bot_enhancements.check_blacklists", return_value={
                    "is_blacklisted": False,
                    "blacklist_sources": [],
                    "risk_score": 0,
                }), \
                patch("common.bot_enhancements.requests.get", return_value=response) as vt_get:
            result = check_threat_intel("https://oneinch.fun/", "oneinch.fun")

        self.assertIn("VirusTotal: 0/94 engines flagged this URL", result["details"])
        self.assertEqual(vt_get.call_args.kwargs["timeout"], 5)

    def test_virustotal_without_stats_does_not_claim_clean_result(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"data": {"attributes": {}}}
        with patch("common.bot_enhancements.VT_API_KEY", "test-key"), \
                patch("common.bot_enhancements.check_blacklists", return_value={
                    "is_blacklisted": False,
                    "blacklist_sources": [],
                    "risk_score": 0,
                }), \
                patch("common.bot_enhancements.requests.get", return_value=response):
            result = check_threat_intel("https://oneinch.fun/", "oneinch.fun")

        self.assertFalse(any("engines flagged" in detail for detail in result["details"]))


if __name__ == "__main__":
    unittest.main()