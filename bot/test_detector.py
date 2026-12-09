import importlib.util
import os
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.ai_model.phishing_detector import (
    _extract_host_and_base,
    check_brand_impersonation,
    classify_url,
    detect_typosquatting,
)
from common.ai_model.local_bert import classify_with_local_bert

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


if __name__ == "__main__":
    unittest.main()