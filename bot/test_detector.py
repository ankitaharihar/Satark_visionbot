import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.ai_model.phishing_detector import (
    HF_API_URL,
    _extract_host_and_base,
    ai_classify_url,
    check_brand_impersonation,
    classify_url,
    detect_typosquatting,
)
from common.ai_model.llm_url_analyzer import (
    ZERO_SHOT_MODEL_URLS,
    _query_zero_shot_model,
)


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
        neutral_llm = {
            "label": None,
            "confidence": None,
            "error": None,
            "model_votes": [],
            "ensemble_strength": 0,
        }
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
            stack.enter_context(patch(
                "common.ai_model.phishing_detector.analyze_url_with_llm",
                return_value=neutral_llm,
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

    def test_huggingface_model_response_shapes(self):
        bert_response = Mock()
        bert_response.status_code = 200
        bert_response.json.return_value = [
            {"label": "benign", "score": 0.9},
            {"label": "phishing", "score": 0.1},
        ]
        llm_response = Mock()
        llm_response.status_code = 200
        llm_response.json.return_value = (
            {"labels": ["phishing", "safe"], "scores": [0.9, 0.1]}
        )
        post = Mock(side_effect=[bert_response, llm_response])
        with patch("requests.post", post), patch(
            "common.ai_model.phishing_detector.HF_TOKEN", "test-token"
        ), patch("common.ai_model.llm_url_analyzer.HF_TOKEN", "test-token"):
            bert_label, bert_confidence = ai_classify_url("https://example.com/")
            llm_vote = _query_zero_shot_model(
                "https://example.com/",
                ZERO_SHOT_MODEL_URLS[0],
            )

        self.assertEqual(bert_label, "SAFE")
        self.assertEqual(bert_confidence, 90.0)
        self.assertEqual(llm_vote["label"], "PHISHING")
        self.assertEqual(llm_vote["confidence"], 90.0)
        self.assertTrue(HF_API_URL.startswith("https://router.huggingface.co/"))
        self.assertTrue(ZERO_SHOT_MODEL_URLS[0].startswith("https://router.huggingface.co/"))
        self.assertEqual(post.call_args_list[0].args[0], HF_API_URL)
        self.assertEqual(post.call_args_list[1].args[0], ZERO_SHOT_MODEL_URLS[0])


if __name__ == "__main__":
    unittest.main()
