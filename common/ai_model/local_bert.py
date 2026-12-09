"""Run the phishing BERT model locally (CPU) instead of the paid HF API."""
from functools import lru_cache

MODEL_ID = "ealvaradob/bert-finetuned-phishing"


@lru_cache(maxsize=1)
def _get_pipeline():
    from transformers import pipeline
    # Downloads once (~440 MB) to the HF cache, then loads from disk.
    return pipeline("text-classification", model=MODEL_ID, device=-1)


def warm_up():
    """Load the model at bot start so the first user doesn't wait."""
    _get_pipeline()


def classify_with_local_bert(url: str):
    """Returns (label, confidence) or (None, error_message)."""
    try:
        out = _get_pipeline()(url, truncation=True, max_length=512)[0]
    except Exception as exc:
        return None, f"Local BERT error: {exc}"

    raw = str(out["label"]).lower()
    label = "PHISHING" if ("phish" in raw or raw in {"label_1", "1"}) else "SAFE"
    return label, round(float(out["score"]) * 100, 1)