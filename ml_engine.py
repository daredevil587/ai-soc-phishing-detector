"""Score text with the trained phishing model.

The model is a TF-IDF + logistic regression classifier trained by
training/train_model.py and stored as compressed JSON. It is not a pickle on
purpose: loading a pickle can run code, so a swapped file would be a way in.
"""
import gzip
import json
import math
from collections import Counter
from functools import lru_cache
from pathlib import Path

from text_features import tokenize

MODEL_DIR = Path(__file__).resolve().parent / "model"


@lru_cache(maxsize=1)
def load_model():
    with gzip.open(MODEL_DIR / "phishing_model.json.gz", "rt", encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=1)
def get_model_metrics():
    """Results on emails the model never saw in training."""
    return json.loads((MODEL_DIR / "metrics.json").read_text(encoding="utf-8"))


def _contributions(text):
    """How much each known term pushes the score up (+) or down (-)."""
    terms = load_model()["terms"]
    weighted = {}
    for term, count in Counter(tokenize(text)).items():
        if term in terms:
            idf, coef = terms[term]
            weighted[term] = ((1 + math.log(count)) * idf, coef)
    norm = math.sqrt(sum(w * w for w, _ in weighted.values())) or 1.0
    return {term: w / norm * coef for term, (w, coef) in weighted.items()}


def predict_phishing(text):
    """Probability from 0 to 1 that the text is phishing."""
    contributions = _contributions(text)
    if not contributions:
        return 0.0  # nothing recognisable to judge, so leave it to the rules
    z = load_model()["intercept"] + sum(contributions.values())
    return 1 / (1 + math.exp(-max(-35.0, min(35.0, z))))


def top_phishing_terms(text, limit=5):
    """The words that pushed the score up the most, for the analyst to read."""
    ranked = sorted(_contributions(text).items(), key=lambda item: -item[1])
    return [term for term, value in ranked[:limit] if value > 0]
