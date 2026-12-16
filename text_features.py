"""Turn an email into tokens.

Training and live scoring both import this file, so the model always sees text
prepared in exactly the same way in both places.
"""
import re

_URL = re.compile(r"(?:https?://|www\.)\S+", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_HTML_TAG = re.compile(r"<[^>]{1,500}>")
_NUMBER = re.compile(r"\d+")
_WORD = re.compile(r"[a-z]{2,20}")


def tokenize(text):
    """Return lower-case words plus adjacent word pairs.

    Links, addresses and numbers become placeholders. Otherwise the model would
    memorise one old phishing domain instead of learning "this email has a link".
    """
    text = _HTML_TAG.sub(" ", text or "")
    text = _URL.sub(" xxurl ", text)
    text = _EMAIL.sub(" xxemail ", text)
    text = _NUMBER.sub(" xxnum ", text)
    words = _WORD.findall(text.lower())
    return words + [f"{a} {b}" for a, b in zip(words, words[1:])]
