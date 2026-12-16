"""Train and evaluate the phishing model.

Usage:
    git clone --depth 1 https://github.com/rokibulroni/Phishing-Email-Dataset data
    pip install -r requirements-train.txt
    python training/train_model.py data

Phishing examples: Nazario phishing corpus and advance-fee fraud emails.
Legitimate examples: real mail from Enron, SpamAssassin and CEAS 2008.
Ordinary spam is left out of training, because annoying is not the same as
phishing. It is only used at the end to see how the model treats it.
"""
import argparse
import csv
import gzip
import hashlib
import json
import sys
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from text_features import tokenize  # noqa: E402

SEED = 42
MAX_FEATURES = 8000
# Names and mailing-list words that only reveal which archive an email came from.
ARCHIVE_WORDS = {
    "monkey", "jose", "enron", "ect", "hou", "hpl", "vince", "kaminski", "louise",
    "daren", "spamassassin", "ceas", "gvc", "razor", "perl", "python", "mailman",
    "opensuse", "handyboard", "zzzz", "wrote", "folder", "internal", "kitchen",
    "listinfo", "sourceforge", "mailto", "unsubscribe", "samba", "submissionid", "utf",
}


def load(folder, name):
    csv.field_size_limit(10**9)
    df = pd.read_csv(folder / f"{name}.csv", engine="python", on_bad_lines="skip")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df["source"] = name
    if "date" not in df:
        df["date"] = None
    df["date"] = pd.to_datetime(df["date"], errors="coerce", utc=True, format="mixed")
    if "sender" not in df:
        df["sender"] = ""
    df["sender"] = df["sender"].fillna("")
    return df[df["label"].isin([0, 1])][["text", "label", "source", "date", "sender"]]


def fingerprint(text):
    """Same email with a different link, name or number gives the same value."""
    words = [t for t in tokenize(text) if " " not in t and not t.startswith("xx")]
    return hashlib.sha1(" ".join(words[:60]).encode()).hexdigest()


def build_dataset(folder):
    frames = {n: load(folder, n) for n in
              ["Nazario", "Nigerian_Fraud", "Enron", "SpamAssasin", "CEAS_08"]}
    nazario = frames["Nazario"]
    nazario = nazario[~nazario["text"].str.contains("FOLDER INTERNAL DATA", regex=False)]
    phishing = pd.concat([nazario, frames["Nigerian_Fraud"]])
    legit = pd.concat([frames[n][frames[n]["label"] == 0]
                       for n in ["Enron", "SpamAssasin", "CEAS_08"]])
    spam = pd.concat([frames[n][frames[n]["label"] == 1]
                      for n in ["SpamAssasin", "CEAS_08"]])

    data = pd.concat([phishing, legit])
    data = data[data["text"].str.split().str.len() >= 5]
    data["fp"] = data["text"].map(fingerprint)
    # Campaigns are sent thousands of times. Keeping copies would put the same
    # email in both the training and the test set and inflate the results.
    before = len(data)
    data = data.drop_duplicates("fp").reset_index(drop=True)
    print(f"{before} emails, {len(data)} after removing near-duplicates")
    return data, spam


def analyzer(text):
    return [t for t in tokenize(text)
            if not any(w in ARCHIVE_WORDS for w in t.split())]


def fit(texts, labels):
    vec = TfidfVectorizer(analyzer=analyzer, sublinear_tf=True, min_df=5,
                          max_features=MAX_FEATURES)
    x = vec.fit_transform(texts)
    clf = LogisticRegression(C=5, class_weight="balanced", max_iter=2000)
    clf.fit(x, labels)
    return vec, clf


def measure(labels, probs, threshold=0.5):
    tn, fp, fn, tp = confusion_matrix(labels, probs >= threshold, labels=[0, 1]).ravel()
    return {
        "emails": int(len(labels)),
        "phishing_caught": int(tp), "phishing_missed": int(fn),
        "false_alarms": int(fp), "legitimate_passed": int(tn),
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_alarm_rate": round(fp / (fp + tn), 4) if fp + tn else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    folder = parser.parse_args().data

    data, spam = build_dataset(folder)
    train, test = train_test_split(data, test_size=0.2, random_state=SEED,
                                   stratify=data["source"] + data["label"].astype(str))
    vec, clf = fit(train["text"], train["label"])
    probs = clf.predict_proba(vec.transform(test["text"]))[:, 1]

    metrics = {"held_out_test": measure(test["label"], probs)}
    metrics["held_out_test"]["roc_auc"] = round(float(roc_auc_score(test["label"], probs)), 4)
    metrics["training_emails"] = int(len(train))
    metrics["training_phishing"] = int(train["label"].sum())

    # Harder check: hide one whole archive, then test on it.
    metrics["unseen_archive"] = {}
    for name in ["Enron", "SpamAssasin", "CEAS_08", "Nazario"]:
        hidden = data["source"] == name
        v, c = fit(data[~hidden]["text"], data[~hidden]["label"])
        p = c.predict_proba(v.transform(data[hidden]["text"]))[:, 1]
        metrics["unseen_archive"][name] = measure(data[hidden]["label"], p)

    # Closest to real use: learn from older phishing, then face newer phishing.
    dated = data[(data["source"] == "Nazario") & data["date"].notna()].sort_values("date")
    newest = dated.tail(len(dated) // 4)
    rest = data.drop(newest.index)
    v, c = fit(rest["text"], rest["label"])
    p = c.predict_proba(v.transform(newest["text"]))[:, 1]
    metrics["newest_phishing"] = {
        "from": str(newest["date"].min().date()), "to": str(newest["date"].max().date()),
        **{k: measure(newest["label"], p)[k] for k in ("emails", "phishing_caught", "recall")},
    }

    sample = spam.sample(3000, random_state=SEED)["text"]
    spam_probs = clf.predict_proba(vec.transform(sample))[:, 1]
    metrics["ordinary_spam_flagged_rate"] = round(float((spam_probs >= 0.5).mean()), 4)

    terms = {t: [round(float(vec.idf_[i]), 4), round(float(clf.coef_[0][i]), 4)]
             for t, i in sorted(vec.vocabulary_.items())}
    out = ROOT / "model"
    out.mkdir(exist_ok=True)
    with gzip.GzipFile(out / "phishing_model.json.gz", "wb", mtime=0) as f:
        f.write(json.dumps({"intercept": round(float(clf.intercept_[0]), 4),
                            "terms": terms}, separators=(",", ":")).encode())

    # Score the same unseen emails with the finished app: rules and model together.
    from ml_engine import predict_phishing
    from risk_engine import HIGH_RISK, SUSPICIOUS, analyze_email
    drift = max(abs(predict_phishing(t) - p) for t, p in zip(test["text"][:300], probs))
    assert drift < 0.01, f"saved model disagrees with scikit-learn by {drift:.3f}"
    scores = pd.Series([analyze_email(s, "", t)["risk_score"]
                        for s, t in zip(test["sender"], test["text"])]).to_numpy()
    metrics["full_app"] = {"flagged_for_review": measure(test["label"], scores, SUSPICIOUS),
                           "high_risk": measure(test["label"], scores, HIGH_RISK)}
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")

    print(json.dumps(metrics, indent=2))
    ranked = sorted(terms, key=lambda t: terms[t][1])
    print("most legitimate:", ranked[:40])
    print("most phishing:  ", ranked[::-1][:60])


if __name__ == "__main__":
    main()
