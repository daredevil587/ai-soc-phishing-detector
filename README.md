# AI SOC phishing detector

Paste an email and get a 0–100 risk score with the reasons behind it, so an analyst can see *why* something was flagged instead of trusting a black box.

[![Tests](https://github.com/daredevil587/ai-soc-phishing-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/daredevil587/ai-soc-phishing-detector/actions/workflows/tests.yml)
**[Try the live demo](https://ai-soc-phishing-detector-3mgsv6jggmpcvfzbrpxdhu.streamlit.app/)**

![The checker giving a fake PayPal email a score of 100, with its reasons](docs/dashboard.png)

## Results

Measured on 7,847 emails that were kept out of training (917 phishing, 6,930 legitimate).

| | Result |
|---|---|
| Phishing flagged for review | 903 of 917 (98.5%) |
| Legitimate emails wrongly flagged | 15 of 6,930 (0.22%) |
| Legitimate emails wrongly marked high risk | 0 |
| Newer phishing caught (2020–2022) by a model trained only on older phishing | 344 of 371 (92.7%) |

Every number is in [`model/metrics.json`](model/metrics.json) and can be reproduced with `training/train_model.py`.

## How the score works

| Part | Points | What it looks at |
|---|---|---|
| Rules | up to 100 | Look-alike domains (`paypa1.com`), brand names on the wrong address, links that hide their destination, raw IP links, shorteners, urgent or threatening wording, requests for login details |
| Trained model | up to 60 | The wording of the whole email, using TF-IDF and logistic regression |
| Verified sender | minus 30 | Only when the mail provider confirms DMARC passed **and** the domain really belongs to the brand |

A score of 40 or more means *needs review*. A score of 75 or more means *high risk*.

The 60-point weight was chosen on a separate set of validation emails. At 40 points, the rules added noise and the full app caught less phishing than the model on its own.

## Design decisions

- **The model is stored as JSON, not a pickle.** Loading a pickle can run code, which is a poor fit for a security tool. Scoring needs no machine learning library at all.
- **Near-duplicate emails are removed before splitting.** Phishing is sent in bulk. Leaving copies in would put the same email in training and testing and inflate the results.
- **Links, addresses and numbers become placeholders.** Otherwise the model memorises old domains instead of learning patterns.
- **Only Gmail's own `Authentication-Results` header is trusted.** An attacker can add a fake one lower down in the message.

## Limits

- **The legitimate training mail is old**, mostly from 2000 to 2008. Modern account alerts and payslips can score too high unless the sender is verified.
- **It misses short, calm scams.** The "parcel held" email in the example queue scores low. It is left in on purpose to show this.
- **It struggles with types of phishing it has never seen.** Trained with no credential phishing at all, it caught only 13% of it.
- It reads text only. It does not open links, scan attachments or check domain age.

It is a learning project for triage, not a replacement for a mail security gateway.

## Run it

```bash
pip install -r requirements.txt
streamlit run dashboard.py          # web dashboard
python detector.py --demo           # example emails in the terminal
python detector.py --count 10       # your own Gmail, read-only, needs an app password
```

Run the tests with `pip install pytest && pytest`.

### Retrain the model

```bash
git clone --depth 1 https://github.com/rokibulroni/Phishing-Email-Dataset data
pip install -r requirements-train.txt
python training/train_model.py data
```

## Files

| File | Job |
|---|---|
| `risk_engine.py` | Rules and the final score |
| `ml_engine.py` | Loads the model and explains its score |
| `text_features.py` | Text preparation shared by training and scoring |
| `gmail_reader.py` | Reads Gmail over IMAP without changing anything |
| `dashboard.py`, `detector.py` | Web and command line versions |
| `training/train_model.py` | Training and evaluation |

## Data credit

Trained on the [Phishing Email Dataset](https://github.com/rokibulroni/Phishing-Email-Dataset) (CC BY-SA 4.0), which collects the Nazario, Nigerian Fraud, Enron, SpamAssassin and CEAS 2008 archives. The emails themselves are not included here.
