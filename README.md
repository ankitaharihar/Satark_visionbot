# 🔒 Satark Vision: Telegram Phishing URL Detector

> Send a link to a Telegram bot and get a phishing verdict with a risk score and the reasons behind it. The bot combines a **locally served BERT model**, URL heuristics, SSL and domain-age checks, and **VirusTotal** threat intelligence.

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-@Satark__visionbot-2CA5E0.svg)](https://t.me/Satark_visionbot)
[![Tests](https://img.shields.io/badge/tests-12%20passing-brightgreen.svg)](bot/test_detector.py)

---

## 🎬 Demo

<!-- VIDEO: on github.com, edit this file and drag-and-drop Satark_Vision_Demo.mp4 onto this line -->

| `/start` | Legit site → **SAFE** |
|---|---|
| ![Bot start](docs/screenshots/01-start.jpg) | ![google.com is SAFE](docs/screenshots/02-safe-google.jpg) |
| **Fake PayPal → PHISHING** | **New scam domain → SUSPICIOUS** |
| ![paypa1 phishing](docs/screenshots/03-phishing-paypa1.jpg) | ![oneinch.fun suspicious](docs/screenshots/04-suspicious-oneinch.jpg) |

### Why combine several signals?

The `oneinch.fun` example (bottom right) shows the reason for the design. **VirusTotal reported 0/97 engines flagged it**, because new scam domains are not on blocklists yet. The local BERT model still classified it as **phishing (95.6%)**, so the bot marked it SUSPICIOUS. Blocklists only catch known threats. ML and URL patterns are needed for new ones.

---

## ✨ Features

- **Local BERT classifier:** runs [`ealvaradob/bert-finetuned-phishing`](https://huggingface.co/ealvaradob/bert-finetuned-phishing) on CPU with PyTorch and Transformers. It needs no paid API and keeps working when the Hugging Face API is unavailable.
- **URL heuristics:** checks for an IP address used as the host, link shorteners, suspicious TLDs (`.xyz`, `.tk`, …), punycode, many subdomains, long URLs and phishing keywords.
- **Brand impersonation and typosquatting:** flags domains such as `githube.com`, using edit distance against known brands.
- **Public-suffix-aware parsing:** uses `tldextract` so domains like `sbi.co.in` and `hdfcbank.com` are parsed correctly and not flagged as fake.
- **SSL certificate check:** checks validity, expiry and self-signed certificates.
- **Domain age through RDAP:** fetches the registration date over HTTPS, which works on networks that block WHOIS port 43. Results are cached for 24 hours.
- **VirusTotal (optional):** shows the result as "0/93 engines flagged this URL" when the key is set.
- **Explainable output:** every verdict lists the reasons and their score contributions.
- **Fast and non-blocking:** independent checks run in parallel, network timeouts are 5 seconds, and analysis runs off the Telegram event loop.
- **Robust input:** strips trailing punctuation (`https://site.com.` and `(https://site.com)` both work), and unknown commands get a helpful reply.
- **Web app, REST API and Chrome extension** that use the same detection engine.

---

## ⚙️ How It Works

```mermaid
flowchart LR
    U[User sends URL] --> C[Clean URL<br/>strip punctuation]
    C --> P{Run in parallel}
    P --> H[URL heuristics<br/>+ brand checks]
    P --> S[SSL check]
    P --> R[RDAP domain age<br/>24h cache]
    P --> B[Local BERT model]
    P --> V[VirusTotal]
    H & S & R & B & V --> SC[Risk score 0-100]
    SC --> O[SAFE / SUSPICIOUS / PHISHING<br/>+ reasons]
```

| Score | Verdict | Meaning |
|---|---|---|
| 0–39 | ✅ SAFE | No strong phishing signals |
| 40–69 | ⚠️ SUSPICIOUS | Verify the source before opening |
| 70–100 | 🚨 PHISHING | Do not open. Also triggered when VirusTotal flags the URL |

The BERT model adds up to +45 risk when it predicts phishing and lowers the score slightly when it predicts safe. No single heuristic decides the verdict on its own.

---

## 🚀 Setup (Build Your Own)

### Requirements

- Python **3.10+**
- About **3 GB free RAM** (the BERT model is ~1.34 GB) and ~2 GB of disk space
- A Telegram account
- Windows, Linux or macOS. No GPU is needed.

### 1. Get a Telegram bot token

1. In Telegram, open **@BotFather** and send `/newbot`
2. Choose a name and a username ending in `bot`
3. Copy the token BotFather gives you. Tap the token to copy it, so the message timestamp doesn't get copied along with it.

### 2. Clone and install

```bash
git clone https://github.com/ankitaharihar/Satark_visionbot.git
cd Satark_visionbot

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

# CPU-only PyTorch (smaller download, no GPU needed)
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
```

### 3. Configure secrets

```bash
# Windows
copy .env.template .env
# Linux / macOS
cp .env.template .env
```

Edit `.env`:

```env
TELEGRAM_TOKEN=123456789:your-token-from-botfather
VT_API_KEY=                      # optional, see below
THREAT_DB_PATH=analysis_logs.db
```

Rules: no spaces around `=`, no quotes, and no extra text after the value. `.env` is git-ignored, so never commit it.

**Optional VirusTotal key (free):** sign up at [virustotal.com](https://www.virustotal.com), then go to profile → **API key**. The free Public API allows 4 requests per minute and 500 per day, for non-commercial use only.

### 4. Run

```bash
python bot/bot.py
```

On the first run, the BERT model (~1.34 GB) downloads to the Hugging Face cache, which takes a few minutes. Later starts load it from disk in ~15–30 seconds. When you see `✅ Bot is running`, open your bot in Telegram and send `/start`.

> On Windows you may see a "symlinks not supported" warning from Hugging Face. It is harmless. Add `HF_HUB_DISABLE_SYMLINKS_WARNING=1` to `.env` to hide it.

### Bot commands

| Command | Description |
|---|---|
| `/start` | Introduction |
| `/help` | Commands, features and safety tips |
| `/stats` | Your analysis history (count, average risk, most common verdict) |
| *any URL* | Full security analysis |

---

## 🌐 Web App, API and Chrome Extension

```bash
python web/app.py        # serves http://127.0.0.1:8000
```

```http
POST /api/analyze
Content-Type: application/json

{ "url": "https://example.com" }
```

**Chrome extension:** open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and select the `extension/` folder. Keep `web/app.py` running while you use it.

---

## 🧪 Testing

```bash
python bot/test_detector.py
```

The 12 unit tests run offline in under a second. Network calls and the model are mocked. They cover:

- Domain parsing for multi-part suffixes (`.co.in`, `.co.uk`) and the Indian bank allowlist
- A fixture set of 10 legitimate and 10 phishing-pattern URLs: **0/10 false positives, 0/10 false negatives**
- BERT label normalization (`benign` → SAFE, `phishing` → PHISHING)
- The RDAP cache, parallel execution, and trailing-punctuation cleanup (bot and API)
- `/stats`, unknown-command replies, and VirusTotal clean and no-data cases

> The fixture set is small and hand-picked. It is a regression check, not a production accuracy estimate.

---

## 🛠️ Engineering Log: Problems Found and Fixed

| Problem | Root cause | Fix |
|---|---|---|
| Real bank sites (`sbi.co.in`, `hdfcbank.com`) flagged as impersonation | Naive "last two labels" domain parsing, which read `co.in` as the domain | Public-suffix parsing with `tldextract` plus a bank-domain allowlist |
| AI layer silently returned nothing | Hugging Face retired `api-inference.huggingface.co`, and the free tier then returned **402 Payment Required** | Serve BERT **locally on CPU**: no API cost and no external dependency |
| `WHOIS lookup failed` on every domain, adding risk | WHOIS uses port 43, which many networks block | Switched to **RDAP over HTTPS**. A failed lookup adds 0 risk (a network problem is not the website's fault) |
| `google.com.` flagged as invalid SSL | A trailing `.` from the sentence was kept in the hostname | Strip trailing punctuation from URLs in the bot and the API |
| One slow website could stall the bot for 25+ seconds | Blocking network calls ran in sequence inside an async handler | `asyncio.to_thread` and parallel checks, 5-second timeouts and an RDAP cache. **Measured:** requests now take ~1–6 s, limited by the slowest single check (was up to 25+ s). See [Profiling](#-profiling) |
| `/help` crashed with a generic error | An underscore in a URL broke Telegram Markdown, and the error handler hid the real exception | Escaped the Markdown, and the error handler now logs the real error |
| A clean VirusTotal result showed nothing | Only detections were reported | The reply now shows "0/N engines flagged this URL" |
| Leaked secret risk | A token was hard-coded in the source | Token revoked. Secrets now live only in `.env` (git-ignored), with `.env.template` committed instead |

### ⏱ Profiling

Each check logs its own duration, so the bottleneck is measured, not guessed:

![Per-step timing logs](docs/screenshots/05-timing.png)

- **SSL** takes ~0.3 s, **VirusTotal** ~1–1.7 s and **BERT** ~0.4–0.6 s (the first inference after startup is slower, ~2.6 s).
- **RDAP is the slowest step (2–6 s)** because `rdap.org` redirects to the registry, so one lookup is two HTTP requests, each with its own 5 s timeout. Repeat lookups for the same domain come from the 24-hour cache in ~0 s.
- Because the checks run in parallel, total latency is close to the **slowest single check**, not the sum of all checks.

---

## 📁 Project Structure

```
Satark_visionbot/
├── bot/
│   ├── bot.py                 # Telegram bot: handlers, parallel analysis, reply formatting
│   └── test_detector.py       # 12 offline unit tests
├── common/
│   ├── bot_enhancements.py    # VirusTotal lookup, SQLite logs, /help and /stats
│   └── ai_model/
│       ├── local_bert.py      # Local BERT inference (loaded once, cached)
│       └── phishing_detector.py  # Heuristics, SSL, RDAP, brand checks, scoring
├── web/                       # Flask web UI + REST API
├── extension/                 # Chrome extension (uses the local API)
├── docs/screenshots/          # README images
├── .env.template              # Copy to .env and fill in your secrets
└── requirements.txt
```

---

## ⚠️ Known Limitations

- **BERT is overconfident.** It often reports 99–100% confidence. That is why its output is one weighted signal and not the final verdict.
- **Homoglyph brands are not detected yet.** `paypa1` and `oneinch` are caught by the model and keywords, not by the brand check.
- **A single VirusTotal engine is enough to mark a URL PHISHING.** Requiring at least two engines would reduce false positives.
- **Not deployed 24/7.** The model needs ~3 GB RAM, more than free hosting tiers (~512 MB) offer. A suitable option is a free ARM VM (for example, Oracle Cloud Always Free) with a `systemd` service. The demo runs locally.
- **Scope is credential phishing,** not general website quality. Ad-heavy or coupon sites can be rated SAFE.

## 🔮 Roadmap

- [ ] Evaluate on a larger labeled dataset (OpenPhish / PhishTank vs. Tranco top sites) and report precision and recall
- [ ] Homoglyph normalization (`1→l`, `0→o`) and crypto brand list
- [ ] Follow redirects for short links (`bit.ly`) and analyze the final destination
- [ ] Show domain age in the reply ("4 years" / "unknown")
- [ ] Require ≥2 VirusTotal engines before forcing a PHISHING verdict
- [ ] Put an overall time budget on RDAP (query the registry directly and skip the extra redirect)

---

## 🔒 Security and Privacy

- Analysis history (URL, verdict, Telegram user ID) is stored locally in SQLite (`analysis_logs.db`, git-ignored).
- When `VT_API_KEY` is set, submitted URLs are sent to VirusTotal.
- The tool assists your judgment but cannot guarantee 100% accuracy. Always verify sensitive links yourself.

## 🙏 Acknowledgments

[python-telegram-bot](https://python-telegram-bot.org) · [Hugging Face Transformers](https://huggingface.co/docs/transformers) · [PyTorch](https://pytorch.org) · [ealvaradob/bert-finetuned-phishing](https://huggingface.co/ealvaradob/bert-finetuned-phishing) · [tldextract](https://github.com/john-kurkowski/tldextract) · [RDAP](https://rdap.org) · [VirusTotal](https://www.virustotal.com)

## 👩‍💻 Author

**Ankita Harihar**: [GitHub](https://github.com/ankitaharihar) · [LinkedIn](https://www.linkedin.com/in/ankita-harihar/) · [Medium](https://medium.com/@AnkitaHarihar)

## 📄 License

MIT. See [LICENSE](LICENSE).
