# 🔒 Satark Vision Bot - Advanced Telegram Phishing Detection..

> A comprehensive Telegram bot for real-time phishing URL detection and security analysis

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-Bot-blue.svg)](https://telegram.org)

## 🎯 **Project Overview**

Satark Vision Bot analyzes URLs for phishing indicators using a local BERT model, URL heuristics, SSL checks, domain registration data, and optional VirusTotal threat intelligence.

## ✨ **Key Features**

### 🔐 **Multi-Layer Security Analysis**

- **SSL Certificate Validation** - Checks certificate validity, expiration, and issuer
- **Domain Registration Age** - Uses RDAP registration events when available
- **URL Structure Analysis** - Detects suspicious patterns and malicious indicators
- **Brand Impersonation Detection** - Identifies fake websites mimicking popular brands
- **Local BERT Classification** - Runs `ealvaradob/bert-finetuned-phishing` locally with PyTorch and Transformers

### 📊 **Advanced Risk Assessment**

- **Risk Scoring System** (0-100) with detailed explanations
- **Three Verdicts**: SAFE, SUSPICIOUS, and PHISHING
- **Comprehensive Reports** with actionable recommendations

### 🛡️ **Security Features**

- **Environment Variable Support** for secure configuration
- **Optional VirusTotal Lookup** when `VT_API_KEY` is configured
- **Local Analysis** after the model is downloaded and cached

## 🚀 **Quick Start**

### **Prerequisites**

- Python 3.9 or higher
- Telegram Bot Token (from @BotFather)
- Windows/Linux/macOS

### **Installation**

1. **Clone the repository:**

```bash
git clone https://github.com/ankitaharihar/Satark_visionbot.git
cd Satark_visionbot
```

2. **Set up virtual environment:**

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux/macOS
source .venv/bin/activate
```

3. **Install dependencies:**

```bash
pip install -r requirements.txt
```

4. **Configure environment variables:**

```bash
# Copy template and edit
cp .env.template .env
# Set TELEGRAM_TOKEN in .env
```

5. **Run the bot:**

```bash
python bot/bot.py
```

On the first start, the bot downloads and loads the BERT model before polling begins. Allow a few minutes for this initial setup; later starts use the local cache.

## 🔧 **Configuration**

### **Environment Variables**

Create a `.env` file with your configuration:

```env
TELEGRAM_TOKEN=
VT_API_KEY=
THREAT_DB_PATH=analysis_logs.db
```

### **Bot Commands**

- `/start` - Initialize the bot
- `/help` - Show help information
- `/stats` - Display usage statistics

### **Detector smoke test**

Run `python bot/test_detector.py` to evaluate the detector against 10 legitimate-domain fixtures and 10 reserved-domain phishing-pattern fixtures. The reported false-positive rate is only for this small, deterministic fixture set; it is not a production accuracy estimate. Network-dependent SSL, RDAP, and model inference are stubbed for repeatability.

## 📱 **Usage**

1. **Start a conversation** with your bot on Telegram
2. **Send any URL** to get security analysis
3. **Receive detailed report** with risk assessment and recommendations

## 🌐 **Web App + Browser Extension**

You can now use the same detection engine in a local web app and a Chrome extension.

### **Run Web App/API**

```bash
# from project root
python web/app.py
```

Open in browser:

```text
http://127.0.0.1:8000
```

### **API Endpoint**

```text
POST /api/analyze
Content-Type: application/json
{
	"url": "https://example.com"
}
```

### **Load Chrome Extension**

1. Open `chrome://extensions`
2. Turn on **Developer mode**
3. Click **Load unpacked**
4. Select `extension` folder
5. Keep `python web/app.py` running, then use the extension popup

### **Example Analysis Output**

```
🚨 PHISHING
🔐 Risk Score: 85%
🌐 Domain: suspicious-site.example

AI Model:
• AI Model (BERT, local): PHISHING (99%)

Threat Intelligence:
• Malicious: No
• Sources: None
```

## 🧪 **Testing**

Test the bot with various URLs:

```bash
# Safe URL
https://google.com

# Suspicious patterns
https://paypal-security-update.suspicious-domain.tk/login

# IP-based URL
https://192.168.1.1/secure/update
```

## 📊 **Risk Assessment Criteria**

### **Risk Factors Analyzed:**

- Domain registration age when RDAP data is available
- SSL certificate validity and issuer
- URL structure and patterns
- Brand impersonation indicators
- Suspicious keywords and TLDs
- Local BERT model classification
- Optional VirusTotal reputation

### **Risk Levels:**

- **✅ SAFE (0-39)**: Lower risk score
- **⚠️ SUSPICIOUS (40-69)**: Requires caution
- **🚨 PHISHING (70-100)**: High risk score or confirmed threat intelligence

## 🔒 **Security & Privacy**

- URL analysis history and user IDs are stored in the local SQLite database (`analysis_logs.db` by default).
- Keep `.env` and the analysis database private; `.env` is excluded from Git.
- VirusTotal lookups send submitted URLs to VirusTotal when `VT_API_KEY` is configured.

## 🛠️ **Development**

### **Project Structure**

```
Satark_visionbot/
├── bot/
│   ├── bot.py            # Telegram bot entrypoint
│   └── test_detector.py  # Detector fixtures and tests
├── web/
│   ├── app.py            # Flask API + web UI entrypoint
│   ├── templates/        # Web templates
│   └── static/           # Web static assets
├── extension/            # Chrome extension files
├── common/
│   ├── bot_enhancements.py
│   └── ai_model/
│       ├── local_bert.py # Local BERT inference
│       └── phishing_detector.py
├── requirements.txt
└── README.md
```

### **Adding New Features**

1. Create shared detection helpers in `common/bot_enhancements.py`
2. Update analysis pipeline in `bot/bot.py` and/or `web/app.py`
3. Add tests for new functionality
4. Update documentation

## 📈 **Performance**

The first model load downloads the BERT weights. Subsequent inferences use the cached model; latency depends on the machine and CPU.

## 🤝 **Contributing**

1. Fork the repository
2. Create a feature branch: `git checkout -b feature-name`
3. Make your changes and test thoroughly
4. Submit a pull request with detailed description

### **Contribution Guidelines**

- Follow PEP 8 coding standards
- Add tests for new features
- Update documentation
- Ensure backward compatibility

## 📄 **License**

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 **Acknowledgments**

- **python-telegram-bot** library for Telegram integration
- **Hugging Face Transformers** and **PyTorch** for local model inference
- **tldextract** for public-suffix-aware domain parsing
- **Hugging Face** for the phishing BERT model

## 📞 **Support**

- **Issues**: [GitHub Issues](https://github.com/ankitaharihar/Satark_visionbot/issues)
- **Discussions**: [GitHub Discussions](https://github.com/ankitaharihar/Satark_visionbot/discussions)
- **Email**: [Your email here]

## 🔮 **Roadmap**

- [ ] Expand and evaluate the labeled URL test corpus
- [ ] Web dashboard for analytics
- [ ] Multi-language support
- [ ] Integration with threat intelligence feeds
- [ ] Mobile app companion
- [ ] Enterprise features

---

**⚠️ Disclaimer**: This bot provides security analysis as a helpful tool but cannot guarantee 100% accuracy. Always use your judgment and verify sources independently for sensitive transactions.
Detect Phishing URLs on telegram - @Satark_visionbot
