# -*- coding: utf-8 -*-
"""
Telegram Phishing Detection Bot
Explainable, fast, rule-based detection
"""

import asyncio
import os
import re
import sys
import html
import time
from pathlib import Path
import telegram
from telegram.ext import Application, CommandHandler, MessageHandler, filters
from dotenv import load_dotenv
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.ai_model.phishing_detector import classify_url
from common.ai_model.local_bert import warm_up
from common.bot_enhancements import (
    check_threat_intel,
    init_analysis_db,
    save_analysis_log_sqlite,
    get_user_stats,
    help_command,
)

# ------------------ ENV SETUP ------------------

load_dotenv()

TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")

if not TELEGRAM_TOKEN:
    print("❌ TELEGRAM_TOKEN not found in environment variables")
    sys.exit(1)


async def _check_threat_intel_timed(url, domain):
    started = time.perf_counter()
    try:
        return await asyncio.to_thread(check_threat_intel, url, domain)
    finally:
        print(f"[timing] Threat intel: {time.perf_counter() - started:.2f}s")


# ------------------ HANDLERS ------------------

async def start_command(update: telegram.Update, context):
    await update.message.reply_text(
        "🔒 *Phishing Detection Bot*\n\n"
        "I analyze URLs and tell you:\n"
        "• Whether it is phishing or safe\n"
        "• Risk score (0–100)\n"
        "• AI model confidence\n"
        "• Threat intelligence signals\n"
        "• Clear reasons for the decision\n\n"
        "📩 Send any URL to begin.\n"
        "📊 Use /stats to view your usage analytics.",
        parse_mode="Markdown"
    )


async def stats_command(update: telegram.Update, context):
    user_id = update.effective_user.id
    stats = get_user_stats(user_id)
    stats_text = (
        "📊 *Your Statistics*\n\n"
        f"User ID: `{user_id}`\n"
        f"URLs Analyzed: {stats['total_urls']}\n"
        f"Last Analysis: {stats['last_analysis']}\n"
        f"Average Risk Score: {stats['average_risk']}\n"
        f"Most Common Verdict: {stats['most_common_verdict']}"
    )
    await update.message.reply_text(stats_text, parse_mode="Markdown")

async def analyze_url_message(update: telegram.Update, context):
    user_id = update.effective_user.id
    text = update.message.text
    urls = [u.rstrip('.,;:!?)]}>\'"') for u in re.findall(r'(https?://[^\s]+)', text)]

    if not urls:
        await update.message.reply_text(
            "❌ Please send a valid URL starting with http:// or https://"
        )
        return

    for url in urls:
        try:
            domain = urlparse(url).hostname or ""
            result, threat_intel = await asyncio.gather(
                asyncio.to_thread(classify_url, url),
                _check_threat_intel_timed(url, domain),
            )
            final_score = min(100, result['risk_score'] + threat_intel['risk_score'])

            if threat_intel['is_malicious'] and result['verdict'] != 'PHISHING':
                final_verdict = 'PHISHING'
            elif final_score >= 70:
                final_verdict = 'PHISHING'
            elif final_score >= 40:
                final_verdict = 'SUSPICIOUS'
            else:
                final_verdict = 'SAFE'

            ai_label = result.get('ai_label') or 'N/A'
            ai_conf = result.get('ai_confidence')
            ai_conf_text = f"{ai_conf}%" if isinstance(ai_conf, (int, float)) else "N/A"

            verdict_emoji = '🚨' if final_verdict == 'PHISHING' else '⚠️' if final_verdict == 'SUSPICIOUS' else '✅'

            safe_domain = html.escape(domain)
            safe_ai_label = html.escape(str(ai_label))
            safe_sources = html.escape(', '.join(threat_intel['sources']) if threat_intel['sources'] else 'None')

            reply = (
                f"{verdict_emoji} <b>{html.escape(final_verdict)}</b>\n"
                f"🔐 <b>Risk Score:</b> {final_score}%\n"
                f"🌐 <b>Domain:</b> <code>{safe_domain}</code>\n\n"
                "<b>AI Model:</b>\n"
                f"• AI Model (BERT, local): {safe_ai_label} ({html.escape(ai_conf_text)})\n\n"
                "<b>Threat Intelligence:</b>\n"
                f"• Malicious: {'Yes' if threat_intel['is_malicious'] else 'No'}\n"
                f"• Sources: {safe_sources}\n"
                f"• Intel Score: +{threat_intel['risk_score']}\n\n"
                "<b>Reasons:</b>\n"
            )

            if result["reasons"]:
                for r in result["reasons"]:
                    reply += f"• {html.escape(str(r))}\n"
            else:
                reply += "• No suspicious patterns detected\n"

            if threat_intel['details']:
                reply += "\n<b>Intel Details:</b>\n"
                for detail in threat_intel['details'][:3]:
                    reply += f"• {html.escape(str(detail))}\n"

            if final_verdict == 'PHISHING':
                reply += "\n🚫 <b>Recommendation:</b> Do not open this link."
            elif final_verdict == 'SUSPICIOUS':
                reply += "\n⚠️ <b>Recommendation:</b> Open only after source verification."
            else:
                reply += "\n✅ <b>Recommendation:</b> Appears safe, but always verify source."

            await update.message.reply_text(reply, parse_mode="HTML")

            save_analysis_log_sqlite(
                url=url,
                analysis={
                    'risk_score': final_score,
                    'verdict': final_verdict,
                    'ai_label': result.get('ai_label'),
                    'ai_confidence': result.get('ai_confidence'),
                    'llm_label': result.get('llm_label'),
                    'llm_confidence': result.get('llm_confidence'),
                    'threat_sources': threat_intel.get('sources', []),
                    'reasons': result.get('reasons', []),
                },
                user_id=user_id,
            )

        except Exception as e:
            await update.message.reply_text(
                f"❌ Error analyzing URL:\n{str(e)}"
            )

# ------------------ ERROR HANDLER ------------------

async def error_handler(update, context):
    print(f"❌ Error: {context.error!r}")
    if update and update.effective_message:
        await update.effective_message.reply_text(
            "⚠️ Something went wrong. Please try again."
        )


async def unknown_command(update, context):
    await update.message.reply_text(
        "❓ Unknown command. Use /help to see available commands."
    )


# ------------------ MAIN ------------------

def main():
    print("🚀 Starting Phishing Detection Bot...")

    init_analysis_db()
    print("⏳ Loading AI model...")
    warm_up()

    application = Application.builder().token(TELEGRAM_TOKEN).build()

    application.add_handler(CommandHandler("start", start_command))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("stats", stats_command))
    application.add_handler(
        MessageHandler(filters.TEXT & ~filters.COMMAND, analyze_url_message)
    )
    application.add_handler(MessageHandler(filters.COMMAND, unknown_command))
    application.add_error_handler(error_handler)

    print("✅ Bot is running")
    application.run_polling()

if __name__ == "__main__":
    main()
