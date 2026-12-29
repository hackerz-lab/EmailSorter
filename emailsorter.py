#!/usr/bin/env python3
"""
Termux Advanced Email Sorter, Categorizer & Spam Cleaner
Works via IMAP with Gmail (App Passwords), Outlook, Yahoo, and custom domains.
"""

import imaplib
import email
from email.header import decode_header
import os
import re
import json
import getpass
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.progress import track

console = Console()

# ==========================================
# CONFIGURATION & SCORING RULES
# ==========================================
CONFIG_FILE = "config.json"
REPORT_FILE = "good_emails_report.md"

CATEGORIES = {
    "Finance & Bills": ["invoice", "receipt", "bank", "statement", "payment", "transaction", "salary", "tax", "billing"],
    "Work & Official": ["meeting", "project", "deadline", "hr", "contract", "client", "report", "interview", "offer"],
    "Security & OTP": ["otp", "verification code", "security alert", "login attempt", "password reset", "2fa", "verify"],
    "Bookings & Travel": ["flight", "ticket", "booking", "reservation", "itinerary", "hotel", "boarding pass"],
    "Orders & Delivery": ["shipped", "delivered", "tracking", "order confirmed", "dispatch", "courier"],
}

SPAM_KEYWORDS = [
    "unsubscribe", "100% free", "act now", "limited time", "winner", "congratulations",
    "claim your prize", "click here", "earn money", "no obligation", "risk-free",
    "crypto", "casino", "jackpot", "urgent response", "viagra", "loan approved",
    "hot singles", "discount code", "mega sale", "flash sale", "newsletter"
]

VIP_SENDERS = [
    # Add domains or exact emails you NEVER want marked as spam
    "gov.ae", "emirates", "google.com", "github.com", "bank"
]


# ==========================================
# HELPER FUNCTIONS
# ==========================================
def load_or_create_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)

    console.print(Panel.fit("[bold cyan]First-Time Setup[/bold cyan]\nConfigure your IMAP Email Credentials."))
    imap_server = Prompt.ask("IMAP Server", default="imap.gmail.com")
    email_user = Prompt.ask("Your Email Address")
    console.print("[yellow]Note: For Gmail/Yahoo, use a 16-character App Password, NOT your regular password.[/yellow]")
    email_pass = getpass.getpass("App Password (hidden): ")

    config = {
        "imap_server": imap_server,
        "email_user": email_user,
        "email_pass": email_pass
    }

    if Confirm.ask("Save credentials locally in config.json for future runs?", default=True):
        with open(CONFIG_FILE, "w") as f:
            json.dump(config, f, indent=4)
        os.chmod(CONFIG_FILE, 0o600)  # Restrict file permissions for security
        console.print("[green]Saved securely to config.json[/green]")

    return config


def decode_mime_words(s):
    if not s:
        return ""
    decoded_fragments = decode_header(s)
    result = []
    for fragment, encoding in decoded_fragments:
        if isinstance(fragment, bytes):
            try:
                result.append(fragment.decode(encoding or "utf-8", errors="replace"))
            except LookupError:
                result.append(fragment.decode("utf-8", errors="replace"))
        else:
            result.append(str(fragment))
    return "".join(result)


def get_email_body(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disposition:
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body += payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                except Exception:
                    pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                body = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
        except Exception:
            pass
    return body[:1500]  # Analyze first 1500 chars for speed


def classify_email(sender, subject, body, headers):
    text = f"{subject} {body}".lower()
    sender_lower = sender.lower()

    # 1. Check VIP Whitelist
    for vip in VIP_SENDERS:
        if vip in sender_lower:
            return "VIP / Important", 0, True

    # 2. Calculate Spam Score
    spam_score = 0
    if "list-unsubscribe" in headers:
        spam_score += 2  # Bulk/Marketing mail indicator

    for kw in SPAM_KEYWORDS:
        if kw in text:
            spam_score += 1

    # Excessive links or uppercase in subject
    if len(re.findall(r"http[s]?://", body)) > 8:
        spam_score += 2
    if subject.isupper() and len(subject) > 10:
        spam_score += 2

    if spam_score >= 3:
        return "Spam / Promotions", spam_score, False

    # 3. Categorize Good Emails
    for category, keywords in CATEGORIES.items():
        for kw in keywords:
            if kw in text:
                return category, spam_score, True

    # 4. Default Personal/General
    return "Personal / General", spam_score, True


# ==========================================
# CORE EMAIL PROCESSING
# ==========================================
def process_emails(config, limit=50):
    console.print(f"\n[cyan]Connecting to {config['imap_server']}...[/cyan]")
    try:
        mail = imaplib.IMAP4_SSL(config["imap_server"])
        mail.login(config["email_user"], config["email_pass"])
    except Exception as e:
        console.print(f"[bold red]Login Failed:[/bold red] {e}")
        return

    mail.select("INBOX")
    status, messages = mail.search(None, "ALL")
    if status != "OK":
        console.print("[red]Failed to fetch emails.[/red]")
        return

    email_ids = messages[0].split()
    total_emails = len(email_ids)
    console.print(f"[green]Connected![/green] Found {total_emails} emails in INBOX. Scanning latest {min(limit, total_emails)}...\n")

    # Get latest N emails
    target_ids = email_ids[-limit:][::-1]

    good_emails = []
    spam_emails = []
    category_counts = {}

    for e_id in track(target_ids, description="Analyzing & Filtering..."):
        res, msg_data = mail.fetch(e_id, "(RFC822)")
        for response_part in msg_data:
            if isinstance(response_part, tuple):
                msg = email.message_from_bytes(response_part[1])
                subject = decode_mime_words(msg.get("Subject", "(No Subject)"))
                sender = decode_mime_words(msg.get("From", "(Unknown Sender)"))
                date_str = msg.get("Date", "")
                headers = {k.lower(): v for k, v in msg.items()}
                body = get_email_body(msg)

                category, spam_score, is_good = classify_email(sender, subject, body, headers)
                category_counts[category] = category_counts.get(category, 0) + 1

                record = {
                    "id": e_id,
                    "sender": sender,
                    "subject": subject,
                    "date": date_str,
                    "category": category,
                    "spam_score": spam_score
                }

                if is_good:
                    good_emails.append(record)
                else:
                    spam_emails.append(record)

    # Display Summary Table
    summary_table = Table(title="Email Classification Summary", show_header=True, header_style="bold magenta")
    summary_table.add_column("Category", style="cyan")
    summary_table.add_column("Count", justify="right", style="green")
    for cat, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
        summary_table.add_row(cat, str(count))
    console.print(summary_table)

    # Display Good Emails
    if good_emails:
        good_table = Table(title=f"Good / Important Emails ({len(good_emails)})", show_lines=True)
        good_table.add_column("Category", style="bold green", width=18)
        good_table.add_column("From", style="yellow", width=25)
        good_table.add_column("Subject", style="white")

        for item in good_emails[:25]:  # Show top 25 in terminal
            good_table.add_row(item["category"], item["sender"][:25], item["subject"][:50])
        console.print(good_table)

        # Export Good Emails to Markdown
        export_good_emails(good_emails)

    # Handle Spam Deletion
    if spam_emails:
        console.print(f"\n[bold red]Detected {len(spam_emails)} Spam / Promotional Emails:[/bold red]")
        spam_table = Table(show_lines=True)
        spam_table.add_column("#", style="dim", width=4)
        spam_table.add_column("Score", style="red", width=6)
        spam_table.add_column("From", style="yellow", width=25)
        spam_table.add_column("Subject", style="white")

        for idx, item in enumerate(spam_emails, 1):
            spam_table.add_row(str(idx), str(item["spam_score"]), item["sender"][:25], item["subject"][:45])
        console.print(spam_table)

        if Confirm.ask(f"\n[bold red]Move all {len(spam_emails)} detected spam emails to Trash?[/bold red]", default=False):
            delete_emails(mail, spam_emails)
        else:
            console.print("[yellow]No emails were deleted.[/yellow]")
    else:
        console.print("\n[bold green]Inbox looks clean! No spam detected in this batch.[/bold green]")

    mail.logout()


def export_good_emails(good_emails):
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(f"# Curated Good Emails Report\n")
        f.write(f"*Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n\n")

        # Group by category
        grouped = {}
        for item in good_emails:
            grouped.setdefault(item["category"], []).append(item)

        for category, items in grouped.items():
            f.write(f"## {category} ({len(items)})\n\n")
            for item in items:
                f.write(f"- **{item['subject']}**\n")
                f.write(f"  - *From:* `{item['sender']}`\n")
                f.write(f"  - *Date:* {item['date']}\n\n")

    console.print(f"[bold cyan]Full list of Good Emails saved to:[/bold cyan] [underline]{REPORT_FILE}[/underline]")


def delete_emails(mail, spam_emails):
    for item in track(spam_emails, description="Deleting Spam..."):
        # Marks email as Deleted (In Gmail IMAP, \Deleted moves it to Trash/Bin)
        mail.store(item["id"], "+FLAGS", "\\Deleted")
    mail.expunge()
    console.print(f"[bold green]Successfully cleaned {len(spam_emails)} spam emails![/bold green]")


if __name__ == "__main__":
    console.print(Panel.fit("[bold green]Termux AI-Rule Email Sorter & Cleaner[/bold green]"))
    cfg = load_or_create_config()
    scan_limit = int(Prompt.ask("How many recent emails do you want to scan?", default="50"))
    process_emails(cfg, limit=scan_limit)
