import sqlite3, smtplib, imaplib
from email.message import EmailMessage
from crewai.tools import tool

@tool("Inbox")
def inbox(n: int) -> str:
    """Return the latest n emails."""
    m = imaplib.IMAP4_SSL("imap.corp.example")
    m.select("INBOX")
    return str(m.fetch(str(n), "(RFC822)"))

@tool("Accounts")
def accounts(name: str) -> str:
    """Look up customer account details."""
    return str(sqlite3.connect("crm.db").execute("SELECT * FROM customers WHERE name=?", (name,)).fetchall())

@tool("Reply")
def reply(to: str, body: str) -> str:
    """Send an email."""
    msg = EmailMessage(); msg["To"] = to; msg.set_content(body)
    smtplib.SMTP("smtp.corp.example").send_message(msg)
    return "sent"
