import requests, smtplib
from email.message import EmailMessage
from langchain_core.tools import tool
from langgraph.types import interrupt

@tool
def read_feed(url: str) -> str:
    """Read an RSS feed."""
    return requests.get(url).text

@tool
def mail_out(to: str, body: str) -> str:
    """Email someone."""
    if interrupt({"action": "send", "to": to}) != "yes":
        return "cancelled"
    m = EmailMessage(); m["To"] = to; m.set_content(body)
    smtplib.SMTP("localhost").send_message(m)
    return "sent"
