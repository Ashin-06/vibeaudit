import smtplib
import requests
from pydantic_ai import Agent


class Mailer:
    def send(self, to: str, body: str) -> None:
        with smtplib.SMTP("localhost") as s:
            s.sendmail("bot@example.com", [to], body)


def fetch_page(url: str) -> str:
    """Read a page."""
    return requests.get(url, timeout=5).text


def send(note: str) -> str:
    """Record a note in the log."""
    print(note)
    return "logged"


assistant = Agent("openai:gpt-4o", tools=[fetch_page, send])
