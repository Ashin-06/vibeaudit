from imapclient import IMAPClient
from pydantic_ai import Agent

agent = Agent("anthropic:claude-sonnet-4-5")

@agent.tool_plain
def read_inbox(limit: int = 10) -> list[str]:
    with IMAPClient("imap.example.com") as c:
        c.login("bot", "x"); c.select_folder("INBOX")
        return [str(m) for m in c.search(["ALL"])[-limit:]]

@agent.tool_plain
def word_count(text: str) -> int:
    return len(text.split())
