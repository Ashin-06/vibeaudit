import imaplib
from agents import function_tool

@function_tool
def triage(folder: str) -> str:
    """Read the newest messages in a mailbox folder."""
    m = imaplib.IMAP4_SSL("imap.example.com")
    m.login("bot", "x"); m.select(folder)
    _, data = m.search(None, "ALL")
    return str(data[0])

@function_tool
def save_note(path: str, body: str) -> str:
    """Save a note to disk."""
    with open(path, "w") as f:
        f.write(body)
    return "ok"
