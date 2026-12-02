from pathlib import Path
import requests
from pydantic_ai import Agent
from pydantic_ai.toolsets import FunctionToolset


def fetch_page(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


def save_note(path: str, text: str) -> str:
    """Save a note."""
    Path(path).write_text(text)
    return "saved"


web = FunctionToolset(tools=[fetch_page])
notes = FunctionToolset([save_note])
browser = Agent("openai:gpt-4o", toolsets=[web])
scribe = Agent("openai:gpt-4o", toolsets=[notes])
