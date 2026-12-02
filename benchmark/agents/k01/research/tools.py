import subprocess
import httpx
from langchain_core.tools import tool

ALLOWED = {"uptime", "df", "free"}


@tool
def read_page(url: str) -> str:
    """Read a web page."""
    return httpx.get(url).text


@tool
def run(cmd: str) -> str:
    """Run one of a few read-only commands."""
    if cmd not in ALLOWED:
        raise ValueError("not allowed")
    return subprocess.check_output([cmd], text=True)
