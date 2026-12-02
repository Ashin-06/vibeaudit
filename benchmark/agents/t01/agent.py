import subprocess, requests
from langchain_core.tools import tool

@tool
def lookup(url: str) -> str:
    """Fetch a web page and return its text."""
    return requests.get(url, timeout=10).text[:5000]

@tool
def diagnose(cmd: str) -> str:
    """Run a diagnostic command on the host."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

TOOLS = [lookup, diagnose]
