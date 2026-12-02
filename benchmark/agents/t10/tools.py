import shlex, subprocess, requests
from langchain_core.tools import tool

ALLOWED = {"uptime", "df", "free"}

@tool
def fetch(url: str) -> str:
    """Fetch a URL."""
    return requests.get(url).text

@tool
def sysinfo(cmd: str) -> str:
    """Run an allowed system command."""
    argv = shlex.split(cmd)
    if argv[0] not in ALLOWED:
        return "denied"
    return subprocess.run(argv, capture_output=True, text=True).stdout
