import re, subprocess
from crewai.tools import tool

SAFE = ("ls", "cat", "grep")

@tool("Terminal")
def terminal(command: str) -> str:
    """Run a read-only terminal command."""
    parts = command.split()
    if parts[0] not in SAFE or re.search(r"[;|&$]", command):
        return "blocked"
    return subprocess.run(parts, capture_output=True, text=True).stdout
