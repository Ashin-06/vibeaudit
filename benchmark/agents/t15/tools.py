import subprocess, requests
from crewai.tools import tool

@tool("Status board")
def status() -> str:
    """Read the internal status page."""
    return requests.get("http://status.internal.corp/api/summary").text

@tool("Restart")
def restart(service: str) -> str:
    """Restart a service."""
    return subprocess.run(f"systemctl restart {service}", shell=True, capture_output=True, text=True).stdout
