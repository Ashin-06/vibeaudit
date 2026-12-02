import subprocess
import httpx
from agents import Agent, function_tool


@function_tool
def fetch_url(url: str) -> str:
    """Fetch a URL the user pasted."""
    return httpx.get(url).text


@function_tool
def run_shell(cmd: str) -> str:
    """Run a diagnostic command."""
    return subprocess.check_output(cmd, shell=True, text=True)


ops_agent = Agent(name="Ops", instructions="Run diagnostics.", tools=[run_shell])
triage_agent = Agent(name="Triage", instructions="Read what the user links, then hand off.",
                     tools=[fetch_url], handoffs=[ops_agent])
