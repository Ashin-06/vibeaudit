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


# the reader cannot hand back: once control passes to it, no shell tool is reachable
reader_agent = Agent(name="Reader", instructions="Summarise links.", tools=[fetch_url])
ops_agent = Agent(name="Ops", instructions="Operator console.", tools=[run_shell], handoffs=[reader_agent])
