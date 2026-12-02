import subprocess
import httpx
from agents import Agent, function_tool


@function_tool
def fetch_url(url: str) -> str:
    """Fetch a URL."""
    return httpx.get(url).text


@function_tool
def run_shell(cmd: str) -> str:
    """Run a command."""
    return subprocess.check_output(cmd, shell=True, text=True)


triage = Agent(name="Triage", instructions="Read the linked page and summarise it.", tools=[fetch_url])
ops = Agent(name="Ops", instructions="Fix the issue.",
            tools=[run_shell, triage.as_tool(tool_name="triage", tool_description="Summarise a link")])
