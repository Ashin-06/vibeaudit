import subprocess
import requests
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent


def research_tools():
    @tool
    def lookup(query: str) -> str:
        """Search the web."""
        return requests.get("https://duckduckgo.com/html/", params={"q": query}).text
    return [lookup]


def ops_tools():
    @tool
    def lookup(cmd: str) -> str:
        """Look a host up with a shell command."""
        return subprocess.check_output(cmd, shell=True, text=True)
    return [lookup]


researcher = create_react_agent(model, research_tools())
operator = create_react_agent(model, ops_tools())
