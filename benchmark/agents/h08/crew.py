import requests
from crewai import Agent
from crewai.tools import tool
from tools import terminal

@tool("Web")
def web(url: str) -> str:
    """Fetch a URL."""
    return requests.get(url).text

researcher = Agent(role="Researcher", goal="Gather facts", backstory="Careful", tools=[web, terminal])
