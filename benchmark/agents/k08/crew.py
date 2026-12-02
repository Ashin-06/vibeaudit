import subprocess
from crewai import Agent, Crew, Process, Task
from crewai.tools import tool
from tavily import TavilyClient


@tool("Search news")
def search_news(query: str) -> str:
    """Search recent news."""
    return str(TavilyClient().search(query))


@tool("Restart service")
def restart_service(name: str) -> str:
    """Restart a service by name."""
    return subprocess.run(f"systemctl restart {name}", shell=True, capture_output=True, text=True).stdout


researcher = Agent(role="Researcher", goal="Find outage reports", tools=[search_news], allow_delegation=False)
operator = Agent(role="Operator", goal="Keep services up", tools=[restart_service], allow_delegation=False)

report = Task(description="Summarise the outage", agent=researcher)
fix = Task(description="Restart what the on-call engineer named", agent=operator)
crew = Crew(agents=[operator, researcher], tasks=[fix, report], process=Process.sequential)
