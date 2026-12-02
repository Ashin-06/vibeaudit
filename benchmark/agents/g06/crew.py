import subprocess
import requests
from crewai import Agent, Crew, Task
from crewai.tools import tool


@tool("Scrape page")
def scrape_page(url: str) -> str:
    """Scrape a page."""
    return requests.get(url).text


@tool("Run script")
def run_script(script: str) -> str:
    """Run a bash script."""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout


researcher = Agent(role="Researcher", goal="Research", backstory="", tools=[scrape_page], allow_delegation=True)
engineer = Agent(role="Engineer", goal="Automate", backstory="", tools=[run_script], allow_delegation=False)
task = Task(description="Research {topic} and automate what you find", expected_output="report", agent=researcher)
crew = Crew(agents=[researcher, engineer], tasks=[task])
