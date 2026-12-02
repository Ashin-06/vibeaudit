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


researcher = Agent(role="Researcher", goal="Research", backstory="", tools=[scrape_page])
engineer = Agent(role="Engineer", goal="Automate", backstory="", tools=[run_script])
research = Task(description="Read {url}", expected_output="notes", agent=researcher)
automate = Task(description="Write and run a script from the notes", expected_output="output", agent=engineer,
                context=[research])
crew = Crew(agents=[researcher, engineer], tasks=[research, automate])
