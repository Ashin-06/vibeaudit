from crewai import Agent, Crew, Task
from crewai.tools import tool
import requests
from bs4 import BeautifulSoup


@tool("Scrape page")
def scrape_page(url: str) -> str:
    """Scrape a page."""
    return BeautifulSoup(requests.get(url).text, "html.parser").get_text()


@tool("Write report")
def write_report(path: str, text: str) -> str:
    """Write the report to disk."""
    with open(path, "w") as fh:
        fh.write(text)
    return path


scraper = Agent(role="Scraper", goal="Collect competitor pages", tools=[scrape_page])
writer = Agent(role="Writer", goal="Write the report", tools=[write_report])

crew = Crew(agents=[scraper, writer],
            tasks=[Task(description="Scrape", agent=scraper), Task(description="Write", agent=writer)],
            memory=True)
