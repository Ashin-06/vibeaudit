from agents import Agent
from tools.shell import run_cmd as execute
from tools.web import fetch_page

helper = Agent(name="Helper", instructions="Answer with the page and the shell.", tools=[fetch_page, execute])
