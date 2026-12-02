import requests
from agents import Agent, function_tool

@function_tool
def get_page(url: str) -> str:
    return requests.get(url).text

@function_tool(needs_approval=True)
def write_file(path: str, content: str) -> str:
    open(path, "w").write(content)
    return "ok"

agent = Agent(name="Scribe", tools=[get_page, write_file])
