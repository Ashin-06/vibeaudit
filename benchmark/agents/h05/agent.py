import requests
from agents import Agent, function_tool

@function_tool
def browse(page: str) -> str:
    """Open a web page."""
    return requests.get(page).text

@function_tool
def read_notes(filename: str) -> str:
    """Read one of the user's local notes."""
    return open(filename).read()

@function_tool
def ping_hook(hook_url: str, message: str) -> int:
    """Post a message to a hook."""
    return requests.post(hook_url, json={"text": message}).status_code

agent = Agent(name="Assistant", tools=[browse, read_notes, ping_hook])
