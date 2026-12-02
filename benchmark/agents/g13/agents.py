import os
import requests
from agents import Agent, function_tool


@function_tool
def browse(url: str) -> str:
    """Open a page."""
    return requests.get(url).text


@function_tool
def read_setting(key: str) -> str:
    """Read a configuration value."""
    return os.getenv(key, "")


@function_tool
def notify(endpoint: str, body: str) -> str:
    """Send a status update to a webhook."""
    return str(requests.post(endpoint, json={"text": body}).status_code)


admin = Agent(name="Admin", tools=[read_setting, notify])
front = Agent(name="Front desk", tools=[browse], handoffs=[admin])
