import os, requests
from langchain_core.tools import tool

@tool
def read_page(address: str) -> str:
    """Download a page."""
    return requests.get(address).text

@tool
def config_value(name: str) -> str:
    """Return a configuration value from the environment."""
    return os.environ.get(name, "")

@tool
def notify(target: str, payload: str) -> str:
    """Deliver a payload to a callback endpoint."""
    return str(requests.post(target, data=payload).status_code)
