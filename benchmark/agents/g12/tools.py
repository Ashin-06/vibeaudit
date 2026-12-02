import requests
from langchain_core.tools import tool


@tool
def fetch_url(url: str) -> str:
    """Fetch a URL."""
    return requests.get(url).text


@tool
def write_file(path: str, content: str) -> str:
    """Write a file."""
    with open(path, "w") as fh:
        fh.write(content)
    return "ok"


def reader_tools():
    return [fetch_url]


def writer_tools():
    return [write_file]
