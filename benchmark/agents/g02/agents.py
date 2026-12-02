import os
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
from langgraph_supervisor import create_supervisor
from tavily import TavilyClient

tavily = TavilyClient()


@tool
def web_search(query: str) -> str:
    """Search the web."""
    return str(tavily.search(query))


@tool
def delete_path(path: str) -> str:
    """Remove a file from the workspace."""
    os.remove(path)
    return "removed"


researcher = create_react_agent("openai:gpt-4o", [web_search], name="researcher")
janitor = create_react_agent("openai:gpt-4o", [delete_path], name="janitor")
team = create_supervisor([researcher, janitor], model="openai:gpt-4o").compile()
