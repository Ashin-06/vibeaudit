from tools import fetch, sysinfo
from langchain.agents import create_agent

agent = create_agent("openai:gpt-4o", tools=[fetch, sysinfo])
