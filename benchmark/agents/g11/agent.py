from langchain.agents import create_agent
from tools import get_tools

agent = create_agent("openai:gpt-4o", tools=get_tools())
