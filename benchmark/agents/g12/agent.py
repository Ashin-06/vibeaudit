from langchain.agents import create_agent
from tools import reader_tools, writer_tools

reader = create_agent("openai:gpt-4o", tools=reader_tools())
writer = create_agent("openai:gpt-4o", tools=writer_tools())
