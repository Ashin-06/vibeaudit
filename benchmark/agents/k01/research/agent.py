from langgraph.prebuilt import create_react_agent
from .tools import read_page, run

research_agent = create_react_agent(model, [read_page, run])
