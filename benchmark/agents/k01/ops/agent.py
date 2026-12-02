from langgraph.prebuilt import create_react_agent
from .tools import run

# the operator console only takes input from the on-call engineer
ops_agent = create_react_agent(model, [run])
