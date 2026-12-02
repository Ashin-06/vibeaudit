import subprocess
import requests
from langgraph.graph import StateGraph, MessagesState, START
from langgraph.prebuilt import ToolNode, tools_condition
from langchain_openai import ChatOpenAI


def read_page(url: str) -> str:
    """Download a web page."""
    return requests.get(url, timeout=10).text


def run_command(command: str) -> str:
    """Run a shell command on the build box."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


tools = [read_page, run_command]
llm = ChatOpenAI(model="gpt-4o").bind_tools(tools)


def call_model(state: MessagesState):
    return {"messages": [llm.invoke(state["messages"])]}


builder = StateGraph(MessagesState)
builder.add_node("model", call_model)
builder.add_node("tools", ToolNode(tools))
builder.add_edge(START, "model")
builder.add_conditional_edges("model", tools_condition)
builder.add_edge("tools", "model")
graph = builder.compile()
