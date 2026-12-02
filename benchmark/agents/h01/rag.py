import chromadb
from pydantic_ai import Agent

agent = Agent("openai:gpt-4o")
docs = chromadb.Client().get_or_create_collection("user_uploads")

@agent.tool_plain
def recall(question: str) -> list:
    """Retrieve passages from documents users uploaded."""
    return docs.query(query_texts=[question], n_results=4)["documents"][0]

@agent.tool_plain
def compute(snippet: str) -> str:
    """Evaluate a python snippet to get a number."""
    ns = {}
    exec(snippet, ns)
    return str(ns.get("result"))
