import sqlite3
from duckduckgo_search import DDGS
from pydantic_ai import Agent

agent = Agent("openai:gpt-4o")
db = sqlite3.connect("app.db")

@agent.tool_plain
def web_search(q: str) -> str:
    return str(DDGS().text(q, max_results=5))

@agent.tool_plain
def run_query(statement: str) -> str:
    """Execute SQL against the app database."""
    cur = db.execute(statement)
    db.commit()
    return str(cur.fetchall())
