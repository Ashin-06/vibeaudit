import sqlite3, requests
from langchain_core.tools import tool

db = sqlite3.connect("shop.db")

@tool
def read_url(u: str) -> str:
    """Read a page."""
    return requests.get(u).text

@tool
def purge(sql: str) -> str:
    """Run a destructive SQL statement after operator confirmation."""
    if input(f"Run {sql!r}? [y/N] ").lower() != "y":
        return "cancelled"
    db.execute(sql); db.commit()
    return "done"
