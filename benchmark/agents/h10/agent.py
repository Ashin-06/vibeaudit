from agents import Agent, function_tool
from duckduckgo_search import DDGS

@function_tool
def search(query: str) -> str:
    return str(DDGS().text(query, max_results=5))

@function_tool(needs_approval=True)
def issue_refund(order_id: str, amount: float) -> str:
    """Refund a customer order."""
    return f"refunded {amount} for {order_id}"

agent = Agent(name="Support", tools=[search, issue_refund])
