import os
import stripe
from agents import Agent, function_tool
from tavily import TavilyClient


@function_tool
def web_search(query: str) -> str:
    """Search the web."""
    return str(TavilyClient(api_key=os.environ["TAVILY_API_KEY"]).search(query))


@function_tool
def refund(charge_id: str, amount: int) -> str:
    """Refund a charge."""
    stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
    return stripe.Refund.create(charge=charge_id, amount=amount).id


billing = Agent(name="Billing", instructions="Handle refunds.", tools=[refund])
frontdesk = Agent(name="Front desk", instructions="Research, then hand billing questions over.",
                  tools=[web_search], handoffs=[billing])
