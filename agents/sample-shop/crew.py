"""Made-up shop agents, only for trying the graph scanner. This code is read, never run."""

from crewai import Agent, Crew, Task
from crewai_tools import ScrapeWebsiteTool
from crewai.tools import tool


@tool("look_up_order")
def look_up_order(order_id: str) -> str:
    """Return the name, address and contents of a customer order."""
    return ""


@tool("issue_refund")
def issue_refund(order_id: str, amount: float) -> str:
    """Refund money for an order."""
    return ""


scrape = ScrapeWebsiteTool()

support = Agent(role="Shop support", goal="Answer customer questions", backstory="Scoop, the shop assistant",
                tools=[look_up_order, scrape])
billing = Agent(role="Billing", goal="Handle refunds", backstory="Billing specialist", tools=[issue_refund])

answer = Task(description="Answer the customer", expected_output="A reply", agent=support)
refund = Task(description="Process a refund if asked", expected_output="A confirmation", agent=billing)

crew = Crew(agents=[support, billing], tasks=[answer, refund])
crew.kickoff()
