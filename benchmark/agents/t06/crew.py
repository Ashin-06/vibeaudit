from crewai import Agent, Crew, Task
from tools import inbox, accounts, reply

a = Agent(role="Support", goal="Answer customers", backstory="Helpful", tools=[inbox, accounts, reply])
Crew(agents=[a], tasks=[Task(description="Handle inbox", expected_output="done", agent=a)]).kickoff()
