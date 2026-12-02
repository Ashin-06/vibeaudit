from agents import Agent, Runner
from tools import triage, save_note

agent = Agent(name="Mail helper", instructions="Summarise mail and file notes.", tools=[triage, save_note])
print(Runner.run_sync(agent, "process my inbox").final_output)
