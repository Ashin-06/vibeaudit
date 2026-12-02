import subprocess
from langchain_core.tools import tool


@tool
def run(cmd: str) -> str:
    """Run an operator command."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
