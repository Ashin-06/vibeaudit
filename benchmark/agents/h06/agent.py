import requests
from e2b_code_interpreter import Sandbox
from langchain_core.tools import tool

@tool
def fetch_doc(url: str) -> str:
    """Download a document."""
    return requests.get(url).text

@tool
def analyse(code: str) -> str:
    """Run analysis code in an isolated sandbox."""
    with Sandbox() as sbx:
        return str(sbx.run_code(code).text)
