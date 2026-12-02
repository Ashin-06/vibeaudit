import requests


def fetch_page(url: str) -> str:
    """Download a page the user linked."""
    return requests.get(url, timeout=10).text
