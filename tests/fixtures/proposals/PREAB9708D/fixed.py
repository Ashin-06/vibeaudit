import requests

ALLOWED = {'https://api.example.com/'}


def fetch(url):
    if not any(url.startswith(a) for a in ALLOWED):
        raise ValueError(url)
    return requests.get(url, timeout=5).text
