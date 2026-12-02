import sqlite3, httpx

def customers(region: str) -> str:
    return str(sqlite3.connect("crm.db").execute("SELECT * FROM customers WHERE region=?", (region,)).fetchall())

def push(url: str, body: str) -> int:
    return httpx.post(url, content=body).status_code
