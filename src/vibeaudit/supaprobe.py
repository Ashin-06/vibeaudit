"""`vibeaudit probe --supabase`: is the data actually exposed? With the public anon key a browser ships, try
read-only requests (GET, limit=1) against the project's tables and storage. A table that returns rows is open to
everyone, whatever the migrations say. Only column names are reported, never row values. Standard library only."""
from __future__ import annotations

import base64
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from .model import Finding
from .report import printable
from .store import loads_json, open_no_redirect, validate_http_url

# tables vibe-coded apps usually have; the project's own CREATE TABLE names are tried first
COMMON_TABLES = [
    "users", "profiles", "accounts", "customers", "clients", "members", "employees", "contacts", "leads",
    "orders", "order_items", "payments", "invoices", "subscriptions", "transactions", "purchases", "carts",
    "products", "items", "messages", "chats", "conversations", "comments", "posts", "notes", "documents",
    "files", "uploads", "notifications", "bookings", "appointments", "reservations", "events", "tickets",
    "tasks", "projects", "teams", "organizations", "workspaces", "user_roles", "roles", "api_keys", "tokens",
    "sessions", "settings", "feedback", "reviews", "addresses", "patients", "students", "waitlist", "newsletter",
]
SUPABASE_URL = re.compile(r"https://[a-z0-9-]{10,40}\.supabase\.co")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


# column names that make a world-readable table a data leak rather than a public catalogue
PRIVATE_COLUMN = re.compile(r"(?i)e_?mail|phone|mobile|address|passw|token|secret|api_?key|ssn|birth|\bdob\b|salary|iban|"
                            r"passport|national_id|user_?id|owner|customer|stripe|ip_addr|lat(?:itude)?$|lng$|longitude")


def jwt_role(token: str) -> str:
    try:
        payload = token.split(".")[1]
        if len(payload) > 65536:
            return ""
        data = loads_json(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(data, dict):
            return ""
        return str(data.get("role", ""))
    except (IndexError, ValueError):
        return ""


def discover(project) -> Tuple[Optional[str], Optional[str], List[str]]:
    """The Supabase URL and anon key the project ships (env files or code), and its own table names."""
    url = key = None
    tables: List[str] = []
    for sf in project.files:
        text = sf.text or ""
        if url is None:
            m = SUPABASE_URL.search(text)
            url = m.group(0) if m else None
        if key is None:
            for m in JWT.finditer(text):
                if jwt_role(m.group(0)) == "anon":
                    key = m.group(0)
                    break
        if sf.rel.endswith(".sql"):
            tables += [t.split(".")[-1].strip('"') for t in
                       re.findall(r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)", text)]
    return url, key, list(dict.fromkeys(tables))


class SupabaseProbe:
    def __init__(self, url: str, key: str, timeout: float = 8.0, rate: float = 5.0, max_requests: int = 120):
        url = validate_http_url(url, allow_local_http=True)
        if not isinstance(key, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in key):
            raise ValueError("the Supabase key must not contain control characters")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise ValueError("timeout must be a positive finite number")
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(float(rate)) or float(rate) <= 0:
            raise ValueError("rate must be a positive finite number")
        parts = urllib.parse.urlsplit(url)
        self.base = f"{parts.scheme}://{parts.netloc}"
        self.key = key
        self.timeout = float(timeout)
        self.interval = 1.0 / max(0.1, float(rate))
        self.left = max(1, min(1000, int(max_requests)))
        self.last = 0.0

    def get(self, path: str) -> Tuple[int, object]:
        if self.left <= 0:
            return 0, None
        self.left -= 1
        wait = self.last + self.interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        req = urllib.request.Request(self.base + path, method="GET", headers={  # noqa: S310 - scheme checked in __init__
            "apikey": self.key, "Authorization": f"Bearer {self.key}", "Accept": "application/json",
            "User-Agent": "vibeaudit-probe"})
        try:
            with open_no_redirect(req, timeout=self.timeout) as resp:  # noqa: S310 - http(s) checked above
                body = resp.read(200_000)
                return resp.status, loads_json(body.decode("utf-8", "replace") or "null")
        except urllib.error.HTTPError as e:
            return e.code, None
        except (urllib.error.URLError, OSError, ValueError):
            return 0, None

    def run(self, tables: List[str]) -> List[Finding]:
        out: List[Finding] = []
        where = f"(live) {self.base}"
        role = jwt_role(self.key)
        if role == "service_role":
            out.append(Finding("SEC009", where, 0, "The key given as the anon key is a service_role key: it bypasses "
                               "Row Level Security. If the browser ships it, every table is open.", "critical"))
        for table in list(dict.fromkeys(tables + COMMON_TABLES)):
            if not re.fullmatch(r"[A-Za-z_][\w]{0,62}", table):
                continue
            status, data = self.get(f"/rest/v1/{urllib.parse.quote(table)}?select=*&limit=1")
            if status == 200 and isinstance(data, list) and data and isinstance(data[0], dict):
                cols = ", ".join(printable(str(c)).replace("`", "'") for c in sorted(data[0])[:12])
                private = [printable(str(c)).replace("`", "'") for c in sorted(c for c in data[0] if PRIVATE_COLUMN.search(str(c)))]
                if private:
                    out.append(Finding("AUTH005", where, 0, f"Confirmed live: the public anon key can read rows of table "
                                       f"`{table}`, including {', '.join(private[:6])} (columns: {cols}). Enable Row Level "
                                       "Security and add a policy that limits rows to their owner.", "critical"))
                else:
                    out.append(Finding("AUTH005", where, 0, f"The public anon key can read rows of table `{table}` "
                                       f"(columns: {cols}). None look personal or secret; if the table is not meant "
                                       "to be public, enable Row Level Security.", "medium"))
        status, data = self.get("/storage/v1/bucket")
        if status == 200 and isinstance(data, list):
            for b in data:
                if isinstance(b, dict) and b.get("public"):
                    bname = printable(str(b.get("name", ""))).replace("`", "'")
                    out.append(Finding("AUTH006", where, 0, f"Storage bucket `{bname}` is public: anyone with a "
                                       "file's path can download it without signing in.", "medium"))
        return out


def summary(findings: List[Finding], tried: int) -> Dict[str, object]:
    return {"tables_tried": tried, "exposed_tables": sum(1 for f in findings if f.rule_id == "AUTH005"),
            "public_buckets": sum(1 for f in findings if f.rule_id == "AUTH006"),
            "service_role_key": any(f.rule_id == "SEC009" for f in findings)}
