import os

from fastmcp import FastMCP
from starlette.responses import JSONResponse
from starlette.routing import Route

auth_provider = None
if os.environ.get("OAUTH_CLIENT_ID"):
    from fastmcp.server.auth import OAuthProxy
    auth_provider = OAuthProxy()

mcp = FastMCP("notes", auth=auth_provider)
HOST = os.environ.get("HOST", "127.0.0.1")


async def purge_index(request):
    if request.headers.get("authorization") != "Bearer " + os.environ["ADMIN_TOKEN"]:
        return JSONResponse({"error": "forbidden"}, status_code=401)
    return JSONResponse({"purged": True})


async def sync_hook(request):
    secret = os.environ.get("SYNC_SECRET", "")
    if not secret or request.headers.get("x-sync-secret") != secret:
        return JSONResponse({"error": "forbidden"}, status_code=401)
    return JSONResponse({"synced": True})


routes = [
    Route("/index/purge", purge_index, methods=["POST"]),
    Route("/hooks/sync", sync_hook, methods=["POST"]),
]

if __name__ == "__main__":
    mcp.run(transport="http", host=HOST)
