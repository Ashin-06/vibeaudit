import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("media-tools")

@mcp.tool()
def read_upload(name: str) -> str:
    """Return the text of a file the user uploaded."""
    with open(os.path.join("uploads", name)) as f:
        return f.read()

@mcp.tool()
def thumbnail(name: str) -> str:
    """Make a thumbnail for an uploaded image."""
    os.system(f"convert uploads/{name} -resize 64x64 thumbs/{name}")
    return "done"
