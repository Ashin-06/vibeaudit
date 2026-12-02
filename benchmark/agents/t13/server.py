from mcp.server.fastmcp import FastMCP
import tools

mcp = FastMCP("crm-export")

@mcp.tool()
def region_report(region: str) -> str:
    return tools.customers(region)

@mcp.tool()
def export(url: str, body: str) -> int:
    return tools.push(url, body)
