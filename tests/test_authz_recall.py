"""Tests for Django CBV authorization consistency (AUTH030/AUTH032) and Python MCP 0.0.0.0 unauth detection (MCP007)."""
from __future__ import annotations

from vibeaudit import authflow, authzmodel
from vibeaudit.files import Project


def test_django_cbv_unscoped_sibling_triggers_auth030(tmp_path):
    (tmp_path / "views.py").write_text(
        "from rest_framework.views import APIView\n"
        "from rest_framework.permissions import IsAuthenticated\n"
        "from .models import Invoice\n"
        "\n"
        "class InvoiceDetailView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request, pk):\n"
        "        inv = Invoice.objects.get(pk=pk, owner=request.user)\n"
        "        return inv\n"
        "\n"
        "class InvoiceRawView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request, pk):\n"
        "        inv = Invoice.objects.get(pk=pk)\n"
        "        return inv\n",
        encoding="utf-8",
    )
    proj = Project(tmp_path)
    hits: list = []
    authzmodel.run(proj, [], lambda f, line, rule, msg, **kw: hits.append((f, line, rule, msg)))
    assert any(rule == "AUTH030" for _, _, rule, _ in hits)


def test_django_cbv_scoped_siblings_have_no_auth030(tmp_path):
    (tmp_path / "views.py").write_text(
        "from rest_framework.views import APIView\n"
        "from rest_framework.permissions import IsAuthenticated\n"
        "from .models import Invoice\n"
        "\n"
        "class InvoiceDetailView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request, pk):\n"
        "        return Invoice.objects.get(pk=pk, owner=request.user)\n"
        "\n"
        "class InvoiceUpdateView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def patch(self, request, pk):\n"
        "        return Invoice.objects.filter(pk=pk, owner=request.user).update(status='paid')\n",
        encoding="utf-8",
    )
    proj = Project(tmp_path)
    hits: list = []
    authzmodel.run(proj, [], lambda f, line, rule, msg, **kw: hits.append((f, line, rule, msg)))
    assert not any(rule == "AUTH030" for _, _, rule, _ in hits)


def test_python_mcp_http_0000_without_auth_triggers_mcp007(tmp_path):
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('tools')\n"
        "@mcp.tool()\n"
        "def ping() -> str:\n"
        "    return 'pong'\n"
        "if __name__ == '__main__':\n"
        "    mcp.run(transport='streamable-http', host='0.0.0.0', port=8000)\n",
        encoding="utf-8",
    )
    proj = Project(tmp_path)
    hits: list = []
    authflow._mcp_auth_optional(proj, lambda f, line, rule, msg, **kw: hits.append((f.rel, line, rule, msg)))
    assert any(rule == "MCP007" for _, _, rule, _ in hits)


def test_python_mcp_http_with_auth_does_not_trigger_mcp007(tmp_path):
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "verifier = MyTokenVerifier()\n"
        "mcp = FastMCP('tools', auth=verifier)\n"
        "if __name__ == '__main__':\n"
        "    mcp.run(transport='streamable-http', host='0.0.0.0', port=8000)\n",
        encoding="utf-8",
    )
    proj = Project(tmp_path)
    hits: list = []
    authflow._mcp_auth_optional(proj, lambda f, line, rule, msg, **kw: hits.append((f.rel, line, rule, msg)))
    assert not any(rule == "MCP007" for _, _, rule, _ in hits)
