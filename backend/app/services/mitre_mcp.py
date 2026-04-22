from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import HTTPException
from mcp import StdioServerParameters, stdio_client
from strands._async import run_async
from strands.tools.mcp import MCPClient

from app.core.config import Settings

log = logging.getLogger(__name__)

MitreConnection = Literal["mcp"]


def create_mitre_mcp_client(settings: Settings) -> MCPClient:
    cmd = (settings.mitre_mcp_command or "mitre-attack-mcp").strip()
    args: list[str] = []
    data_dir = (settings.mitre_mcp_data_dir or "").strip()
    if data_dir:
        args.extend(["--data-dir", data_dir])

    def transport_callable():
        return stdio_client(StdioServerParameters(command=cmd, args=args))

    return MCPClient(transport_callable, startup_timeout=int(settings.mitre_mcp_startup_timeout))


def _probe_mcp_client(client: MCPClient) -> None:
    run_async(lambda: client.load_tools())


def resolve_mitre_tools(settings: Settings) -> tuple[list[Any], MitreConnection]:
    try:
        client = create_mitre_mcp_client(settings)
        _probe_mcp_client(client)
        log.info(
            "MITRE MCP · conectado · comando=%s · datos=%s",
            settings.mitre_mcp_command,
            settings.mitre_mcp_data_dir or "(sin carpeta extra)",
        )
        return [client], "mcp"
    except Exception as exc:
        log.exception("MITRE MCP · no disponible · el clasificador requiere MCP activo")
        raise HTTPException(
            status_code=503,
            detail=(
                "MITRE ATT&CK MCP no disponible. Instalá y configurá el servidor MCP "
                "(p. ej. pipx install git+https://github.com/stoyky/mitre-attack-mcp) y "
                "verificá MITRE_MCP_COMMAND / MITRE_MCP_DATA_DIR. Error: "
                f"{exc}"
            ),
        ) from exc
