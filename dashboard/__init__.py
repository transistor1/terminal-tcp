"""Read-only local web dashboard for Terminal MCP.

Stdlib-only HTTP server (no new dependencies). Disabled
unless explicitly enabled; localhost-only by default with
token authentication and Host/Origin protections.

Read-only guarantee: only GET/HEAD are served, and handlers
call only non-consuming observability primitives
(`activity_snapshot`, `read_replay_since`,
`health_snapshot`). Dashboard viewing never consumes MCP
output, writes to the PTY, resizes terminals, or changes
session lifecycle (no close/pin/GC in this phase).
"""

from .server import (
    DASHBOARD_DEFAULT_PORT,
    DashboardConfig,
    DashboardServer,
    DashboardSessionSource,
    start_dashboard,
    stop_dashboard,
)

__all__ = [
    "DASHBOARD_DEFAULT_PORT",
    "DashboardConfig",
    "DashboardServer",
    "DashboardSessionSource",
    "start_dashboard",
    "stop_dashboard",
]
