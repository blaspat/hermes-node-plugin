"""Regression: the OS a node reports in `hello` must reach GET /nodes.

The brain picks the shell dialect from `platform` (a Windows node runs
PowerShell, everything else bash), so dropping the field makes the agent
blind to which node it is talking to.
"""

from __future__ import annotations

from fastapi.testclient import TestClient
from hermes_node_plugin.registry import NodeConnection, NodeRegistry
from hermes_node_plugin.wsserver.server import create_app


def test_nodes_endpoint_exposes_platform_arch_and_shell() -> None:
    reg = NodeRegistry()
    app = create_app(registry=reg)

    win = NodeConnection(
        name="winpc", websocket=object(), session_id="s-win", platform="windows", arch="amd64"
    )
    nix = NodeConnection(
        name="vps", websocket=object(), session_id="s-nix", platform="linux", arch="arm64"
    )
    # White-box seed: register() is async + lock-bound to the app's loop, and
    # the payload shape is what this test covers.
    reg._connections["winpc"] = win
    reg._connections["vps"] = nix

    with TestClient(app) as client:
        resp = client.get(
            "/nodes", headers={"Authorization": f"Bearer {app.state.internal_token}"}
        )
        assert resp.status_code == 200

    by_name = {n["name"]: n for n in resp.json()["nodes"]}
    assert by_name["winpc"]["platform"] == "windows"
    assert by_name["winpc"]["arch"] == "amd64"
    assert by_name["winpc"]["shell"] == "powershell"
    assert by_name["vps"]["platform"] == "linux"
    assert by_name["vps"]["shell"] == "bash"
