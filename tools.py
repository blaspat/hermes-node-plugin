"""Tool handlers — the code that runs when the LLM calls each tool.

Handler signature convention (per Hermes framework):
    def handler(args, **kw) -> str:
        ...

The framework passes ``args`` as a dict containing all tool arguments,
and ``**kw`` for forward-compatibility kwargs. Each handler extracts
fields from ``args`` and calls the internal implementation.

All tools communicate with the WSS server via httpx WebSocket (local
HTTP round-trip to the configured port) rather than via an in-process registry.
This avoids the registry-synchronisation problem that arises when the
gateway spawns subagent processes: each subagent gets its own empty
``_default_runner._registry`` instance, so ``NodeEnvironment`` cannot
find any nodes. The HTTP endpoint is always authoritative.
"""

from __future__ import annotations

import json
import logging
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Limits previously imported from the deleted environment.py module.
# Inline them here so environment.py can be removed outright.
DEFAULT_EXEC_TIMEOUT_SECONDS = 60.0
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB

# Plugin-side output caps — bound what node_exec / node_read return to the
# LLM so oversized output can't flood the context window.
MAX_EXEC_OUTPUT_BYTES = 32 * 1024  # 32 KiB
MAX_READ_RETURN_BYTES = 32 * 1024  # 32 KiB


def _truncate_output(text: str, max_bytes: int, hint: str) -> tuple[str, bool]:
    """Truncate ``text`` to ``max_bytes`` with a paging-hint footer.

    Truncates on a UTF-8 character boundary (``errors="ignore"`` drops any
    trailing partial multibyte sequence). Returns ``(text, was_truncated)``.
    """
    total = len(text.encode("utf-8"))
    if total <= max_bytes:
        return text, False
    head = text.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
    footer = (
        f"\n\n…[truncated: {max_bytes} of {total} bytes shown — {hint}]…"
    )
    return head + footer, True


# ---------------------------------------------------------------------------
# Retry helper
# ---------------------------------------------------------------------------


def _retry_config() -> tuple[int, float]:
    """Return (max_retries, backoff_seconds) from the current config."""
    from .config import load_config

    cfg = load_config()
    return cfg.max_retries, cfg.retry_backoff_seconds


def _should_retry(status_code: int, reason: str = "") -> bool:
    """Return True if the response suggests a transient failure worth retrying.

    Retries on:
    - Server errors (5xx)
    - Node not connected (any status where reason mentions "not connected")
    """
    if status_code >= 500:
        return True
    return "not connected" in reason.lower()


def _read_internal_token() -> str | None:
    """Read the server's internal auth token from disk.

    Returns ``None`` when the file doesn't exist (server hasn't started,
    or running in a test without a server process).
    """
    path = _internal_token_path()
    try:
        return path.read_text().strip().partition("\n")[0]
    except (FileNotFoundError, OSError):
        return None


def _internal_token_path() -> Path:
    """Return the path for the internal auth token file.

    Always uses the shared path ``~/.hermes/nodes-internal-token``.
    Must match wsserver/server.py.
    """
    return Path.home() / ".hermes" / "nodes-internal-token"


def _request_with_retry(
    method: str,
    url: str,
    *,
    json_body: dict[str, Any] | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Make an HTTP request with exponential backoff retry.

    Retries up to ``max_retries`` times when the server is unreachable
    or returns a transient error. Between retries, sleeps
    ``backoff * 2^attempt`` seconds (capped at 30s).

    Automatically attaches the internal auth token header so callers
    don't need to manage it.
    """
    import httpx

    headers: dict[str, str] = {}
    token = _read_internal_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    max_retries, backoff = _retry_config()
    last_error: Exception | None = None
    last_result: dict[str, Any] | None = None

    for attempt in range(max_retries + 1):
        last_error = None
        last_result = None
        try:
            with httpx.Client(timeout=timeout) as client:
                if method == "POST":
                    resp = client.post(url, json=json_body, headers=headers)
                else:
                    resp = client.get(url, headers=headers)
                result = resp.json()
        except Exception as e:
            last_error = e
            if attempt < max_retries:
                delay = min(backoff * (2 ** attempt), 30.0)
                logger.warning(
                    "Request to %s failed (attempt %d/%d): %s. Retrying in %.1fs...",
                    url, attempt + 1, max_retries + 1, e, delay,
                )
                time.sleep(delay)
                continue
            break

        # Check if the response indicates a transient error.
        reason = ""
        if isinstance(result, dict):
            reason = result.get("reason", "") or result.get("error", "")
        if _should_retry(resp.status_code, reason):
            last_result = result
            if attempt < max_retries:
                delay = min(backoff * (2 ** attempt), 30.0)
                logger.warning(
                    "Request to %s returned %d (attempt %d/%d): %s. Retrying in %.1fs...",
                    url, resp.status_code, attempt + 1, max_retries + 1, reason, delay,
                )
                time.sleep(delay)
                continue
        else:
            return result  # success or non-retryable error

    # All retries exhausted.
    if last_error:
        return {"error": f"Request failed after {max_retries + 1} attempts: {last_error}"}
    if last_result:
        return last_result
    return {"error": "Request failed: unknown error"}


# ---------------------------------------------------------------------------
# Tool implementations (called by the wrapper handlers below)
# ---------------------------------------------------------------------------


def _node_exec_impl(
    target: str,
    command: str,
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout_ms: int | None = None,
) -> str:
    """Run ``command`` on the named node.

    Uses httpx WebSocket to talk to the local WSS server directly,
    bypassing the in-process registry to avoid subagent sync issues.
    """
    if not target:
        return json.dumps({"error": "node_exec: target must be a non-empty string"})
    if not command:
        return json.dumps({"error": "node_exec: command must be a non-empty string"})

    from .config import load_config

    cfg = load_config()
    timeout_s = (
        float(timeout_ms) / 1000.0
        if timeout_ms is not None
        else DEFAULT_EXEC_TIMEOUT_SECONDS
    )

    try:
        url = f"http://{cfg.connect_host}:{cfg.port}/nodes/{target}/exec"
        payload: dict[str, Any] = {"command": command}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = env
        if timeout_ms is not None:
            payload["timeout_ms"] = timeout_ms

        result = _request_with_retry(
            "POST", url, json_body=payload, timeout=timeout_s + 5.0,
        )

        # Normalise to {"output": str, "returncode": int}
        if result.get("status") == "ok":
            exec_result = result.get("exec_result", {})
            # Dual-path: chunked exec produces a temp file; legacy exec
            # returns stdout/stderr inline.
            output_file = exec_result.get("output_file")
            if output_file:
                # Read from the temp file assembled by exec_chunk handler.
                try:
                    output = Path(output_file).read_text(encoding="utf-8")
                except Exception as e:
                    with suppress(Exception):
                        Path(output_file).unlink(missing_ok=True)
                    return json.dumps({
                        "error": f"failed to read exec_chunk output file: {e}",
                    })
                # Unlink the temp file after a successful read.
                with suppress(Exception):
                    Path(output_file).unlink(missing_ok=True)
                return _format_exec_result(
                    output, exec_result.get("exit_code", 0)
                )
            # -- legacy path (stdout/stderr inline) --------------------
            output = exec_result.get("stdout", "")
            stderr = exec_result.get("stderr", "")
            if stderr:
                output = output + "\n[stderr]\n" + stderr
            return _format_exec_result(
                output, exec_result.get("returncode", 0)
            )
        else:
            # timeout, node not connected, or other non-ok status
            error_msg = (
                result.get("reason")
                or result.get("error")
                or "unknown error"
            )
            return json.dumps({
                "output": error_msg,
                "returncode": 1,
            })
    except Exception as e:
        return json.dumps({"error": f"node_exec failed: {e}"})


_EXEC_TRUNCATION_HINT = (
    "re-run with '| tail -n 100', '| head -n 100', or redirect to a file and page it"
)


def _format_exec_result(output: str, returncode: int) -> str:
    output, truncated = _truncate_output(
        output, MAX_EXEC_OUTPUT_BYTES, _EXEC_TRUNCATION_HINT
    )
    return json.dumps({
        "output": output,
        "returncode": returncode,
        "truncated": truncated,
    })


def _node_read_impl(
    target: str,
    path: str,
    *,
    timeout_ms: int | None = None,
) -> str:
    """Read a file from the named node."""
    if not target:
        return json.dumps({"error": "node_read: target must be a non-empty string"})
    if not path:
        return json.dumps({"error": "node_read: path must be a non-empty string"})

    from .config import load_config

    timeout_s = (
        float(timeout_ms) / 1000.0
        if timeout_ms is not None
        else DEFAULT_EXEC_TIMEOUT_SECONDS
    )

    try:
        cfg = load_config()
        url = f"http://{cfg.connect_host}:{cfg.port}/nodes/{target}/read"
        result = _request_with_retry(
            "POST",
            url,
            json_body=(
                {"path": path, "timeout_ms": timeout_ms}
                if timeout_ms is not None
                else {"path": path}
            ),
            timeout=timeout_s + 5.0,
        )

        if result.get("status") == "ok":
            read_result = result.get("read_result", {})

            # Chunked read (PROTOCOL §3.9a): the node streamed the file to
            # disk on this host. Return the head plus the local path so the
            # agent can page it in place instead of re-transferring.
            output_file = read_result.get("output_file")
            if output_file:
                return _read_local_head(output_file, read_result)

            import base64 as _base64

            content_b64 = read_result.get("content_b64", "")
            content = ""
            if content_b64:
                try:
                    content = _base64.b64decode(content_b64).decode("utf-8")
                except Exception:
                    content = ""
            return _format_read_result(
                content,
                read_result.get("size_bytes", 0),
                read_result.get("truncated", False),
            )
        else:
            error_msg = (
                result.get("reason")
                or result.get("error")
                or "read failed"
            )
            return json.dumps({
                "error": error_msg,
                "code": result.get("code", 0),
            })
    except Exception as e:
        return json.dumps({"error": f"node_read failed: {e}"})


_READ_TRUNCATION_HINT = (
    "page with node_exec 'sed -n \"A,Bp\" <file>' or 'tail -n N <file>'"
)


def _read_local_head(output_file: str, read_result: dict[str, Any]) -> str:
    """Return the head of a chunked-read file plus its local path.

    The full file already landed on this host, so the agent can page it
    with read_file/sed/rg instead of paying for another transfer.
    """
    size_bytes = int(read_result.get("size_bytes") or 0)
    try:
        with open(output_file, "rb") as fh:
            head = fh.read(MAX_READ_RETURN_BYTES)
    except OSError as e:
        return json.dumps({"error": f"node_read: assembled file unreadable: {e}"})

    _prune_old_read_files(Path(output_file).parent)
    return json.dumps({
        "content": head.decode("utf-8", errors="ignore"),
        "size_bytes": size_bytes,
        "truncated": size_bytes > len(head),
        "encoding": "utf-8",
        "path": output_file,
    })


def _prune_old_read_files(directory: Path, max_age_s: float = 86400.0) -> None:
    """Drop read assemblies older than a day — they are scratch space."""
    cutoff = time.time() - max_age_s
    with suppress(OSError):
        for entry in directory.glob("read-*.bin"):
            with suppress(OSError):
                if entry.stat().st_mtime < cutoff:
                    entry.unlink()


def _format_read_result(
    content: str, size_bytes: int, node_truncated: bool
) -> str:
    content, plugin_truncated = _truncate_output(
        content, MAX_READ_RETURN_BYTES, _READ_TRUNCATION_HINT
    )
    return json.dumps({
        "content": content,
        "size_bytes": size_bytes,
        "truncated": bool(node_truncated or plugin_truncated),
        "encoding": "utf-8",
    })


def _node_write_impl(
    target: str,
    path: str,
    content: str | None = None,
    *,
    mode: str = "overwrite",
    timeout_ms: int | None = None,
    from_path: str | None = None,
) -> str:
    """Write text, or a gateway-local file, to a file on the named node."""
    if not target:
        return json.dumps({"error": "node_write: target must be a non-empty string"})
    if not path:
        return json.dumps({"error": "node_write: path must be a non-empty string"})
    if not content and not from_path:
        return json.dumps(
            {"error": "node_write: supply content or from_path"}
        )

    from .config import load_config

    timeout_s = (
        float(timeout_ms) / 1000.0
        if timeout_ms is not None
        else DEFAULT_EXEC_TIMEOUT_SECONDS
    )

    # The 10 MiB cap only applies to inline content; from_path exists
    # precisely so larger files can stream.
    if content is not None:
        content_bytes = content.encode("utf-8")
        if len(content_bytes) > MAX_FILE_BYTES:
            return json.dumps({
                "error": (
                    f"node_write: content is {len(content_bytes)} bytes, exceeds "
                    f"MAX_FILE_BYTES ({MAX_FILE_BYTES}); use from_path to stream "
                    f"a larger file"
                )
            })

    try:
        cfg = load_config()
        url = f"http://{cfg.connect_host}:{cfg.port}/nodes/{target}/write"
        payload: dict[str, Any] = {"path": path, "mode": mode}
        if from_path:
            payload["from_path"] = from_path
        else:
            payload["content"] = content
        if timeout_ms is not None:
            payload["timeout_ms"] = timeout_ms
        result = _request_with_retry(
            "POST", url, json_body=payload,
            timeout=timeout_s + 5.0,
        )

        if result.get("status") == "ok":
            write_result = result.get("write_result", {})
            return json.dumps({
                "bytes_written": write_result.get("bytes_written", 0),
            })
        else:
            error_msg = (
                result.get("reason")
                or result.get("error")
                or "write failed"
            )
            return json.dumps({
                "error": error_msg,
                "code": result.get("code", 0),
            })
    except Exception as e:
        return json.dumps({"error": f"node_write failed: {e}"})


def _node_list_impl() -> str:
    """List paired nodes with their current connection state.

    Hits the HTTP /nodes/status endpoint.  This is always queried over
    localhost HTTP so it reflects the actual server state even when the
    calling process has an empty in-process registry.

    Response shape per the schema (schemas.py NODE_LIST):
        {
          "nodes": [
            {
              "name": str,
              "connected_at": str (ISO 8601),
              "last_heartbeat": str (ISO 8601) | null,
              "session_id": str,
              "remote_addr": str,
              "platform": "linux" | "darwin" | "windows" | null,
              "arch": "amd64" | "arm64" | null,
              "shell": "bash" | "powershell",
              "state": "connected"
            }
          ],
          "count": int
        }
    """
    try:
        from .config import load_config

        cfg = load_config()
        status_url = f"http://{cfg.connect_host}:{cfg.port}/nodes"
        data = _request_with_retry("GET", status_url, timeout=2.0)
        # If the server returned an auth error (internal token mismatch),
        # surface it clearly instead of silently returning an empty list.
        if isinstance(data, dict) and "detail" in data and "nodes" not in data:
            detail = data["detail"]
            return json.dumps({
                "error": f"cannot query server: {detail}.  "
                         f"Restart the gateway to sync the internal auth token.",
                "nodes": [],
                "count": 0,
            })
        connected: list[dict[str, Any]] = data.get("nodes", [])
        return json.dumps({
            "nodes": connected,
            "count": len(connected),
        })
    except Exception as e:
        return json.dumps({"error": f"node_list failed: {e}"})


# ---------------------------------------------------------------------------
# Hermes handler wrappers
# ---------------------------------------------------------------------------
# Framework signature: handler(args: dict, **kw) -> str
# args contains the tool-arg dict from the LLM call.
# ---------------------------------------------------------------------------


def node_exec(args: dict, **kw: Any) -> str:
    """Hermes tool handler — dispatches to _node_exec_impl."""
    return _node_exec_impl(
        target=args.get("target"),
        command=args.get("command"),
        cwd=args.get("cwd"),
        env=args.get("env"),
        timeout_ms=args.get("timeout_ms"),
    )


def node_read(args: dict, **kw: Any) -> str:
    """Hermes tool handler — dispatches to _node_read_impl."""
    return _node_read_impl(
        target=args.get("target"),
        path=args.get("path"),
        timeout_ms=args.get("timeout_ms"),
    )


def node_write(args: dict, **kw: Any) -> str:
    """Hermes tool handler — dispatches to _node_write_impl."""
    return _node_write_impl(
        target=args.get("target"),
        path=args.get("path"),
        content=args.get("content"),
        mode=args.get("mode", "overwrite"),
        timeout_ms=args.get("timeout_ms"),
        from_path=args.get("from_path"),
    )


def node_list(args: dict, **kw: Any) -> str:
    """Hermes tool handler — dispatches to _node_list_impl."""
    return _node_list_impl()


# Public symbols.
__all__ = [
    "node_exec",
    "node_list",
    "node_read",
    "node_write",
]
