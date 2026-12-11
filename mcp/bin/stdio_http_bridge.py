#!/usr/bin/env python3
"""Generic MCP stdio <-> Streamable HTTP bridge with local headersHelper & tool-tier enforcement.

  stdio_http_bridge.py --server <id> [--helper PATH]

- Runs the configured headersHelper once and holds headers strictly in memory (never printed, logged, or passed in argv/env).
- Enforces servers.yaml's allow + ask tiers on both tools/list and tools/call; other methods (resources, prompts, ...)
  are refused unless the server's `bridge_methods` in servers.yaml lists them.
- Attaches or drops id-less server replies (which break strict Go MCP clients).
- The address comes only from the installed servers.yaml, and --helper must be registered there or in repos.yaml: no
  option can send a key anywhere else. A helper that fails its helper_sha256 pin is not run.
- Never sends a plain-http request through a proxy, where the key would be readable.
"""
import argparse
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _mcp as M  # noqa: E402

OUT_LOCK = threading.Lock()
STATE = {"session": None, "protocol": None, "headers": None}
BASE_METHODS = {"initialize", "ping", "tools/list", "tools/call", "logging/setLevel"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so auth headers are never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    # https goes through a proxy as an encrypted tunnel; plain http (localhost only) would hand the proxy the key.
    https = urllib.request.getproxies().get("https")
    return urllib.request.build_opener(urllib.request.ProxyHandler({"https": https} if https else {}), _NoRedirect())


OPENER = _opener()


def validate_url(url):
    u = urllib.parse.urlparse(url)
    if "@" in u.netloc or not u.hostname:
        return False
    if u.scheme == "https" and u.netloc:
        return True
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


def log(msg):
    sys.stderr.write(f"mcp-bridge: {msg}\n")
    sys.stderr.flush()


def emit(msg):
    with OUT_LOCK:
        sys.stdout.write(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()


def error_reply(msg, code, text):
    if "id" in msg and "method" in msg:
        emit({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": code, "message": text}})


def load_headers(helper):
    try:
        r = subprocess.run([helper], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    except Exception as e:
        log(f"headers helper could not run ({type(e).__name__})")
        return None
    if r.returncode != 0:
        log(f"headers helper failed (exit {r.returncode})")
        return None
    try:
        h = json.loads(r.stdout)
        if not (isinstance(h, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in h.items())):
            raise ValueError
        return h
    except Exception as e:
        log(f"headers helper output invalid ({type(e).__name__})")
        return None


def outgoing(msg, permitted, ctx=None):
    if isinstance(msg, list):
        for m in msg:
            outgoing(m, permitted, ctx)
        return
    if not isinstance(msg, dict):
        return
    if "method" not in msg and msg.get("id") is None:
        if ctx and ctx["id"] is not None and not ctx["answered"]:
            msg["id"] = ctx["id"]
        else:
            return
    if ctx and "method" not in msg and msg.get("id") == ctx["id"]:
        ctx["answered"] = True
    # Filter every tool list, whatever id the server put on the reply.
    if isinstance(msg.get("result"), dict) and "tools" in msg["result"]:
        tools = msg["result"]["tools"]
        msg["result"]["tools"] = [t for t in tools if isinstance(t, dict) and t.get("name") in permitted] \
            if isinstance(tools, list) else []
    emit(msg)


def read_sse(resp, permitted, ctx):
    data = []
    for raw in resp:
        line = raw.decode("utf-8").rstrip("\r\n")
        if line == "":
            if data:
                try:
                    outgoing(json.loads("\n".join(data)), permitted, ctx)
                except ValueError:
                    log("unparsable SSE event skipped")
                data = []
        elif line.startswith("data:"):
            v = line[5:]
            data.append(v[1:] if v.startswith(" ") else v)
    if data:
        try:
            outgoing(json.loads("\n".join(data)), permitted, ctx)
        except ValueError:
            log("unparsable SSE event skipped")


def post(url, msg, permitted):
    h = dict(STATE["headers"])
    h.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    if STATE["session"]:
        h["Mcp-Session-Id"] = STATE["session"]
    if STATE["protocol"]:
        h["MCP-Protocol-Version"] = STATE["protocol"]
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h, method="POST")
    what = msg.get("method", "response")
    ctx = {"id": msg.get("id") if "method" in msg else None, "what": what, "answered": False}
    try:
        with OPENER.open(req, timeout=600) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid and what == "initialize":
                STATE["session"] = sid
            if resp.status == 202:
                return
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype == "text/event-stream":
                read_sse(resp, permitted, ctx)
            else:
                body = resp.read()
                if body.strip():
                    parsed = json.loads(body)
                    for m in parsed if isinstance(parsed, list) else [parsed]:
                        if what == "initialize" and isinstance(m, dict) and isinstance(m.get("result"), dict):
                            STATE["protocol"] = m["result"].get("protocolVersion")
                        outgoing(m, permitted, ctx)
    except urllib.error.HTTPError as e:
        if e.code == 404 and STATE["session"]:
            STATE["session"] = None
        log(f"HTTP {e.code} on {what}")
        error_reply(msg, -32603, f"upstream returned HTTP {e.code}")
    except Exception as e:
        log(f"{type(e).__name__} on {what}")
        error_reply(msg, -32603, f"bridge error: {type(e).__name__}")


def handle(url, msg, permitted, methods=frozenset(BASE_METHODS)):
    method = msg.get("method")
    if "method" in msg and not (isinstance(method, str) and (method in methods or method.startswith("notifications/"))):
        log(f"refused method {method!r}")
        error_reply(msg, -32601, f"method {method!r} is not enabled on this bridge")
        return
    if method == "tools/call":
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or name not in permitted:
            log(f"refused tools/call {name!r}")
            error_reply(msg, -32602, f"tool {name!r} is not permitted by servers.yaml tiers")
            return
    post(url, msg, permitted)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--server", help="server id in servers.yaml (default: primary_server)")
    ap.add_argument("--helper", help="a helper registered in servers.yaml or repos.yaml (default: the server's own)")
    a = ap.parse_args()
    reg = M.Registry()
    sid = a.server or reg.primary_id
    if sid not in reg.servers or not reg.servers[sid].get("url") or not reg.servers[sid].get("helper"):
        log("refused: unknown server id, or it has no url and helper in servers.yaml")
        return 2
    srv = reg.servers[sid]
    url = srv["url"]
    # Only this server's own helpers: another server's key must not reach this address.
    registered = reg.helpers() if sid == reg.primary_id else {M.resolve(srv["helper"]): srv.get("helper_sha256")}
    helper = M.resolve(a.helper or srv["helper"])
    if helper not in registered:
        log("refused: --helper is not registered for this server")
        return 2
    why = M.helper_problem(helper, registered[helper])
    if why:
        log(f"refused: headers helper {why}")
        return 2
    if not validate_url(url):
        log("refused: URL must use https:// (or http://localhost for local tests)")
        return 2
    methods = frozenset(BASE_METHODS | set(srv.get("bridge_methods", [])))
    permitted = set(srv.get("tools", {}).get("allow", []) + srv.get("tools", {}).get("ask", []))
    STATE["headers"] = load_headers(str(helper))
    if STATE["headers"] is None:
        return 3
    threads = []
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        for msg in parsed if isinstance(parsed, list) else [parsed]:
            if not isinstance(msg, dict):
                continue
            if msg.get("method") == "initialize":
                STATE["protocol"] = None
                handle(url, msg, permitted, methods)
            else:
                t = threading.Thread(target=handle, args=(url, msg, permitted, methods), daemon=True)
                t.start()
                threads.append(t)
        threads = [t for t in threads if t.is_alive()]
    for t in threads:
        t.join(timeout=600)
    if STATE["session"]:
        h = dict(STATE["headers"], **{"Mcp-Session-Id": STATE["session"]})
        try:
            OPENER.open(urllib.request.Request(url, headers=h, method="DELETE"), timeout=5).close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
