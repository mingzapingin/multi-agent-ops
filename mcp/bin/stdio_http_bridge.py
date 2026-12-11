#!/usr/bin/env python3
"""Generic MCP stdio <-> Streamable HTTP bridge with local headersHelper & tool-tier enforcement.

  stdio_http_bridge.py --server <id> [--helper PATH] [--url URL] [--servers FILE] [--repos FILE]

- Runs the configured headersHelper once and holds headers strictly in memory (never printed, logged, or passed in argv/env).
- Enforces servers.yaml's allow + ask tiers on both tools/list and tools/call.
- Attaches or drops id-less server replies (which break strict Go MCP clients).
- Refuses to send a registered helper's headers to an unregistered --url.
"""
import argparse
import json
import os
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
LIST_IDS = set()
LIST_LOCK = threading.Lock()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so auth headers are never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect())


def validate_url(url):
    u = urllib.parse.urlparse(url)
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
        assert isinstance(h, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in h.items())
        return h
    except Exception as e:
        log(f"headers helper output invalid ({type(e).__name__})")
        return None


def outgoing(msg, permitted, ctx=None):
    if not isinstance(msg, dict):
        return
    if "method" not in msg and msg.get("id") is None:
        if ctx and ctx["id"] is not None and not ctx["answered"]:
            msg["id"] = ctx["id"]
        else:
            return
    if ctx and "method" not in msg and msg.get("id") == ctx["id"]:
        ctx["answered"] = True
    mid = msg.get("id")
    if "method" not in msg and mid is not None:
        with LIST_LOCK:
            hit = mid in LIST_IDS
            LIST_IDS.discard(mid)
        if hit and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
            msg["result"]["tools"] = [t for t in msg["result"]["tools"] if t.get("name") in permitted]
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


def handle(url, msg, permitted):
    if msg.get("method") == "tools/call":
        name = (msg.get("params") or {}).get("name")
        if name not in permitted:
            log(f"refused tools/call {name!r}")
            error_reply(msg, -32602, f"tool {name!r} is not permitted by servers.yaml tiers")
            return
    if msg.get("method") == "tools/list" and "id" in msg:
        with LIST_LOCK:
            LIST_IDS.add(msg["id"])
    post(url, msg, permitted)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--server", help="server id in servers.yaml (default: primary_server)")
    ap.add_argument("--helper")
    ap.add_argument("--url")
    ap.add_argument("--servers")
    ap.add_argument("--repos")
    a = ap.parse_args()
    reg = M.Registry(a.servers, a.repos)
    srv = reg.servers[a.server] if a.server else reg.primary
    helper = os.path.expanduser(a.helper or srv["helper"])
    url = a.url or srv["url"]
    if not validate_url(url):
        log("refused: URL must use https:// (or http://localhost for local tests)")
        return 2
    registered = {str(Path(os.path.expanduser(srv["helper"])).resolve())} | {
        str(Path(os.path.expanduser(r["helper"])).resolve()) for r in reg.repos if r.get("helper")
    }
    if url != srv["url"] and str(Path(helper).resolve()) in registered:
        log("refused: registered helper may only be used with its registered URL")
        return 2
    permitted = set(srv.get("tools", {}).get("allow", []) + srv.get("tools", {}).get("ask", []))
    STATE["headers"] = load_headers(helper)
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
                handle(url, msg, permitted)
            else:
                t = threading.Thread(target=handle, args=(url, msg, permitted), daemon=True)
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
