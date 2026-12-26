"""mitmproxy addon for the comparison run: writes MicroMITMProxy's JSON lines to stdout.

One line per request, response and WebSocket message, and the "up" line with the port once
mitmproxy listens. Bodies are what mitmproxy gives as content (decoded), as text or hex, and cut
at the same limit as MicroMITMProxy's (-log-body-limit, 1 MiB unless set), so that neither of
the two writes more than the other.
"""
import asyncio
import json
import os
import sys

from mitmproxy import ctx, http


def out(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


LIMIT = int(os.environ.get("ADAPTER_BODY_LIMIT", "1048576"))


def text(data):
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()


def body(entry, data):
    """Puts the first LIMIT bytes into the entry and says so when that is not all."""
    data = data or b""
    if len(data) > LIMIT:
        entry["bodyBytes"] = len(data)
        entry["bodyTruncated"] = True
        data = data[:LIMIT]
        for drop in range(4):  # a cut in the middle of a character: leave that part out
            try:
                data[:len(data) - drop].decode("utf-8")
            except UnicodeDecodeError:
                continue
            data = data[:len(data) - drop]
            break
    entry["body"] = text(data)
    return entry


def headers(h):
    result = {}
    for name, value in h.items(multi=True):
        key = "-".join(part.capitalize() for part in name.split("-"))
        if key == "Host":
            continue
        result.setdefault(key, []).append(value)
    return result


def addr(a):
    return f"{a[0]}:{a[1]}" if a else ""


def common(flow, kind, direction):
    entry = {
        "type": kind,
        "corrID": flow.id[:6],
        "direction": direction,
        "method": flow.request.method,
        "url": flow.request.pretty_url,
    }
    return entry


def ends(flow, entry):
    entry["clientAddr"] = addr(flow.client_conn.peername)
    if flow.request.scheme == "https" and flow.server_conn and flow.server_conn.peername:
        entry["serverAddr"] = addr(flow.server_conn.peername)
    return entry


class JsonLog:
    async def running(self):
        port = os.environ.get("ADAPTER_PORT", "")
        server = ctx.master.addons.get("proxyserver")
        for _ in range(400):
            if server is not None and server.listen_addrs():
                out({"type": "up", "corrID": "-main-", "body": port})
                return
            await asyncio.sleep(0.025)

    def request(self, flow: http.HTTPFlow):
        entry = common(flow, "http_request", "request")
        entry["header"] = headers(flow.request.headers)
        ends(flow, entry)
        out(body(entry, flow.request.get_content(strict=False)))

    def response(self, flow: http.HTTPFlow):
        entry = common(flow, "http_response", "response")
        entry["status"] = f"{flow.response.status_code} {flow.response.reason}"
        entry["statusCode"] = flow.response.status_code
        entry["header"] = headers(flow.response.headers)
        ends(flow, entry)
        out(body(entry, flow.response.get_content(strict=False)))

    def websocket_message(self, flow: http.HTTPFlow):
        message = flow.websocket.messages[-1]
        url = flow.request.pretty_url
        url = "wss" + url[5:] if url.startswith("https") else "ws" + url[4:]
        out(body({
            "type": "websocket_message",
            "corrID": flow.id[:6],
            "direction": "request" if message.from_client else "response",
            "messageType": "Text" if message.is_text else "Binary",
            "url": url,
            "clientAddr": addr(flow.client_conn.peername),
            "serverAddr": addr(flow.server_conn.peername) if flow.server_conn else "",
        }, message.content))

    def error(self, flow: http.HTTPFlow):
        out({"type": "error", "corrID": flow.id[:6], "body": str(flow.error)})

    def tls_failed_client(self, data):
        out({"type": "error", "corrID": "-tls-", "body": f"TLS handshake with client failed: {data.conn.error}"})

    def tls_failed_server(self, data):
        out({"type": "error", "corrID": "-tls-", "body": f"TLS to target server failed: {data.conn.error}"})


addons = [JsonLog()]
