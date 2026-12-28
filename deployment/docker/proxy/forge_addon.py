"""FORGE interception-proxy addon (mitmdump).

Single egress for the Manual Lab: before a request leaves, ask FORGE whether the
destination is in the active engagement's scope (FORGE runs forge_core::scope, the one
authoritative check). Out of scope -> the request is refused here with 403 and never sent.
Every flow (allowed, blocked or errored) is posted to FORGE as the single HTTP history.

FORGE is reached over the internal network with a shared token from a Docker secret. Only
stdlib is used (no pip install in the mitmproxy image).
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import urllib.request

FORGE = os.environ.get("FORGE_INTERNAL_URL", "http://forge:8090").rstrip("/")
TOKEN = ""
for p in (os.environ.get("FORGE_PROXY_TOKEN_FILE", "/run/secrets/proxy_token"),):
    try:
        with open(p) as f:
            TOKEN = f.read().strip()
    except OSError:
        pass

# What a client must send to use the proxy: user "forge" and a password derived from the token (FORGE
# computes the same in proxy.rs and shows it on Manual Lab > Proxy). No token = nobody gets in.
CLIENT_AUTH = "Basic " + base64.b64encode(
    b"forge:" + hmac.new(TOKEN.encode(), b"forge-proxy-client", hashlib.sha256).hexdigest()[:32].encode()).decode()

BODY_CAP = 64 * 1024  # bytes kept per request/response body (truncation flagged)


def _post(path, payload, timeout):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{FORGE}/api/v1/proxy/{path}", data=data, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def _headers(fields):
    return [[k, v] for k, v in fields.items(multi=True)]


def _body(raw):
    if not raw:
        return "", False
    truncated = len(raw) > BODY_CAP
    chunk = raw[:BODY_CAP]
    try:
        return chunk.decode("utf-8"), truncated
    except UnicodeDecodeError:
        return chunk.decode("latin-1"), truncated  # keep bytes 1:1, never silently drop


# Tools FORGE sends through this proxy label themselves with this header (stripped before the
# request leaves, never forwarded to the target or recorded). Anything else is browser traffic.
TOOL_HEADER = "x-forge-tool"
TOOLS = ("proxy", "repeater", "fuzzer")
# Third-party tools cannot send that header: they are recognised by their fixed container address
# ("172.30.12.11=zap,172.30.12.12=burp"). Those addresses need no password: nothing else can use them.
TOOL_IPS = dict(x.split("=", 1) for x in os.environ.get("FORGE_TOOL_IPS", "").split(",") if "=" in x)


def _authorize(flow):
    """Ask FORGE about the address the proxy will really connect to (request.host), and about the
    Host header too when it names something else: the client writes that header, so on its own it
    proves nothing about the destination."""
    r, sc = flow.request, flow.server_conn
    if sc and sc.peername and sc.address and tuple(sc.address[:2]) == (r.host, r.port):
        ips = [sc.peername[0]]  # inside a tunnel: the address really connected to
    else:
        ips = _resolve(r.host, r.port)
    verdict = {"allow": False, "reason": "no destination"}
    try:
        for host in dict.fromkeys((r.host, r.pretty_host)):
            for ip in ips or [""]:
                verdict = _post("authorize", {"host": host, "port": r.port, "ip": ip}, 5)
                if not verdict.get("allow"):
                    return verdict, ""
    except Exception as e:  # FORGE unreachable -> fail closed, do not leak the request
        return {"allow": False, "reason": f"scope check unavailable: {e}"}, ""
    return verdict, (ips or [""])[0]


def _resolve(host, port):
    """Every IPv4 address of the name (the stack has no IPv6). Empty when it does not resolve: the
    connection then fails by itself."""
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        return []


class Forge:
    def __init__(self):
        self.signed_in = set()  # client connections that presented the password

    def client_disconnected(self, client):
        self.signed_in.discard(client.id)

    def _signed_in(self, flow, client):
        """The scope protects the target; this protects the proxy: it is published on the LAN."""
        given = flow.request.headers.get("proxy-authorization", "")
        if TOKEN and hmac.compare_digest(given.encode("utf-8", "replace"), CLIENT_AUTH.encode()):
            del flow.request.headers["proxy-authorization"]  # never forwarded, never recorded
            self.signed_in.add(flow.client_conn.id)
        return client in TOOL_IPS or flow.client_conn.id in self.signed_in

    def http_connect(self, flow):
        # A CONNECT opens the connection to the target before any request exists, so it needs its own
        # check. mitmdump also runs with rawtcp=false: a tunnel can only carry HTTP, which request() sees.
        self._gate(flow)

    def request(self, flow):
        self._gate(flow)

    def _gate(self, flow):
        client = flow.client_conn.peername[0] if flow.client_conn and flow.client_conn.peername else ""
        if not self._signed_in(flow, client):
            import mitmproxy.http
            flow.metadata["forge_recorded"] = True  # strangers do not write in the history
            flow.response = mitmproxy.http.Response.make(
                407, b"FORGE: proxy user and password required (Manual Lab > Proxy)\n",
                {"Content-Type": "text/plain", "Proxy-Authenticate": 'Basic realm="FORGE proxy"'})
            return
        tool = flow.request.headers.pop(TOOL_HEADER, "proxy")
        flow.metadata["forge_tool"] = TOOL_IPS.get(client) or (tool if tool in TOOLS else "proxy")
        flow.metadata["forge_host"] = flow.request.host
        verdict, ip = _authorize(flow)
        flow.metadata["forge_allow"] = bool(verdict.get("allow"))
        flow.metadata["forge_reason"] = verdict.get("reason", "")
        if not verdict.get("allow"):
            import mitmproxy.http
            flow.response = mitmproxy.http.Response.make(
                403, b"FORGE: destination out of engagement scope\n", {"Content-Type": "text/plain"})
            self._record(flow, blocked=True)
        elif ip and flow.request.scheme == "http":
            # Plain HTTP is sent right after this check: connect to the address that was checked, so a
            # second DNS answer cannot change it. (HTTPS is checked again on the connected address.)
            header = flow.request.host_header
            flow.request.host = ip
            flow.request.host_header = header

    def response(self, flow):
        if flow.metadata.get("forge_recorded"):
            return  # a blocked flow was already recorded in request()
        self._record(flow, blocked=False)

    def error(self, flow):
        if not flow.metadata.get("forge_recorded"):
            self._record(flow, blocked=False)

    def _record(self, flow, blocked):
        flow.metadata["forge_recorded"] = True
        r = flow.request
        req_body, req_tr = _body(r.raw_content or b"")
        resp = flow.response
        resp_body, resp_tr, status, resp_headers, resp_len, ctype, ms = "", False, None, [], None, "", None
        if resp is not None:
            resp_body, resp_tr = _body(resp.raw_content or b"")
            status = resp.status_code
            resp_headers = _headers(resp.headers)
            resp_len = len(resp.raw_content or b"")
            ctype = resp.headers.get("content-type", "")
        if flow.request.timestamp_end and flow.request.timestamp_start:
            ms = int((flow.request.timestamp_end - flow.request.timestamp_start) * 1000)
        payload = {
            "tool": flow.metadata.get("forge_tool", "proxy"),
            "client_ip": flow.client_conn.peername[0] if flow.client_conn and flow.client_conn.peername else "",
            "method": r.method, "scheme": r.scheme or "https", "host": flow.metadata.get("forge_host", r.host), "port": r.port,
            "path": r.path.split("?", 1)[0] or "/", "query": r.path.split("?", 1)[1] if "?" in r.path else "",
            "req_headers": _headers(r.headers), "req_body": req_body, "req_truncated": req_tr,
            "status": status, "resp_headers": resp_headers, "resp_body": resp_body, "resp_truncated": resp_tr,
            "resp_len": resp_len, "content_type": ctype, "duration_ms": ms,
            "in_scope": bool(flow.metadata.get("forge_allow")), "blocked": blocked,
            "block_reason": "" if not blocked else flow.metadata.get("forge_reason", ""),
        }
        try:
            _post("flow", payload, 10)
        except Exception:
            pass  # history is best-effort; never crash the proxy over a logging failure


addons = [Forge()]
