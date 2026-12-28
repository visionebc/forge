"""Scope gate of the proxy addon, against a real mitmdump and a fake FORGE that allows only 127.0.0.1:9001, by address or as ok.test / multi.test.
Run: docker run --rm -v "$PWD:/w:ro" mitmproxy/mitmproxy:11.1.3 python3 /w/scripts/test-proxy-addon.py"""
import base64, http.server, json, os, re, socket, subprocess, threading, time

flows, hits, asked, got = [], [], [], []
open("/etc/hosts", "a").write("127.0.0.1 ok.test\n127.0.0.1 multi.test\n127.0.0.2 multi.test\n")


class Forge(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        d = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if self.path.endswith("/flow"):
            flows.append(d); out = {}
        else:
            asked.append((d["host"], d["ip"]))
            out = {"allow": d["host"] in ("127.0.0.1", "ok.test", "multi.test") and d["ip"] == "127.0.0.1" and d["port"] == 9001, "reason": "test"}
        b = json.dumps(out).encode()
        self.send_response(200); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass


def target(port):  # any TCP connection counts as "reached"
    s = socket.create_server(("127.0.0.1", port))
    def loop():
        while True:
            c, _ = s.accept(); hits.append(port)
            c.settimeout(2)
            try:
                got.append(c.recv(4096)); c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            except OSError: pass
            c.close()
    threading.Thread(target=loop, daemon=True).start()


def send(raw, then=b"", port=8080):
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(3)
    s.sendall(raw); out = s.recv(4096)
    if then:
        try: s.sendall(then); out += s.recv(4096)
        except OSError: pass
    s.close(); time.sleep(.3)
    return out


threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 9000), Forge).serve_forever, daemon=True).start()
target(9001); target(9002)
compose = open("/w/deployment/docker/compose.yaml").read()
cmd = [x.strip().strip('"') for x in re.search(r"command: \[(mitmdump.*)\]", compose).group(1).split(",")]
cmd[cmd.index("-s") + 1] = "/w/deployment/docker/proxy/forge_addon.py"
open("/tmp/token", "w").write("test-token\n")
env = {**os.environ, "FORGE_INTERNAL_URL": "http://127.0.0.1:9000", "FORGE_PROXY_TOKEN_FILE": "/tmp/token"}
p = subprocess.Popen(cmd, env={**env, "FORGE_TOOL_IPS": "127.0.0.1=burp"}, stdout=subprocess.DEVNULL)
# the same proxy for a client that is not a known tool: it needs the password
lan = subprocess.Popen(["8079" if x == "8080" else x for x in cmd], env=env, stdout=subprocess.DEVNULL)
try:
    for port in (8080, 8079):
        for _ in range(60):
            try: socket.create_connection(("127.0.0.1", port), 1).close(); break
            except OSError: time.sleep(.5)
    assert b"200 OK" in send(b"GET http://127.0.0.1:9001/ HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n") and hits == [9001]
    assert flows[-1]["tool"] == "burp" and flows[-1]["in_scope"]
    hits.clear()
    assert b" 403 " in send(b"GET http://127.0.0.1:9002/ HTTP/1.1\r\nHost: 127.0.0.1:9002\r\n\r\n"), "plain request"
    assert b" 403 " in send(b"GET http://127.0.0.1:9002/ HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n"), "in-scope Host header"
    assert b" 403 " in send(b"GET http://localhost:9001/ HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n"), "Host header hides the destination"
    n = len(flows)
    assert b" 403 " in send(b"CONNECT 127.0.0.1:9002 HTTP/1.1\r\nHost: 127.0.0.1:9002\r\n\r\n"), "CONNECT"
    assert hits == [], f"an out-of-scope target was reached: {hits}"
    assert len(flows) == n + 1 and flows[-1]["blocked"] and flows[-1]["method"] == "CONNECT", "blocked CONNECT not recorded"
    out = send(b"CONNECT 127.0.0.1:9001 HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n", b"SSH-2.0-x\r\n")
    assert b"200 Connection" in out and b"200 OK" not in out, "raw TCP went through a tunnel"
    asked.clear()
    assert b"200 OK" in send(b"GET http://ok.test:9001/a HTTP/1.1\r\nHost: ok.test:9001\r\n\r\n"), "name in scope"
    assert asked == [("ok.test", "127.0.0.1")], f"plain HTTP must be checked with its address: {asked}"
    assert b"\r\nHost: ok.test:9001\r\n" in got[-1] and flows[-1]["host"] == "ok.test", "the target must still see the name"
    hits.clear()
    for raw in (b"GET http://multi.test:9001/ HTTP/1.1\r\nHost: multi.test:9001\r\n\r\n", b"CONNECT multi.test:9001 HTTP/1.1\r\nHost: multi.test:9001\r\n\r\n"):
        assert b" 403 " in send(raw) and hits == [], "one address out of scope is enough to refuse"
    def auth(pw): return b"Proxy-Authorization: Basic " + base64.b64encode(b"forge:" + pw) + b"\r\n"
    good = auth(b"a5b1725befab0d61f97879ebd8d94800")  # same value in proxy.rs
    get, connect = b"GET http://127.0.0.1:9001/ HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n", b"CONNECT 127.0.0.1:9001 HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n"
    n = len(flows)
    for raw in (get, connect, get + auth(b"wrong"), connect + auth(b"wrong"), get + b"Proxy-Authorization: \xff\r\n"):
        assert b" 407 " in send(raw + b"\r\n", port=8079), f"no password: {raw}"
    assert hits == [] and len(flows) == n, "a client without the password reached a target or the history"
    assert b"200 OK" in send(get + good + b"\r\n", port=8079)
    assert b"roxy-" not in got[-1] and "proxy-authorization" not in json.dumps(flows[-1]).lower(), "the password left the proxy"
    assert b"200 OK" in send(connect + good + b"\r\n", b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n", port=8079), "request inside a signed-in tunnel"
    print("ok")
finally:
    p.terminate(); lan.terminate()
