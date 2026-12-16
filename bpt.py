import argparse
import hashlib
import hmac
import html
import json
import secrets
import socket
import ssl
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(".")
TEMPLATE_FILE = BASE_DIR / "dashboard.html"
LOG_FILE = BASE_DIR / "bpt_evidence.jsonl"
KEY_FILE = BASE_DIR / "bpt_hmac.key"

GENESIS_HASH = "0" * 64
CHAIN_LOCK = threading.Lock()
STATE = {"target_site": "my-website.local", "trap_port": 8080, "last_audit": None}

def get_key():
    if KEY_FILE.exists():
        return bytes.fromhex(KEY_FILE.read_text(encoding="utf-8").strip())
    key = secrets.token_bytes(32)
    KEY_FILE.write_text(key.hex(), encoding="utf-8")
    return key

def sign_record(rec, key):
    body = {k: v for k, v in rec.items() if k != "entry_hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()

def read_events():
    if not LOG_FILE.exists():
        return []
    return [json.loads(x) for x in LOG_FILE.read_text(encoding="utf-8").splitlines() if x.strip()]

def verify_chain(key):
    events = read_events()
    if not events:
        return True, "CLEAN STATE: No evidence records yet."
    prev = GENESIS_HASH
    for idx, ev in enumerate(events, start=1):
        if ev.get("seq") != idx or ev.get("prev_hash") != prev:
            return False, f"TAMPER ALERT: Broken chain at seq {idx}"
        if not hmac.compare_digest(sign_record(ev, key), str(ev.get("entry_hash", ""))):
            return False, f"TAMPER ALERT: Signature mismatch at seq {idx}"
        prev = ev["entry_hash"]
    return True, f"SEAL INTACT: {len(events)} HMAC-SHA256 chained event(s) verified."

def audit_site(site):
    url = site if "://" in site else f"https://{site}"
    parsed = urlparse(url)
    host = parsed.hostname or ""
    info = {"target": parsed.geturl(), "ips": [], "missing": [], "status": "N/A", "error": ""}
    try:
        info["ips"] = sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
    except Exception as e:
        info["error"] = f"DNS lookup failed: {e}"
        return info
    try:
        req = urllib.request.Request(parsed.geturl(), method="HEAD", headers={"User-Agent": "BPT-Recon/0.4"})
        with urllib.request.urlopen(req, timeout=4, context=ssl.create_default_context()) as r:
            info["status"] = str(r.status)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            checks = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options"]
            info["missing"] = [h for h in checks if h not in hdrs]
    except Exception as e:
        info["error"] = str(e)
    return info

def get_decoy_reply(clean_path):
    site = STATE["target_site"]
    if clean_path == "/":
        msg = f"{site} Edge Gateway - Authorized Access Only (/admin | /api/v1/debug)"
        return 200, "text/plain; charset=utf-8", msg.encode("utf-8")
    if clean_path == "/.env":
        msg = f"APP_DOMAIN={site}\nAPP_ENV=production\nDB_HOST=10.240.12.8\nCANARY_TOKEN=bpt_99481a\n"
        return 200, "text/plain; charset=utf-8", msg.encode("utf-8")
    if clean_path == "/admin":
        msg = f"{site} Restricted Admin Login - POST credentials to /admin"
        return 200, "text/plain; charset=utf-8", msg.encode("utf-8")
    if clean_path == "/api/v1/debug":
        msg = json.dumps({"site": site, "node": "edge-01", "status": "maintenance"})
        return 200, "application/json", msg.encode("utf-8")
    return 404, "text/plain; charset=utf-8", b"404 Not Found"

class TrapHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def record_slip(self, body=""):
        low = self.path.lower()
        verdict = "LOW :: SURFACE_SCAN"
        if ".env" in low or ".git" in low:
            verdict = "HIGH :: SECRET_FILE_HARVEST"
        elif "admin" in low or "login" in low or self.command == "POST":
            verdict = "HIGH :: CREDENTIAL_PROBE"
        elif "api" in low or "debug" in low:
            verdict = "MED :: API_ENUMERATION"

        with CHAIN_LOCK:
            events = read_events()
            seq = len(events) + 1
            prev = events[-1]["entry_hash"] if events else GENESIS_HASH
            rec = {
                "seq": seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "protected_site": STATE["target_site"],
                "source_ip": self.client_address[0],
                "method": self.command[:10],
                "path": self.path[:200],
                "verdict": verdict,
                "body_preview": body[:200],
                "prev_hash": prev,
            }
            rec["entry_hash"] = sign_record(rec, self.server.key)
            with LOG_FILE.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        print(f"[SLIP #{seq}] {verdict} | {rec['source_ip']} -> {rec['method']} {rec['path']}")

    def do_GET(self):
        self.record_slip()
        clean = self.path.split("?", 1)[0]
        code, ctype, data = get_decoy_reply(clean)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = max(0, min(int(self.headers.get("Content-Length", "0")), 512))
        self.record_slip(self.rfile.read(n).decode("utf-8", errors="replace"))
        reply = b'{"error":"access_denied","trace":"bpt-logged"}'
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

def build_page(key, flash=""):
    ok, seal = verify_chain(key)
    events = list(reversed(read_events()))[:25]
    rows = []
    for ev in events:
        v = html.escape(ev["verdict"])
        cls = "high" if "HIGH" in v else ("med" if "MED" in v else "low")
        site_lbl = html.escape(ev.get("protected_site", ""))
        rows.append(
            f"<tr><td>#{ev['seq']}</td><td>{html.escape(ev['timestamp_utc'][:19])}Z</td>"
            f"<td><span class='badge {cls}'>{v}</span></td><td>{html.escape(ev['source_ip'])}</td>"
            f"<td><code>[{site_lbl}] {html.escape(ev['method'])} {html.escape(ev['path'])}</code></td>"
            f"<td class='hash'>{html.escape(ev['entry_hash'][:18])}...</td></tr>"
        )
    rows_html = "".join(rows) or "<tr><td colspan='6' class='empty'>No slips recorded yet. Click any yellow TEST chip above!</td></tr>"

    audit = STATE["last_audit"]
    if audit:
        missing = ", ".join(audit["missing"]) or "None detected"
        ips = ", ".join(audit["ips"]) or "Unresolved"
        err = f"<div class='err'>{html.escape(audit['error'])}</div>" if audit["error"] else ""
        audit_html = (
            f"<div class='audit-grid'>"
            f"<div><span>TARGET:</span> {html.escape(audit['target'])}</div>"
            f"<div><span>RESOLVED IP:</span> {html.escape(ips)}</div>"
            f"<div><span>HTTP STATUS:</span> {html.escape(audit['status'])}</div>"
            f"<div><span>MISSING HEADERS:</span> {html.escape(missing)}</div></div>{err}"
        )
    else:
        audit_html = "<div class='muted'>Enter your website domain above and click Plant Banana Peels.</div>"

    page = TEMPLATE_FILE.read_text(encoding="utf-8")
    tokens = {
        "{{TRAP_PORT}}": str(STATE["trap_port"]),
        "{{FLASH_BLOCK}}": f"<div class='flash'>{html.escape(flash)}</div>" if flash else "",
        "{{SEAL_CLASS}}": "ok" if ok else "tamper",
        "{{SEAL_STATUS}}": html.escape(seal),
        "{{TARGET_SITE}}": html.escape(STATE["target_site"]),
        "{{AUDIT_BLOCK}}": audit_html,
        "{{ROWS_BLOCK}}": rows_html,
    }
    for k, val in tokens.items():
        page = page.replace(k, val)
    return page

class ConsoleHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_page(self, content):
        raw = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.send_page(build_page(self.server.key))

    def do_POST(self):
        n = max(0, min(int(self.headers.get("Content-Length", "0")), 1024))
        form = parse_qs(self.rfile.read(n).decode("utf-8", errors="replace"))
        if self.path == "/plant":
            site = form.get("target_site", ["my-website.local"])[0].strip()[:120] or "my-website.local"
            STATE["target_site"] = site
            STATE["last_audit"] = audit_site(site)
            self.send_page(build_page(self.server.key, f"Banana peels planted for '{site}'!"))
        elif self.path == "/audit-chain":
            _, msg = verify_chain(self.server.key)
            self.send_page(build_page(self.server.key, msg))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    parser = argparse.ArgumentParser(description="Banana Peel Trap (BPT) Console")
    parser.add_argument("--console-port", type=int, default=9000)
    parser.add_argument("--trap-port", type=int, default=8080)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    key = get_key()
    if args.verify:
        ok, msg = verify_chain(key)
        print(msg)
        return 0 if ok else 1

    STATE["trap_port"] = args.trap_port
    trap_srv = ThreadingHTTPServer(("127.0.0.1", args.trap_port), TrapHandler)
    trap_srv.key = key
    threading.Thread(target=trap_srv.serve_forever, daemon=True).start()
    console_srv = ThreadingHTTPServer(("127.0.0.1", args.console_port), ConsoleHandler)
    console_srv.key = key
    print(f"BPT Console : http://127.0.0.1:{args.console_port}")
    print(f"BPT Traps   : http://127.0.0.1:{args.trap_port}")
    try:
        console_srv.serve_forever()
    except KeyboardInterrupt:
        trap_srv.server_close()
        console_srv.server_close()
    return 0

if True:
    sys.exit(main())