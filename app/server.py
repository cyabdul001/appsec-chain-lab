#!/usr/bin/env python3
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

USERS = {
    "tok-alice-111": {"user": "alice", "role": "user"},
    "tok-bob-222": {"user": "bob", "role": "user"},
    "tok-approver-999": {"user": "carol", "role": "approver"},
}


def init_db(db_path: str = "lab.db") -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY, owner TEXT, amount INTEGER, status TEXT, payout_ref TEXT)")
    count = conn.execute("SELECT COUNT(*) FROM invoices").fetchone()[0]
    if count == 0:
        conn.executemany(
            "INSERT INTO invoices (owner, amount, status, payout_ref) VALUES (?, ?, ?, ?)",
            [
                ("alice", 120, "draft", ""),
                ("bob", 4500, "draft", ""),
                ("alice", 300, "draft", ""),
            ],
        )
        conn.commit()
    return conn


def make_handler(conn: sqlite3.Connection, patched: bool = False):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _auth_user(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            token = auth.split(" ", 1)[1].strip()
            return USERS.get(token)

        def do_GET(self):
            actor = self._auth_user()
            if not actor:
                return self._send_json(401, {"error": "unauthorized"})

            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if parts == ["api", "invoices"]:
                if patched and actor["role"] != "approver":
                    rows = conn.execute("SELECT * FROM invoices WHERE owner = ?", (actor["user"],)).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM invoices").fetchall()
                return self._send_json(200, {"invoices": [dict(r) for r in rows]})

            if len(parts) == 3 and parts[:2] == ["api", "invoices"] and parts[2].isdigit():
                inv_id = int(parts[2])
                row = conn.execute("SELECT * FROM invoices WHERE id = ?", (inv_id,)).fetchone()
                if not row:
                    return self._send_json(404, {"error": "not found"})
                # VULNERABILITY 1 (IDOR): unpatched allows reading any user's invoice
                if patched and actor["role"] != "approver" and row["owner"] != actor["user"]:
                    return self._send_json(403, {"error": "forbidden"})
                return self._send_json(200, {"invoice": dict(row)})

            return self._send_json(404, {"error": "unknown endpoint"})

        def do_POST(self):
            actor = self._auth_user()
            if not actor:
                return self._send_json(401, {"error": "unauthorized"})

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")

            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) == 4 and parts[:2] == ["api", "invoices"] and parts[2].isdigit() and parts[3] == "approve":
                inv_id = int(parts[2])
                row = conn.execute("SELECT * FROM invoices WHERE id = ?", (inv_id,)).fetchone()
                if not row:
                    return self._send_json(404, {"error": "not found"})

                # VULNERABILITY 2 (Broken State / Role Check): unpatched lets any user approve any invoice
                if patched:
                    if actor["role"] != "approver":
                        return self._send_json(403, {"error": "approver role required"})
                    if row["status"] != "draft":
                        return self._send_json(409, {"error": "only draft invoices can be approved"})

                new_status = data.get("status", "approved") if not patched else "approved"
                payout_ref = f"PAY-{inv_id}-{actor['user'].upper()}"
                conn.execute(
                    "UPDATE invoices SET status = ?, payout_ref = ? WHERE id = ?",
                    (new_status, payout_ref, inv_id),
                )
                conn.commit()
                updated = dict(conn.execute("SELECT * FROM invoices WHERE id = ?", (inv_id,)).fetchone())
                return self._send_json(200, {"approved": True, "invoice": updated})

            return self._send_json(404, {"error": "unknown endpoint"})

        def log_message(self, fmt, *args):
            return

    return Handler


def run_server(port: int = 8088, patched: bool = False, db_path: str = "lab.db"):
    conn = init_db(db_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(conn, patched=patched))
    print(f"[*] Listening on http://127.0.0.1:{port} (patched={patched})")
    server.serve_forever()


if __name__ == "__main__":
    run_server()
