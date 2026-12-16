import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
import pytest
from app.server import init_db, make_handler


def start_test_server(patched: bool):
    conn = init_db(":memory:")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(conn, patched=patched))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}", srv


def api_call(method: str, url: str, token: str, payload: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def test_unpatched_allows_idor_and_unauthorized_approval():
    base, srv = start_test_server(patched=False)
    try:
        code_get, _ = api_call("GET", f"{base}/api/invoices/2", "tok-alice-111")
        code_post, body_post = api_call("POST", f"{base}/api/invoices/2/approve", "tok-alice-111", {"status": "approved"})
        assert code_get == 200
        assert code_post == 200
        assert body_post["invoice"]["payout_ref"] == "PAY-2-ALICE"
    finally:
        srv.shutdown()


def test_patched_blocks_idor_and_enforces_approver_state_machine():
    base, srv = start_test_server(patched=True)
    try:
        code_get, _ = api_call("GET", f"{base}/api/invoices/2", "tok-alice-111")
        code_post, _ = api_call("POST", f"{base}/api/invoices/2/approve", "tok-alice-111")
        assert code_get == 403
        assert code_post == 403

        code_ok, body_ok = api_call("POST", f"{base}/api/invoices/2/approve", "tok-approver-999")
        code_dup, _ = api_call("POST", f"{base}/api/invoices/2/approve", "tok-approver-999")
        assert code_ok == 200
        assert body_ok["invoice"]["status"] == "approved"
        assert code_dup == 409
    finally:
        srv.shutdown()
