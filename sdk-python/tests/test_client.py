"""Tests for the Python client against a stand-in Token Vault (a local HTTP server)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from token_vault import AccessDeniedError, ApprovalRequiredError, AuthenticationError, TokenVault, TokenVaultError, inject_secrets, parse_mapping  # noqa: E402

KEY = "tvak_0123456789ab_abcdefghijklmnopqrstuvwxyz012345"


def ok(details: Any) -> Dict[str, Any]:
    return {"status": "10000", "msg": "ok", "error": None, "details": details, "totalRecords": 1}


def fail(code: str, error: str) -> Dict[str, Any]:
    return {"status": "10001", "msg": "", "error": error, "code": code, "details": None, "totalRecords": 0}


def value(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {"secret_id": "sec_1", "name": "orders-db", "type_key": "postgresql", "version": 1, "payload": payload, "expires_at": None, "retrieved_at": "", "grant_id": "sag_1", "request_id": "req_1"}


def session(n: int, expires_in: int = 900) -> Dict[str, Any]:
    return {"access_token": f"tvws_00000000000{n}_{'s' * 32}", "token_type": "Bearer", "expires_at": "2099-01-01T00:00:00.000Z", "expires_in": expires_in, "agent_id": "agt_1", "agent_name": "orders-api", "identity_id": "wid_1", "subject": "system:serviceaccount:orders:orders-api"}


Route = Callable[[str, Any, Optional[str]], Tuple[int, Any]]


class Stub:
    """A stand-in Token Vault answering with `route(path, body, authorization)`; records every call."""

    def __init__(self, route: Route):
        self.route = route
        self.calls: List[Dict[str, Any]] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("content-length") or 0))
                body = json.loads(raw) if raw else None
                auth = self.headers.get("authorization")
                stub.calls.append({"path": self.path, "body": body, "auth": auth})
                status, out = stub.route(self.path, body, auth)
                data = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ClientTest(unittest.TestCase):
    def setUp(self) -> None:
        self._env = dict(os.environ)
        for k in ("TOKEN_VAULT_API_KEY", "TOKEN_VAULT_WORKLOAD_TOKEN_FILE", "TOKEN_VAULT_URL"):
            os.environ.pop(k, None)
        self.stubs: List[Stub] = []

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._env)
        for s in self.stubs:
            s.close()

    def stub(self, route: Route) -> Stub:
        s = Stub(route)
        self.stubs.append(s)
        return s

    def test_requires_a_credential_and_hides_it(self) -> None:
        with self.assertRaises(AuthenticationError):
            TokenVault()
        with self.assertRaises(AuthenticationError):
            TokenVault(api_key="nope")
        tv = TokenVault(api_key=KEY)
        self.assertEqual(tv.key_id, "0123456789ab")
        self.assertNotIn(KEY, repr(tv))

    def test_secrets_get_list_and_cache(self) -> None:
        s = self.stub(lambda p, b, a: (200, ok({"items": [{"name": "orders-db"}]})) if p.endswith("getall") else (200, ok(value({"password": "pw"}))))
        tv = TokenVault(base_url=s.url, api_key=KEY)
        self.assertEqual(tv.secrets.list(), [{"name": "orders-db"}])
        got = tv.secrets.get({"name": "orders-db", "environment": "production"}, fields=["password"], reason="deploy", cache_ttl=60)
        self.assertEqual(got["payload"], {"password": "pw"})
        tv.secrets.get({"name": "orders-db", "environment": "production"}, fields=["password"], cache_ttl=60)
        tv.secrets.get("sec_0123")
        self.assertEqual([c["path"] for c in s.calls], ["/agent/v1/secret/getall", "/agent/v1/secret/retrieve", "/agent/v1/secret/retrieve"])
        self.assertEqual(s.calls[1]["body"], {"name": "orders-db", "environment": "production", "fields": ["password"], "reason": "deploy"})
        self.assertEqual(s.calls[1]["auth"], f"Bearer {KEY}")
        self.assertEqual(s.calls[2]["body"], {"secret_id": "sec_0123"})

    def test_refusals_are_typed(self) -> None:
        answers = iter([(403, fail("POLICY_DENIED", 'Policy "x" denies this request')), (401, fail("AGENT_UNAUTHENTICATED", "Invalid agent credential")), (409, fail("SECRET_EXPIRED", "expired"))])
        s = self.stub(lambda p, b, a: next(answers))
        tv = TokenVault(base_url=s.url, api_key=KEY)
        with self.assertRaises(AccessDeniedError) as e:
            tv.secrets.get("x")
        self.assertEqual(e.exception.code, "POLICY_DENIED")
        with self.assertRaises(AuthenticationError):
            tv.secrets.get("x")
        with self.assertRaises(TokenVaultError) as e2:
            tv.secrets.get("x")
        self.assertEqual((e2.exception.code, e2.exception.http_status), ("SECRET_EXPIRED", 409))
        with self.assertRaises(TokenVaultError) as e3:
            TokenVault(base_url="http://127.0.0.1:9", api_key=KEY, timeout=2).secrets.get("x")
        self.assertIn(e3.exception.code, ("NETWORK_ERROR", "TIMEOUT"))  # a closed port may be refused or dropped

    def test_held_requests_raise_or_wait(self) -> None:
        held = ok({"approval_id": "sapr_1", "status": "PENDING", "expires_at": "2099-01-01T00:00:00Z", "decision_code": "APPROVAL_REQUIRED", "reason": "held"})
        answers = iter([(202, held), (202, held), (202, held), (200, ok(value({"secret": "h"})))])
        s = self.stub(lambda p, b, a: next(answers))
        tv = TokenVault(base_url=s.url, api_key=KEY)
        with self.assertRaises(ApprovalRequiredError) as e:
            tv.secrets.get("signing-key")
        self.assertEqual(e.exception.approval_id, "sapr_1")
        got = tv.secrets.get("signing-key", wait_for_approval={"interval": 1, "timeout": 30})
        self.assertEqual(got["payload"], {"secret": "h"})
        self.assertEqual(s.calls[-1]["body"]["approval_id"], "sapr_1")

    def test_leases_and_keys(self) -> None:
        def route(p: str, b: Any, a: Optional[str]) -> Tuple[int, Any]:
            if p == "/agent/v1/secret/lease":
                return 201, ok({"lease_id": "sls_1", "credentials": {"username": "tv_1", "password": "p"}, "expires_at": "x"})
            if p.startswith("/agent/v1/secret/lease/"):
                return 200, ok({"lease_id": "sls_1", "status": "ACTIVE"})
            if p == "/agent/v1/secret/key/decrypt":
                return 200, ok({"plaintext": "aGVsbG8=", "version": 1})
            return 200, ok({"signature": "c2ln", "version": 1})

        s = self.stub(route)
        tv = TokenVault(base_url=s.url, api_key=KEY)
        lease = tv.secrets.lease("orders-dynamic", ttl_seconds=900)
        self.assertEqual(lease.credentials["username"], "tv_1")
        lease.renew(600)
        lease.revoke("done")
        self.assertEqual(tv.keys.sign("release-key", b"digest", algorithm="ES256")["signature"], "c2ln")
        self.assertEqual(tv.keys.decrypt("data-key", "tv:v1:abc", aad="ctx")["data"], b"hello")
        bodies = {c["path"]: c["body"] for c in s.calls}
        self.assertEqual(bodies["/agent/v1/secret/lease"], {"name": "orders-dynamic", "ttl_seconds": 900})
        self.assertEqual(bodies["/agent/v1/secret/lease/renew"], {"lease_id": "sls_1", "ttl_seconds": 600})
        self.assertEqual(bodies["/agent/v1/secret/key/sign"], {"name": "release-key", "data": "ZGlnZXN0", "algorithm": "ES256"})
        self.assertEqual(bodies["/agent/v1/secret/key/decrypt"], {"name": "data-key", "ciphertext": "tv:v1:abc", "aad": "Y3R4"})

    def test_execute(self) -> None:
        allowed = {"decision": "ALLOW", "decision_code": "ALLOWED", "reason": "ok", "request_id": "req_1", "execution": {"status": "SUCCEEDED"}, "result": {"ok": True}}
        denied = {"decision": "DENY", "decision_code": "SCOPE_DENIED", "reason": "not granted", "request_id": "req_2", "execution": {"status": "NOT_EXECUTED"}}
        answers = iter([(200, ok(allowed)), (403, ok(denied))])
        s = self.stub(lambda p, b, a: next(answers))
        tv = TokenVault(base_url=s.url, api_key=KEY)
        self.assertEqual(tv.execute("int_1", "slack.messages.post", {"channel": "C1"}, {"text": "hi"})["result"], {"ok": True})
        self.assertTrue(s.calls[0]["body"]["idempotency_key"].startswith("sdk-py-"))
        with self.assertRaises(AccessDeniedError) as e:
            tv.execute("int_1", "slack.messages.post")
        self.assertEqual((e.exception.code, e.exception.request_id), ("SCOPE_DENIED", "req_2"))

    def test_workload_token_file_session_and_401_retry(self) -> None:
        d = tempfile.mkdtemp()
        path = os.path.join(d, "token")
        with open(path, "w") as f:
            f.write("first.token.value\n")
        os.environ["TOKEN_VAULT_WORKLOAD_TOKEN_FILE"] = path
        state = {"n": 0, "reject": False}

        def route(p: str, b: Any, a: Optional[str]) -> Tuple[int, Any]:
            if p == "/agent/v1/auth/workload":
                state["n"] += 1
                return 200, ok(session(state["n"]))
            if state["reject"]:
                state["reject"] = False
                return 401, fail("AGENT_UNAUTHENTICATED", "Invalid agent credential")
            return 200, ok(value({"url": "postgres://x"}))

        s = self.stub(route)
        tv = TokenVault(base_url=s.url)
        self.assertTrue(tv.is_workload)
        tv.secrets.get("orders-db")
        tv.secrets.get("orders-db")
        with open(path, "w") as f:
            f.write("second.token.value\n")
        state["reject"] = True
        tv.secrets.get("orders-db")
        logins = [c for c in s.calls if c["path"] == "/agent/v1/auth/workload"]
        self.assertEqual([c["body"]["token"] for c in logins], ["first.token.value", "second.token.value"])
        self.assertIsNone(logins[0]["auth"])
        self.assertEqual(s.calls[-1]["auth"], f"Bearer {session(2)['access_token']}")
        self.assertNotIn("tvws_", repr(tv))

    def test_workload_renews_early_and_reports_refusal(self) -> None:
        state = {"n": 0}

        def route(p: str, b: Any, a: Optional[str]) -> Tuple[int, Any]:
            if p == "/agent/v1/auth/workload":
                state["n"] += 1
                return 200, ok(session(state["n"], expires_in=20))
            return 200, ok(value({"url": "x"}))

        s = self.stub(route)
        tv = TokenVault(base_url=s.url, workload_token=lambda: "a.b.c", workload_agent_id="agt_1")
        info = tv.sign_in()
        self.assertEqual(info["agent_id"], "agt_1")
        self.assertNotIn("access_token", info)
        tv.secrets.get("orders-db")  # a 20 s session is renewed right away
        self.assertEqual(state["n"], 2)
        self.assertEqual(s.calls[0]["body"], {"token": "a.b.c", "agent_id": "agt_1"})

        refused = self.stub(lambda p, b, a: (403, fail("WORKLOAD_NOT_BOUND", "No binding matches")))
        with self.assertRaises(AuthenticationError) as e:
            TokenVault(base_url=refused.url, workload_token="a.b.c").secrets.get("x")
        self.assertEqual(e.exception.code, "WORKLOAD_NOT_BOUND")


class InjectTest(unittest.TestCase):
    def test_parse(self) -> None:
        self.assertEqual(parse_mapping("DATABASE_URL=orders-db#url"), ("DATABASE_URL", "orders-db", "url"))
        self.assertEqual(parse_mapping("KEY=sec_1").field, None)
        for bad in ("1BAD=x#y", "no-equals"):
            with self.assertRaises(TokenVaultError):
                parse_mapping(bad)

    def test_writes_files_and_env_file(self) -> None:
        def route(p: str, b: Any, a: Optional[str]) -> Tuple[int, Any]:
            return 200, ok(value({"url": "postgres://o:it's@db/orders", "username": "o"} if b["name"] == "orders-db" else {"apiKey": "sk_test_1"}))

        s = Stub(route)
        try:
            d = os.path.join(tempfile.mkdtemp(), "out")
            tv = TokenVault(base_url=s.url, api_key=KEY)
            written = inject_secrets(tv, [parse_mapping("DATABASE_URL=orders-db#url"), parse_mapping("DB_USER=orders-db#username"), parse_mapping("STRIPE_KEY=stripe")], d, environment="production", env_file="app.env")
            self.assertEqual(written, ["DATABASE_URL", "DB_USER", "STRIPE_KEY"])
            self.assertEqual(len(s.calls), 2)
            self.assertEqual(s.calls[0]["body"]["fields"], ["url", "username"])
            with open(os.path.join(d, "DATABASE_URL"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "postgres://o:it's@db/orders")
            with open(os.path.join(d, "app.env"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "DATABASE_URL='postgres://o:it'\\''s@db/orders'\nDB_USER='o'\nSTRIPE_KEY='sk_test_1'\n")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "DATABASE_URL")).st_mode), 0o400)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
