"""Client for the Token Vault agent API.

An application authenticates with its agent API key (``tvak_…``) or, without any stored key, with
the token its platform gives it (a Kubernetes service account token, a GitHub Actions OIDC token, a
cloud identity token), exchanged for a short-lived session. It can then read the secrets its grants
allow, take leases on dynamic secrets, use keys it never sees, and run brokered operations.
"""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import uuid
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

from .errors import AccessDeniedError, ApprovalRequiredError, AuthenticationError, ExecutionFailedError, TokenVaultError

__all__ = ["TokenVault", "Lease", "SecretRef"]

KEY_PATTERN = re.compile(r"^tv(ak|dt|ws)_[0-9a-f]{12}_[A-Za-z0-9_-]{20,64}$")

#: A secret's id (``sec_…``), its name, or a mapping with ``name`` and optional ``project``, ``workspace``, ``environment``.
SecretRef = Union[str, Mapping[str, str]]
TokenSource = Union[str, Callable[[], str]]


def _target(ref: SecretRef) -> Dict[str, Any]:
    if isinstance(ref, str):
        return {"secret_id": ref} if ref.startswith("sec_") else {"name": ref}
    out = {k: ref[k] for k in ("name", "project", "workspace", "environment") if ref.get(k)}
    if ref.get("secret_id"):
        out["secret_id"] = ref["secret_id"]
    return out


def _b64(v: Union[str, bytes]) -> str:
    return base64.b64encode(v.encode("utf-8") if isinstance(v, str) else bytes(v)).decode("ascii")


class Lease(dict):
    """Short-lived credentials from a dynamic secret. ``renew()`` lengthens it, ``revoke()`` ends it now."""

    def __init__(self, client: "TokenVault", data: Mapping[str, Any]):
        super().__init__(data)
        self._client = client

    @property
    def credentials(self) -> Dict[str, Any]:
        return self["credentials"]

    def renew(self, ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"lease_id": self["lease_id"]}
        if ttl_seconds:
            body["ttl_seconds"] = ttl_seconds
        return self._client._call("POST", "/agent/v1/secret/lease/renew", body, "Renewing the lease failed")

    def revoke(self, reason: Optional[str] = None) -> None:
        body: Dict[str, Any] = {"lease_id": self["lease_id"]}
        if reason:
            body["reason"] = reason
        self._client._call("POST", "/agent/v1/secret/lease/revoke", body, "Revoking the lease failed")


class _Secrets:
    def __init__(self, client: "TokenVault"):
        self._c = client
        self._cache: Dict[str, tuple] = {}
        self._lock = threading.Lock()

    def list(self) -> List[Dict[str, Any]]:
        """The secrets this agent may read (metadata, allowed fields, whether approval is needed)."""
        return self._c._call("POST", "/agent/v1/secret/getall", {}, "Listing secrets failed")["items"]

    def get(
        self,
        ref: SecretRef,
        fields: Optional[List[str]] = None,
        version: Optional[int] = None,
        reason: Optional[str] = None,
        approval_id: Optional[str] = None,
        wait_for_approval: Union[bool, Mapping[str, float]] = False,
        cache_ttl: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Retrieves a secret's value; ``result["payload"]`` holds the fields.

        ``cache_ttl`` (seconds) keeps the value in this client's memory and answers repeated calls
        from it. ``wait_for_approval`` waits for a human when the request is held (True, or
        ``{"timeout": 600, "interval": 5}``); otherwise a held request raises ApprovalRequiredError.
        """
        target = _target(ref)
        key = json.dumps([target, fields, version], sort_keys=True) if cache_ttl else None
        if key:
            with self._lock:
                hit = self._cache.get(key)
                if hit and hit[1] > time.monotonic():
                    return hit[0]
        body = dict(target)
        if fields:
            body["fields"] = list(fields)
        if version:
            body["version"] = version
        if reason:
            body["reason"] = reason
        value = self._c._held("/agent/v1/secret/retrieve", body, approval_id, wait_for_approval, "Retrieving the secret failed")
        if key:
            with self._lock:
                self._cache[key] = (value, time.monotonic() + cache_ttl)  # type: ignore[operator]
        return value

    def lease(self, ref: SecretRef, ttl_seconds: Optional[int] = None, reason: Optional[str] = None, approval_id: Optional[str] = None, wait_for_approval: Union[bool, Mapping[str, float]] = False) -> Lease:
        """Short-lived credentials from a dynamic secret (a database role, cloud session credentials)."""
        body = dict(_target(ref))
        if ttl_seconds:
            body["ttl_seconds"] = ttl_seconds
        if reason:
            body["reason"] = reason
        return Lease(self._c, self._c._held("/agent/v1/secret/lease", body, approval_id, wait_for_approval, "Issuing the lease failed"))

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()


class _Keys:
    """Key operations: the customer webhook signs, verifies, encrypts, decrypts or computes a MAC; the key never leaves it."""

    def __init__(self, client: "TokenVault"):
        self._c = client

    def _op(self, op: str, ref: SecretRef, data: Dict[str, Any], algorithm: Optional[str], aad: Optional[Union[str, bytes]], reason: Optional[str], approval_id: Optional[str], wait_for_approval: Union[bool, Mapping[str, float]]) -> Dict[str, Any]:
        body = {**_target(ref), **data}
        if algorithm:
            body["algorithm"] = algorithm
        if aad is not None:
            body["aad"] = _b64(aad)
        if reason:
            body["reason"] = reason
        return self._c._held(f"/agent/v1/secret/key/{op}", body, approval_id, wait_for_approval, f"The key operation ({op}) failed")

    def sign(self, ref: SecretRef, data: Union[str, bytes], algorithm: Optional[str] = None, reason: Optional[str] = None, approval_id: Optional[str] = None, wait_for_approval: Union[bool, Mapping[str, float]] = False) -> Dict[str, Any]:
        return self._op("sign", ref, {"data": _b64(data)}, algorithm, None, reason, approval_id, wait_for_approval)

    def verify(self, ref: SecretRef, data: Union[str, bytes], signature: str, version: Optional[int] = None, mac: bool = False, algorithm: Optional[str] = None, reason: Optional[str] = None) -> Dict[str, Any]:
        extra: Dict[str, Any] = {"data": _b64(data), ("mac" if mac else "signature"): signature}
        if version:
            extra["version"] = version
        return self._op("verify", ref, extra, algorithm, None, reason, None, False)

    def encrypt(self, ref: SecretRef, plaintext: Union[str, bytes], aad: Optional[Union[str, bytes]] = None, algorithm: Optional[str] = None, reason: Optional[str] = None, approval_id: Optional[str] = None, wait_for_approval: Union[bool, Mapping[str, float]] = False) -> Dict[str, Any]:
        return self._op("encrypt", ref, {"data": _b64(plaintext)}, algorithm, aad, reason, approval_id, wait_for_approval)

    def decrypt(self, ref: SecretRef, ciphertext: str, aad: Optional[Union[str, bytes]] = None, reason: Optional[str] = None, approval_id: Optional[str] = None, wait_for_approval: Union[bool, Mapping[str, float]] = False) -> Dict[str, Any]:
        """Decrypts what encrypt returned; ``result["data"]`` is the plaintext as bytes."""
        r = self._op("decrypt", ref, {"ciphertext": ciphertext}, None, aad, reason, approval_id, wait_for_approval)
        r["data"] = base64.b64decode(r.get("plaintext") or "")
        return r

    def mac(self, ref: SecretRef, data: Union[str, bytes], algorithm: Optional[str] = None, reason: Optional[str] = None) -> Dict[str, Any]:
        return self._op("mac", ref, {"data": _b64(data)}, algorithm, None, reason, None, False)


class TokenVault:
    """Client for the Token Vault agent API.

    Credentials, in order: ``api_key`` (or ``$TOKEN_VAULT_API_KEY``); otherwise a workload token:
    ``workload_token`` (a string, or a function returning a fresh one) or ``workload_token_file``
    (or ``$TOKEN_VAULT_WORKLOAD_TOKEN_FILE``; read again at each sign-in, as Kubernetes refreshes
    projected tokens). A workload signs in on first use, again shortly before its session ends,
    and once more if Token Vault answers 401. Credentials never appear in ``repr()``.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        workload_token: Optional[TokenSource] = None,
        workload_token_file: Optional[str] = None,
        workload_identity_id: Optional[str] = None,
        workload_agent_id: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self.base_url = (base_url or os.environ.get("TOKEN_VAULT_URL") or "http://localhost:4000").rstrip("/")
        self.timeout = timeout
        key = api_key if api_key is not None else os.environ.get("TOKEN_VAULT_API_KEY", "")
        token_file = workload_token_file or os.environ.get("TOKEN_VAULT_WORKLOAD_TOKEN_FILE", "")
        self._lock = threading.Lock()
        self._session: Optional[Dict[str, Any]] = None
        self._renew_at = 0.0
        self._identity_id = workload_identity_id
        self._agent_id = workload_agent_id
        if key:
            if not KEY_PATTERN.match(key):
                raise AuthenticationError("Not a Token Vault agent API key (tvak_…), delegation token (tvdt_…) or workload session (tvws_…)", "MISSING_API_KEY")
            self._key: Optional[str] = key
            self._token: Optional[Callable[[], str]] = None
        elif workload_token is not None or token_file:
            self._key = None
            if workload_token is not None:
                src = workload_token
                self._token = (lambda: src()) if callable(src) else (lambda: src)  # type: ignore[misc,return-value]
            else:
                def read() -> str:
                    with open(token_file, encoding="utf-8") as f:
                        return f.read().strip()

                self._token = read
        else:
            raise AuthenticationError("A Token Vault agent API key is required: pass api_key or set TOKEN_VAULT_API_KEY (or sign in as a workload: workload_token, workload_token_file or TOKEN_VAULT_WORKLOAD_TOKEN_FILE)", "MISSING_API_KEY")
        self.secrets = _Secrets(self)
        self.keys = _Keys(self)

    def __repr__(self) -> str:
        return f"TokenVault(base_url={self.base_url!r}, {'workload' if self.is_workload else 'key_id=' + repr(self.key_id)})"

    @property
    def is_workload(self) -> bool:
        return self._key is None

    @property
    def key_id(self) -> str:
        """Public identifier of the credential in use (safe to log)."""
        if self._key:
            return self._key.split("_")[1]
        return self._session["access_token"].split("_")[1] if self._session else "workload"

    # ── workload sign-in ──────────────────────────────────────────

    def sign_in(self) -> Dict[str, Any]:
        """Workload mode: signs in now and returns the session (agent, subject, expiry; not the credential)."""
        if not self.is_workload:
            raise TokenVaultError("sign_in() is for workload identity; this client uses an API key", "NOT_A_WORKLOAD")
        self._credential(force=True)
        assert self._session is not None
        return {k: v for k, v in self._session.items() if k != "access_token"}

    def _credential(self, force: bool = False) -> str:
        if self._key:
            return self._key
        with self._lock:
            if not force and self._session and time.monotonic() < self._renew_at:
                return self._session["access_token"]
            try:
                token = self._token()  # type: ignore[misc]
            except OSError as e:
                raise AuthenticationError(f"Cannot read the workload token: {e}", "WORKLOAD_TOKEN_UNREADABLE") from None
            body: Dict[str, Any] = {"token": token}
            if self._identity_id:
                body["identity_id"] = self._identity_id
            if self._agent_id:
                body["agent_id"] = self._agent_id
            status, env = self._send("POST", "/agent/v1/auth/workload", body, None)
            if status != 200 or not env or not env.get("details"):
                msg = (env or {}).get("error") or f"Workload sign-in failed (HTTP {status})"
                code = (env or {}).get("code") or "WORKLOAD_SIGN_IN_FAILED"
                cls = AuthenticationError if status in (401, 403) else TokenVaultError
                raise cls(msg, code, http_status=status)
            s = env["details"]
            # Sign in again when a fifth of the session is left (at least 30 s before it ends).
            ttl = float(s.get("expires_in") or 0)
            self._session = s
            self._renew_at = time.monotonic() + max(0.0, ttl - max(30.0, ttl / 5))
            return s["access_token"]

    # ── transport ─────────────────────────────────────────────────

    def _send(self, method: str, path: str, body: Optional[Mapping[str, Any]], credential: Optional[str]):
        headers = {"accept": "application/json"}
        if credential:
            headers["authorization"] = f"Bearer {credential}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                status, raw = res.status, res.read()
        except urllib.error.HTTPError as e:
            with e:
                status, raw = e.code, e.read()
        except TimeoutError:
            raise TokenVaultError(f"Token Vault did not respond within {self.timeout} s", "TIMEOUT") from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError):
                raise TokenVaultError(f"Token Vault did not respond within {self.timeout} s", "TIMEOUT") from None
            raise TokenVaultError(f"Cannot reach Token Vault at {self.base_url}", "NETWORK_ERROR") from None
        try:
            env = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            env = None
        if not isinstance(env, dict) or "details" not in env:
            env = None
        return status, env

    def _request(self, method: str, path: str, body: Optional[Mapping[str, Any]]):
        credential = self._credential()
        status, env = self._send(method, path, body, credential)
        # A workload session can end early (its identity changed): sign in again once.
        if status == 401 and self.is_workload:
            with self._lock:
                if self._session and self._session.get("access_token") == credential:
                    self._session = None
            status, env = self._send(method, path, body, self._credential())
        return status, env

    @staticmethod
    def _raise(status: int, env: Optional[Dict[str, Any]], what: str) -> None:
        code = (env or {}).get("code") or "UNEXPECTED_RESPONSE"
        message = (env or {}).get("error") or f"{what} (HTTP {status})"
        if status == 401:
            raise AuthenticationError(message, code, http_status=401)
        if status == 403:
            raise AccessDeniedError(message, code, http_status=403)
        raise TokenVaultError(message, code, http_status=status)

    def _call(self, method: str, path: str, body: Optional[Mapping[str, Any]], what: str) -> Any:
        status, env = self._request(method, path, body)
        if 200 <= status < 300 and env and env.get("details") is not None:
            return env["details"]
        self._raise(status, env, what)

    def _held(self, path: str, body: Dict[str, Any], approval_id: Optional[str], wait: Union[bool, Mapping[str, float]], what: str) -> Any:
        opts: Mapping[str, float] = {} if wait is True else (wait or {})  # type: ignore[assignment]
        deadline = time.monotonic() + float(opts.get("timeout", 600))
        interval = max(1.0, float(opts.get("interval", 5)))
        while True:
            status, env = self._request("POST", path, {**body, **({"approval_id": approval_id} if approval_id else {})})
            if status == 202 and env and env.get("details"):
                held = env["details"]
                approval_id = held["approval_id"]
                if not wait:
                    raise ApprovalRequiredError(held.get("reason", "Approval required"), "APPROVAL_REQUIRED", approval_id=approval_id, approval_expires_at=held.get("expires_at"), http_status=202)
                if time.monotonic() + interval > deadline:
                    raise TokenVaultError(f"Approval {approval_id} is still pending", "APPROVAL_WAIT_TIMEOUT")
                time.sleep(interval)
                continue
            if 200 <= status < 300 and env and env.get("details") is not None:
                return env["details"]
            self._raise(status, env, what)

    # ── brokered operations ───────────────────────────────────────

    def execute(self, integration_id: str, operation: str, resource: Optional[Mapping[str, str]] = None, input: Optional[Mapping[str, Any]] = None, idempotency_key: Optional[str] = None, approval_id: Optional[str] = None, on_behalf_of: Optional[str] = None) -> Dict[str, Any]:
        """Runs an operation through an integration (the customer webhook adds the provider credential).

        Returns the full response; ``result["result"]`` is the sanitized upstream result. Raises
        AccessDeniedError, ApprovalRequiredError, ExecutionFailedError or AuthenticationError.
        """
        body: Dict[str, Any] = {"integration_id": integration_id, "operation": operation, "resource": dict(resource or {}), "input": dict(input or {}), "idempotency_key": idempotency_key or f"sdk-py-{uuid.uuid4()}"}
        if approval_id:
            body["approval_id"] = approval_id
        if on_behalf_of:
            body["on_behalf_of"] = on_behalf_of
        status, env = self._request("POST", "/agent/v1/request/execute", body)
        r = (env or {}).get("details")
        if not isinstance(r, dict) or "decision" not in r:
            self._raise(status, env, "The request failed")
        assert isinstance(r, dict)
        kw = {"http_status": status, "request_id": r.get("request_id"), "response": r}
        execution = r.get("execution") or {}
        if r["decision"] == "ALLOW" and execution.get("status") in ("SUCCEEDED", "HANDED_OFF") and r.get("decision_code") != "RESPONSE_WITHHELD":
            return r
        code = r.get("decision_code") or "ERROR"
        reason = r.get("reason") or "The request failed"
        if code == "AGENT_UNAUTHENTICATED":
            raise AuthenticationError(reason, code, **kw)
        if code == "APPROVAL_REQUIRED" and r.get("approval"):
            raise ApprovalRequiredError(reason, code, approval_id=r["approval"]["approval_id"], approval_expires_at=r["approval"].get("expires_at"), **kw)
        if r["decision"] == "DENY":
            raise AccessDeniedError(reason, code, **kw)
        raise ExecutionFailedError(reason, code, **kw)
