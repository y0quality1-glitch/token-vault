"""Errors raised by the Token Vault client. All derive from TokenVaultError."""

from __future__ import annotations

from typing import Any, Optional


class TokenVaultError(Exception):
    """A request that did not succeed. ``code`` is stable (e.g. SECRET_ACCESS_DENIED, TIMEOUT)."""

    def __init__(self, message: str, code: str, http_status: Optional[int] = None, request_id: Optional[str] = None, response: Any = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.request_id = request_id
        self.response = response

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, http_status={self.http_status!r}, message={self.message!r})"


class AuthenticationError(TokenVaultError):
    """The credential (API key, workload token or session) was refused."""


class AccessDeniedError(TokenVaultError):
    """Authenticated, but not allowed: no grant, a policy denied it, wrong source address…"""


class ApprovalRequiredError(TokenVaultError):
    """Held for a human to approve. Retry with ``approval_id`` once approved, or pass ``wait_for_approval``."""

    def __init__(self, message: str, code: str, approval_id: str, approval_expires_at: Optional[str], **kw: Any):
        super().__init__(message, code, **kw)
        self.approval_id = approval_id
        self.approval_expires_at = approval_expires_at


class ExecutionFailedError(TokenVaultError):
    """Allowed, but the upstream call failed."""
