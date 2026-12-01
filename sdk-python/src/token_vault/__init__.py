"""Python client for the Token Vault agent API."""

from .client import Lease, SecretRef, TokenVault
from .errors import AccessDeniedError, ApprovalRequiredError, AuthenticationError, ExecutionFailedError, TokenVaultError
from .inject import inject_secrets, parse_mapping

__all__ = ["TokenVault", "Lease", "SecretRef", "TokenVaultError", "AuthenticationError", "AccessDeniedError", "ApprovalRequiredError", "ExecutionFailedError", "inject_secrets", "parse_mapping"]
__version__ = "0.1.0"
