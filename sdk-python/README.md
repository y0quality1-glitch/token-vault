# Token Vault Python SDK

A client for the Token Vault agent API. Applications and services read the secrets their grants allow, take short-lived leases on dynamic secrets, use keys they never see, and run brokered operations through integrations. Standard library only; Python 3.9 or later.

```bash
pip install ./sdk-python
```

## Credentials

```python
from token_vault import TokenVault

tv = TokenVault()  # TOKEN_VAULT_URL, and TOKEN_VAULT_API_KEY or TOKEN_VAULT_WORKLOAD_TOKEN_FILE
```

- **An agent key:** `TokenVault(api_key="tvak_…")`, or `$TOKEN_VAULT_API_KEY`.
- **No stored key (workload identity):** the token the platform gives the workload, from an issuer registered under **Settings → Workload identity** in Token Vault:
  - Kubernetes: `TokenVault(workload_token_file="/var/run/secrets/token-vault/token")`, a projected service account token with audience `token-vault`. The file is read again at each sign-in, so the kubelet's refreshed token is used.
  - Any OIDC token, for example GitHub Actions: `TokenVault(workload_token=lambda: fetch_id_token("token-vault"))`.

  The client signs in on first use, signs in again before its session ends, and once more if Token Vault answers 401. `tv.sign_in()` signs in now and returns the agent and session expiry.

Credentials never appear in `repr(tv)`.

## Secrets

```python
db = tv.secrets.get("orders-db", fields=["password"], reason="startup")
connect(password=db["payload"]["password"])

tv.secrets.get({"name": "orders-db", "environment": "production"})   # a name within a scope
tv.secrets.get("sec_0123…", version=3)                                # an older version (the grant must allow it)
tv.secrets.get("orders-db", cache_ttl=300)                            # kept in memory for 5 minutes
tv.secrets.list()                                                     # what this agent may read (metadata only)
```

**Held for approval** (a grant or a secret policy requires it): `get()` raises `ApprovalRequiredError` with `approval_id`. Retry with `approval_id=…` once a person approves, or wait: `tv.secrets.get("release-signing", wait_for_approval={"timeout": 600, "interval": 5})`.

**Dynamic secrets:**

```python
lease = tv.secrets.lease("reporting-db", ttl_seconds=900, reason="nightly report")
conn = psycopg.connect(**lease.credentials)
lease.renew(1800)   # never past lease["max_expires_at"]
lease.revoke()      # ends it now (the database login is dropped)
```

**Keys you never see:**

```python
sig = tv.keys.sign("release-signing", digest, algorithm="ES256")["signature"]
ok = tv.keys.verify("release-signing", digest, sig)["valid"]
ct = tv.keys.encrypt("pii-key", card_number, aad=customer_id)["ciphertext"]
pt = tv.keys.decrypt("pii-key", ct, aad=customer_id)["data"]   # bytes
```

## Brokered operations

```python
r = tv.execute("int_…", "slack.messages.post", resource={"channel": "C0123456789"}, input={"text": "Order paid"})
r["result"]   # the sanitized upstream result; the Slack token never reaches this process
```

## Errors

All derive from `TokenVaultError` (`code`, `http_status`, `request_id`): `AuthenticationError` (key, token or session refused), `AccessDeniedError` (no grant, `POLICY_DENIED`, source address…), `ApprovalRequiredError` (`approval_id`), `ExecutionFailedError`. Network problems are `TokenVaultError` with `NETWORK_ERROR` or `TIMEOUT`.

## Injecting secrets as files

For an init container or a start-up script: signs in, retrieves each mapped field and writes it to a file (mode 0400, written atomically), then exits. Nothing is written if any secret is refused.

```bash
python -m token_vault --dir /run/secrets/app --environment production DATABASE_URL=orders-db#connectionString STRIPE_KEY=stripe#apiKey
# or, once installed: token-vault-inject …   (--env-file app.env also writes NAME='value' lines)
```

## Tests

```bash
python -m unittest discover -s sdk-python/tests
```
