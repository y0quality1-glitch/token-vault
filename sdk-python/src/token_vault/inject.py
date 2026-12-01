"""Secret injection: fetch secrets once at start-up and write each value to a file.

Meant for an init container sharing an in-memory volume with the application (the same contract as
the Node ``token-vault-inject``)::

    token-vault-inject --dir /run/secrets/app --environment production DATABASE_URL=orders-db#url

A mapping is ``NAME=secret#field``: the file NAME gets that field of that secret (a name, or an id
``sec_…``); ``#field`` may be left out for a secret with a single field.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional

from .client import TokenVault
from .errors import TokenVaultError

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_SPEC = re.compile(r"^([^=]+)=([^#]+)(?:#(.+))?$")


class Mapping(NamedTuple):
    name: str
    secret: str
    field: Optional[str] = None


def parse_mapping(spec: str) -> Mapping:
    m = _SPEC.match(spec.strip())
    if not m or not _NAME.match(m.group(1)):
        raise TokenVaultError(f'"{spec}" is not NAME=secret#field (NAME: letters, digits, _ . -)', "INVALID_MAPPING")
    return Mapping(m.group(1), m.group(2).strip(), m.group(3).strip() if m.group(3) else None)


def _write_atomic(path: str, content: str, mode: int) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _shell_quote(v: str) -> str:
    return "'" + v.replace("'", "'\\''") + "'"


def inject_secrets(tv: TokenVault, mappings: List[Mapping], directory: str, project: Optional[str] = None, workspace: Optional[str] = None, environment: Optional[str] = None, reason: Optional[str] = None, env_file: Optional[str] = None, mode: int = 0o400) -> List[str]:
    """Retrieves every mapped field (one retrieval per secret) and writes the files; returns the names written."""
    if not mappings:
        raise TokenVaultError("Nothing to inject: give at least one NAME=secret#field", "INVALID_MAPPING")
    names = [m.name for m in mappings]
    if len(set(names)) != len(names):
        raise TokenVaultError("A name is mapped twice", "INVALID_MAPPING")
    by_secret: Dict[str, List[Mapping]] = {}
    for m in mappings:
        by_secret.setdefault(m.secret, []).append(m)
    values: Dict[str, str] = {}
    for secret, ms in by_secret.items():
        ref = secret if secret.startswith("sec_") else {k: v for k, v in {"name": secret, "project": project, "workspace": workspace, "environment": environment}.items() if v}
        fields = sorted({m.field for m in ms if m.field}) if all(m.field for m in ms) else None
        payload = tv.secrets.get(ref, fields=fields, reason=reason)["payload"]
        for m in ms:
            field = m.field
            if not field:
                if len(payload) != 1:
                    raise TokenVaultError(f"{secret} has fields {', '.join(payload)}: name one ({m.name}={secret}#<field>)", "FIELD_REQUIRED")
                field = next(iter(payload))
            v = payload.get(field)
            if v is None:
                raise TokenVaultError(f"{secret} has no field {field} (or this workload may not read it)", "FIELD_MISSING")
            values[m.name] = v if isinstance(v, str) else json.dumps(v)
    os.makedirs(directory, exist_ok=True)
    for name, v in values.items():
        _write_atomic(os.path.join(directory, name), v, mode)
    if env_file:
        _write_atomic(os.path.join(directory, env_file), "".join(f"{k}={_shell_quote(v)}\n" for k, v in values.items()), mode)
    return list(values)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="token-vault-inject", description="Fetch secrets from Token Vault and write them to files.")
    p.add_argument("--dir", required=True)
    p.add_argument("--project")
    p.add_argument("--workspace")
    p.add_argument("--environment", choices=["development", "staging", "production"])
    p.add_argument("--env-file")
    p.add_argument("--reason", default="injected at start-up")
    p.add_argument("mappings", nargs="+", metavar="NAME=secret#field")
    a = p.parse_args(argv)
    try:
        tv = TokenVault()
        written = inject_secrets(tv, [parse_mapping(s) for s in a.mappings], a.dir, a.project, a.workspace, a.environment, a.reason, a.env_file)
    except TokenVaultError as e:
        print(f"[token-vault-inject] failed: {e.code}: {e.message}", file=sys.stderr)
        return 1
    print(f"[token-vault-inject] wrote {', '.join(written)} to {a.dir}{' (workload identity)' if tv.is_workload else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
