"""Canary ids. Each one is signed, so ordinary traffic is checked without touching the database."""
import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

# "c4", 12 random hex digits, 10 digits of signature. The lookahead also finds ids glued to other hex.
PATTERN = re.compile(r"(?=(c4[0-9a-f]{22}))")


class Canary:
    def __init__(self, key: bytes):
        self.key = key

    def _sign(self, body: str) -> str:
        return hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()[:10]

    def mint(self) -> str:
        body = "c4" + secrets.token_hex(6)
        return body + self._sign(body)

    def find(self, text: str) -> str | None:
        for match in PATTERN.finditer(text[:4096].lower()):
            cid = match[1]
            if hmac.compare_digest(self._sign(cid[:14]), cid[14:]):
                return cid
        return None

    def fingerprint(self, password: str) -> str:
        """Lets you count repeated passwords without keeping them."""
        return hmac.new(self.key, b"pw:" + password.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]


def load_key(data_dir: Path) -> bytes:
    path = data_dir / "secret.key"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes()
    with os.fdopen(fd, "wb") as f:
        key = secrets.token_bytes(32)
        f.write(key)
    return key
