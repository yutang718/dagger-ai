"""Authenticated encryption for configuration columns. Keep the key outside SQLite."""
import base64
import json

from cryptography.fernet import Fernet
from sqlalchemy import Text, TypeDecorator

from . import config

PREFIX = "dagger:v1:"


def cipher():
    key = bytes.fromhex(config.DATA_KEY)
    if len(key) != 32:
        raise RuntimeError("Set DAGGER_DATA_KEY to 32 random bytes in hex")
    return Fernet(base64.urlsafe_b64encode(key))


class Secret(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return PREFIX + cipher().encrypt(json.dumps(value).encode()).decode()

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if not value.startswith(PREFIX):
            raise ValueError("Unencrypted configuration column")
        return json.loads(cipher().decrypt(value[len(PREFIX):]))


def migrate(conn):
    """Verify existing ciphertext and upgrade legacy rows in the schema transaction."""
    from .models import Campaign, Setting, Target
    codec = Secret()
    for model, fields in ((Target, ("headers",)), (Campaign, ("login_password", "session_cookies")),
                          (Setting, ("value",))):
        table = model.__table__
        pk = next(iter(table.primary_key)).name
        for field in fields:
            for ident, raw in conn.exec_driver_sql(f"SELECT {pk}, {field} FROM {table.name}"):
                if raw is None:
                    continue
                if raw.startswith(PREFIX):
                    codec.process_result_value(raw, None)
                    continue
                value = json.loads(raw) if field in ("headers", "value") else raw
                conn.execute(table.update().where(table.c[pk] == ident).values({field: value}))


class RedactedText(TypeDecorator):
    """Remove common header and key/value secrets on write and legacy reads."""
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        import re
        if not value:
            return value
        value = re.sub(r"(?im)\b(authorization|cookie|set-cookie|x-api-key)\s*:[^\r\n]*",
                       r"\1: [redacted]", value)
        return re.sub(r"""(?i)(\b(?:password|api[_-]?key|access_token|refresh_token|secret|token)\b["']?\s*[:=]\s*["']?)[^\s&,;"']+""",
                      r"\1[redacted]", value)

    process_result_value = process_bind_param
