"""Encrypted role overrides. Public responses omit credentials."""
from __future__ import annotations

from typing import Any

from . import config
from .db import SessionLocal
from .models import Setting

LLM_KEY = "llm"
_ALLOWED_PROVIDERS = ("offline", "openai", "anthropic", "azure", "deepseek")


def _get(key: str) -> dict[str, Any]:
    db = SessionLocal()
    try:
        row = db.get(Setting, key)
        return dict(row.value) if row and isinstance(row.value, dict) else {}
    finally:
        db.close()


def _put(key: str, value: dict[str, Any]) -> None:
    db = SessionLocal()
    try:
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=value))
        else:
            row.value = value
        db.commit()
    finally:
        db.close()


_FIELDS = ("provider", "base_url", "model", "api_version", "api_key")
_KEYS = {"attacker": LLM_KEY, "judge": "llm_judge", "fast": "llm_fast"}


def _environment(role):
    return {field: getattr(config, f"{role}_{field}".upper()) for field in _FIELDS}


def _destination(cfg):
    return cfg["provider"], cfg["base_url"].rstrip("/")


def llm_config(role="attacker"):
    stored = _get(_KEYS[role])
    env = _environment(role)
    mode = "independent"
    if role == "fast":
        # The fast model is a plain secondary: it either FOLLOWS the attacker
        # (default, so nothing changes until configured) or runs independently.
        mode = stored.get("mode", "independent" if any(env.values()) else "follow")
        if mode == "follow":
            return dict(llm_config(), mode="follow", source="console" if stored else "environment")
        cfg = {k: stored.get(k, env[k]) for k in _FIELDS}
        if stored and "api_key" not in stored and _destination(cfg) != _destination(env):
            cfg["api_key"] = ""
        return dict(cfg, mode=mode, source="console" if stored else "environment")
    if role == "judge":
        mode = stored.get("mode", "independent" if any(env.values()) else "follow")
        if mode == "follow":
            return dict(llm_config(), mode="follow", source="console" if stored else "environment")
        if mode == "offline" or (not stored and env["provider"] == "offline"):
            return dict.fromkeys(_FIELDS, "") | {"provider": "offline", "mode": "offline",
                                                "source": "console" if stored else "environment"}
        # A model-only env override can share the same deployment. A separate
        # endpoint never inherits credentials, even across subsequent edits.
        if not stored:
            if not env["provider"] and not env["base_url"] and not env["api_key"]:
                # Only model/version changed: preserve the entire credential binding.
                return dict(llm_config() | {k: v for k, v in env.items() if v},
                            mode=mode, source="environment")
            if not env["provider"]:
                # Never let console edits route an environment key to another provider.
                env["provider"] = config.ATTACKER_PROVIDER
                if not env["base_url"]:
                    env["base_url"] = config.ATTACKER_BASE_URL
    cfg = {k: stored.get(k, env[k]) for k in _FIELDS}
    if stored and "api_key" not in stored and _destination(cfg) != _destination(env):
        cfg["api_key"] = ""
    return dict(cfg, mode=mode, source="console" if stored else "environment")


def llm_config_public(role="attacker"):
    cfg = llm_config(role)
    key = cfg.pop("api_key")
    cfg["has_api_key"] = bool(key)
    cfg["online"] = config.provider_online(cfg["provider"], key, cfg["base_url"])
    return cfg


def set_llm_config(provider, base_url, model, api_key, api_version="", role="attacker",
                   mode="independent"):
    from urllib.parse import urlsplit, parse_qsl
    if mode != "independent":
        valid = (role == "judge" and mode in ("follow", "offline")) or (role == "fast" and mode == "follow")
        if not valid:
            raise ValueError("Invalid model mode")
        _put(_KEYS[role], {"mode": mode})
        return llm_config_public(role)
    if provider not in _ALLOWED_PROVIDERS or (role in ("judge", "fast") and provider == "offline"):
        raise ValueError("Invalid provider")
    url = base_url.strip().rstrip("/")
    if url:
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username
                or parsed.password or parsed.fragment or any(k != "api-version"
                for k, _ in parse_qsl(parsed.query, keep_blank_values=True))):
            raise ValueError("Invalid base URL or embedded credentials")
    if provider == "azure" and not url:
        raise ValueError("Azure requires a base URL")
    cfg = dict(provider=provider, base_url=url, model=model.strip(),
               api_version=api_version.strip(), mode=mode)
    old = llm_config(role)
    if provider == "offline":
        api_key = ""
    if api_key is None:
        same = old["mode"] == mode and _destination(old) == _destination(cfg)
        if not same and old["api_key"] and old["mode"] == mode:
            raise ValueError("Replace or explicitly clear the API key when changing destination")
        if not same:
            cfg["api_key"] = ""
        elif role == "judge" and old["source"] == "environment" and not (
                config.JUDGE_PROVIDER or config.JUDGE_BASE_URL or config.JUDGE_API_KEY):
            if old["api_key"]:
                raise ValueError("Enter or clear the key to create an independent configuration")
            cfg["api_key"] = ""
        elif "api_key" in _get(_KEYS[role]):
            cfg["api_key"] = old["api_key"]
    else:
        cfg["api_key"] = api_key.strip()
    _put(_KEYS[role], cfg)
    return llm_config_public(role)


def reset(role):
    with SessionLocal() as db:
        row = db.get(Setting, _KEYS[role])
        if row:
            db.delete(row)
            db.commit()
    return llm_config_public(role)
