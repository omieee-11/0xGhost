"""Authorization scope checks shared by the CLI and dashboard."""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse


ALLOWLIST_ENV = "OXGHOST_ALLOWED_TARGETS"


def _host(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError("target must not be empty")
    if "://" not in raw:
        try:
            return ipaddress.ip_address(raw).compressed.lower()
        except ValueError:
            pass

    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("only HTTP and HTTPS target URLs are supported")
    if parsed.username or parsed.password:
        raise ValueError("target URLs must not contain credentials")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("target must be a hostname or IP address")

    try:
        return ipaddress.ip_address(hostname).compressed.lower()
    except ValueError:
        try:
            return hostname.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError as exc:
            raise ValueError("target contains an invalid hostname") from exc


def allowed_targets() -> list[str]:
    """Return normalized hosts from OXGHOST_ALLOWED_TARGETS."""
    configured = os.environ.get(ALLOWLIST_ENV, "")
    entries = [item.strip() for item in configured.split(",") if item.strip()]
    if not entries:
        return []
    return [_host(item) for item in entries]


def assert_authorized_target(target: str) -> str:
    """Require a target to be explicitly listed or beneath an allowed domain."""
    target_host = _host(target)
    scope = allowed_targets()
    if not scope:
        raise PermissionError(
            f"scanning is disabled; set {ALLOWLIST_ENV} to explicitly authorized hostnames"
        )

    for allowed_host in scope:
        try:
            ipaddress.ip_address(allowed_host)
            is_ip = True
        except ValueError:
            is_ip = False

        if target_host == allowed_host or (
            not is_ip and target_host.endswith(f".{allowed_host}")
        ):
            return target_host

    raise PermissionError(f"target {target_host!r} is outside the configured authorization scope")
