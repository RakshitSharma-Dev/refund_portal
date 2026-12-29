"""Small shared formatting and time helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
SUPPORTED_CURRENCIES = ("USD", "INR", "EUR")


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().strftime(ISO_FORMAT)


def cutoff_iso(seconds: int) -> str:
    return (utc_now() - timedelta(seconds=seconds)).strftime(ISO_FORMAT)


def format_money(amount_minor: int, currency: str) -> str:
    """Format integer minor units without floating point."""
    amount_minor = int(amount_minor)
    sign = "-" if amount_minor < 0 else ""
    major, minor = divmod(abs(amount_minor), 100)
    return f"{sign}{currency} {major:,}.{minor:02d}"


def format_timestamp(value: str | None) -> str:
    if not value:
        return "-"
    try:
        parsed = datetime.strptime(value, ISO_FORMAT)
    except (TypeError, ValueError):
        return str(value)
    return parsed.strftime("%Y-%m-%d %H:%M UTC")


def short_id(value: str, length: int = 8) -> str:
    return str(value)[:length]
