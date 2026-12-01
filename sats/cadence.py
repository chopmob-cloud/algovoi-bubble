from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, getcontext, ROUND_FLOOR
from typing import Any

# Ensure enough precision for decimal calculations
getcontext().prec = 28


class CadenceError(ValueError):
    """Error raised for invalid cadence parameters or stale bubbles."""
    pass


@dataclass(frozen=True)
class Cadence:
    horizon_days: int
    margin: float
    epoch_days: int

    def describe(self) -> str:
        return (f"Cadence(horizon_days={self.horizon_days}, "
                f"margin={self.margin}, epoch_days={self.epoch_days})")


def _validate_int(name: str, value: Any) -> int:
    if not isinstance(value, int):
        raise CadenceError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def _validate_margin(margin: Any) -> float:
    if not isinstance(margin, (float, int)):
        raise CadenceError(f"margin must be a number, got {type(margin).__name__}")
    m = float(margin)
    if not (0.0 <= m < 1.0):
        raise CadenceError(f"margin must satisfy 0 <= margin < 1, got {m}")
    return m


def derive(*, horizon_days: int, margin: float = 0.5) -> Cadence:
    """Create a Cadence instance from horizon and margin."""
    horizon = _validate_int("horizon_days", horizon_days)
    if horizon < 1:
        raise CadenceError("horizon_days must be >= 1")
    m = _validate_margin(margin)

    # Use Decimal arithmetic to avoid floating‑point artefacts.
    h_dec = Decimal(horizon)
    m_dec = Decimal(str(m))
    one = Decimal(1)
    epoch_dec = (h_dec * (one - m_dec)).to_integral_value(rounding=ROUND_FLOOR)
    epoch = int(epoch_dec)
    if epoch < 1:
        epoch = 1

    return Cadence(horizon_days=horizon, margin=m, epoch_days=epoch)


def _check_time_params(last_refresh_day: int, today: int) -> None:
    """Validate that day numbers are non‑negative integers and non‑decreasing."""
    lr = _validate_int("last_refresh_day", last_refresh_day)
    td = _validate_int("today", today)
    if lr < 0 or td < 0:
        raise CadenceError("day numbers must be non‑negative")
    if td < lr:
        raise CadenceError("today cannot be earlier than last_refresh_day")


def due(*, last_refresh_day: int, today: int, cadence: Cadence) -> bool:
    """Return True if today is exactly the deadline day."""
    _check_time_params(last_refresh_day, today)
    deadline = last_refresh_day + cadence.epoch_days
    return today == deadline


def overdue(*, last_refresh_day: int, today: int, cadence: Cadence) -> int:
    """Return number of days past the deadline (0 if not overdue)."""
    _check_time_params(last_refresh_day, today)
    deadline = last_refresh_day + cadence.epoch_days
    if today <= deadline:
        return 0
    return today - deadline


def refuse_if_stale(*, last_refresh_day: int, today: int, cadence: Cadence) -> None:
    """Raise CadenceError if the bubble is stale (past deadline)."""
    days_over = overdue(last_refresh_day=last_refresh_day, today=today, cadence=cadence)
    if days_over > 0:
        raise CadenceError(
            f"stale bubble: epoch length {cadence.epoch_days} days, "
            f"{days_over} days past deadline"
        )
