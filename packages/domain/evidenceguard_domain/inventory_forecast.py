"""Leakage-free modest demand models for a complete, daily, single-SKU/site series.

MAE is in units, tolerates zero-demand days, and can be related to uncovered demand. It does
not encode asymmetric stockout/overstock costs; report unmet units alongside it.
"""

from dataclasses import dataclass
from datetime import date, timedelta
from fractions import Fraction
from itertools import pairwise
from typing import Literal

ModelName = Literal["seasonal-naive-v1", "weekday-mean-v1"]


@dataclass(frozen=True)
class DailyDemand:
    day: date
    units: int


def _validate(history: tuple[DailyDemand, ...]) -> None:
    if len(history) < 7 or any(type(d.units) is not int or d.units < 0 for d in history):
        raise ValueError("invalid_demand_history")
    if any(b.day != a.day + timedelta(days=1) for a, b in pairwise(history)):
        raise ValueError("incomplete_daily_series")


def forecast(
    series: tuple[DailyDemand, ...], cutoff: date, horizon: int, model: ModelName
) -> tuple[int, ...]:
    history = tuple(d for d in series if d.day <= cutoff)
    _validate(history)
    if history[-1].day != cutoff or not 1 <= horizon <= 365:
        raise ValueError("invalid_forecast_cutoff_or_horizon")
    predictions = []
    for n in range(horizon):
        target = cutoff + timedelta(days=n + 1)
        same_weekday = [d.units for d in history if d.day.weekday() == target.weekday()]
        if model == "seasonal-naive-v1":
            value = same_weekday[-1]
        elif model == "weekday-mean-v1":
            # Training-only weekday averages. Integer round-half-up; never sees future days.
            mean = Fraction(sum(same_weekday), len(same_weekday))
            value = (mean.numerator * 2 + mean.denominator) // (mean.denominator * 2)
        else:
            raise ValueError("unknown_model")
        predictions.append(value)
    return tuple(predictions)


@dataclass(frozen=True)
class Backtest:
    selected: ModelName
    baseline_mae: Fraction
    candidate_mae: Fraction
    baseline_uncovered_units: int
    candidate_uncovered_units: int
    folds: int


def backtest(series: tuple[DailyDemand, ...], horizon: int = 7) -> Backtest:
    _validate(series)
    if not 1 <= horizon <= 28 or len(series) < 28 + horizon:
        raise ValueError("insufficient_backtest_history")
    baseline_errors: list[int] = []
    candidate_errors: list[int] = []
    baseline_uncovered = candidate_uncovered = folds = 0
    for start in range(28, len(series) - horizon + 1, horizon):
        cutoff = series[start - 1].day
        actual = tuple(d.units for d in series[start : start + horizon])
        baseline = forecast(series, cutoff, horizon, "seasonal-naive-v1")
        candidate = forecast(series, cutoff, horizon, "weekday-mean-v1")
        baseline_errors.extend(abs(a - p) for a, p in zip(actual, baseline, strict=True))
        candidate_errors.extend(abs(a - p) for a, p in zip(actual, candidate, strict=True))
        # Zero starting stock/buffer, one delivery before each fold: illustrative exposure.
        baseline_uncovered += max(0, sum(actual) - sum(baseline))
        candidate_uncovered += max(0, sum(actual) - sum(candidate))
        folds += 1
    base = Fraction(sum(baseline_errors), len(baseline_errors))
    cand = Fraction(sum(candidate_errors), len(candidate_errors))
    return Backtest(
        "weekday-mean-v1" if cand < base else "seasonal-naive-v1",
        base,
        cand,
        baseline_uncovered,
        candidate_uncovered,
        folds,
    )
