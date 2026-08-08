"""Typed operator policy used by analysis and capture safeguards."""

from __future__ import annotations

from datetime import datetime
from typing import List, Set

from pydantic import Field, field_validator

from drift.models import StrictModel


class MaintenanceWindow(StrictModel):
    start: datetime
    end: datetime

    @field_validator("start", "end")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        """Reject ambiguous policy timestamps that could misclassify evidence."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("maintenance window must be timezone-aware")
        return value


class AnalysisConfig(StrictModel):
    expected_authors: Set[str] = Field(default_factory=set)
    maintenance_windows: List[MaintenanceWindow] = Field(default_factory=list)
    working_hour_start: int = Field(default=8, ge=0, le=23)
    working_hour_end: int = Field(default=18, ge=1, le=24)
    silent_growth_percent: float = Field(default=20.0, ge=0)
