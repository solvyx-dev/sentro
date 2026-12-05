"""Package reputation: age, release history and download volume.

Used to reduce noise for established packages (trust factor) and by the
metadata / typosquatting / dependency-confusion scanners. Reputation never
hides a DANGER finding — see ScanReport.risk_score.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional


@dataclass(frozen=True)
class Reputation:
    age_days: Optional[int]
    release_count: int
    downloads_last_month: Optional[int]

    @property
    def established(self) -> bool:
        """A package with a long public history that many people install."""
        age = self.age_days or 0
        if self.downloads_last_month is not None:
            return self.downloads_last_month >= 50_000 and age >= 180
        # Download stats unavailable (pypistats is rate limited / down):
        # fall back to release history.
        return age >= 730 and self.release_count >= 15

    @property
    def is_new(self) -> bool:
        return self.age_days is not None and self.age_days < 90

    @property
    def trust_factor(self) -> float:
        """Multiplier applied to non-DANGER findings (1.0 = no reduction)."""
        age = self.age_days
        if age is None:
            return 1.0
        dl = self.downloads_last_month
        if dl is not None:
            if dl > 50_000 and age > 365:
                return 0.25
            if dl > 10_000 and age > 90:
                return 0.5
            if dl > 1_000 and age > 30:
                return 0.75
            return 1.0
        releases = self.release_count
        if age > 3 * 365 and releases >= 30:
            return 0.25
        if age > 2 * 365 and releases >= 15:
            return 0.5
        if age > 365 and releases >= 5:
            return 0.75
        return 1.0


def first_upload(pypi_data: dict) -> Optional[datetime]:
    times: list[datetime] = []
    for files in (pypi_data.get("releases") or {}).values():
        for file_info in files:
            raw = file_info.get("upload_time_iso_8601") or file_info.get("upload_time")
            if not raw:
                continue
            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
            times.append(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))
    return min(times) if times else None


def package_age_days(pypi_data: dict) -> Optional[int]:
    oldest = first_upload(pypi_data)
    if oldest is None:
        return None
    return (datetime.now(tz=timezone.utc) - oldest).days


def release_count(pypi_data: dict) -> int:
    """Number of versions that actually have uploaded files."""
    return sum(1 for files in (pypi_data.get("releases") or {}).values() if files)


def compute_reputation(pypi_data: dict, download_stats: Optional[dict]) -> Reputation:
    last_month = (download_stats or {}).get("last_month")
    return Reputation(
        age_days=package_age_days(pypi_data),
        release_count=release_count(pypi_data),
        downloads_last_month=last_month if isinstance(last_month, int) else None,
    )
