import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_TTL = timedelta(hours=24)
HTTP_TIMEOUT = 30.0


class KevEnricher:
    def __init__(
        self,
        cache_path: Path,
        ttl: timedelta = DEFAULT_TTL,
        force_refresh: bool = False,
    ) -> None:
        self.cache_path = cache_path
        self.ttl = ttl
        self.force_refresh = force_refresh
        self._index: dict[str, dict[str, Any]] | None = None

    def get(self, cve_id: str) -> tuple[bool, str | None, bool]:
        index = self._load()
        entry = index.get(cve_id.upper())
        if entry is None:
            return (False, None, False)
        ransomware = str(entry.get("knownRansomwareCampaignUse", "Unknown")).lower()
        return (True, entry.get("dueDate"), ransomware == "known")

    def _load(self) -> dict[str, dict[str, Any]]:
        if self._index is not None:
            return self._index
        if not self.force_refresh and self._cache_is_fresh():
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        else:
            data = self._fetch()
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(data), encoding="utf-8")
        self._index = {
            entry["cveID"].upper(): entry
            for entry in data.get("vulnerabilities", [])
            if isinstance(entry, dict) and "cveID" in entry
        }
        return self._index

    def _cache_is_fresh(self) -> bool:
        if not self.cache_path.exists():
            return False
        mtime = datetime.fromtimestamp(self.cache_path.stat().st_mtime, tz=UTC)
        return datetime.now(tz=UTC) - mtime < self.ttl

    def _fetch(self) -> dict[str, Any]:
        with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
            resp = client.get(KEV_URL)
            resp.raise_for_status()
            return resp.json()
