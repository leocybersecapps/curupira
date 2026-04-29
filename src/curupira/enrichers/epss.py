from collections.abc import Iterable

import httpx

EPSS_API = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100
HTTP_TIMEOUT = 30.0


class EpssEnricher:
    def __init__(self) -> None:
        self._cache: dict[str, tuple[float, float]] = {}

    def fetch(self, cve_ids: Iterable[str]) -> None:
        unique = sorted({c.upper() for c in cve_ids if c.upper() not in self._cache})
        if not unique:
            return
        with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
            for start in range(0, len(unique), BATCH_SIZE):
                batch = unique[start : start + BATCH_SIZE]
                resp = client.get(EPSS_API, params={"cve": ",".join(batch)})
                resp.raise_for_status()
                payload = resp.json()
                for entry in payload.get("data", []):
                    cve = str(entry.get("cve", "")).upper()
                    if not cve:
                        continue
                    try:
                        self._cache[cve] = (
                            float(entry["epss"]),
                            float(entry["percentile"]),
                        )
                    except (KeyError, TypeError, ValueError):
                        continue

    def get(self, cve_id: str) -> tuple[float | None, float | None]:
        entry = self._cache.get(cve_id.upper())
        if entry is None:
            return (None, None)
        return entry
