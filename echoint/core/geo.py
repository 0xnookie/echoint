"""OpenStreetMap: map links for coordinates, and geocoding of places and company addresses via Nominatim.

Nominatim's usage policy asks for at most one request a second, an identifying User-Agent and cached
results; ECHOINT keeps a 90-day cache next to its other state and caps lookups per scan.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

NOMINATIM = "https://nominatim.openstreetmap.org/search"
CACHE_DAYS = 90

COUNTRY_NAMES = {
    "de": "Germany", "at": "Austria", "ch": "Switzerland", "li": "Liechtenstein", "fr": "France", "no": "Norway",
    "fi": "Finland", "cz": "Czechia", "sk": "Slovakia", "nl": "Netherlands", "be": "Belgium", "lu": "Luxembourg",
    "gb": "United Kingdom", "ie": "Ireland", "dk": "Denmark", "se": "Sweden", "it": "Italy", "es": "Spain",
    "pl": "Poland", "us": "United States",
}
_ZOOM = {"address": 18, "street": 16, "city": 12, "region": 8, "country": 5}


def osm_url(lat: float, lon: float, precision: str = "city") -> str:
    """OpenStreetMap link with a marker: an address opens at street level, a city at city level."""
    zoom = _ZOOM.get(precision, 12)
    return f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map={zoom}/{lat:.5f}/{lon:.5f}"


def parse_coords(text: Any) -> tuple[float, float] | None:
    """'52.5200,13.4050' (ipinfo 'loc', French register 'coordonnees') -> (52.52, 13.405)."""
    try:
        lat, lon = (float(x) for x in str(text).split(",")[:2])
    except (TypeError, ValueError):
        return None
    return (lat, lon) if -90 <= lat <= 90 and -180 <= lon <= 180 else None


def precision_of(result: dict) -> str:
    """How exact a Nominatim match is: address, street, city, region or country."""
    kind = str(result.get("addresstype") or result.get("type") or "").lower()
    if kind in ("house", "building", "amenity", "office", "shop", "company", "commercial", "industrial", "place"):
        return "address"
    if kind in ("road", "street", "residential", "pedestrian"):
        return "street"
    if kind in ("country",):
        return "country"
    if kind in ("state", "county", "region", "province", "state_district"):
        return "region"
    return "city"


class GeoCache:
    """Geocoding results by query, kept for 90 days (a failed lookup is remembered too)."""

    def __init__(self, directory: Path | None) -> None:
        self.path = directory / "geocode-cache.json" if directory else None
        self.data: dict[str, dict] = {}
        if self.path:
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.data = {}

    @staticmethod
    def key(query: str) -> str:
        return " ".join(query.lower().split())

    def get(self, query: str) -> tuple[bool, dict | None]:
        hit = self.data.get(self.key(query))
        if not hit or time.time() - hit.get("t", 0) > CACHE_DAYS * 86400:
            return False, None
        return True, hit.get("r")

    def put(self, query: str, result: dict | None) -> None:
        self.data[self.key(query)] = {"t": time.time(), "r": result}
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            self.path = None   # read-only state folder: keep caching in memory


async def geocode(http, query: str, cache: GeoCache, user_agent: str) -> dict | None:
    """{lat, lon, display_name, precision, osm} for the best match of *query*, or None."""
    cached, result = cache.get(query)
    if cached:
        return result
    data = await http.get_json(NOMINATIM, params={"q": query, "format": "jsonv2", "limit": 1},
                               headers={"User-Agent": user_agent, "Accept-Language": "en"})
    best = data[0] if isinstance(data, list) and data else None
    result = None
    if best and best.get("lat") and best.get("lon"):
        result = {"lat": float(best["lat"]), "lon": float(best["lon"]), "display_name": best.get("display_name", ""),
                  "precision": precision_of(best),
                  "osm": f"https://www.openstreetmap.org/{best.get('osm_type')}/{best.get('osm_id')}"
                  if best.get("osm_type") and best.get("osm_id") else ""}
    cache.put(query, result)
    return result
