"""Places on a map: every location a scan found gets coordinates and an OpenStreetMap link.

- companies: the registered address (or the coordinates the register publishes), else the seat
- people: the --location hint and locations stated on their profiles (city level)
- IPs: ipinfo's approximate geolocation

People's home addresses are never collected, so a person is never placed more precisely than the city
their profiles or the analyst name.
"""

from __future__ import annotations

from typing import AsyncIterator

from echoint.core.geo import COUNTRY_NAMES, GeoCache, geocode, osm_url, parse_coords
from echoint.core.http import DEFAULT_UA, SourceError
from echoint.core.models import Finding, Kind, Relation, TargetType
from echoint.modules.base import Context, Module, register


@register
class Geolocate(Module):
    name = "geolocate"
    description = ("OpenStreetMap (free): coordinates and map links for every place found - companies' registered "
                   "addresses, profile locations, the --location hint, IP geolocation")
    targets = tuple(TargetType)
    category = "enrichment"
    stage = 5   # after every module that can find a place
    timeout = 180
    rate_limits = {"nominatim.openstreetmap.org": 1.1}   # Nominatim policy: at most 1 request a second
    MAX_LOOKUPS = 12

    def places(self, target: str, ctx: Context) -> list[dict]:
        out: dict[str, dict] = {}

        def add(value: str, **place) -> None:
            value = " ".join(str(value or "").split()).strip(" ,")
            if value and value.lower() not in out:
                out[value.lower()] = {"value": value, **place}

        for f in ctx.results.of_kind(Kind.ORGANIZATION):
            if f.target is not None:
                continue
            d = f.data
            country = COUNTRY_NAMES.get(str(d.get("jurisdiction") or "").lower(), "")
            coords = parse_coords(f"{d.get('lat')},{d.get('lon')}") if d.get("lat") and d.get("lon") else None
            source = d.get("context") or "register"
            if d.get("address"):
                address = d["address"] if not country or country.lower() in d["address"].lower() else \
                    f"{d['address']}, {country}"
                add(address, coords=coords, precision="address", owner=("organization", f.value), conf="high",
                    evidence=f"registered address ({source})")
            elif d.get("city") or d.get("seat"):
                place = d.get("city") or d.get("seat")
                add(f"{place}, {country}" if country else place, coords=coords, precision="city",
                    owner=("organization", f.value), conf="high", evidence=f"registered seat ({source})")
        if ctx.target_type is TargetType.PERSON and ctx.options.person.location:
            add(ctx.options.person.location, precision="city", owner=("person", target), conf="high",
                evidence="location given by the analyst")
        for f in ctx.results.of_kind(Kind.LOCATION):
            add(f.value, precision="city", owner=None)
        for f in ctx.results.of_kind(Kind.NETWORK):
            coords = parse_coords(f.data.get("location"))
            if coords and f.data.get("ip"):
                where = ", ".join(x for x in (f.data.get("city"), f.data.get("region"), f.data.get("country")) if x)
                add(where or f.data["location"], coords=coords, precision="city", owner=("ip", f.data["ip"]),
                    conf="medium", evidence="IP geolocation (ipinfo.io, approximate)")
        return list(out.values())

    async def run(self, target: str, ctx: Context) -> AsyncIterator[Finding | Relation]:
        from echoint.core.budget import state_dir

        places = self.places(target, ctx)
        if not places:
            return
        cache = GeoCache(state_dir(ctx.config.settings))
        lookups = skipped = 0
        for p in places:
            if p.get("coords"):
                lat, lon = p["coords"]
                result = {"lat": lat, "lon": lon, "precision": p["precision"], "display_name": "", "osm": ""}
            else:
                cached, result = cache.get(p["value"])
                if not cached:
                    if lookups >= self.MAX_LOOKUPS:
                        skipped += 1
                        continue
                    lookups += 1
                    try:
                        result = await geocode(ctx.http, p["value"], cache, DEFAULT_UA)
                    except SourceError as exc:
                        self.note(f"geocoding stopped: {exc}")
                        break
            if not result:
                self.note(f"no map match for '{p['value']}'")
                continue
            # a person's place stays at city level even if the text happened to match a building
            precision = result["precision"] if p["precision"] == "address" else (
                "city" if result["precision"] in ("address", "street") else result["precision"])
            yield self.F(Kind.LOCATION, p["value"], {k: v for k, v in {
                "lat": round(result["lat"], 6), "lon": round(result["lon"], 6), "precision": precision,
                "osm_url": osm_url(result["lat"], result["lon"], precision), "osm_object": result.get("osm"),
                "display_name": result.get("display_name"), "geocoded_by": "" if p.get("coords") else
                "OpenStreetMap Nominatim (best match)", "context": p.get("evidence", "")}.items() if v})
            if p.get("owner"):
                yield self.R(p["owner"], "located_in", ("location", p["value"]), p["conf"], p["evidence"])
        if skipped:
            self.note(f"{skipped} place(s) not geocoded (at most {self.MAX_LOOKUPS} lookups per scan)")
