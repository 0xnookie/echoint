"""Target detection and normalisation."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from echoint.core.models import TargetType

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,63}$")
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class TargetError(ValueError):
    pass


# Used only to disambiguate auto-detection ("jane.doe" is a username, "jane.dev" a domain).
# Any 2-letter TLD counts as a ccTLD; `echoint domain` accepts every syntactically valid domain.
COMMON_TLDS = set("""
com net org info biz edu gov mil int arpa io ai app dev cloud tech online site xyz shop store blog news media
art design agency studio digital network systems solutions services email page link live life world today
space website club pro name mobi asia tel travel jobs museum aero coop cat post onion local top icu vip work
tools team zone group company center global international expert consulting finance capital money bank
insurance legal law health care clinic dental fitness academy school university college education training
church love family fun games game play video tv film photo photos pics gallery music radio events social
chat community support help host hosting domains software codes engineering technology computer security
directory guide wiki land city town country berlin hamburg koeln nrw bayern london paris nyc tokyo amsterdam
wien swiss eus gal scot wales cymru africa lat moe ninja rocks guru tips red blue pink green black gold
auto car cars bike taxi fashion clothing shoes jewelry beauty hair makeup food restaurant cafe pizza bar pub
coffee wine beer farm garden house homes realestate properties property rent estate build construction
plumbing energy solar green eco bio organic market markets sale deals discount shopping trade exchange
crypto web3 microsoft google apple amazon aws azure
""".split())


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    value = value.lower().rstrip(".")
    if len(value) > 253 or "." not in value:
        return False
    labels = value.split(".")
    if not all(LABEL_RE.match(lbl) for lbl in labels):
        return False
    tld = labels[-1]
    return tld.isalpha() or tld.startswith("xn--")


def is_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value))


def normalize_domain(value: str) -> str:
    value = value.strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    else:
        value = value.split("/", 1)[0]
        if value.count(":") == 1:  # host:port
            value = value.split(":", 1)[0]
    value = value.lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return value


def detect(value: str) -> TargetType:
    value = value.strip()
    if not value:
        raise TargetError("empty target")
    if is_email(value):
        return TargetType.EMAIL
    if is_ip(value):
        return TargetType.IP
    if "://" in value or is_domain(normalize_domain(value)):
        host = normalize_domain(value)
        if is_domain(host):
            tld = host.rsplit(".", 1)[-1]
            plausible = len(tld) == 2 or tld in COMMON_TLDS or tld.startswith("xn--") or "://" in value
            if plausible or not USERNAME_RE.match(value.lstrip("@")) or host.count(".") > 1:
                return TargetType.DOMAIN
    if USERNAME_RE.match(value.lstrip("@")):
        return TargetType.USERNAME
    if is_person_name(value):
        return TargetType.PERSON
    raise TargetError(f"could not determine target type for {value!r}")


PERSON_RE = re.compile(r"^[^\W\d_][^\W\d_'’.\-]*(?:[ '’.\-]+[^\W\d_][^\W\d_'’.\-]*)+\.?$", re.UNICODE)


def is_person_name(value: str) -> bool:
    value = " ".join(value.split())
    return bool(PERSON_RE.match(value)) and " " in value and len(value) <= 100


def normalize(value: str, ttype: TargetType) -> str:
    value = value.strip()
    if ttype is TargetType.DOMAIN:
        out = normalize_domain(value)
        if not is_domain(out):
            raise TargetError(f"invalid domain: {value!r}")
        return out
    if ttype is TargetType.EMAIL:
        if not is_email(value):
            raise TargetError(f"invalid email address: {value!r}")
        return value.lower()
    if ttype is TargetType.IP:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise TargetError(f"invalid IP address: {value!r}") from exc
    if ttype is TargetType.USERNAME:
        value = value.lstrip("@")
        if not USERNAME_RE.match(value):
            raise TargetError(f"invalid username: {value!r} (allowed: letters, digits, . _ -)")
        return value
    if ttype is TargetType.PERSON:
        value = " ".join(value.split())
        if not is_person_name(value):
            raise TargetError(f"invalid person name: {value!r} (use 'First Last', letters only)")
        return value
    if ttype is TargetType.ORGANIZATION:
        value = " ".join(value.split())
        if len(value) < 2 or len(value) > 200 or not re.search(r"[^\W\d_]", value):
            raise TargetError(f"invalid company name: {value!r}")
        return value
    raise TargetError(f"unsupported target type {ttype}")
