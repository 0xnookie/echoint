"""Germany's common register portal, handelsregister.de: its forms, result rows and the structured register
content (SI), an XJustiz XML extract.

The portal has no API. A lookup is the same sequence of form posts a browser makes: open a session, switch
to the advanced search, submit the search form, and (optionally) click the SI link of a result row. JSF
element ids change between sessions, so forms and links are always read from the live page.

The SI extract names people with birth dates and home addresses; only names and roles are kept.
"""

from __future__ import annotations

import html as _html
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html.parser import HTMLParser

BASE = "https://www.handelsregister.de"
KEYWORD_MODES = {"all": "1", "any": "2", "exact": "3"}
_REG_NUM_RE = re.compile(r"\b(HRA|HRB|GnR|PR|VR|GsR)\s*(\d{1,7}(?:\s?[A-Z]{1,2})?)(?![\w])")


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: dict[str, dict] = {}
        self._form: dict | None = None
        self._select: list | None = None     # [name, selected value, first value, options]
        self._option: list | None = None     # [value, text]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            name = a.get("name") or a.get("id") or f"form{len(self.forms)}"
            self._form = self.forms[name] = {"action": a.get("action", ""), "fields": [], "submits": [], "selects": {}}
            return
        if self._form is None:
            return
        name = a.get("name")
        if tag == "input" and name:
            kind = (a.get("type") or "text").lower()
            if kind in ("submit", "image", "button"):
                self._form["submits"].append((name, a.get("value", "")))
            elif kind in ("checkbox", "radio"):
                if "checked" in a:
                    self._form["fields"].append((name, a.get("value") or "on"))
            else:
                self._form["fields"].append((name, a.get("value", "")))
        elif tag == "button" and name and (a.get("type") or "submit").lower() == "submit":
            self._form["submits"].append((name, a.get("value", "")))
        elif tag == "select" and name:
            self._select = [name, None, None, []]
        elif tag == "option" and self._select is not None:
            value = a.get("value", "")
            if self._select[2] is None:
                self._select[2] = value
            if "selected" in a:
                self._select[1] = value
            self._option = [value, ""]
        elif tag == "textarea" and name:
            self._form["fields"].append((name, ""))

    def handle_data(self, data: str) -> None:
        if self._option is not None:
            self._option[1] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "option" and self._select is not None and self._option is not None:
            self._select[3].append((self._option[0], " ".join(self._option[1].split())))
            self._option = None
        elif tag == "select" and self._select is not None and self._form is not None:
            name, chosen, first, options = self._select
            self._form["fields"].append((name, chosen if chosen is not None else (first or "")))
            self._form["selects"][name] = options
            self._select = None
        elif tag == "form":
            self._form = None


def parse_forms(page: str) -> dict[str, dict]:
    """{form name: {"action", "fields": [(name, value)], "submits": [(name, value)], "selects": {name: options}}}"""
    parser = _FormParser()
    parser.feed(page)
    return parser.forms


def form_data(form: dict, **overrides: str) -> dict[str, str]:
    """The fields a browser would post for *form*, with *overrides* applied."""
    data: dict[str, str] = {}
    for name, value in form["fields"]:
        data.setdefault(name, value)
    data.update(overrides)
    return data


def portal_error(page: str) -> str:
    """The portal's error message on an error page ('Errorcode: A 450'), else ''."""
    m = re.search(r"Errorcode:\s*([A-Z]\s?\d{2,4})", page)
    if not m:
        return ""
    text = re.sub(r"\s+", " ", _html.unescape(re.sub(r"<[^>]+>", " ", page)))
    why = re.search(r"((?:Der Abruf|Die Suche|Ihre Anfrage|Es ist ein Fehler)[^.]{0,140}\.)", text)
    return f"{why.group(1) if why else 'portal error'} (Errorcode {m.group(1)})"


@dataclass
class Hit:
    row: int
    name: str
    court: str          # "Amtsgericht München"
    register: str       # "HRB 6684"
    state: str          # "Bayern"
    seat: str           # "Berlin und München"
    status: str         # "aktuell", "gelöscht", ...
    documents: dict[str, tuple[str, dict[str, str]]] = field(default_factory=dict)  # label -> (link id, params)

    @property
    def active(self) -> bool:
        return "aktuell" in self.status.lower() or "currently" in self.status.lower()


def _text(fragment: str) -> str:
    return " ".join(_html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def parse_results(page: str) -> list[Hit]:
    """Rows of the search result table."""
    starts = [(m.start(), int(m.group(1))) for m in re.finditer(r'<tr[^>]*\bdata-ri="(\d+)"', page)]
    hits: list[Hit] = []
    for i, (pos, row) in enumerate(starts):
        seg = page[pos:starts[i + 1][0] if i + 1 < len(starts) else len(page)]
        head = re.search(r'<td[^>]*fontTableNameSize[^>]*>(.*?)</td>', seg, re.S)
        bold = re.search(r'<span[^>]*fontWeightBold[^>]*>(.*?)</span>', head.group(1), re.S) if head else None
        court_reg = _text(bold.group(1)) if bold else ""
        state = _text(head.group(1).split("<span", 1)[0]) if head else ""
        reg = _REG_NUM_RE.search(court_reg)
        name = re.search(r'<span[^>]*marginLeft20[^>]*>(.*?)</span>', seg, re.S)
        seat = re.search(r'sitzSuchErgebnisse[^>]*>\s*<span[^>]*>(.*?)</span>', seg, re.S)
        vertical = [_text(v) for v in re.findall(r'<span[^>]*verticalText[^>]*>(.*?)</span>', seg, re.S)]
        status = vertical[1] if len(vertical) > 1 else ""
        docs: dict[str, tuple[str, dict[str, str]]] = {}
        for link_id, attrs, label in re.findall(
                rf'<a id="(ergebnissForm:selectedSuchErgebnisFormTable:{row}:[^"]+)"([^>]*)>\s*<span[^>]*>([^<]+)</span>',
                seg):
            extra: dict[str, str] = {}
            prop = re.search(r"'property':'([^']*)'", _html.unescape(attrs))
            if prop:
                extra = {"property": prop.group(1), "property2": ""}
            docs[_html.unescape(label).strip()] = (link_id, extra)
        hits.append(Hit(row=row, name=_text(name.group(1)) if name else "",
                        court=court_reg[:reg.start()].strip() if reg else court_reg,
                        register=f"{reg.group(1)} {reg.group(2).strip()}" if reg else "",
                        state=state, seat=_text(seat.group(1)) if seat else "", status=status, documents=docs))
    return hits


def _court_key(text: str) -> str:
    from echoint.core.names import translit

    text = re.sub(r"\b(?:Amtsgericht|Registergericht|AG)\b", " ", text)
    return " ".join(re.sub(r"[^a-z0-9()]+", " ", translit(text).lower()).split())


def court_option(options: list[tuple[str, str]], court: str) -> str:
    """The register-court option value for a court named in an imprint ('Amtsgericht München' -> 'D2601').

    'Amtsgericht Charlottenburg' and 'Amtsgericht Berlin-Charlottenburg' both match 'Berlin (Charlottenburg)'.
    """
    want = _court_key(court)
    if not want:
        return ""
    labelled = [(v, _court_key(label)) for v, label in options if v]
    for value, key in labelled:
        if key.replace("(", "").replace(")", "") == want:
            return value
    for value, key in labelled:
        m = re.fullmatch(r"(.+?) \((.+)\)", key)
        if m and (m.group(2) == want or want in (f"{m.group(1)} {m.group(2)}", m.group(2))):
            return value
    return ""


def split_register(register: str) -> tuple[str, str]:
    """'HRB 6684' -> ('HRB', '6684'); 'HRB 261478 B' -> ('HRB', '261478')."""
    m = _REG_NUM_RE.search(register or "")
    return (m.group(1), re.match(r"\d+", m.group(2)).group(0)) if m else ("", "")


# -- structured register content (SI, XJustiz nachricht.reg.0400003) ------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _first(el: ET.Element | None, *path: str) -> ET.Element | None:
    """First descendant following *path* (local names, each step at any depth)."""
    for step in path:
        if el is None:
            return None
        el = next((d for d in el.iter() if d is not el and _local(d.tag) == step), None)
    return el


def _val(el: ET.Element | None, *path: str) -> str:
    found = _first(el, *path) if path else el
    if found is None:
        return ""
    return " ".join("".join(found.itertext()).split())


def _code(el: ET.Element | None) -> str:
    """Readable value of an XJustiz code element: its name when given, else the code."""
    if el is None:
        return ""
    return _val(el, "name") or _val(el, "code") or _val(el)


def _refs(el: ET.Element | None) -> set[str]:
    if el is None:
        return set()
    return {_val(d) for d in el.iter() if _local(d.tag) == "ref.rollennummer" and _val(d)}


# XJustiz code list GDS.Rollenbezeichnung 3.6: the roles a register entry names
ROLE_CODES = {
    "085": "Geschäftsführende(r) Gesellschafter(in)", "086": "Geschäftsführer(in)", "088": "Gesetzliche(r) Vertreter(in)",
    "095": "Inhaber(in) der Firma", "107": "Liquidator(in)", "152": "Sonstige(r) Vertreter(in)", "194": "Vorstand",
    "225": "Vertretungsberechtigte(r)", "227": "Vertreter(in)", "243": "Anteilsinhaber(in)", "246": "Gesellschafter(in)",
    "251": "Partner(in)", "252": "Persönlich haftende(r) Gesellschafter(in)", "262": "Abwickler(in)",
    "264": "Aufsichtsrat (-rätin)", "265": "Besondere(r) Vertreter(in) nach § 30 BGB",
    "268": "Geschäftsführende(r) Direktor(in)", "269": "Geschäftsleiter(in)", "274": "Inhaber(in)",
    "275": "Kommanditist(in)", "277": "Mitglied des Leitungsorgans", "278": "Mitglied EWIV",
    "280": "Nachtragsabwickler(in)", "281": "Nachtragsliquidator(in)", "282": "Notgeschäftsführer(in)",
    "283": "Notliquidator(in)", "284": "Notvorstand", "285": "Prokurist(in)",
    "290": "Ständige(r) Vertreter(in) für die Zweigniederlassung", "294": "Vorstandsvorsitzende(r)",
    "315": "Aufsichtsratsvorsitzende(r)", "328": "Sonstige(r) organschaftliche(r) Vertreter(in) HRB",
    "332": "Vertreter(in) des persönlich haftenden Gesellschafters", "335": "Mitglied VR",
}
# the company itself, the court, merger and conversion parties: never officers
NOT_OFFICERS = {"263", "287", "288", "291", "320", "359", "399"}
# XUnternehmen code list Rechtsformen 2.2 (the common forms)
LEGAL_FORMS = {
    "111100": "OHG", "112100": "KG", "112211": "GmbH & Co. KG", "112212": "UG (haftungsbeschränkt) & Co. KG",
    "112221": "AG & Co. KG", "112222": "SE & Co. KG", "113000": "EWIV", "131000": "PartG", "211000": "e.V.",
    "221110": "GmbH", "221120": "gGmbH", "221200": "UG (haftungsbeschränkt)", "222110": "AG", "222120": "InvAG",
    "222200": "SE", "223100": "KGaA", "223211": "GmbH & Co. KGaA", "223221": "AG & Co. KGaA",
    "223222": "SE & Co. KGaA", "251000": "eG", "252000": "SCE",
}


def _participant_name(part: ET.Element) -> tuple[str, str]:
    """(name, 'person'|'organization') of a participant; a person by first given name and surname."""
    person = _first(part, "natuerlichePerson")
    if person is not None:
        given = _val(person, "vollerName", "vorname").split()
        name = " ".join(x for x in (given[0] if given else "", _val(person, "vollerName", "namensvorsatz"),
                                    _val(person, "vollerName", "nachname")) if x)
        return name, "person"
    org = _first(part, "organisation")
    if org is not None:
        return _val(org, "bezeichnung.aktuell"), "organization"
    return "", ""


def parse_si(data: bytes | str) -> dict:
    """Company facts and registered people from an SI extract. Raises ValueError for anything not XML.

    The company is the participant the extract names as 'betroffenerRechtstraeger' (role 287); people are
    the other participants, by their role code. Birth dates and addresses are never read.
    """
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"not an SI extract: {exc}") from exc
    base = _first(root, "basisdatenRegister")
    parts = [d for d in root.iter() if _local(d.tag) == "beteiligung"]

    def number(part: ET.Element) -> str:
        return _val(part, "rolle", "rollennummer")

    def code(part: ET.Element) -> str:
        return _val(part, "rolle", "rollenbezeichnung", "code")

    subject = _val(root, "betroffenerRechtstraeger", "ref.rollennummer")
    entity = next((p for p in parts if subject and number(p) == subject), None)
    if entity is None:
        entity = next((p for p in parts if code(p) == "287"), None)
    company = _first(entity, "organisation") if entity is not None else _first(base, "rechtstraeger")
    form = _val(company, "rechtsform", "code") or _val(company, "rechtsform")
    out: dict = {
        "name": _val(company, "bezeichnung.aktuell"),
        "legal_form": LEGAL_FORMS.get(form, form),
        "seat": _val(company, "sitz", "ort"),
        "register_number": _val(company, "registereintragung", "registernummer"),
        "founded": _val(base, "gruendungsdatum"),
        "purpose": (_val(base, "gegenstand") or _val(base, "geschaeftszweck"))[:600],
        "capital": "",
        "officers": [],
    }
    amount = _first(root, "kapital", "hoehe")
    if amount is not None:
        out["capital"] = f"{_val(amount, 'zahl')} {_val(amount, 'waehrung', 'code') or _val(amount, 'waehrung')}".strip()
    # how each representative may act: "Prokura gemeinsam mit einem Vorstand ..." marks a Prokurist
    powers = {}
    for v in (d for d in root.iter() if _local(d.tag) == "vertretungsberechtigte"):
        for ref in _refs(v):
            powers[ref] = _val(v, "besondereVertretungsregelung")
    procurists = {r for p in root.iter() if _local(p.tag) == "prokura" for r in _refs(p)}
    for part in parts:
        num, role_code = number(part), code(part)
        if part is entity or role_code in NOT_OFFICERS:
            continue
        name, kind = _participant_name(part)
        if not name or name.lower() == out["name"].lower():
            continue
        role = ROLE_CODES.get(role_code, "")
        if not role and (num in procurists or "prokura" in powers.get(num, "").lower()):
            role = "Prokurist(in)"
        elif not role and num in powers:
            role = "Vertretungsberechtigte(r)"
        if not role:
            continue   # a participant without a register role (unknown code)
        out["officers"].append({"name": name, "role": role, "kind": kind, "represents": num in powers})
    return out
