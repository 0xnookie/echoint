"""DNS records, email-security posture, third-party service fingerprinting, RDAP/WHOIS, AXFR."""

from __future__ import annotations

import asyncio
import re
import secrets
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from echoint.core.extract import clean_host, is_subdomain
from echoint.core.models import Finding, Kind, TargetType
from echoint.modules.base import Context, Module, register

SPF_SERVICES = [
    ("_spf.google.com", "Google Workspace"), ("spf.protection.outlook.com", "Microsoft 365"),
    ("sendgrid.net", "SendGrid"), ("mailgun.org", "Mailgun"), ("amazonses.com", "Amazon SES"),
    ("servers.mcsv.net", "Mailchimp"), ("mandrillapp.com", "Mailchimp Transactional"),
    ("salesforce.com", "Salesforce"), ("zendesk.com", "Zendesk"), ("atlassian.net", "Atlassian"),
    ("mtasv.net", "Postmark"), ("zoho.", "Zoho Mail"), ("pphosted.com", "Proofpoint"),
    ("mimecast", "Mimecast"), ("mailjet.com", "Mailjet"), ("sparkpostmail.com", "SparkPost"),
    ("freshdesk.com", "Freshdesk"), ("helpscoutemail.com", "Help Scout"), ("intercom.io", "Intercom"),
    ("stripe.com", "Stripe"), ("shopify.com", "Shopify"), ("messagelabs.com", "Broadcom Email Security"),
    ("protonmail.ch", "Proton Mail"), ("mlsend.com", "MailerLite"), ("sendinblue.com", "Brevo"),
    ("brevo.com", "Brevo"), ("mktomail.com", "Marketo"), ("hubspotemail.net", "HubSpot"),
    ("mailchimpapp.net", "Mailchimp"), ("secureserver.net", "GoDaddy"), ("emailsrvr.com", "Rackspace"),
    ("_spf.fastmail.com", "Fastmail"), ("icloud.com", "iCloud Mail"), ("ionos", "IONOS"),
]

TXT_SERVICES = [
    ("google-site-verification=", "Google (Search Console / Workspace)"), ("ms=", "Microsoft 365"),
    ("facebook-domain-verification=", "Meta Business"), ("atlassian-domain-verification=", "Atlassian"),
    ("apple-domain-verification=", "Apple"), ("adobe-idp-site-verification=", "Adobe"),
    ("adobe-sign-verification=", "Adobe Sign"), ("docusign=", "DocuSign"),
    ("stripe-verification=", "Stripe"), ("zoom_verify_", "Zoom"), ("globalsign-domain-verification=", "GlobalSign"),
    ("hubspot-developer-verification=", "HubSpot"), ("slack-domain-verification=", "Slack"),
    ("dropbox-domain-verification=", "Dropbox"), ("amazonses:", "Amazon SES"),
    ("cisco-ci-domain-verification=", "Cisco Webex"), ("webexdomainverification", "Cisco Webex"),
    ("openai-domain-verification=", "OpenAI"), ("anthropic-domain-verification", "Anthropic"),
    ("miro-verification=", "Miro"), ("onetrust-domain-verification=", "OneTrust"),
    ("teamviewer-sso-verification=", "TeamViewer"), ("knowbe4-site-verification=", "KnowBe4"),
    ("yandex-verification", "Yandex"), ("have-i-been-pwned-verification=", "Have I Been Pwned"),
    ("keybase-site-verification=", "Keybase"), ("brevo-code:", "Brevo"), ("klaviyo-site-verification", "Klaviyo"),
    ("citrix-verification-code", "Citrix"), ("zoho-verification", "Zoho"), ("mailru-verification", "Mail.ru"),
    ("pardot", "Salesforce Pardot"), ("smartsheet-site-validation", "Smartsheet"), ("box-domain-verification", "Box"),
    ("lastpass-verification-code", "LastPass"), ("1password-site-verification", "1Password"),
    ("duo_sso_verification", "Duo Security"), ("okta-verification", "Okta"), ("twilio-domain-verification", "Twilio"),
    ("wiz-domain-verification", "Wiz"), ("figma-domain-verification", "Figma"), ("canva-site-verification", "Canva"),
    ("notion-domain-verification", "Notion"), ("loom-site-verification", "Loom"), ("mongodb-site-verification", "MongoDB Atlas"),
    ("postman-domain-verification", "Postman"), ("gitlab-pages-verification-code", "GitLab Pages"),
    ("_github-pages-challenge", "GitHub Pages"), ("detectify-verification", "Detectify"),
    ("pinterest-site-verification", "Pinterest"), ("cloudflare-verify", "Cloudflare"),
]

MX_PROVIDERS = [
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"), ("pphosted.com", "Proofpoint"), ("ppe-hosted.com", "Proofpoint Essentials"),
    ("mimecast", "Mimecast"), ("barracudanetworks.com", "Barracuda"), ("zoho", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"), ("messagelabs.com", "Broadcom Email Security"),
    ("iphmx.com", "Cisco Secure Email"), ("mailgun.org", "Mailgun"), ("amazonaws.com", "Amazon SES / WorkMail"),
    ("yandex", "Yandex Mail"), ("ovh.net", "OVHcloud"), ("ionos", "IONOS"), ("secureserver.net", "GoDaddy"),
    ("icloud.com", "iCloud Mail"), ("fastmail", "Fastmail"), ("trendmicro", "Trend Micro"),
    ("sophos", "Sophos"), ("hornetsecurity", "Hornetsecurity"), ("emailsrvr.com", "Rackspace"),
    ("mailbox.org", "mailbox.org"), ("tutanota", "Tuta"), ("forcepoint", "Forcepoint"),
]

NS_PROVIDERS = [
    ("cloudflare.com", "Cloudflare DNS"), ("awsdns", "Amazon Route 53"), ("azure-dns", "Azure DNS"),
    ("googledomains.com", "Google Domains"), ("google.com", "Google Cloud DNS"), ("domaincontrol.com", "GoDaddy"),
    ("nsone.net", "NS1"), ("ultradns", "UltraDNS"), ("dnsmadeeasy", "DNS Made Easy"), ("akam.net", "Akamai"),
    ("digitalocean.com", "DigitalOcean"), ("linode.com", "Linode/Akamai"), ("hetzner", "Hetzner"),
    ("ovh.net", "OVHcloud"), ("registrar-servers.com", "Namecheap"), ("wixdns.net", "Wix"),
    ("squarespacedns.com", "Squarespace"), ("vercel-dns.com", "Vercel"), ("netlify", "Netlify"),
    ("gandi.net", "Gandi"), ("name.com", "Name.com"), ("dynect.net", "Oracle Dyn"), ("ui-dns", "IONOS"),
    ("inwx", "INWX"), ("strato", "STRATO"), ("hostinger", "Hostinger"), ("bluehost", "Bluehost"),
]

DKIM_SELECTORS = [
    "google", "selector1", "selector2", "default", "k1", "k2", "k3", "s1", "s2", "mail", "dkim", "smtp",
    "mandrill", "zendesk1", "zendesk2", "protonmail", "fm1", "cm", "hs1", "mailjet", "mxvault", "everlytickey1",
]


DKIM_KEY_RE = re.compile(r"(?:^|;)\s*p=[A-Za-z0-9+/]{40,}")


def _match(value: str, table: list[tuple[str, str]]) -> str | None:
    v = value.lower()
    for needle, label in table:
        if needle in v:
            return label
    return None


def analyze_spf(records: list[str]) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Return (issues[(title, severity, detail)], includes)."""
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    issues: list[tuple[str, str, str]] = []
    if not spf:
        return [("No SPF record", "medium", "Anyone can spoof mail from this domain more easily.")], []
    if len(spf) > 1:
        issues.append(("Multiple SPF records", "medium", "RFC 7208: multiple records cause a permerror."))
    rec = spf[0].lower()
    includes = re.findall(r"(?:include|redirect)[:=]([^\s]+)", rec)
    if re.search(r"(?:^|\s)\+?all\b", rec) and "-all" not in rec and "~all" not in rec and "?all" not in rec:
        issues.append(("SPF allows any sender (+all)", "high", spf[0]))
    elif "?all" in rec:
        issues.append(("SPF neutral policy (?all)", "low", spf[0]))
    elif "-all" not in rec and "~all" not in rec and "redirect=" not in rec:
        issues.append(("SPF record has no 'all' mechanism", "low", spf[0]))
    lookups = len(re.findall(r"\b(?:include|a|mx|ptr|exists|redirect)[:=]", rec)) + len(re.findall(r"\s(?:a|mx)(?=\s|$)", rec))
    if lookups > 10:
        issues.append(("SPF exceeds 10 DNS lookups", "low", f"{lookups} lookup mechanisms"))
    return issues, includes


def analyze_dmarc(records: list[str]) -> list[tuple[str, str, str]]:
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return [("No DMARC record", "medium", "Spoofed mail claiming to be from this domain will not be rejected.")]
    tags = dict(
        (k.strip().lower(), v.strip()) for k, _, v in (p.partition("=") for p in dmarc[0].split(";")) if k.strip()
    )
    policy = tags.get("p", "").lower()
    if policy == "none":
        return [("DMARC policy is p=none (monitor only)", "low", dmarc[0])]
    if tags.get("pct") and tags["pct"] != "100":
        return [(f"DMARC applies to only {tags['pct']}% of mail", "low", dmarc[0])]
    return []


@register
class DnsRecords(Module):
    name = "dns"
    description = "DNS records, SPF/DMARC/DKIM posture and third-party service fingerprinting"
    targets = (TargetType.DOMAIN,)
    category = "infrastructure"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "DNSKEY"]
        answers = dict(zip(types, await asyncio.gather(*(ctx.dns.query(domain, t) for t in types))))
        dmarc = await ctx.dns.query(f"_dmarc.{domain}", "TXT")
        if not any(answers.values()):
            exists = await ctx.dns.exists(domain)
            if exists is False:
                yield self.F(Kind.ISSUE, f"{domain} does not exist in DNS (NXDOMAIN)", severity="info")
            return

        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"]:
            for value in answers[rtype]:
                yield self.F(Kind.DNS, f"{rtype} {value}", {"type": rtype, "name": domain, "value": value})
        for value in dmarc:
            yield self.F(Kind.DNS, f"TXT _dmarc {value}", {"type": "TXT", "name": f"_dmarc.{domain}", "value": value})
        for ip in answers["A"] + answers["AAAA"]:
            yield self.F(Kind.IP, ip, {"hostnames": [domain]})
            yield self.F(Kind.SUBDOMAIN, domain, {"ips": [ip]})

        # Third-party services
        for mx in answers["MX"]:
            host = mx.split()[-1]
            if label := _match(host, MX_PROVIDERS):
                yield self.F(Kind.TECH, label, {"category": "email", "evidence": f"MX {host}"})
            if is_subdomain(clean_host(host), domain):
                yield self.F(Kind.SUBDOMAIN, clean_host(host), {"role": "mail"})
        for ns in answers["NS"]:
            if label := _match(ns, NS_PROVIDERS):
                yield self.F(Kind.TECH, label, {"category": "dns-hosting", "evidence": f"NS {ns}"})
            if is_subdomain(clean_host(ns), domain):
                yield self.F(Kind.SUBDOMAIN, clean_host(ns), {"role": "nameserver"})
        for txt in answers["TXT"]:
            low = txt.lower()
            for needle, label in TXT_SERVICES:
                if low.startswith(needle) or (needle.startswith("_") and needle in low):
                    yield self.F(Kind.TECH, label, {"category": "saas", "evidence": f"TXT {txt[:80]}"})
                    break

        # Email security posture
        spf_issues, includes = analyze_spf(answers["TXT"])
        for inc in includes:
            if label := _match(inc, SPF_SERVICES):
                yield self.F(Kind.TECH, label, {"category": "email-sender", "evidence": f"SPF include:{inc}"})
        has_mx = bool(answers["MX"])
        for title, sev, detail in spf_issues + analyze_dmarc(dmarc):
            if not has_mx and sev == "medium":
                sev = "low"  # still spoofable, but no mail flow to protect
            yield self.F(Kind.ISSUE, title, {"category": "email-security", "detail": detail}, severity=sev)

        probe = f"echoint{secrets.token_hex(4)}"
        selectors = DKIM_SELECTORS + [probe]
        dkim_hits = await asyncio.gather(*(ctx.dns.query(f"{s}._domainkey.{domain}", "TXT") for s in selectors))
        hits = dict(zip(selectors, dkim_hits))
        if hits.pop(probe):
            yield self.F(Kind.DNS, f"DKIM wildcard *._domainkey.{domain}",
                         {"type": "TXT", "name": f"*._domainkey.{domain}",
                          "note": "every selector answers; individual selectors cannot be enumerated"})
        else:
            for sel, rec in hits.items():
                if any(DKIM_KEY_RE.search(r) for r in rec):
                    yield self.F(Kind.DNS, f"DKIM selector {sel}", {"type": "TXT",
                                                                    "name": f"{sel}._domainkey.{domain}"})
        if not answers["CAA"]:
            yield self.F(Kind.ISSUE, "No CAA record", {"category": "pki",
                         "detail": "Any certificate authority may issue certificates for this domain."}, severity="info")
        if not answers["DNSKEY"]:
            yield self.F(Kind.ISSUE, "DNSSEC not enabled", {"category": "dns"}, severity="info")


@register
class ZoneTransfer(Module):
    name = "axfr"
    description = "Attempt DNS zone transfer (AXFR) against each authoritative nameserver"
    targets = (TargetType.DOMAIN,)
    category = "infrastructure"
    active = True

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        nameservers = await ctx.dns.query(domain, "NS")
        for ns in nameservers:
            ips = await ctx.dns.query(ns, "A")
            for ip in ips[:1]:
                names = await ctx.dns.axfr(ip, domain)
                if names:
                    yield self.F(Kind.ISSUE, f"Zone transfer allowed by {ns}", {
                        "category": "dns", "nameserver": ns, "records": len(names),
                        "detail": "The full DNS zone can be downloaded by anyone.",
                    }, severity="high")
                    for name in names:
                        host = clean_host(name)
                        if is_subdomain(host, domain):
                            yield self.F(Kind.SUBDOMAIN, host, {"via": f"AXFR {ns}"})


# --- RDAP -------------------------------------------------------------------------------

def _vcard(entity: dict, field: str) -> str:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if len(item) >= 4 and item[0] == field:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            return str(value).strip()
    return ""


def _walk_entities(entities: list[dict]) -> list[dict]:
    out = []
    for ent in entities or []:
        out.append(ent)
        out.extend(_walk_entities(ent.get("entities", [])))
    return out


_REDACTED = re.compile(r"redact|privacy|withheld|not disclosed|data protected|gdpr|proxy|whoisguard", re.I)


def parse_rdap(doc: dict) -> dict[str, Any]:
    info: dict[str, Any] = {"status": doc.get("status", [])}
    for ev in doc.get("events", []):
        action = ev.get("eventAction")
        date = (ev.get("eventDate") or "")[:10]
        if action == "registration":
            info["created"] = date
        elif action == "expiration":
            info["expires"] = date
        elif action == "last changed":
            info["updated"] = date
    info["nameservers"] = sorted({(ns.get("ldhName") or "").lower() for ns in doc.get("nameservers", []) if ns.get("ldhName")})
    sec = doc.get("secureDNS") or {}
    if "delegationSigned" in sec:
        info["dnssec"] = bool(sec["delegationSigned"])
    contacts = []
    for ent in _walk_entities(doc.get("entities", [])):
        roles = ent.get("roles", [])
        name = _vcard(ent, "fn")
        if "registrar" in roles and name:
            info["registrar"] = name
            for pid in ent.get("publicIds", []):
                if pid.get("type", "").lower().startswith("iana"):
                    info["registrar_iana_id"] = pid.get("identifier")
        email = _vcard(ent, "email")
        if "abuse" in roles and email:
            info["abuse_email"] = email
        if set(roles) & {"registrant", "administrative", "technical"}:
            contacts.append({
                "roles": roles, "name": name, "org": _vcard(ent, "org"), "email": email,
                "country": _vcard(ent, "adr")[-40:] if _vcard(ent, "adr") else "",
            })
    if contacts:
        info["contacts"] = contacts
    return info


@register
class Rdap(Module):
    name = "rdap"
    description = "Domain registration data (RDAP, the modern WHOIS)"
    targets = (TargetType.DOMAIN,)
    category = "infrastructure"

    async def run(self, domain: str, ctx: Context) -> AsyncIterator[Finding]:
        labels = domain.split(".")
        doc = None
        queried = domain
        for i in range(0, max(1, len(labels) - 1)):
            queried = ".".join(labels[i:])
            doc = await ctx.http.get_json(f"https://rdap.org/domain/{queried}", none_on=(404, 400))
            if doc:
                break
        if not doc:
            self.note("no RDAP record found (TLD may not support RDAP)")
            return
        # Follow the registrar's RDAP server for richer contact data.
        for link in doc.get("links", []):
            if link.get("rel") == "related" and "rdap" in (link.get("type") or "") + link.get("href", ""):
                try:
                    extra = await ctx.http.get_json(link["href"], retries=0, timeout=15)
                except Exception:
                    extra = None
                if extra:
                    doc.setdefault("entities", []).extend(extra.get("entities", []))
                    if not doc.get("events"):
                        doc["events"] = extra.get("events", [])
                break
        info = parse_rdap(doc)
        info["domain"] = queried
        yield self.F(Kind.REGISTRATION, queried, info)
        for c in info.get("contacts", []):
            if c["email"] and not _REDACTED.search(c["email"]) and "@" in c["email"]:
                yield self.F(Kind.EMAIL, c["email"], {"context": f"RDAP {'/'.join(c['roles'])} contact"})
            for label in (c["name"], c["org"]):
                if label and not _REDACTED.search(label):
                    yield self.F(Kind.PERSON, label, {"context": f"RDAP {'/'.join(c['roles'])}"})
        if exp := info.get("expires"):
            try:
                days = (datetime.fromisoformat(exp).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
                if days < 0:
                    yield self.F(Kind.ISSUE, f"Domain registration expired {-days} days ago",
                                 {"category": "registration"}, severity="high")
                elif days <= 30:
                    yield self.F(Kind.ISSUE, f"Domain registration expires in {days} days",
                                 {"category": "registration"}, severity="medium")
            except ValueError:
                pass
