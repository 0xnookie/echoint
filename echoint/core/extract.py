"""Text extraction helpers: emails, hostnames, links, URL classification."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qsl, unquote, urlsplit

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}")
_JUNK_EMAIL_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".ico")
_JUNK_EMAIL_LOCALS = {"example", "email", "your-email", "youremail", "name", "user", "username", "someone"}
_HEX2 = re.compile(r"^[0-9a-f]{2}[a-z0-9]", re.I)
_UESC = re.compile(r"^u[0-9a-f]{4}[a-z0-9]", re.I)
HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>\s]+)""", re.I)


def clean_host(name: str) -> str:
    name = unquote(name.strip().lower()).strip(".").strip()
    for prefix in ("*.", "http://", "https://", "www*."):
        if name.startswith(prefix):
            name = name[len(prefix):]
    name = name.split("/", 1)[0].split(":", 1)[0]
    return name.strip(".")


def is_subdomain(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def _host_re(domain: str) -> re.Pattern[str]:
    return re.compile(
        r"(?<![a-z0-9-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*" + re.escape(domain.lower()) + r")(?![a-z0-9-])",
        re.I,
    )


def extract_hosts(text: str, domain: str) -> set[str]:
    """Find hostnames that belong to *domain* inside arbitrary text."""
    text = unquote(html.unescape(text))
    out: set[str] = set()
    for match in _host_re(domain).finditer(text):
        host = match.group(1).lower()
        prev = text[match.start() - 1] if match.start() else ""
        # Strip escape debris: "%2Fapi.example.com" (double-encoded), "/www...", "\nwww...".
        if prev == "%" and _HEX2.match(host):
            host = host[2:]
        elif prev == "\\" and _UESC.match(host):
            host = host[5:]
        elif prev == "\\" and host[:1] in ("n", "r", "t"):
            host = host[1:]
        if host.startswith(".") or not host:
            continue
        if is_subdomain(host, domain) and len(host) <= 253:
            out.add(host)
    return out


def extract_emails(text: str, domain: str | None = None) -> set[str]:
    """Find email addresses. If *domain* is given, only addresses at that domain (or its subdomains)."""
    text = unquote(unquote(html.unescape(text))).replace("[at]", "@").replace("(at)", "@")
    out: set[str] = set()
    for raw in EMAIL_RE.findall(text):
        email = raw.strip(".").lower()
        local, _, host = email.partition("@")
        if "%" in local or local.startswith(("-", "+")) or ".." in email:
            continue
        if email.endswith(_JUNK_EMAIL_SUFFIXES) or re.search(r"@\d+x\.", email):
            continue
        if local in _JUNK_EMAIL_LOCALS and host in {"example.com", "domain.com"}:
            continue
        if domain and not is_subdomain(host, domain):
            continue
        out.add(email)
    return out


def extract_links(page: str, base_url: str) -> set[str]:
    from urllib.parse import urljoin

    out = set()
    for raw in HREF_RE.findall(page):
        raw = html.unescape(raw.strip())
        if raw.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        out.add(urljoin(base_url, raw))
    return out


# --- URL classification (used by archive and crawl modules) -------------------------------

SENSITIVE_EXT = {
    ".env", ".sql", ".bak", ".backup", ".old", ".orig", ".swp", ".zip", ".tar", ".gz", ".tgz", ".7z",
    ".rar", ".log", ".conf", ".cfg", ".ini", ".pem", ".key", ".p12", ".pfx", ".jks", ".db", ".sqlite",
    ".sqlite3", ".mdb", ".dump", ".kdbx", ".ovpn", ".rdp", ".htpasswd", ".git-credentials",
}
DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".txt"}
SENSITIVE_PATH_MARKERS = (
    "/.git/", "/.svn/", "/.hg/", "/.ds_store", "/wp-config", "/phpinfo", "/.aws/", "/.ssh/",
    "/web.config", "/config.php", "/settings.py", "/.npmrc", "/.dockercfg", "/docker-compose",
    "/server-status", "/actuator/env", "/actuator/heapdump", "/.vscode/", "/.idea/",
)
ENDPOINT_MARKERS = (
    "/admin", "/administrator", "/login", "/signin", "/wp-admin", "/wp-login", "/phpmyadmin", "/cpanel",
    "/swagger", "/api-docs", "/openapi", "/graphql", "/graphiql", "/api/", "/jenkins", "/grafana",
    "/kibana", "/console", "/debug", "/upload", "/backup", "/dashboard", "/staging", "/dev/", "/test/",
    "/oauth", "/sso", "/saml", "/.well-known/",
)
BORING_FILES = {
    "robots.txt", "humans.txt", "ads.txt", "app-ads.txt", "security.txt", "llms.txt", "llms-full.txt",
    "sitemap.txt", "favicon.ico", "manifest.json", "site.webmanifest", "browserconfig.xml", "crossdomain.xml",
}
# Parameters whose mere presence (non-trivial value) means a credential sat in a URL.
PASSWORD_PARAMS = {"password", "passwd", "pwd", "pass", "client_secret", "secret", "api_key", "apikey", "api-key",
                   "api_secret", "aws_secret_access_key", "private_key", "private_token"}
# Token-like parameters: only flagged when the value looks like a random credential.
TOKEN_PARAMS = {"token", "access_token", "auth_token", "id_token", "refresh_token", "jwt", "sessionid",
                "session_id", "phpsessid", "jsessionid", "x-amz-signature", "x-amz-credential", "authorization"}
_TOKENISH = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9._~+/=-]{16,}$")


def secret_param(name: str, value: str) -> str | None:
    n = name.lower()
    if n in PASSWORD_PARAMS and len(value) >= 4:
        return "high"
    if n in TOKEN_PARAMS and _TOKENISH.match(value):
        return "medium"
    return None


def classify_url(url: str) -> tuple[str, str] | None:
    """Return (category, severity) for interesting URLs or None for boring ones."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    path = unquote(parts.path or "/").lower()
    if parts.query:
        levels = [secret_param(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if v]
        if "high" in levels:
            return ("secret-in-url", "high")
        if "medium" in levels:
            return ("secret-in-url", "medium")
    last = path.rsplit("/", 1)[-1]
    if last in BORING_FILES:
        return None
    ext = ""
    if "." in last:
        ext = "." + last.rsplit(".", 1)[-1]
    if last in {".env", ".htpasswd", ".git-credentials", ".npmrc", ".bash_history", "id_rsa"}:
        return ("sensitive-file", "medium")
    if ext in SENSITIVE_EXT or last.endswith((".tar.gz", ".sql.gz")):
        return ("sensitive-file", "medium")
    if any(m in path + ("/" if not path.endswith("/") else "") for m in SENSITIVE_PATH_MARKERS):
        return ("sensitive-file", "medium")
    if ext in DOCUMENT_EXT:
        return ("document", "info")
    if any(m in path for m in ENDPOINT_MARKERS):
        return ("endpoint", "low")
    if parts.query and len(parts.query) > 0 and ext in {".php", ".asp", ".aspx", ".jsp", ".cgi", ""}:
        return ("parameterized", "info")
    return None


def strip_tags(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()
