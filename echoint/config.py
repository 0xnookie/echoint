"""Configuration: API keys and settings from a TOML file and environment variables."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# name -> (description, extra environment variable names)
API_KEYS: dict[str, tuple[str, tuple[str, ...]]] = {
    "hibp": ("Have I Been Pwned - https://haveibeenpwned.com/API/Key", ("HIBP_API_KEY",)),
    "hunter": ("Hunter.io - https://hunter.io/api-keys", ("HUNTER_API_KEY",)),
    "github": ("GitHub personal access token (no scopes needed)", ("GITHUB_TOKEN", "GH_TOKEN")),
    "virustotal": ("VirusTotal - https://www.virustotal.com/gui/my-apikey", ("VT_API_KEY", "VIRUSTOTAL_API_KEY")),
    "securitytrails": ("SecurityTrails - https://securitytrails.com/app/account/credentials", ("SECURITYTRAILS_API_KEY",)),
    "shodan": ("Shodan - https://account.shodan.io", ("SHODAN_API_KEY",)),
    "otx": ("AlienVault OTX - https://otx.alienvault.com/api", ("OTX_API_KEY",)),
    "urlscan": ("urlscan.io - https://urlscan.io/user/profile/", ("URLSCAN_API_KEY",)),
    "certspotter": ("SSLMate Cert Spotter - https://sslmate.com/account/api_credentials", ("CERTSPOTTER_API_KEY",)),
    "ipinfo": ("ipinfo.io token - https://ipinfo.io/account/token", ("IPINFO_TOKEN",)),
    "emailrep": ("EmailRep.io - https://emailrep.io/key", ("EMAILREP_API_KEY",)),
    "brave": ("Brave Search API (web search for person/domain dorks) - https://brave.com/search/api/",
              ("BRAVE_API_KEY",)),
    "serpapi": ("SerpAPI Google results - https://serpapi.com/manage-api-key", ("SERPAPI_API_KEY",)),
    "google_cse": ("Google Programmable Search API key - https://developers.google.com/custom-search/v1/overview",
                   ("GOOGLE_CSE_KEY",)),
    "google_cse_cx": ("Google Programmable Search engine ID (cx) for the key above", ("GOOGLE_CSE_CX",)),
    "opencorporates": ("OpenCorporates API token (company officer roles) - https://opencorporates.com/api_accounts/new",
                       ("OPENCORPORATES_API_TOKEN",)),
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "timeout": 20.0,
    "proxy": "",
    "nameservers": [],
    "verify_tls": True,
    "concurrency": 25,
    "user_agent": "",
    "contact": "",
    "searxng_url": "",
}

TEMPLATE = """# ECHOINT configuration
# Leave a key empty to disable modules that require it. Environment variables
# (e.g. ECHOINT_HIBP_KEY or HIBP_API_KEY) override values in this file.

[keys]
{keys}

[settings]
timeout = 20          # per-request timeout in seconds
proxy = ""            # e.g. "http://127.0.0.1:8080" or "socks5://127.0.0.1:9050"
nameservers = []      # e.g. ["1.1.1.1", "9.9.9.9"]; empty = system resolver
verify_tls = true
concurrency = 25
user_agent = ""       # empty = default ECHOINT user agent
contact = ""          # URL or email for the User-Agent; required by Wikimedia (Wikidata person lookups)
searxng_url = ""      # your SearXNG instance with JSON output enabled, e.g. "http://127.0.0.1:8888" (free web search)
"""


def config_search_paths() -> list[Path]:
    paths = []
    if env := os.environ.get("ECHOINT_CONFIG"):
        paths.append(Path(env))
    paths.append(Path.cwd() / "echoint.toml")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("APPDATA")
    if xdg:
        paths.append(Path(xdg) / "echoint" / "config.toml")
    paths.append(Path.home() / ".config" / "echoint" / "config.toml")
    paths.append(Path.home() / ".echoint.toml")
    return paths


def default_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("APPDATA")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "echoint" / "config.toml"


@dataclass
class Config:
    keys: dict[str, str] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_SETTINGS))
    path: Path | None = None

    def key(self, name: str) -> str | None:
        value = self.keys.get(name)
        return value.strip() if value and value.strip() else None

    def has(self, name: str) -> bool:
        return self.key(name) is not None


def load_config(path: str | os.PathLike[str] | None = None, env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ if env is None else env)
    cfg = Config()
    candidates = [Path(path)] if path else config_search_paths()
    for candidate in candidates:
        if candidate.is_file():
            with open(candidate, "rb") as fh:
                raw = tomllib.load(fh)
            cfg.path = candidate
            for k, v in (raw.get("keys") or {}).items():
                if isinstance(v, str):
                    cfg.keys[k.lower()] = v
            for k, v in (raw.get("settings") or {}).items():
                cfg.settings[k] = v
            break
        if path:
            raise FileNotFoundError(f"config file not found: {candidate}")
    for name, (_desc, extra_env) in API_KEYS.items():
        for var in (f"ECHOINT_{name.upper()}_KEY", *extra_env):
            if env.get(var):
                cfg.keys[name] = env[var]
                break
    return cfg


def write_template(path: Path, overwrite: bool = False) -> Path:
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists (use --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)
    keys = "\n".join(f'{name} = ""{" " * max(1, 16 - len(name))}# {desc}' for name, (desc, _) in API_KEYS.items())
    path.write_text(TEMPLATE.format(keys=keys), encoding="utf-8")
    return path
