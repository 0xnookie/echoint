<p align="center">
  <img src="assets/banner.png" alt="echoint: digital footprint OSINT for people, domains, emails, usernames and IPs" width="100%">
</p>

<p align="center">
  <b>Map every echo a person, company or handle leaves online into one evidence graph.</b><br>
  <sub>45+ public sources · person, domain, email, username and IP targets · offline HTML case console · AI agent skill</sub>
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="License AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue?style=flat-square">
  <img alt="Tests" src="https://img.shields.io/badge/tests-121%20passing-22c55e?style=flat-square">
  <img alt="Sources" src="https://img.shields.io/badge/sources-45%2B-8f86ff?style=flat-square">
  <img alt="Passive by default" src="https://img.shields.io/badge/collection-passive-0ea5e9?style=flat-square">
  <img alt="Agent skill" src="https://img.shields.io/badge/agent-skill-d97757?style=flat-square">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#the-case-console">Case console</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#person-investigations">Person investigations</a> ·
  <a href="#ai-agent-skill">Agent skill</a> ·
  <a href="#modules">Modules</a> ·
  <a href="#responsible-use">Responsible use</a> ·
  <a href="#license">License</a>
</p>

---

**ECHOINT** traces digital footprints, in the spirit of [theHarvester](https://github.com/laramies/theHarvester)
but across the whole picture. It covers people and their employers, accounts and archived profiles, breaches
and infostealer exposure, infrastructure and web history. Every source is merged, deduplicated and scored by
severity and confidence, then linked into an **entity/relationship graph** with evidence on every edge.

```bash
echoint person "Jane Doe" --company ACME --domain acme.example -o case.html
```

- **Built for accuracy:** it flags namesakes, impersonators and look-alike handles instead of reporting them
  as hits, and never takes an employer from a weak match.
- **Built for privacy:** collection is passive, addresses and phone numbers are redacted from snippets, and
  profile pictures are embedded so that opening a report contacts no one.
- **Built for agents:** `--json`, `echoint show` and `echoint merge`, plus an AI agent skill that runs
  investigations end to end.

## Quick start

```bash
git clone https://github.com/0xnookie/echoint.git && cd echoint
pip install .                 # Python 3.11+  (or: pipx install .)

echoint investigate "Jane Doe" --company "ACME GmbH" -o case.html   # finds emails, handles, profiles itself
echoint investigate "ACME GmbH" -o acme.html                         # a company alone: resolves its website
echoint person "Jane Doe" --company ACME --domain acme.example -o case.html
echoint domain example.com --passive -o example.html
echoint company "ACME GmbH"         # official registers only: entry, status, officers, history
echoint email someone@example.com
echoint username janedoe
echoint ip 203.0.113.7
echoint console --cases cases/      # web console: switch between all your cases
```

No API keys are needed to start. If `echoint` isn't on your PATH, `python -m echoint …` works the same way.

## The case console

Every `-o case.html` is a self-contained, offline **case console**: one file with no external requests,
working in dark and light themes (`?theme=light`).

<p align="center"><img src="assets/screenshots/console-overview.png" alt="ECHOINT case console: overview" width="100%"></p>

| View | What's in it |
|---|---|
| **Overview** | Stat tiles, an identity card with the best profile picture and roles, a severity donut, top issues, key relationships, entities by kind, source health, and a Wayback timeline |
| **Identity** | Organisations and roles with confidence, emails and locations, account cards with avatars, and web mentions |
| **Graph** | Interactive force graph: avatar nodes, kind filters, hover details, drag and zoom, auto-fit; dashed edges are low confidence |
| **Findings / Exposure / Infrastructure / Web** | Filterable tables with severity chips, kind and confidence filters, global search (`Ctrl K`) and evidence links |
| **Relationships / Modules** | Every edge with confidence and evidence, and every module with status, timing and errors |

<p align="center">
  <img src="assets/screenshots/console-identity.png" alt="Identity view" width="49%">
  <img src="assets/screenshots/console-graph.png" alt="Entity graph" width="49%">
</p>
<p align="center"><img src="assets/screenshots/console-findings.png" alt="Findings view" width="100%"></p>

<sub>The screenshots show a fictional demo case ([docs/demo/case.html](docs/demo/case.html)). Regenerate them with
`python scripts/render_assets.py`.</sub>

## The web console (all cases)

`echoint console` opens every case in one app and lets you **switch between them**, like engagements in a
pentest console. Pick a case from the switcher at the bottom left or from the **Cases** page; `Ctrl K` jumps
to any view, case or finding.

```bash
echoint person "Jane Doe" --company ACME -q -o cases/jane-doe/01-person.json
echoint domain acme.example --passive -q -o cases/acme/01-domain.json
echoint console --cases cases/          # http://localhost:8765, opens your browser
```

<p align="center">
  <img src="assets/screenshots/web-cases.png" alt="Cases page with the case switcher" width="49%">
  <img src="assets/screenshots/web-domain.png" alt="Domain case overview" width="49%">
</p>

- **One folder per case.** The console reads `case.json` (from `echoint merge`) or merges every ECHOINT JSON
  report in the folder on the fly. Single report files in the cases folder count as cases too.
- **Live.** The case list is rebuilt on each request and checked every 15 s, so new scans appear without a
  restart. The active case is remembered and deep-linkable (`?case=jane-doe`).
- **Local only.** It binds to `127.0.0.1` by default because cases hold personal data, and serves nothing
  from outside the console build and your cases folder.
- **Stack:** Next.js 14 (App Router, static export), React 18, TypeScript, Tailwind CSS 3, Geist fonts,
  lucide-react and next-themes. The built UI ships inside the Python package, so running it needs no
  Node.js.

The single-file `case.html` stays available for sharing one case offline.

## What it finds

| Target | What you get |
|---|---|
| **Person** (name, plus optional email, username, company, domain, location, profile and page URLs) | Profiles from search dorks (with a search key) or from URLs you or your agent supply · **Wayback hunt** for vanity profile URLs on LinkedIn, Facebook, **MySpace**, XING, Google+, X, Instagram and about.me, reading archived headlines · **employer and role from team, about and imprint pages** · partner listings and register entries · GitHub, ORCID, OpenAlex and Wikidata records · OpenCorporates officer roles (key) · **verified email discovery** at the employer's domain · **colleagues** at the employer (registered officers, team pages, archives, GitHub org) and whether the person **leads** the company · **profile pictures** · places on **OpenStreetMap** · pivots into breaches, infostealers and accounts |
| **Domain** | **Who operates it**: legal entity, register entry, VAT ID, registered officers, group links, brand redirects and earlier operators from archived imprints · LEI, Companies House and KVK records · **Current and former staff** with roles and first/last-seen dates · the address pattern and **which staff addresses leaked passwords** · Subdomains from 10+ passive sources · DNS, SPF/DMARC/DKIM posture · SaaS and email providers · RDAP/WHOIS · Wayback and Common Crawl history (`.env`, backups, admin panels, secrets in URLs) · emails and names · breaches of the site · infostealer-infected staff and users · website crawl (tech, trackers, socials, security headers) · subdomain takeover · ASN, ports and CVEs |
| **Company** (legal name, optional `--country`) | **Official register entries** without needing a website: register number, status, seat, legal form, capital, purpose, founding date, names over time and **officers with roles and dates** from the German Handelsregister, France, Norway, Finland, the Czech Republic, Switzerland (Zefix, key), the UK (Companies House, key), the Netherlands (KVK, key), GLEIF and OpenCorporates (key) · the **staff** at the website a register names · the registered address on **OpenStreetMap** · the website, followed by `investigate` |
| **Email** | Breaches and pastes (HIBP, XposedOrNot, LeakCheck) · infostealer infections · Gravatar profile and linked accounts · PGP keys · GitHub accounts from commits · provider, disposable and role-address checks |
| **Username** | Live checks on 44 sites (self-testing detectors) plus the 500 most popular sites of Maigret's database, each hit re-checked against a username nobody uses · hits **corroborated** against confirmed profiles (links, identical profile picture) · archived profiles on platforms that block live checks · GitHub profile, organisations, keys and **emails leaked in commits** · Keybase proofs · leaks and infostealer hits |
| **IP** | Ports, CVEs, CPEs (Shodan InternetDB) · geolocation and ASN · RIR owner and abuse contact · PTR · co-hosted domains |
| **Password** | `echoint password` checks Pwned Passwords using k-anonymity. Only 5 hash characters leave your machine. |

Every source is optional and isolated. If one is down, rate-limited or missing its key, the scan carries on
and the report says why that source failed.

## Person investigations

```bash
echoint person "Jane Doe" --company "ACME" --domain acme.example --location Berlin \
    --email jane@acme.example --username janedoe \
    --profile https://www.linkedin.com/in/janedoe \
    --page https://partners.example/acme --purpose "authorised assessment, ticket SEC-42" -o case.html
```

- **Hints** (`--company`, `--domain`, `--location`, `--email`, `--username`) seed the lookups and raise match
  confidence.
- **`--profile URL`** links known profiles, pulls their archived headlines and pivots on their handles,
  including LinkedIn vanity names.
- **`--page URL`** reads any public page naming the person: team pages, imprints, partner listings, speaker
  bios. ECHOINT extracts the **role**, the organisation, the company domains listed next to the name and a
  portrait. Pages behind bot walls are still linked as evidence.
- **The employer's own website** is read even without a search engine: `--domain`, a work email or a company
  given as a domain makes ECHOINT check its team, about and imprint pages. Domains found next to the name are
  followed as well.
- **Autonomous discovery.** A name (optionally with a company) is enough; hints only raise confidence:
  - the company name is resolved to its website (verified by the site naming the company), whose team,
    about and imprint pages give the role
  - email addresses come from address patterns verified to exist (ranked by the format the company's own
    staff addresses use), PGP key user IDs and git commit authors with the name
  - the company's format is read from names printed next to staff addresses on its own pages
    (`meier@` next to Jonas Meier = surname only); only the format is kept, never the colleagues' data
  - when no address verifies, the five likeliest are listed as unverified guesses: **probable** (the
    company's own format) or **possible** (the most common formats: `first.last`, `flast`, `first`, ...).
    Guesses are low confidence and never pivoted or counted as evidence
  - handles come from profile vanity names, the person's own address local parts and name-derived guesses;
    guessed hits count only after `account-links` ties them to a confirmed profile or the employer
  - double surnames ("Doe-Smith" for "Doe") are flagged as probable namesakes
- **`echoint investigate SEED`** scans the seed and then follows strong emails and handles automatically,
  limited by `--depth` and `--max-scans`.

### Confidence, not guesses

| Rule | Effect |
|---|---|
| Name match alone | at most **medium**; one independent hint (company, domain, location, known handle or email) makes it **high** |
| Several equally good matches | all downgraded as ambiguous, unless one is clearly dominant (e.g. the official account of a public figure) |
| A stronger match exists | name-only candidates become *likely namesakes* (low) |
| Parody markers, look-alike handles (`janedoeIl`, `jane-d0e`) | **low**, flagged as possible impersonation |
| Facts *from* a weak or ambiguous profile | never attributed: no employer, location or email |
| Organisation contact inboxes (`info@`, `hallo@`) | kept as organisation contacts, never attributed to the person |
| Automatic pivots | only from **high**-confidence identifiers |
| Two different modules give the same edge at high confidence | **confirmed**, the only way to get there besides a human |
| Only the surname with a salutation ("Herr Doe") next to the company | **low** lead, never enough to attribute anything |
| Username hit on a big site list | **medium** until a link to a confirmed profile or the identical profile picture is found |
| Role on a team page vs in an imprint or register | **self-described** vs **registered** role, shown on every edge |

## Organisations: staff and leaked credentials

For an authorised assessment of an organisation (phishing simulation, social-engineering test, your own
company), a domain scan maps who works there, who used to, and whose work address leaked a password.

```bash
echoint domain acme.example --org "ACME GmbH" --pivot --purpose "SE assessment, ticket SEC-42" -o case.html
```

- **Staff roster** (`employees` module), from public sources only:
  - the organisation's team, about and imprint pages: current staff, roles and portraits (skipped with
    `--passive`)
  - archived versions of those pages in the Wayback Machine: people who were listed before and are gone
    now become **former** staff, with first and last-seen dates
  - LinkedIn and XING profile titles through a search API (`site:linkedin.com/in "ACME GmbH"`): no login and
    no scraping of LinkedIn itself; "ex-", "former" and "ehemals" mark former staff
  - public members of the organisation's GitHub org, verified by the org's website field
- **Work addresses.** Addresses found on the site or in breach data are linked to staff by name
  (`jane.doe@` ↔ Jane Doe). The dominant pattern (`first.last@acme.example`) gives every other staff
  member a **probable** address, clearly marked as such.
- **Leaked credentials.** `--pivot` breach-checks the harvested addresses and the pattern-built ones; only
  addresses that turn up in breach or infostealer data become findings. The graph gets explicit edges:
  - `email —password leaked in→ breach`, saying how it leaked: plaintext, easy-to-crack hash, strong hash,
    password hint or unknown format (from HIBP data classes, XposedOrNot `password_risk` and LeakCheck
    field names). Spam lists and fabricated breaches don't count.
  - `email —credentials stolen by→ infostealer`, when malware captured the identity's saved logins
  - `person —uses email→ email`, tying each exposure to a staff member

  ECHOINT never retrieves, stores or shows passwords or hashes, only the fact and the date of exposure.
- **In the console**, the **People** view lists staff by status, with work address and credential exposure
  per person; the Overview and Exposure pages show a **Leaked credentials** table.

<p align="center">
  <img src="assets/screenshots/web-people.png" alt="People view: current and former staff with leaked credentials (fictional demo)" width="80%">
</p>

## Company registers

`echoint company "ACME GmbH"` looks a company up in official registers by its legal name, with no website
needed. Domain scans use the same registers for the entity their imprint names, and a company seed whose
website ECHOINT can't find falls back to a register-only scan.

| Register | Country | Key | What it adds |
|---|---|---|---|
| Handelsregister (`handelsregister`) | DE | none | Court and register number, status, seat; from the structured extract (SI): legal form, capital, purpose, founding date, Geschäftsführer, Vorstand, Prokuristen, general partners |
| Recherche d'entreprises (`fr-registre`, `fr-registre-person`) | FR | none | SIREN, status, seat, activity, officers; for a person, the companies they direct |
| Brønnøysund (`brreg`) | NO | none | Org number, status, capital, website, names over time, CEO, board and auditor |
| PRH / YTJ (`prh`) | FI | none | Business ID, status, names over time, trade names, website (no officers in open data) |
| ARES (`ares`) | CZ | none | IČO, file number, names over time, boards with membership dates, company shareholders |
| Zefix (`zefix`) | CH | free on request | UID, status, purpose, capital, auditors, people joining and leaving from dated SOGC notices |
| Companies House, KVK, GLEIF, OpenCorporates | UK, NL, global | see below | Officers with dates (UK), KVK numbers, LEIs and parents, records from 140+ registers |

- **The right registers only.** Each company is looked up only where it can be registered: the
  jurisdiction its imprint or VAT ID states, else its legal form ("GmbH" means DE, AT or CH; "AS" means NO),
  else the website's TLD. Pass `--country de` when the name alone doesn't tell.
- **Exact matches.** An imprint's court and HRB number pin the German entry. Otherwise a register entry
  must carry the same name: "Siemens Aktiengesellschaft" matches "Siemens AG", but "ACME GmbH" never
  matches "ACME AG".
- **The Handelsregister has no API.** ECHOINT fills in the portal's forms like a browser, waits 3.5 seconds
  between requests and keeps a budget that persists across scans: at most 30 portal requests an hour
  (`settings.handelsregister_per_hour`, never more than 55), because the portal allows 60 and blocks
  clients that exceed it. A lookup costs 3 requests, plus 1 for the structured extract. When the portal
  can't serve the extract (`Errorcode A 450`), the register entry from the search is still reported.
- **People's private data is dropped.** Registers publish birth dates and home addresses; ECHOINT keeps
  names and roles only. Birth years help tell namesakes apart in French officer searches and are then
  discarded.

## Colleagues and staff

When a scan learns where a person works (a team page, a register entry, `--company`/`--domain`), the
`colleagues` module lists the people at that employer. A company target gets the same list for the
website its register entry names.

```bash
echoint person "Jane Doe" --company "ACME GmbH" --domain acme.example   # Jane's colleagues at ACME
echoint company "ACME AS"                                               # the company's staff
```

- **Sources**, the same as a domain scan's staff roster: officers named in the imprint, registered
  officers from the company registers of its country, the team and about pages (current staff), archived
  team pages (former staff), LinkedIn/XING titles through a search API, and GitHub org members.
- **Who leads the company.** If the person is the CEO, Geschäftsführer(in), Vorstand, founder, owner
  (or the local equivalent, such as "Daglig leder"), the scan records that the person leads the company.
  Everyone else is then listed as staff of that company, with their role, current/former status and
  evidence.
- **Colleagues are leads, nothing more.** They get no breach checks, email guesses or pivots of their
  own, and `investigate` doesn't scan the same employer's staff twice. `-x colleagues` turns it off.

## Locations on a map

The `geolocate` module gives every place a scan finds coordinates and an OpenStreetMap link:

- **Companies:** the registered address, at street level. France publishes coordinates; other addresses
  are geocoded. A sole trader's registered address is usually their home, so it is never recorded.
- **People:** the `--location` hint and locations stated on their profiles, at city level only.
- **IPs:** ipinfo's approximate location.

Links appear in the findings, the identity panel of both consoles and the reports. Geocoding uses
OpenStreetMap's Nominatim at one request a second, at most 12 lookups per scan, with a 90-day cache.

## Cases: purpose, retention, changes and report checks

Personal data needs a documented purpose before you collect it and a deletion date after. ECHOINT keeps
both in the case folder:

```bash
echoint case init cases/jane --purpose "Self-audit" --subject self --authorisation "own data" --retention 90
echoint person "Jane Doe" --company ACME --case cases/jane -q    # purpose/subject from meta.json, saved as 01-person-jane-doe.json
echoint diff cases/jane/01-person-jane-doe.json cases/jane/02-person-jane-doe.json   # what changed
echoint verify-report cases/jane/report.md --case cases/jane/case.json             # check a written report
echoint prune --cases cases/ --yes                                                 # delete cases past retention
```

- **Subject** (`self`, `organisation`, `public`, `private`, `unknown`) guards sensitive steps: profile
  pictures are only compared for self-audits, organisations and public figures.
- **Changes**: repeat a scan later and the console's **Changes** page lists what is new, gone or changed.
- **`verify-report`** checks an analyst's or AI agent's report against the case. It flags links and email
  addresses that aren't evidence in the case, "confirmed" without a confirmed edge, and passwords, hashes,
  phone numbers or street addresses.
- **Provenance**: every finding records when it was first and last observed; facts read from a page also
  keep the URL, the retrieval time and a SHA-256 of the page text.

## Working with cases (humans and AI agents)

```bash
echoint show case.json --summary                                   # counts, highlights, key relations
echoint show case.json --kind account,organization,email --min-confidence high
echoint show case.json --relations --explicit
echoint merge cases/jane/*.json --title "Jane Doe" -o case.html -o case.json -o case.graphml
echoint person "Jane Doe" --json | jq '.summary'                   # JSON on stdout
```

Output formats are chosen by file extension:
- `.html`: the case console
- `.json`: everything, including the graph
- `.md`: tickets and wikis
- `.csv`: a flat table
- `.graphml`: Gephi, yEd, Cytoscape or a Maltego import

Paths support `{target}` and `{date}`.

## AI agent skill

ECHOINT ships an agent skill (`SKILL.md`) that lets an AI coding agent run investigations autonomously:
- **Scoping:** it records the purpose and asks one question first when the target is a private person.
- **Searching:** it works through a search ladder (handle forms, organisations, platforms, registers) with
  its own web search, and feeds profiles and pages back with `--profile` and `--page`.
- **Pivoting and reporting:** it pivots on strong identifiers, checks matches against each other, and writes
  up the case with confidence and evidence.

```bash
echoint install-skill                                       # all projects: your user skills folder
echoint install-skill --dir path/to/project/skills-folder  # one project only
```

The skill's source is [`echoint/skill/SKILL.md`](echoint/skill/SKILL.md). Ask your agent, for example: *"Audit my own
digital footprint: Jane Doe, jane@acme.example, Berlin"*, or run `/echoint Jane Doe, ACME`. To skip
permission prompts for scans, allow the `echoint` (or `python -m echoint`) command in your agent's
permission settings.

## API keys and settings

Most of ECHOINT works with no keys. Run `echoint config --init` to write a template, and `echoint config`
to check what's set. Environment variables (`ECHOINT_<NAME>_KEY`, `HIBP_API_KEY`, `GITHUB_TOKEN`, …)
override the file.

| Key / setting | Unlocks |
|---|---|
| `hibp` | HIBP breached-account, paste and stealer-log search (domain lookups and Pwned Passwords are free) |
| `brave`, `serper`, `serpapi`, `exa`, `tavily`, or `settings.searxng_url` | Web search for `person-web`, `web-search` and the LinkedIn/XING staff dorks of `employees`. Serper gives 2,500 free queries, Tavily 1,000 a month, and SearXNG is free if you self-host it (below). `google_cse` still works for existing keys, but Google's Custom Search JSON API takes no new customers and shuts down on 2027-01-01; Bing's search APIs were retired in August 2025 |
| `opencorporates` | Company records and officers with dates (`opencorporates`), a person's officer roles (`person-officers`). The free tier allows 50 requests a day |
| `zefix` | The Swiss commercial register, as `user:password` (free; request credentials from zefix@bj.admin.ch) |
| `companies_house` | UK officer appointments with appointment and resignation dates (free key) |
| `kvk` | Dutch KVK numbers for the entities behind a domain (paid) |
| `openalex` | Your own OpenAlex budget; without it, keyless requests share a small daily budget per IP |
| `hunter` | Emails, names and roles for a domain; email finder for people |
| `github` | Code search, plus higher rate limits for the user and email modules |
| `virustotal`, `securitytrails`, `shodan`, `otx`, `urlscan`, `certspotter`, `ipinfo`, `emailrep` | Extra or better subdomain, IP and reputation data |
| `settings.contact` | A URL or email for the User-Agent. Wikimedia (`person-wikidata`) and the SEC (`sec-edgar`) require it |
| `settings.maigret_top` | How many of Maigret's most popular sites a username scan checks (default 500) |
| `settings.handelsregister_per_hour` | Handelsregister portal requests per rolling hour, across scans (default 30, at most 55) |

**Free web search with SearXNG.** Run a local instance and enable JSON output:

```bash
docker run -d --name searxng -p 8888:8080 searxng/searxng
# in the container's /etc/searxng/settings.yml, add "json" under search.formats, then restart it
```

and set `searxng_url = "http://127.0.0.1:8888"` under `[settings]`.

ECHOINT reads your HIBP plan's rate limit and paces its requests to match, and every source has
conservative per-host pacing. `--proxy` (HTTP or SOCKS via `pip install ".[socks]"`), `--nameserver` and
`--no-avatars` are available on every scan.

## How a scan works

```
stage 1  collectors     every applicable module, concurrently, each with its own timeout
stage 2  resolution     hosts -> A/AAAA/CNAME, wildcard and takeover checks | person pivots (emails, handles)
stage 3  enrichment     IPs -> ASN + ports/CVEs | --pivot breach checks | profile pictures embedded
```

Findings are merged by `(kind, value)`, and breach names are normalised across providers (`Adobe` equals
`Adobe.com`). Relationships carry confidence and evidence, and two independent sources raise an edge one
level. The *exposure score* (0–100) is a rough measure of how much a target exposes, not a formal risk
rating.

## Modules

`echoint sources` lists them live, with their API-key status.

- **Person:** `person-web`†, `person-pages`, `person-wayback`, `person-profiles`, `person-github`,
  `person-academic`, `person-wikidata`, `person-emails`, `person-officers`*, `person-pivot`, `avatars`
- **Subdomains:** `crtsh`, `certspotter`, `hackertarget`, `urlscan`, `rapiddns`, `otx`, `virustotal`*,
  `securitytrails`*, `shodan-dns`*
- **Archives:** `wayback`, `commoncrawl`, `wayback-profiles`
- **Maps:** `geolocate` (OpenStreetMap)
- **DNS / infrastructure:** `dns`, `rdap`, `axfr` (active), `resolve`, `ip-enrich`, `internetdb`, `ipinfo`,
  `rdap-ip`, `ptr`, `reverse-ip`, `shodan`*
- **People & email:** `employees`, `colleagues`, `pgp`, `web-search`†, `hunter`*, `github-code`*, `crawler` (active), `bing`/`duckduckgo`
  (opt-in scrapers), `email-intel`, `gravatar`, `pgp-email`, `github-email`, `emailrep`*
- **Breaches & leaks:** `hibp`*, `hibp-domain`, `xposedornot`, `xposedornot-domain`, `leakcheck`,
  `hudsonrock`, `email-pivot` (`--pivot`)
- **Organisations & registers:** `org-profile`, `handelsregister`, `fr-registre`, `fr-registre-person`, `brreg`,
  `prh`, `ares`, `zefix`*, `opencorporates`*, `gleif`, `companies-house`*, `companies-house-company`*,
  `kvk`*, `sec-edgar` (needs `settings.contact`)
- **Accounts:** `accounts` (44 sites), `maigret-sites` (top 500 of Maigret's database), `account-links`
  (corroboration), `github-user`, `keybase`, `wayback-profiles`

\* needs an API key. † needs a search provider. *Active* modules contact the target's own servers, and
`--passive` skips them.

### Writing a module

```python
from echoint.core.models import Kind, TargetType
from echoint.modules.base import Module, register

@register
class MySource(Module):
    name = "mysource"
    description = "What it finds"
    targets = (TargetType.DOMAIN,)
    optional_key = "mysource"
    rate_limits = {"api.mysource.example": 1.0}

    async def run(self, domain, ctx):
        data = await ctx.http.get_json("https://api.mysource.example/v1/hosts", params={"d": domain})
        for host in data or []:
            yield self.F(Kind.SUBDOMAIN, host)
            yield self.R(("domain", domain), "has_subdomain", ("subdomain", host), "high", "mysource")
```

`ctx.http` gives you retries, `Retry-After` handling, per-host pacing and friendly errors. `ctx.dns` is an
async resolver, and `ctx.results` holds everything found so far. To add a username site, add one `Site(...)`
line to `echoint/modules/sites.py` with a `known` username, then run `echoint sites --verify`.

## Development

```bash
pip install -e ".[dev]"
pytest                              # offline: httpx.MockTransport and a fake resolver
python scripts/make_demo.py         # fictional demo cases -> docs/demo/, docs/demo-cases/
python scripts/render_assets.py     # banner and screenshots (needs Edge/Chrome and Pillow)

# web console UI (Node.js 18+)
cd console && npm install
echoint console --cases ../docs/demo-cases --no-open   # data server on :8765
npm run dev                         # UI with hot reload on :3000, proxies /data to :8765
npm run export                      # production build -> echoint/console_dist/ (shipped in the package)
```

## Responsible use

Use ECHOINT only on yourself, on targets you are authorised to assess, or for another legitimate purpose
such as due diligence, journalism or fraud investigation, and handle the results under GDPR or whatever
law applies.
- It collects only what is publicly reachable. It never logs in, never gets past login walls, CAPTCHAs or
  paywalls, and never contacts the person.
- It doesn't use people-search data brokers and doesn't look for home addresses or relatives.
- No face recognition: it never searches the web by face and never estimates age, sex or other traits from
  photos. It only recognises the *same picture file* (identical or resized) across accounts already in a
  case, for self-audits, organisations and public figures (`pip install "echoint[images]"` for resized copies).
- Record why you're investigating with `--purpose`; it appears in every report. Keep case folders private
  (`cases/` is git-ignored).
- Treat person results as leads rather than proof, and check the evidence column. Respect each source's
  terms of service.

**Known limits:**
- Free services are sometimes down: crt.sh often returns 502, Common Crawl is overloaded, and Hudson Rock
  can time out. The Modules view shows what failed.
- Search engines poison or CAPTCHA scripted clients, which is why scraping is opt-in.
- Regional pages about rare names can be missing from some search indexes entirely. Use `--domain` and
  `--page`, or a search key.
- Shodan CVEs are inferred from banners and need manual checking.

## Credits

Username site data for `maigret-sites` comes from [Maigret](https://github.com/soxoj/maigret) (MIT licence)
and is downloaded at runtime, not bundled. Breach data: [Have I Been Pwned](https://haveibeenpwned.com)
(CC BY 4.0), [XposedOrNot](https://xposedornot.com), [LeakCheck](https://leakcheck.io) and
[Hudson Rock](https://www.hudsonrock.com).

## License

ECHOINT is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). You may use,
study, modify and share it. If you run a modified version as a network service, you must also offer its
source code to that service's users.
