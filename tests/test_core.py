import pytest

from echoint.config import load_config, write_template
from echoint.core.extract import classify_url, clean_host, extract_emails, extract_hosts, is_subdomain
from echoint.core.models import Finding, ResultSet, TargetType, breach_key
from echoint.core.targets import TargetError, detect, normalize


@pytest.mark.parametrize("value,expected", [
    ("example.com", TargetType.DOMAIN),
    ("https://sub.example.co.uk/path?x=1", TargetType.DOMAIN),
    ("alice@example.com", TargetType.EMAIL),
    ("8.8.8.8", TargetType.IP),
    ("2606:4700::1111", TargetType.IP),
    ("john_doe", TargetType.USERNAME),
    ("@john.doe", TargetType.USERNAME),
])
def test_detect(value, expected):
    assert detect(value) is expected


def test_normalize():
    assert normalize("HTTPS://WWW.Example.COM:8443/x", TargetType.DOMAIN) == "www.example.com"
    assert normalize("Alice@Example.com", TargetType.EMAIL) == "alice@example.com"
    assert normalize("@octocat", TargetType.USERNAME) == "octocat"
    with pytest.raises(TargetError):
        normalize("not a domain", TargetType.DOMAIN)
    with pytest.raises(TargetError):
        detect("   ")


def test_extract_hosts_and_debris():
    text = ('<a href="https://api.example.com/x">x</a> %252Fdev.example.com '
            'mail.example.com. notexample.com example.com.evil.org \\u002fcdn.example.com')
    hosts = extract_hosts(text, "example.com")
    assert {"api.example.com", "dev.example.com", "mail.example.com", "cdn.example.com"} <= hosts
    assert "notexample.com" not in hosts
    assert not any(h.startswith("2f") or h.startswith("u002f") for h in hosts)


def test_extract_hosts_keeps_legit_hex_like_labels():
    assert "2fa.example.com" in extract_hosts("login at 2fa.example.com today", "example.com")


def test_extract_emails():
    text = ("Contact bob@example.com, jane.doe+news@mail.example.com, logo@2x.png, "
            "%22@example.com, other@gmail.com, ceo&#64;example.com")
    assert extract_emails(text, "example.com") == {"bob@example.com", "jane.doe+news@mail.example.com",
                                                   "ceo@example.com"}
    assert "other@gmail.com" in extract_emails(text)


def test_clean_host_and_subdomain():
    assert clean_host("*.Example.com.") == "example.com"
    assert clean_host("https://a.example.com:443/path") == "a.example.com"
    assert is_subdomain("a.b.example.com", "example.com")
    assert not is_subdomain("badexample.com", "example.com")


@pytest.mark.parametrize("url,category", [
    ("https://example.com/.env", "sensitive-file"),
    ("https://example.com/backup/db.sql.gz", "sensitive-file"),
    ("https://example.com/.git/config", "sensitive-file"),
    ("https://example.com/reset?token=a1b2c3d4e5f6g7h8i9", "secret-in-url"),
    ("https://example.com/login?user=x&password=hunter2", "secret-in-url"),
    ("https://example.com/?uuid=wp_7_1213382&sid=wp_7_1213382", "parameterized"),
    ("https://example.com/wiki/Page?action=refresh&key=Page.text_html", "parameterized"),
    ("https://example.com/verify?token=short", "parameterized"),
    ("https://example.com/files/report.pdf", "document"),
    ("https://example.com/wp-admin/", "endpoint"),
    ("https://example.com/robots.txt", None),
    ("https://example.com/about", None),
])
def test_classify_url(url, category):
    result = classify_url(url)
    assert (result[0] if result else None) == category


def test_resultset_merges_sources_and_data():
    rs = ResultSet()
    assert rs.add(Finding("subdomain", "WWW.Example.com.", "a", {"ips": ["1.1.1.1"]}))
    assert not rs.add(Finding("subdomain", "www.example.com", "b", {"ips": ["2.2.2.2"], "cname": ["x"]},
                              severity="low"))
    f = rs.get("subdomain", "www.example.com")
    assert f.sources == ["a", "b"]
    assert f.data["ips"] == ["1.1.1.1", "2.2.2.2"]
    assert f.data["cname"] == ["x"]
    assert f.severity == "low"
    # findings for a pivoted target are kept separately
    assert rs.add(Finding("breach", "Adobe", "x", target="a@example.com"))
    assert len(rs) == 2


def test_breach_names_merge_across_sources():
    assert breach_key("000webhost.com") == breach_key("000webhost") == "000webhost"
    rs = ResultSet()
    rs.add(Finding("breach", "Adobe", "xposedornot", {"accounts": 152000000}))
    rs.add(Finding("breach", "Adobe.com", "leakcheck", {"breach_date": "2013-10"}))
    assert len(rs) == 1
    merged = rs.of_kind("breach")[0]
    assert merged.sources == ["xposedornot", "leakcheck"]
    assert merged.data == {"accounts": 152000000, "breach_date": "2013-10"}


def test_invalid_severity():
    with pytest.raises(ValueError):
        Finding("info", "x", "s", severity="extreme")


def test_config_roundtrip(tmp_path):
    path = write_template(tmp_path / "c.toml")
    text = path.read_text(encoding="utf-8").replace('hibp = ""', 'hibp = "filekey"')
    path.write_text(text, encoding="utf-8")
    cfg = load_config(path, env={})
    assert cfg.key("hibp") == "filekey"
    assert cfg.key("shodan") is None
    cfg = load_config(path, env={"HIBP_API_KEY": "envkey", "ECHOINT_SHODAN_KEY": "s"})
    assert cfg.key("hibp") == "envkey" and cfg.key("shodan") == "s"
    with pytest.raises(FileExistsError):
        write_template(path)
