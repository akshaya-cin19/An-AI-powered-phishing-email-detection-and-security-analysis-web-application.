"""Static analysis of URLs found in an email. URLs are never fetched (no SSRF, no tracking)."""
import ipaddress
import re
from urllib.parse import urlparse

from .brands import (RISKY_TLDS, brand_in_text, domain_label, is_official, lookalike_brand,
                     registered_domain)
from .common import make_finding

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'\)\]]+""", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly",
              "tiny.cc", "shorturl.at", "t.ly"}
TEXT_DOMAIN_RE = re.compile(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.I)
MAX_URLS = 25


def _clean(raw: str) -> str:
    raw = raw.strip().rstrip(".,;:!?'\"")
    return "http://" + raw if raw.lower().startswith("www.") else raw


def analyze_url(raw: str, link_text: str | None = None) -> dict:
    url = _clean(raw)
    flags = []

    def flag(points, title, detail):
        flags.append({"points": points, "title": title, "detail": detail})

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return {"url": url[:200], "host": "", "domain": "", "risk": 40,
                "flags": [{"points": 40, "title": "Malformed URL", "detail": "The link cannot be parsed."}]}

    try:
        ipaddress.ip_address(host)
        flag(35, "Link points to a raw IP address", "Legitimate services use domain names, not IP addresses.")
    except ValueError:
        pass

    domain = registered_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    if domain in SHORTENERS:
        flag(20, "URL shortener hides the destination", f"{domain} masks where the link really leads.")
    if "@" in parsed.netloc:
        flag(30, "Link contains '@' in the address", "Everything before '@' is ignored by browsers, a classic trick to disguise the real host.")
    if parsed.scheme == "http":
        flag(8, "Link is not encrypted (HTTP)", "Login pages on plain HTTP expose anything you type.")
    if "xn--" in host:
        flag(25, "Punycode (internationalised) domain", "Can be used to imitate a known brand with look-alike characters.")
    if tld in RISKY_TLDS:
        flag(12, f"Domain uses the .{tld} extension", "This TLD is heavily abused for throw-away phishing sites.")
    if host.count(".") >= 4:
        flag(10, "Unusually deep sub-domain chain", "Long sub-domain chains are used to bury the real domain.")
    if host.count("-") >= 3:
        flag(8, "Many hyphens in domain name", "Phishing domains often chain words such as secure-login-verify.")
    if len(url) > 100:
        flag(6, "Very long URL", "Long URLs can hide the destination or carry tracking tokens.")
    if re.search(r"[?&](?:url|redirect|redir|next|goto)=https?", parsed.query or "", re.I):
        flag(12, "Open-redirect style parameter", "The link forwards visitors to another site.")

    brand = brand_in_text(host)
    if brand and host and not is_official(host, brand):
        flag(35, f"Domain impersonates {brand}", f"'{host}' mentions {brand} but is not an official {brand} domain.")
    else:
        look = lookalike_brand(host) if host else None
        if look and not is_official(host, look):
            flag(40, f"Look-alike of {look}", f"'{domain}' is a near copy of the real {look} domain.")

    if link_text:
        m = TEXT_DOMAIN_RE.match(link_text.strip())
        if m and registered_domain(m.group(1).lower()) != domain:
            flag(40, "Link text does not match destination",
                 f"The link displays '{m.group(1)}' but opens '{host}'.")

    risk = min(100, sum(f["points"] for f in flags))
    return {"url": url[:200], "host": host, "domain": domain, "risk": risk, "flags": flags}


def analyze_urls(body: str, links: list | None = None) -> dict:
    candidates, seen = [], set()
    for link in links or []:
        href = str(link.get("href", "")).strip()
        if href.lower().startswith(("http://", "https://", "www.")) and href not in seen:
            seen.add(href)
            candidates.append((href, str(link.get("text", ""))))
    for raw in URL_RE.findall(body or ""):
        if raw not in seen:
            seen.add(raw)
            candidates.append((raw, None))

    urls = [analyze_url(u, t) for u, t in candidates[:MAX_URLS]]
    findings, done = [], set()
    for u in sorted(urls, key=lambda x: -x["risk"]):
        for f in sorted(u["flags"], key=lambda x: -x["points"]):
            key = (f["title"], u["host"])
            if key not in done:
                done.add(key)
                findings.append(make_finding("Links", f["title"], f["detail"], f["points"]))

    if not urls:
        findings.append(make_finding("Links", "No links found", "The message contains no URLs to inspect."))
        score = 0
    else:
        risks = sorted((u["risk"] for u in urls), reverse=True)
        score = min(100, int(risks[0] + 0.25 * sum(risks[1:])))
        if score == 0:
            findings.append(make_finding("Links", "No suspicious link traits", f"{len(urls)} link(s) checked, none raised a flag."))
    return {"score": score, "urls": urls, "findings": findings[:10]}
