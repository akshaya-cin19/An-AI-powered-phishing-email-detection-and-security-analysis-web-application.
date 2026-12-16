"""Checks on the From address and display name."""
import re
from email.utils import parseaddr

from .brands import (AUTHORITY_WORDS, FREE_PROVIDERS, RISKY_TLDS, brand_in_text, is_official,
                     lookalike_brand, registered_domain)
from .common import make_finding


def analyze_sender(sender: str) -> dict:
    cat, findings = "Sender", []
    name, addr = parseaddr(sender or "")
    if not addr or "@" not in addr:
        findings.append(make_finding(cat, "No valid sender address", "The From field is empty or malformed.", 20 if sender else 0))
        if not sender:
            findings[-1] = make_finding(cat, "Sender not provided", "Add the From field for a more accurate verdict.")
        return {"score": sum(f["points"] for f in findings), "findings": findings, "name": name, "address": addr}

    local, domain = addr.lower().rsplit("@", 1)
    reg = registered_domain(domain)
    tld = domain.rsplit(".", 1)[-1]

    # Display name contains a different e-mail address, e.g. "support@paypal.com" <x@evil.ru>
    m = re.search(r"[\w.+-]+@([\w.-]+)", name)
    if m and registered_domain(m.group(1).lower()) != reg:
        findings.append(make_finding(cat, "Display name shows a different address",
                                     f"The name mentions {m.group(0)} but the real address is {addr}.", 30))

    brand_in_name = brand_in_text(name)
    brand_in_domain = brand_in_text(domain)
    if brand_in_name and not is_official(domain, brand_in_name):
        findings.append(make_finding(cat, f"Display name claims to be {brand_in_name}",
                                     f"'{name}' is sent from {domain}, which is not an official {brand_in_name} domain.", 35))
    elif brand_in_domain and not is_official(domain, brand_in_domain):
        findings.append(make_finding(cat, f"Domain imitates {brand_in_domain}",
                                     f"{domain} contains '{brand_in_domain}' but is not owned by that brand.", 35))
    look = lookalike_brand(domain)
    if look and not is_official(domain, look):
        findings.append(make_finding(cat, f"Look-alike domain of {look}", f"{reg} closely resembles the genuine {look} domain.", 40))

    if reg in FREE_PROVIDERS and any(w in name.lower().split() or w in name.lower() for w in AUTHORITY_WORDS):
        findings.append(make_finding(cat, "Official-sounding name on a free mail service",
                                     f"'{name}' uses {reg}. Organisations normally send from their own domain.", 20))
    if "xn--" in domain:
        findings.append(make_finding(cat, "Punycode sender domain", "May hide look-alike characters.", 25))
    if tld in RISKY_TLDS:
        findings.append(make_finding(cat, f"Sender domain uses .{tld}", "This TLD is frequently abused for phishing.", 12))
    if domain.count("-") >= 3:
        findings.append(make_finding(cat, "Many hyphens in sender domain", "Typical of generated phishing domains.", 8))
    if sum(c.isdigit() for c in domain.split(".")[0]) >= 3:
        findings.append(make_finding(cat, "Digits in sender domain", "Domains stuffed with numbers are rarely legitimate.", 8))
    if re.search(r"\d{6,}", local):
        findings.append(make_finding(cat, "Auto-generated looking mailbox name", "Long digit strings in the local part suggest a throw-away account.", 8))

    if not findings:
        findings.append(make_finding(cat, "Sender looks consistent", f"{addr} shows no impersonation or look-alike traits. This does not prove it was not spoofed; check SPF/DKIM/DMARC in the headers."))
    return {"score": min(100, sum(f["points"] for f in findings)), "findings": findings, "name": name, "address": addr}
