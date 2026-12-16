"""Brand knowledge used to detect impersonation and look-alike domains."""
import re

BRANDS = {
    "paypal": {"keywords": ["paypal"], "domains": ["paypal.com", "paypal.me"]},
    "microsoft": {"keywords": ["microsoft", "office365", "onedrive", "outlook"],
                  "domains": ["microsoft.com", "office.com", "outlook.com", "live.com", "office365.com",
                              "onedrive.com", "microsoftonline.com", "sharepoint.com"]},
    "amazon": {"keywords": ["amazon"], "domains": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"]},
    "apple": {"keywords": ["apple", "icloud"], "domains": ["apple.com", "icloud.com"]},
    "google": {"keywords": ["google", "gmail"], "domains": ["google.com", "gmail.com", "googlemail.com"]},
    "netflix": {"keywords": ["netflix"], "domains": ["netflix.com"]},
    "facebook": {"keywords": ["facebook"], "domains": ["facebook.com", "meta.com", "fb.com"]},
    "instagram": {"keywords": ["instagram"], "domains": ["instagram.com"]},
    "linkedin": {"keywords": ["linkedin"], "domains": ["linkedin.com"]},
    "dropbox": {"keywords": ["dropbox"], "domains": ["dropbox.com"]},
    "docusign": {"keywords": ["docusign"], "domains": ["docusign.com", "docusign.net"]},
    "whatsapp": {"keywords": ["whatsapp"], "domains": ["whatsapp.com"]},
    "dhl": {"keywords": ["dhl"], "domains": ["dhl.com", "dhl.de"]},
    "fedex": {"keywords": ["fedex"], "domains": ["fedex.com"]},
    "hdfcbank": {"keywords": ["hdfc"], "domains": ["hdfcbank.com", "hdfc.com"]},
    "icicibank": {"keywords": ["icici"], "domains": ["icicibank.com"]},
    "sbi": {"keywords": ["sbi", "onlinesbi"], "domains": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"]},
    "paytm": {"keywords": ["paytm"], "domains": ["paytm.com"]},
    "flipkart": {"keywords": ["flipkart"], "domains": ["flipkart.com"]},
    "indiapost": {"keywords": ["indiapost"], "domains": ["indiapost.gov.in"]},
    "incometax": {"keywords": ["incometax"], "domains": ["incometax.gov.in", "incometaxindia.gov.in"]},
}

SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "gov.in", "nic.in", "ac.in",
                "org.in", "net.in", "res.in", "co.jp", "com.br", "co.za", "com.cn"}

FREE_PROVIDERS = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "live.com", "aol.com",
                  "proton.me", "protonmail.com", "mail.com", "rediffmail.com", "icloud.com", "gmx.com"}

AUTHORITY_WORDS = {"support", "security", "admin", "administrator", "billing", "helpdesk", "help desk",
                   "accounts", "payroll", "hr", "ceo", "service", "verification", "alert", "alerts"}

RISKY_TLDS = {"zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "support", "icu", "buzz",
              "rest", "country", "loan", "cam", "monster", "sbs"}

_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "4": "a"})


def registered_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def domain_label(host: str) -> str:
    """First label of the registered domain, e.g. 'paypa1' for secure.paypa1.com."""
    return registered_domain(host).split(".")[0]


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_in_text(text: str):
    """Return the brand key mentioned in text (host, display name...), or None."""
    t = (text or "").lower()
    tokens = set(re.split(r"[^a-z0-9]+", t))
    for key, info in BRANDS.items():
        for kw in info["keywords"]:
            if kw in tokens or (len(kw) >= 5 and kw in t):
                return key
    return None


def is_official(host: str, brand: str) -> bool:
    return registered_domain(host) in BRANDS[brand]["domains"]


def lookalike_brand(host: str):
    """Detect typosquats such as paypa1.com, rnicrosoft.com or amazzon.com."""
    label = domain_label(host)
    if not label:
        return None
    norm = label.translate(_LEET).replace("rn", "m").replace("vv", "w")
    for name in BRANDS:
        if label == name:
            continue
        if norm == name:
            return name
        if len(name) >= 6 and _edit_distance(label, name) <= 1:
            return name
    return None
