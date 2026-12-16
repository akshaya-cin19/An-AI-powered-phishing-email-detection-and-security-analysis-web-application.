"""Turn raw .eml text or pasted HTML into plain text, headers and link list."""
import re
from email import message_from_string, policy
from html.parser import HTMLParser


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.links, self._href, self._text, self._skip = [], [], None, [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href, self._text = dict(attrs).get("href"), []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._href:
            self.links.append({"href": self._href, "text": "".join(self._text).strip()})
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._text.append(data)


def html_to_text(html: str):
    p = _HTMLText()
    p.feed(html)
    text = re.sub(r"\n{3,}", "\n\n", "".join(p.parts)).strip()
    return text, p.links


def looks_like_html(body: str) -> bool:
    return bool(re.search(r"<\s*(a\s|html|body|div|p[\s>]|table)", body or "", re.I))


def parse_raw_email(raw: str) -> dict:
    msg = message_from_string(raw, policy=policy.default)
    headers = "\n".join(f"{k}: {str(v)}" for k, v in msg.items())
    body_text, links = "", []
    plain = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    if html is not None:
        html_text, links = html_to_text(html.get_content())
        body_text = html_text
    if plain is not None:
        body_text = plain.get_content()
    if plain is None and html is None and not msg.is_multipart():
        body_text = str(msg.get_payload())
    attachments = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    return {"sender": str(msg.get("From", "")), "subject": str(msg.get("Subject", "")),
            "body": body_text.strip(), "headers": headers, "links": links, "attachments": attachments}
