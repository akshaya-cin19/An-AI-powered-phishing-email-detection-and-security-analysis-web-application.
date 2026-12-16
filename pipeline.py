"""End-to-end analysis: ML classification + URL, sender, header and content analysis."""
from analyzers.content_analyzer import analyze_content
from analyzers.header_analyzer import analyze_headers
from analyzers.scoring import combine
from analyzers.sender_analyzer import analyze_sender
from analyzers.url_analyzer import analyze_urls
from email_parser import html_to_text, looks_like_html


def analyze_email(classifier, sender="", subject="", body="", headers="", links=None) -> dict:
    links = list(links or [])
    if looks_like_html(body):
        body, html_links = html_to_text(body)
        links.extend(html_links)
    ml = classifier.predict(subject, body)
    return combine(ml, analyze_urls(body, links), analyze_sender(sender),
                   analyze_headers(headers), analyze_content(subject, body))
