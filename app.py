"""PhishLens Flask application: REST API + static single-page UI."""
import csv
import io
import json
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, request, send_from_directory

import config
from database import Database
from email_parser import parse_raw_email
from ml.classifier import PhishClassifier
from pipeline import analyze_email
from reports import analysis_pdf, summary_pdf
from samples import SAMPLES

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
       "frame-ancestors 'none'; form-action 'self'")


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config.update(DB_PATH=config.DB_PATH, MODEL_PATH=config.MODEL_PATH, METRICS_PATH=config.METRICS_PATH,
                      MAX_CONTENT_LENGTH=config.MAX_CONTENT_LENGTH, RATE_LIMIT_PER_MIN=config.RATE_LIMIT_PER_MIN)
    app.config.update(overrides or {})

    if not app.config["MODEL_PATH"].exists():  # first run: build dataset + model automatically
        from ml.train import train
        train(model_path=app.config["MODEL_PATH"], metrics_path=app.config["METRICS_PATH"], verbose=False)
    classifier = PhishClassifier.load(app.config["MODEL_PATH"])
    db = Database(app.config["DB_PATH"])
    hits = defaultdict(deque)

    def metrics():
        p = app.config["METRICS_PATH"]
        return json.loads(p.read_text()) if p.exists() else None

    # ---- security middleware -------------------------------------------------
    @app.before_request
    def throttle():
        if request.method == "POST" and request.path.startswith("/api/"):
            q, now = hits[request.remote_addr], time.time()
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= app.config["RATE_LIMIT_PER_MIN"]:
                return jsonify(error="Too many requests. Please wait a minute and try again."), 429
            q.append(now)

    @app.after_request
    def secure(resp):
        resp.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                             "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                             "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    for code, msg in {400: "Bad request.", 404: "Not found.", 405: "Method not allowed.",
                      413: "Request too large (limit 1 MB)."}.items():
        app.register_error_handler(code, lambda e, m=msg: (jsonify(error=m), e.code))

    # ---- helpers -------------------------------------------------------------
    def text_field(data, key, limit):
        v = data.get(key, "")
        if not isinstance(v, str):
            raise ValueError(f"'{key}' must be text.")
        return v[:limit]

    def read_json():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("Send a JSON object.")
        return data

    def clean_links(raw):
        out = []
        for item in (raw if isinstance(raw, list) else [])[:50]:
            if isinstance(item, dict):
                out.append({"href": str(item.get("href", ""))[:2000], "text": str(item.get("text", ""))[:300]})
        return out

    # ---- pages & meta --------------------------------------------------------
    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", model_classes=classifier.classes)

    @app.get("/api/samples")
    def samples():
        return jsonify(SAMPLES)

    @app.get("/api/model-info")
    def model_info():
        return jsonify(metrics() or {})

    # ---- analysis ------------------------------------------------------------
    @app.post("/api/parse-eml")
    def parse_eml():
        try:
            raw = text_field(read_json(), "raw_email", config.MAX_CONTENT_LENGTH)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        if not raw.strip():
            return jsonify(error="The file is empty."), 400
        parsed = parse_raw_email(raw)
        parsed["body"] = parsed["body"][:config.MAX_BODY_CHARS]
        return jsonify(parsed)

    @app.post("/api/analyze")
    def analyze():
        try:
            data = read_json()
            if data.get("raw_email"):
                p = parse_raw_email(text_field(data, "raw_email", config.MAX_CONTENT_LENGTH))
                sender, subject, body, headers, links = p["sender"], p["subject"], p["body"], p["headers"], p["links"]
            else:
                sender, subject = text_field(data, "sender", 500), text_field(data, "subject", 500)
                body, headers = text_field(data, "body", config.MAX_BODY_CHARS), text_field(data, "headers", config.MAX_HEADER_CHARS)
                links = clean_links(data.get("links"))
        except ValueError as e:
            return jsonify(error=str(e)), 400
        body = body[:config.MAX_BODY_CHARS]
        if len(body.strip()) < 10:
            return jsonify(error="Add the email body (at least a sentence) so it can be analyzed."), 400
        result = analyze_email(classifier, sender, subject, body, headers, links)
        aid = db.add(sender, subject, body, headers, result)
        return jsonify(id=aid, sender=sender, subject=subject, body=body, result=result)

    # ---- history -------------------------------------------------------------
    @app.get("/api/history")
    def history():
        verdict = request.args.get("verdict", "")
        if verdict not in ("", *config.LABELS):
            return jsonify(error="Unknown verdict filter."), 400
        page = max(1, request.args.get("page", 1, type=int))
        size = min(50, max(1, request.args.get("size", 15, type=int)))
        rows, total = db.list(request.args.get("q", "")[:100], verdict, size, (page - 1) * size)
        return jsonify(items=rows, total=total, page=page, size=size)

    @app.get("/api/analysis/<int:aid>")
    def get_analysis(aid):
        rec = db.get(aid)
        return (jsonify(rec), 200) if rec else (jsonify(error="Analysis not found."), 404)

    @app.delete("/api/analysis/<int:aid>")
    def delete_analysis(aid):
        return (jsonify(deleted=aid), 200) if db.delete(aid) else (jsonify(error="Analysis not found."), 404)

    @app.delete("/api/history")
    def clear_history():
        return jsonify(deleted=db.clear())

    @app.get("/api/stats")
    def stats():
        return jsonify(db.stats())

    # ---- reports & export ----------------------------------------------------
    def pdf(data: bytes, name: str):
        return Response(data, mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/report/<int:aid>.pdf")
    def report(aid):
        rec = db.get(aid)
        return pdf(analysis_pdf(rec), f"phishlens-report-{aid}.pdf") if rec else (jsonify(error="Analysis not found."), 404)

    @app.get("/api/report/summary.pdf")
    def report_summary():
        rows, _ = db.list(limit=40)
        return pdf(summary_pdf(db.stats(), rows, metrics()), "phishlens-summary.pdf")

    @app.get("/api/export.csv")
    def export_csv():
        def safe(v):  # neutralise spreadsheet formula injection
            v = "" if v is None else str(v)
            return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
        rows, _ = db.list(limit=50, offset=0)
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["id", "analyzed_at_utc", "verdict", "risk_score", "model_label", "sender", "subject"])
        page = 1
        while True:
            rows, total = db.list(limit=50, offset=(page - 1) * 50)
            for r in rows:
                w.writerow([r["id"], r["created_at"], r["verdict"], r["risk_score"], r["ml_label"], safe(r["sender"]), safe(r["subject"])])
            if page * 50 >= total:
                break
            page += 1
        return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": 'attachment; filename="phishlens-history.csv"'})

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
