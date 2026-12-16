"""SQLite persistence for analysis history. All queries are parameterised."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    sender TEXT, subject TEXT, body TEXT, headers TEXT,
    verdict TEXT NOT NULL, risk_score INTEGER NOT NULL, ml_label TEXT,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_verdict ON analyses(verdict);
"""


class Database:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._conn()) as c, c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    @staticmethod
    def _row(r, full=False):
        d = {"id": r["id"], "created_at": r["created_at"], "sender": r["sender"], "subject": r["subject"],
             "verdict": r["verdict"], "risk_score": r["risk_score"], "ml_label": r["ml_label"]}
        if full:
            d.update(body=r["body"], headers=r["headers"], result=json.loads(r["result_json"]))
        return d

    def add(self, sender, subject, body, headers, result) -> int:
        with closing(self._conn()) as c, c:
            cur = c.execute(
                "INSERT INTO analyses (created_at, sender, subject, body, headers, verdict, risk_score, ml_label, result_json)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (result["analyzed_at"], sender, subject, body, headers, result["verdict"], result["risk_score"],
                 result["ml"]["label"], json.dumps(result)))
            return cur.lastrowid

    def get(self, aid: int):
        with closing(self._conn()) as c:
            r = c.execute("SELECT * FROM analyses WHERE id=?", (aid,)).fetchone()
        return self._row(r, full=True) if r else None

    def list(self, q="", verdict="", limit=15, offset=0):
        where, args = [], []
        if q:
            where.append("(sender LIKE ? OR subject LIKE ?)")
            args += [f"%{q}%", f"%{q}%"]
        if verdict:
            where.append("verdict=?")
            args.append(verdict)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with closing(self._conn()) as c:
            total = c.execute(f"SELECT COUNT(*) FROM analyses {clause}", args).fetchone()[0]
            rows = c.execute(f"SELECT * FROM analyses {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                             args + [limit, offset]).fetchall()
        return [self._row(r) for r in rows], total

    def delete(self, aid: int) -> bool:
        with closing(self._conn()) as c, c:
            return c.execute("DELETE FROM analyses WHERE id=?", (aid,)).rowcount > 0

    def clear(self) -> int:
        with closing(self._conn()) as c, c:
            return c.execute("DELETE FROM analyses").rowcount

    def stats(self) -> dict:
        today = datetime.now(timezone.utc).date()
        days = [(today - timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
        with closing(self._conn()) as c:
            total = c.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            avg = c.execute("SELECT AVG(risk_score) FROM analyses").fetchone()[0]
            by_v = {r[0]: r[1] for r in c.execute("SELECT verdict, COUNT(*) FROM analyses GROUP BY verdict")}
            tl = c.execute("SELECT date(created_at) d, verdict, COUNT(*) n FROM analyses WHERE d >= ? GROUP BY d, verdict",
                           (days[0],)).fetchall()
            recent = c.execute("SELECT result_json FROM analyses ORDER BY id DESC LIMIT 500").fetchall()
        timeline = {d: {"date": d, "phishing": 0, "suspicious": 0, "legitimate": 0} for d in days}
        for r in tl:
            if r["d"] in timeline:
                timeline[r["d"]][r["verdict"]] = r["n"]
        counts = {}
        for r in recent:
            for f in json.loads(r["result_json"])["findings"]:
                if f["severity"] in ("high", "medium"):
                    counts[f["title"]] = counts.get(f["title"], 0) + 1
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:8]
        return {"total": total, "avg_risk": round(avg or 0, 1),
                "by_verdict": {k: by_v.get(k, 0) for k in ("phishing", "suspicious", "legitimate")},
                "timeline": list(timeline.values()),
                "top_indicators": [{"title": t, "count": n} for t, n in top]}
