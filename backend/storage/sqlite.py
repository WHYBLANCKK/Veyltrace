"""Local, single-worker repository. Each operation owns a short-lived connection."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from backend.domain.evidence import CaseSnapshot, ImportRecord, ValidatedImport
from backend.domain.reports import Decision, ReportRevision, Review, ReviewConflict

_SCHEMA = """
CREATE TABLE IF NOT EXISTS imports(
 id TEXT PRIMARY KEY, source TEXT NOT NULL, received TEXT NOT NULL, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
 id TEXT PRIMARY KEY, import_id TEXT NOT NULL REFERENCES imports ON DELETE CASCADE,
 title TEXT NOT NULL, count INTEGER NOT NULL, snapshot TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_import ON cases(import_id);
CREATE TABLE IF NOT EXISTS events(
 case_id TEXT REFERENCES cases ON DELETE CASCADE, id TEXT, position INTEGER NOT NULL,
 PRIMARY KEY(case_id,id));
CREATE TABLE IF NOT EXISTS runs(
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases ON DELETE CASCADE,
 request_key TEXT NOT NULL UNIQUE, state TEXT NOT NULL, queued TEXT NOT NULL,
 started TEXT, finished TEXT, reason TEXT, revision INTEGER NOT NULL DEFAULT 0,
 urgency TEXT, UNIQUE(id,case_id));
CREATE INDEX IF NOT EXISTS by_case ON runs(case_id,queued);
CREATE TABLE IF NOT EXISTS progress(
 run_id TEXT REFERENCES runs ON DELETE CASCADE, sequence INTEGER, stage TEXT,
 state TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY(run_id,sequence));
CREATE UNIQUE INDEX IF NOT EXISTS terminal ON progress(run_id)
 WHERE stage IS NULL AND state IN ('completed','partial','cancelled','failed');
CREATE TABLE IF NOT EXISTS stages(
 run_id TEXT REFERENCES runs ON DELETE CASCADE, agent TEXT, payload TEXT NOT NULL,
 PRIMARY KEY(run_id,agent));
CREATE TABLE IF NOT EXISTS findings(
 run_id TEXT REFERENCES runs ON DELETE CASCADE, id TEXT, payload TEXT NOT NULL,
 PRIMARY KEY(run_id,id));
CREATE TABLE IF NOT EXISTS citations(
 run_id TEXT, finding_id TEXT, case_id TEXT, event_id TEXT,
 PRIMARY KEY(run_id,finding_id,event_id),
 FOREIGN KEY(run_id,finding_id) REFERENCES findings ON DELETE CASCADE,
 FOREIGN KEY(run_id,case_id) REFERENCES runs(id,case_id) ON DELETE CASCADE,
 FOREIGN KEY(case_id,event_id) REFERENCES events ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS recommendations(
 run_id TEXT REFERENCES runs ON DELETE CASCADE, id TEXT, payload TEXT NOT NULL,
 PRIMARY KEY(run_id,id));
CREATE TABLE IF NOT EXISTS reports(
 run_id TEXT REFERENCES runs ON DELETE CASCADE, revision INTEGER, payload TEXT NOT NULL,
 PRIMARY KEY(run_id,revision));
CREATE TABLE IF NOT EXISTS reviews(
 run_id TEXT, recommendation_id TEXT, revision INTEGER, payload TEXT NOT NULL,
 PRIMARY KEY(run_id,recommendation_id),
 FOREIGN KEY(run_id,recommendation_id) REFERENCES recommendations ON DELETE CASCADE,
 FOREIGN KEY(run_id,revision) REFERENCES reports ON DELETE CASCADE);
PRAGMA user_version=1;
"""
_TITLES = {
    "scenario_1": "Account activity & file transfer",
    "scenario_2": "Database access attempt",
    "scenario_3": "Endpoint malware alert",
    "scenario_4": "Privilege change & remote access",
}


class Missing(LookupError):
    pass


class Conflict(ValueError):
    pass


def _one(db, query, *values):
    row = db.execute(query, values).fetchone()
    if row is None:
        raise Missing
    return dict(row)


def title(source, key):
    if source == "demo":
        return _TITLES[key]
    return key or "Imported activity"


class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        with self.connection() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise RuntimeError("Unsupported database version")
            db.commit()
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)

    def acquire_worker(self):
        # Hold the lease on a separate, empty file so the evidence database never
        # has an open transaction while an investigation is running.
        lock = self.path.with_name(self.path.name + ".lock")
        db = sqlite3.connect(lock, timeout=0, check_same_thread=False)
        try:
            db.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError:
            db.close()
            raise RuntimeError("Cannot acquire the local worker lock. Check for another instance.") from None
        return db

    @contextmanager
    def connection(self, write=False):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db
        finally:
            db.close()

    def add(self, batch: ValidatedImport):
        record = batch.record
        cases = [(c.ref.case_id, record.import_id, title(record.source, c.external_case_key),
                  len(c.events), c.model_dump_json()) for c in batch.cases]
        with self.connection(True) as db:
            db.execute("INSERT INTO imports VALUES(?,?,?,?)", (
                record.import_id, record.source, record.received_at.isoformat(), record.model_dump_json()))
            db.executemany("INSERT INTO cases VALUES(?,?,?,?,?)", cases)
            db.executemany("INSERT INTO events VALUES(?,?,?)",
                           ((c.ref.case_id, e.ref.event_id, i) for c in batch.cases
                            for i, e in enumerate(c.events)))
        return {"import_id": record.import_id, "source": record.source, "count": record.event_count,
                "cases": [{"id": c[0], "title": c[2], "count": c[3]} for c in cases]}

    def history(self, search="", status="", limit=40, offset=0):
        query = """
          SELECT c.id,c.title,c.count,c.import_id,i.source,i.received,r.id run_id,
                 coalesce(r.state,'ready') status,r.urgency,r.revision
          FROM cases c JOIN imports i ON i.id=c.import_id
          LEFT JOIN runs r ON r.id=(SELECT id FROM runs WHERE case_id=c.id
                                   ORDER BY queued DESC,rowid DESC LIMIT 1)
          WHERE (?='' OR coalesce(r.state,'ready')=?)
            AND instr(lower(c.title||' '||i.received||' '||coalesce(r.state,'ready')||
                     ' '||coalesce(r.urgency,'')||' '||c.id),lower(?))>0
          ORDER BY i.received DESC,c.rowid LIMIT ? OFFSET ?"""
        with self.connection() as db:
            rows = list(db.execute(query, (status, status, search, limit+1, offset)))
        return {"cases": [dict(row) for row in rows[:limit]], "more": len(rows) > limit}

    def case(self, case_id):
        with self.connection() as db:
            data = _one(db, """SELECT c.*,i.source,i.received FROM cases c JOIN imports i
                               ON c.import_id=i.id WHERE c.id=?""", case_id)
            data["runs"] = [dict(row) for row in db.execute(
                "SELECT id,state,queued,revision FROM runs WHERE case_id=? ORDER BY queued DESC,rowid DESC",
                (case_id,))]
        data["snapshot"] = json.loads(data["snapshot"])
        return data

    def batch(self, case_id):
        with self.connection() as db:
            data = _one(db, """SELECT snapshot,record FROM cases JOIN imports
                               ON cases.import_id=imports.id WHERE cases.id=?""", case_id)
        case = CaseSnapshot.model_validate_json(data["snapshot"])
        record = ImportRecord.model_validate_json(data["record"])
        return ValidatedImport(record=ImportRecord(**{**record.model_dump(), "case_count": 1,
                               "event_count": len(case.events)}), cases=(case,))

    def lookup(self, case_id, key):
        with self.connection() as db:
            row = db.execute("SELECT id,case_id FROM runs WHERE request_key=?", (key,)).fetchone()
            if row and row["case_id"] != case_id:
                raise Conflict
            return row["id"] if row else None

    def reserve(self, run, key):
        rid, cid = run.ref.run_id, run.ref.snapshot.case_id
        at = run.queued_at.isoformat()
        with self.connection(True) as db:
            _one(db, "SELECT id FROM cases WHERE id=?", cid)
            db.execute("INSERT INTO runs(id,case_id,request_key,state,queued) VALUES(?,?,?,'queued',?)",
                       (rid, cid, key, at))
            db.execute("INSERT INTO progress VALUES(?,1,NULL,'queued',?)", (rid, at))

    def record(self, event, stage=None, result=None):
        rid, at = event.run.run_id, event.at.isoformat()
        payload = stage.model_dump_json() if stage else None
        report = result.report if result else None
        serialized = report.model_dump_json() if report else None
        findings = [(rid, f.finding_id, f.model_dump_json()) for f in result.findings] if result else []
        with self.connection(True) as db:
            row = _one(db, "SELECT case_id,state FROM runs WHERE id=?", rid)
            if row["state"] not in ("queued", "running") or row["case_id"] != event.run.snapshot.case_id:
                raise Conflict
            db.execute("INSERT INTO progress VALUES(?,?,?,?,?)",
                       (rid, event.sequence, event.stage, event.state, at))
            if stage:
                if stage.run != event.run or stage.agent != event.stage or stage.outcome != event.state:
                    raise Conflict
                db.execute("INSERT INTO stages VALUES(?,?,?)", (rid, stage.agent, payload))
            if event.stage is not None:
                return
            if event.state == "running":
                db.execute("UPDATE runs SET state='running',started=? WHERE id=?", (at, rid))
                return
            if (not result or result.run.ref != event.run or result.run.state != event.state
                    or bool(report) != (event.state in ("completed", "partial"))):
                raise Conflict
            db.executemany("INSERT INTO findings VALUES(?,?,?)", findings)
            db.executemany("INSERT INTO citations VALUES(?,?,?,?)",
                           ((rid, f.finding_id, r.snapshot.case_id, r.event_id)
                            for f in result.findings for r in f.evidence))
            if report:
                db.executemany("INSERT INTO recommendations VALUES(?,?,?)",
                               ((rid, r.recommendation_id, r.model_dump_json())
                                for r in report.recommendations))
                db.execute("INSERT INTO reports VALUES(?,1,?)", (rid, serialized))
            db.execute("UPDATE runs SET state=?,finished=?,revision=?,urgency=? WHERE id=?",
                       (event.state, at, int(bool(report)), report.assessment.urgency if report else None, rid))

    def interrupt(self, run_id=None):
        """Recover unfinished work at startup without rerunning an investigation."""
        with self.connection(True) as db:
            rows = db.execute("""SELECT id,state FROM runs WHERE state IN ('queued','running')
                                 AND (? IS NULL OR id=?)""", (run_id, run_id)).fetchall()
            for rid, state in rows:
                last = _one(db, "SELECT sequence,at FROM progress WHERE run_id=? ORDER BY sequence DESC LIMIT 1", rid)
                at = max(datetime.now(UTC), datetime.fromisoformat(last["at"])).isoformat()
                end = "cancelled" if state == "queued" else "failed"
                reason = "storage_error" if run_id else "interrupted"
                db.execute("UPDATE runs SET state=?,finished=?,reason=? WHERE id=?", (end, at, reason, rid))
                db.execute("INSERT INTO progress VALUES(?,?,NULL,?,?)", (rid, last["sequence"]+1, end, at))
        return len(rows)

    def progress(self, rid, after=0):
        with self.connection() as db:
            _one(db, "SELECT id FROM runs WHERE id=?", rid)
            return [dict(r) for r in db.execute(
                "SELECT * FROM progress WHERE run_id=? AND sequence>? ORDER BY sequence", (rid, after))]

    def run(self, rid):
        with self.connection() as db:
            data = _one(db, """SELECT id,case_id,state,queued,started,finished,reason,revision,
                                urgency FROM runs WHERE id=?""", rid)
            data["progress"] = [dict(r) for r in db.execute(
                "SELECT * FROM progress WHERE run_id=? ORDER BY sequence", (rid,))]
            if data["revision"]:
                raw = _one(db, "SELECT payload FROM reports WHERE run_id=? AND revision=?",
                           rid, data["revision"])["payload"]
            else:
                raw = None
                for table in ("stages", "findings"):
                    data[table] = [json.loads(r[0]) for r in db.execute(
                        f"SELECT payload FROM {table} WHERE run_id=? ORDER BY rowid", (rid,))]
        data["report"] = json.loads(raw) if raw else None
        return data

    def report(self, rid, number=None):
        with self.connection() as db:
            if number is None:
                number = _one(db, "SELECT revision FROM runs WHERE id=?", rid)["revision"]
                if not number:
                    raise Conflict
            raw = _one(db, "SELECT payload FROM reports WHERE run_id=? AND revision=?", rid, number)
        return ReportRevision.model_validate_json(raw["payload"])

    def decide(self, rid, recommendation_id, decision: Decision, note=None):
        # Compare and swap the revision. Validation and serialization happen outside the writer lock.
        while True:
            current = self.report(rid)
            if not any(r.recommendation_id == recommendation_id for r in current.recommendations):
                raise Missing
            if any(r.recommendation_id == recommendation_id and not r.requires_review
                   for r in current.recommendations):
                raise Conflict
            prior = current.reviews[-1].reviewed_at if current.reviews else current.run.finished_at
            review = Review(run=current.run.ref, recommendation_id=recommendation_id,
                            decision=decision, note=note, reviewed_at=max(datetime.now(UTC), prior))
            try:
                updated = current.record_review(review)
            except ReviewConflict:
                raise Conflict from None
            if updated is current:
                return current.revision
            payload = updated.model_dump_json()
            with self.connection(True) as db:
                row = _one(db, "SELECT revision FROM runs WHERE id=?", rid)
                if row["revision"] != current.revision:
                    continue
                db.execute("INSERT INTO reports VALUES(?,?,?)", (rid, updated.revision, payload))
                db.execute("INSERT INTO reviews VALUES(?,?,?,?)",
                           (rid, recommendation_id, updated.revision, review.model_dump_json()))
                db.execute("UPDATE runs SET revision=? WHERE id=?", (updated.revision, rid))
                return updated.revision

    def delete(self, import_id):
        with self.connection(True) as db:
            _one(db, "SELECT id FROM imports WHERE id=?", import_id)
            if db.execute("""SELECT 1 FROM runs JOIN cases ON cases.id=runs.case_id
                              WHERE import_id=? AND state IN ('queued','running')""", (import_id,)).fetchone():
                raise Conflict
            db.execute("DELETE FROM imports WHERE id=?", (import_id,))
