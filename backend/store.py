import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, dataset TEXT NOT NULL, origin TEXT NOT NULL,
                kind TEXT NOT NULL, timestamp TEXT NOT NULL, src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL, fingerprint TEXT NOT NULL, payload TEXT NOT NULL,
                UNIQUE(dataset,kind,fingerprint));
            CREATE INDEX IF NOT EXISTS event_dataset_time ON events(dataset,timestamp);
            CREATE INDEX IF NOT EXISTS event_dataset_kind_time ON events(dataset,kind,timestamp);
            CREATE TABLE IF NOT EXISTS cases (
                dataset TEXT NOT NULL, config TEXT NOT NULL, run_id TEXT NOT NULL,
                scenario TEXT NOT NULL, label INTEGER NOT NULL, predicted INTEGER NOT NULL,
                PRIMARY KEY(dataset,config,run_id));
            CREATE TABLE IF NOT EXISTS reviews (
                dataset TEXT NOT NULL, incident_id TEXT NOT NULL, status TEXT NOT NULL,
                note TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY(dataset,incident_id));
            CREATE TABLE IF NOT EXISTS imports (
                id INTEGER PRIMARY KEY, dataset TEXT NOT NULL, kind TEXT NOT NULL,
                sha256 TEXT NOT NULL, accepted INTEGER NOT NULL, duplicates INTEGER NOT NULL,
                rejected INTEGER NOT NULL, imported_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS review_log (
                id INTEGER PRIMARY KEY, dataset TEXT NOT NULL, incident_id TEXT NOT NULL,
                previous_status TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL,
                created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sensors (
                sensor_id TEXT PRIMARY KEY, dataset TEXT NOT NULL, reported_state TEXT NOT NULL,
                mode TEXT NOT NULL, version TEXT NOT NULL, message TEXT NOT NULL,
                received_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS captures (
                dataset TEXT NOT NULL, sha256 TEXT NOT NULL, label TEXT NOT NULL,
                pcap BLOB NOT NULL, registered_at TEXT NOT NULL,
                PRIMARY KEY(dataset,sha256));
            CREATE TABLE IF NOT EXISTS capture_events (
                dataset TEXT NOT NULL, fingerprint TEXT NOT NULL, capture_sha256 TEXT NOT NULL,
                log_sha256 TEXT NOT NULL, PRIMARY KEY(dataset,fingerprint),
                FOREIGN KEY(dataset,capture_sha256) REFERENCES captures(dataset,sha256));
            """)
            columns={r[1] for r in con.execute('PRAGMA table_info(imports)')}
            if 'details' not in columns:
                con.execute("ALTER TABLE imports ADD COLUMN details TEXT NOT NULL DEFAULT '{}'")
            con.execute('PRAGMA user_version=3')

    @contextmanager
    def connection(self):
        con = sqlite3.connect(self.path, timeout=15)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA journal_mode=WAL")
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def insert_events(self, dataset, origin, rows, file_hash, rejected=0, details=None):
        added = 0
        with self.connection() as con:
            for row in rows:
                digest = fingerprint(row)
                cur = con.execute("INSERT OR IGNORE INTO events(dataset,origin,kind,timestamp,src_ip,dst_ip,fingerprint,payload) VALUES(?,?,?,?,?,?,?,?)",
                                  (dataset, origin, row["kind"], row["timestamp"], row["src_ip"], row["dst_ip"], digest, json.dumps(row, ensure_ascii=False)))
                added += cur.rowcount
            con.execute("INSERT INTO imports(dataset,kind,sha256,accepted,duplicates,rejected,imported_at,details) VALUES(?,?,?,?,?,?,?,?)",
                        (dataset, rows[0]["kind"] if rows else (details or {}).get('kind','unknown'), file_hash, added, len(rows)-added, rejected, datetime.now(timezone.utc).isoformat(),json.dumps(details or {},ensure_ascii=False)))
        return added

    def events(self, dataset, start=None, end=None):
        query='SELECT id,origin,fingerprint,payload FROM events WHERE dataset=?'
        values=[dataset]
        if start:query+=' AND timestamp>=?';values.append(start)
        if end:query+=' AND timestamp<=?';values.append(end)
        with self.connection() as con:
            result = con.execute(query+' ORDER BY timestamp,id',values).fetchall()
        return [dict(json.loads(r["payload"]), id=r["id"], origin=r["origin"], fingerprint=r["fingerprint"]) for r in result]

    def event(self,dataset,event_id):
        with self.connection() as con:
            row=con.execute('SELECT id,origin,fingerprint,payload FROM events WHERE dataset=? AND id=?',(dataset,event_id)).fetchone()
        return dict(json.loads(row['payload']),id=row['id'],origin=row['origin'],fingerprint=row['fingerprint']) if row else None

    def event_page(self,dataset,start,end,limit,offset):
        where='dataset=? AND kind=?';values=[dataset,'snort']
        if start:where+=' AND timestamp>=?';values.append(start)
        if end:where+=' AND timestamp<=?';values.append(end)
        with self.connection() as con:
            total=con.execute('SELECT count(*) FROM events WHERE '+where,values).fetchone()[0]
            rows=con.execute('SELECT id,origin,fingerprint,payload FROM events WHERE '+where+
                             ' ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?',values+[limit,offset]).fetchall()
        return total,[dict(json.loads(r['payload']),id=r['id'],origin=r['origin'],fingerprint=r['fingerprint']) for r in rows]

    def register_capture(self,dataset,digest,label,pcap,log_digest,rows):
        with self.connection() as con:
            con.execute('INSERT OR IGNORE INTO captures VALUES(?,?,?,?,?)',
                        (dataset,digest,label,pcap,datetime.now(timezone.utc).isoformat()))
            for row in rows:
                key=fingerprint(row)
                existing=con.execute('SELECT capture_sha256 FROM capture_events WHERE dataset=? AND fingerprint=?',(dataset,key)).fetchone()
                if existing and existing['capture_sha256']!=digest:
                    raise ValueError('Cảnh báo đã được gắn với một PCAP khác trong dataset này.')
                con.execute('INSERT OR IGNORE INTO capture_events VALUES(?,?,?,?)',(dataset,key,digest,log_digest))

    def capture_for_event(self,dataset,event_fingerprint):
        with self.connection() as con:
            row=con.execute('''SELECT c.pcap,c.label,c.sha256 FROM captures c JOIN capture_events e
                ON c.dataset=e.dataset AND c.sha256=e.capture_sha256 WHERE e.dataset=? AND e.fingerprint=?''',
                            (dataset,event_fingerprint)).fetchone()
        return (row['pcap'],row['label'],row['sha256']) if row else None

    def list_captures(self):
        with self.connection() as con:
            rows=con.execute('SELECT dataset,sha256,label,length(pcap) AS bytes,registered_at FROM captures ORDER BY registered_at DESC').fetchall()
        return [dict(r) for r in rows]

    def capture_by_hash(self,dataset,sha256):
        with self.connection() as con:
            row=con.execute('SELECT pcap,label,sha256 FROM captures WHERE dataset=? AND sha256=?',(dataset,sha256)).fetchone()
        return (row['pcap'],row['label'],row['sha256']) if row else None

    def datasets(self):
        with self.connection() as con:
            names = {r[0] for r in con.execute("SELECT dataset FROM events UNION SELECT dataset FROM cases")}
        return sorted(names | {"demo", "lab"})

    def reviews(self, dataset):
        with self.connection() as con:
            return {r["incident_id"]: dict(r) for r in con.execute("SELECT * FROM reviews WHERE dataset=?", (dataset,))}

    def review(self, dataset, incident_id, status, note):
        with self.connection() as con:
            previous=con.execute('SELECT status FROM reviews WHERE dataset=? AND incident_id=?',(dataset,incident_id)).fetchone()
            con.execute('INSERT INTO review_log(dataset,incident_id,previous_status,status,note,created_at) VALUES(?,?,?,?,?,?)',
                        (dataset,incident_id,previous['status'] if previous else 'new',status,note,datetime.now(timezone.utc).isoformat()))
            con.execute("INSERT INTO reviews VALUES(?,?,?,?,?) ON CONFLICT(dataset,incident_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_at=excluded.updated_at",
                        (dataset, incident_id, status, note, datetime.now(timezone.utc).isoformat()))

    def insert_cases(self, dataset, rows, file_hash=None):
        with self.connection() as con:
            for row in rows:
                con.execute("INSERT INTO cases VALUES(?,?,?,?,?,?) ON CONFLICT(dataset,config,run_id) DO UPDATE SET scenario=excluded.scenario,label=excluded.label,predicted=excluded.predicted",
                            (dataset, row["config"], row["run_id"], row["scenario"], row["label"], row["predicted"]))
            if file_hash:
                con.execute('INSERT INTO imports(dataset,kind,sha256,accepted,duplicates,rejected,imported_at) VALUES(?,?,?,?,?,?,?)',
                            (dataset,'evaluation',file_hash,len(rows),0,0,datetime.now(timezone.utc).isoformat()))

    def cases(self, dataset):
        with self.connection() as con:
            return [dict(r) for r in con.execute("SELECT * FROM cases WHERE dataset=? ORDER BY config,run_id", (dataset,))]

    def import_history(self, dataset):
        with self.connection() as con:
            return [dict(r) for r in con.execute("SELECT * FROM imports WHERE dataset=? ORDER BY id DESC LIMIT 20", (dataset,))]

    def review_history(self,dataset,incident_id=None):
        with self.connection() as con:
            if incident_id:
                rows=con.execute('SELECT * FROM review_log WHERE dataset=? AND incident_id=? ORDER BY id DESC LIMIT 100',(dataset,incident_id))
            else:rows=con.execute('SELECT * FROM review_log WHERE dataset=? ORDER BY id DESC LIMIT 100',(dataset,))
            return [dict(r) for r in rows]

    def heartbeat(self,body):
        with self.connection() as con:
            con.execute('INSERT INTO sensors VALUES(?,?,?,?,?,?,?) ON CONFLICT(sensor_id) DO UPDATE SET dataset=excluded.dataset,reported_state=excluded.reported_state,mode=excluded.mode,version=excluded.version,message=excluded.message,received_at=excluded.received_at',
                        (body['sensor_id'],body['dataset'],body['reported_state'],body['mode'],body['version'],body['message'],datetime.now(timezone.utc).isoformat()))

    def sensors(self,dataset):
        with self.connection() as con:
            rows=[dict(r) for r in con.execute('SELECT * FROM sensors WHERE dataset=? ORDER BY sensor_id',(dataset,))]
        now=datetime.now(timezone.utc)
        for row in rows:
            row['age_seconds']=round((now-datetime.fromisoformat(row['received_at'])).total_seconds(),1)
            row['fresh']=row['age_seconds']<=15
        return rows
