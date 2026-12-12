import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone
import re
import pandas as pd
from logger_setup import setup_logger
logger = setup_logger('storage')

def normalize_date(value):
    try:
        d = pd.to_datetime(value, utc=True, errors='coerce')
        return None if pd.isna(d) else d.isoformat()
    except (ValueError, TypeError):
        return None

class ThreatStorage:
    def __init__(self, db_name='threats.db'):
        self.db_path = Path(__file__).parent / db_name
        with self.connection() as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT UNIQUE,
                content TEXT, link TEXT, source TEXT, published TEXT,
                hotniva TEXT DEFAULT 'Ej analyserat', category TEXT DEFAULT 'Ej analyserat',
                risk_score INTEGER, summary TEXT DEFAULT '', recommendation TEXT DEFAULT '',
                fetched_at TEXT, cve_id TEXT, analysis_status TEXT DEFAULT 'pending')''')
            cols = {r[1] for r in conn.execute('PRAGMA table_info(threats)')}
            for name in ('fetched_at', 'cve_id', 'analysis_status'):
                if name not in cols:
                    conn.execute(f'ALTER TABLE threats ADD COLUMN {name} TEXT')
            for name, kind in [('cvss_score','REAL'),('cvss_version','TEXT'),('cvss_source','TEXT')]:
                if name not in cols:
                    conn.execute(f'ALTER TABLE threats ADD COLUMN {name} {kind}')
            conn.execute("UPDATE threats SET analysis_status=CASE WHEN hotniva='Fel' THEN 'error' WHEN hotniva IN ('Kritisk','Hög','Medel','Låg') AND risk_score BETWEEN 1 AND 10 THEN 'done' ELSE 'pending' END WHERE analysis_status IS NULL")
            conn.execute("UPDATE threats SET risk_score=NULL, category='Ej analyserat' WHERE analysis_status != 'done'")
            for row_id, published, title, cve, content in conn.execute('SELECT id,published,title,cve_id,content FROM threats').fetchall():
                ids = set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', (title or '')+' '+(content or ''), re.I))
                conn.execute('UPDATE threats SET published=?, cve_id=? WHERE id=?', (normalize_date(published), cve or (next(iter(ids)).upper() if len(ids)==1 else None), row_id))
            conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_date ON threats(published)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_cve ON threats(cve_id)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_link ON threats(link)')
    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        try:
            with conn:
                yield conn
        finally:
            conn.close()
    def get_all_entries(self):
        with self.connection() as conn:
            return pd.read_sql_query('SELECT * FROM threats ORDER BY published DESC, id DESC', conn)
    def get_unique_sources(self):
        with self.connection() as conn:
            return [r[0] for r in conn.execute('SELECT DISTINCT source FROM threats WHERE source IS NOT NULL ORDER BY source')]
    def insert_entries(self, entries):
        added = duplicates = failed = 0
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            for entry in entries:
                try:
                    if self._insert(conn, **entry):
                        added += 1
                    else:
                        duplicates += 1
                except (sqlite3.Error, TypeError, ValueError) as e:
                    failed += 1
                    logger.error('Insert failed: %s', e)
        logger.info('Batch: added=%s duplicates=%s failed=%s', added, duplicates, failed)
        return added, duplicates, failed

    def insert_entry(self, title, content, link, source, published, fetched_at=None, cve_id=None, cvss_score=None, cvss_version=None, cvss_source=None):
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            return self._insert(conn,title,content,link,source,published,fetched_at,cve_id,cvss_score,cvss_version,cvss_source)

    def _insert(self, conn, title, content, link, source, published, fetched_at=None, cve_id=None, cvss_score=None, cvss_version=None, cvss_source=None):
        if cvss_score is not None and cve_id:
            conn.execute("UPDATE threats SET cvss_score=?,cvss_version=?,cvss_source=? WHERE cve_id=?", (cvss_score,cvss_version,cvss_source,cve_id))
        elif cve_id:
            existing = conn.execute("SELECT cvss_score,cvss_version,cvss_source FROM threats WHERE cve_id=? AND cvss_score IS NOT NULL LIMIT 1", (cve_id,)).fetchone()
            if existing:
                cvss_score,cvss_version,cvss_source = existing
        if conn.execute("SELECT 1 FROM threats WHERE title=? OR (link=? AND ? != '') OR (cve_id=? AND source=?)", (title,link,link,cve_id,source)).fetchone():
            return False
        conn.execute("INSERT INTO threats(title,content,link,source,published,fetched_at,cve_id,cvss_score,cvss_version,cvss_source,hotniva,category,risk_score,analysis_status) VALUES(?,?,?,?,?,?,?,?,?,?,'Ej analyserat','Ej analyserat',NULL,'pending')", (title,content,link,source,normalize_date(published),fetched_at or datetime.now(timezone.utc).isoformat(),cve_id,cvss_score,cvss_version,cvss_source))
        return True
    def update_analysis(self, entry_id, hotniva, kategori, risk_score, sammanfattning, rekommendation, analysis_status='done'):
        with self.connection() as conn:
            conn.execute('UPDATE threats SET hotniva=?,category=?,risk_score=?,summary=?,recommendation=?,analysis_status=? WHERE id=?', (hotniva,kategori,risk_score,sammanfattning,rekommendation,analysis_status,entry_id))
        logger.info('Analysis id=%s status=%s',entry_id,analysis_status)
