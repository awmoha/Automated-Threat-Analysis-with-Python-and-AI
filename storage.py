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
            conn.execute("UPDATE threats SET analysis_status=CASE WHEN hotniva='Fel' THEN 'error' WHEN hotniva IN ('Kritisk','Hög','Medel','Låg') AND risk_score BETWEEN 1 AND 10 THEN 'done' ELSE 'pending' END WHERE analysis_status IS NULL")
            conn.execute("UPDATE threats SET risk_score=NULL, category='Ej analyserat' WHERE analysis_status != 'done'")
            for row_id, published, title, cve in conn.execute('SELECT id,published,title,cve_id FROM threats').fetchall():
                match = re.match(r'^\[(CVE-\d{4}-\d+)\]', title or '', re.I)
                conn.execute('UPDATE threats SET published=?, cve_id=? WHERE id=?', (normalize_date(published), cve or (match.group(1).upper() if match else None), row_id))
            conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_date ON threats(published)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_cve ON threats(cve_id)')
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
    def insert_entry(self, title, content, link, source, published, fetched_at=None, cve_id=None):
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            # Keep independent sources for the same CVE; deduplicate within a source.
            if conn.execute('SELECT 1 FROM threats WHERE title=? OR (link=? AND ? != \'\') OR (cve_id=? AND source=?)', (title,link,link,cve_id,source)).fetchone():
                return False
            conn.execute('''INSERT INTO threats(title,content,link,source,published,fetched_at,cve_id,hotniva,category,risk_score,analysis_status) VALUES(?,?,?,?,?,?,?,'Ej analyserat','Ej analyserat',NULL,'pending')''', (title,content,link,source,normalize_date(published),fetched_at or datetime.now(timezone.utc).isoformat(),cve_id))
        logger.info('Inserted source=%s title=%r', source,title)
        return True
    def update_analysis(self, entry_id, hotniva, kategori, risk_score, sammanfattning, rekommendation, analysis_status='done'):
        with self.connection() as conn:
            conn.execute('UPDATE threats SET hotniva=?,category=?,risk_score=?,summary=?,recommendation=?,analysis_status=? WHERE id=?', (hotniva,kategori,risk_score,sammanfattning,rekommendation,analysis_status,entry_id))
        logger.info('Analysis id=%s status=%s',entry_id,analysis_status)
