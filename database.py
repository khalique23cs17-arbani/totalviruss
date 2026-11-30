import sqlite3
from typing import Any


class ScanHistory:
    def __init__(self, db_path: str = "scan_history.db") -> None:
        self.db_path = db_path
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    status TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    hash_value TEXT,
                    file_type TEXT,
                    details TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def insert(
        self,
        filename: str,
        status: str,
        risk_score: int,
        hash_value: str | None,
        details: str,
        file_type: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (filename, status, risk_score, hash_value, details, file_type)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (filename, status, risk_score, hash_value, details, file_type),
            )

    def get_recent(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT filename, status, risk_score, hash_value, file_type, details, created_at
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_summary(self) -> dict[str, int]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status='malicious' THEN 1 ELSE 0 END) AS malicious,
                    SUM(CASE WHEN status='suspicious' THEN 1 ELSE 0 END) AS suspicious,
                    SUM(CASE WHEN status='clean' THEN 1 ELSE 0 END) AS clean,
                    COUNT(*) AS total
                FROM scans
                """
            ).fetchone()
        return {
            "malicious": int(row["malicious"] or 0),
            "suspicious": int(row["suspicious"] or 0),
            "clean": int(row["clean"] or 0),
            "total": int(row["total"] or 0),
        }
