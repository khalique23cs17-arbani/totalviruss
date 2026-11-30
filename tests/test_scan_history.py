from pathlib import Path

from database import ScanHistory


def test_scan_history_records_result(tmp_path):
    db_path = tmp_path / "scan_history.db"
    history = ScanHistory(str(db_path))

    history.insert(
        filename="sample.exe",
        status="malicious",
        risk_score=90,
        hash_value="abc123",
        details="PE header detected",
        file_type=".exe",
    )

    rows = history.get_recent(limit=5)
    assert len(rows) == 1
    assert rows[0]["filename"] == "sample.exe"
    assert rows[0]["status"] == "malicious"
