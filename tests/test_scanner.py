from pathlib import Path

from scanner import analyze_file, analyze_files, analyze_url
from virustotal_client import get_virustotal_url_report


def test_detects_windows_executable_header():
    temp_file = Path("tests/fixtures/test_malware.exe")
    temp_file.parent.mkdir(exist_ok=True)
    temp_file.write_bytes(b"MZ\x90\x00\x00\x00\x00\x00")

    result = analyze_file(temp_file)

    assert result["status"] == "malicious"
    assert "PE header" in result["reasons"][0]

    temp_file.unlink(missing_ok=True)


def test_detects_pdf_javascript_payload():
    temp_file = Path("tests/fixtures/test_payload.pdf")
    temp_file.parent.mkdir(exist_ok=True)
    temp_file.write_bytes(b"%PDF-1.4\n/JavaScript 5 0 R\n/OpenAction 8 0 R\n")

    result = analyze_file(temp_file)

    assert result["status"] in {"suspicious", "malicious"}
    assert any("JavaScript" in reason for reason in result["reasons"])

    temp_file.unlink(missing_ok=True)


def test_handles_batch_scan():
    temp_file_1 = Path("tests/fixtures/batch_1.txt")
    temp_file_2 = Path("tests/fixtures/batch_2.exe")
    temp_file_1.write_text("This is a normal note.", encoding="utf-8")
    temp_file_2.write_bytes(b"MZ\x90\x00\x00\x00\x00\x00")

    results = analyze_files([temp_file_1, temp_file_2])

    assert len(results) == 2
    assert results[1]["status"] == "malicious"

    temp_file_1.unlink(missing_ok=True)
    temp_file_2.unlink(missing_ok=True)


def test_detects_suspicious_url():
    result = analyze_url("https://secure-login-update-paypal-verify.com/account")

    assert result["status"] in {"suspicious", "malicious"}
    assert any("login" in reason.lower() or "paypal" in reason.lower() for reason in result["reasons"])


def test_handles_clean_text_file():
    temp_file = Path("tests/fixtures/clean.txt")
    temp_file.parent.mkdir(exist_ok=True)
    temp_file.write_text("This is a normal note for a user.", encoding="utf-8")

    result = analyze_file(temp_file)

    assert result["status"] in {"clean", "suspicious"}
    temp_file.unlink(missing_ok=True)


def test_virustotal_url_report_returns_analysis_stats(monkeypatch):
    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 8}}}}

    captured = {}

    def fake_get(url, headers, timeout):
        captured["url"] = url
        captured["headers"] = headers
        return Response()

    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr("virustotal_client.requests.get", fake_get)

    result = get_virustotal_url_report("https://example.com/path")

    assert result["malicious"] == 2
    assert result["suspicious"] == 1
    assert "/api/v3/urls/" in captured["url"]
    assert captured["headers"]["x-apikey"] == "test-key"


def test_virustotal_url_report_marks_unknown_url(monkeypatch):
    class Response:
        status_code = 404

    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr("virustotal_client.requests.get", lambda *args, **kwargs: Response())

    result = get_virustotal_url_report("https://unknown.example/")

    assert result["not_found"] is True
    assert "report_url" in result
