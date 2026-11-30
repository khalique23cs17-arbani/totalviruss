import hashlib
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_keywords(path: Path) -> list[str]:
    try:
        text = path.read_bytes()
    except Exception:
        return []

    lower = text.lower()
    suspicious_words = [
        b"powershell",
        b"cmd.exe",
        b"rundll32",
        b"wscript.shell",
        b"base64",
        b"http://",
        b"https://",
        b"@echo",
        b"invoke-webrequest",
        b"shellcode",
        b"createprocess",
        b"virtualalloc",
        b"winexec",
        b"regsvr32",
        b"http client",
        b"autorun",
        b"/javascript",
        b"javascript",
        b"/openaction",
        b"/launch",
        b"/shellexec",
        b"autoopen",
        b"shell.application",
        b"this.document",
        b"vba",
    ]
    hits = [word.decode("utf-8", errors="ignore") for word in suspicious_words if word in lower]
    if not hits:
        return []
    return hits


def analyze_file(file_path: str | Path) -> dict[str, Any]:
    path = Path(file_path)
    if not path.exists():
        return {"status": "error", "reasons": ["File not found"], "hash": None}

    extension = path.suffix.lower()
    size = path.stat().st_size
    file_hash = sha256_file(path)
    reasons: list[str] = []

    try:
        header = path.read_bytes()[:64]
    except Exception:
        header = b""

    if header.startswith(b"MZ"):
        reasons.append("PE header detected: possible Windows executable or malicious loader.")

    if extension in {".exe", ".dll", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar"}:
        reasons.append("Executable or script extension is commonly used for malware payloads.")

    if extension == ".pdf":
        try:
            pdf_bytes = path.read_bytes()
        except Exception:
            pdf_bytes = b""
        lower_pdf = pdf_bytes.lower()
        if b"/javascript" in lower_pdf or b"/openaction" in lower_pdf or b"/launch" in lower_pdf:
            reasons.append("PDF contains JavaScript or action-trigger payloads that can execute malicious behavior.")
        if b"/aa" in lower_pdf and b"/openaction" in lower_pdf:
            reasons.append("PDF auto-execute actions detected: possible exploit or phishing document.")

    if extension in {".doc", ".docx", ".xls", ".xlsx"}:
        try:
            doc_bytes = path.read_bytes()
        except Exception:
            doc_bytes = b""
        lower_doc = doc_bytes.lower()
        if b"vba" in lower_doc or b"macro" in lower_doc or b"autoopen" in lower_doc:
            reasons.append("Document contains macro or VBA-related indicators common in weaponized office files.")

    content_hits = _read_keywords(path)
    if content_hits:
        reasons.append(f"Suspicious keywords detected: {', '.join(content_hits[:5])}")

    if size > 20 * 1024 * 1024:
        reasons.append("Large file size can be used to hide compressed or staged payloads.")

    if extension in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".webp"} and not reasons:
        reasons.append("No obvious malicious indicators were found in the file metadata or content.")

    if not reasons:
        return {
            "status": "clean",
            "reasons": ["No suspicious indicators detected."],
            "hash": file_hash,
            "size": size,
            "extension": extension,
            "filename": path.name,
        }

    score = min(100, 20 + len(reasons) * 15)
    summary = " ".join(reasons).lower()
    is_malicious = (
        score >= 60
        or "pe header" in summary
        or "windows executable" in summary
        or "malware payload" in summary
        or "pdf contains java" in summary
        or "macro" in summary
    )
    status = "malicious" if is_malicious else "suspicious"
    return {
        "status": status,
        "reasons": reasons,
        "hash": file_hash,
        "size": size,
        "extension": extension,
        "risk_score": score,
        "filename": path.name,
    }


def analyze_url(url: str) -> dict[str, Any]:
    clean_url = (url or "").strip()
    if not clean_url:
        return {"status": "error", "reasons": ["URL is empty."], "url": clean_url}

    parsed = urlparse(clean_url)
    lower_url = clean_url.lower()
    reasons: list[str] = []

    if parsed.scheme not in {"http", "https"}:
        reasons.append("URL scheme is invalid or missing. Use http:// or https://.")
    if not parsed.netloc:
        reasons.append("URL is missing a valid domain name.")

    host = (parsed.hostname or "").lower()
    if host and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        reasons.append("Direct IP address is often used in suspicious phishing or malware infrastructure.")

    suspicious_keywords = [
        "login",
        "verify",
        "update",
        "secure",
        "payment",
        "confirm",
        "invoice",
        "account",
        "bank",
        "paypal",
        "amazon",
        "wire",
        "reward",
        "free",
        "prize",
        "urgent",
        "suspend",
        "reset",
    ]
    hit_keywords = [keyword for keyword in suspicious_keywords if keyword in lower_url]
    if hit_keywords:
        reasons.append(f"URL contains phishing-like keywords: {', '.join(hit_keywords[:5])}.")

    shorteners = ("bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "ow.ly")
    if any(shortener in lower_url for shortener in shorteners):
        reasons.append("URL shortener detected: destination may be concealed.")

    if "@" in clean_url:
        reasons.append("URL contains a userinfo field, which can be used to obfuscate phishing attempts.")

    if re.search(r"(login|verify|secure|payment|account|bank|paypal|invoice|confirm)", lower_url):
        reasons.append("Phishing-like path pattern detected in the URL structure.")

    if not reasons:
        status = "clean"
        reasons = ["No suspicious URL indicators detected."]
        risk_score = 5
    else:
        risk_score = min(100, 20 + len(reasons) * 15)
        status = "malicious" if risk_score >= 60 or any(word in lower_url for word in ["paypal", "bank", "secure", "verify", "invoice"]) else "suspicious"

    return {
        "status": status,
        "reasons": reasons,
        "risk_score": risk_score,
        "url": clean_url,
        "hostname": host,
    }


def analyze_files(file_paths: list[str | Path]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for file_path in file_paths:
        results.append(analyze_file(file_path))
    return results
