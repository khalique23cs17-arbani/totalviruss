import base64
import hashlib
import os
from typing import Any

import requests


def _sha256_file(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _get_api_key() -> str | None:
    return os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY")


def get_virustotal_report(file_hash: str) -> dict[str, Any] | None:
    api_key = _get_api_key()
    if not api_key:
        return None

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key, "accept": "application/json"}

    try:
        response = requests.get(url, headers=headers, timeout=20)
        if response.status_code == 404:
            return {"source": "VirusTotal API", "error": "File not found in VirusTotal database."}
        response.raise_for_status()
        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "source": "VirusTotal API",
            "report_url": f"https://www.virustotal.com/gui/file/{file_hash}",
        }
    except Exception:
        return {"source": "VirusTotal API", "error": "Could not fetch live report."}


def get_virustotal_url_report(url: str) -> dict[str, Any] | None:
    api_key = _get_api_key()
    if not api_key:
        return None

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    report_url = f"https://www.virustotal.com/gui/url/{url_id}"
    headers = {"x-apikey": api_key, "accept": "application/json"}

    try:
        response = requests.get(api_url, headers=headers, timeout=20)
        if response.status_code == 404:
            return {"source": "VirusTotal API", "not_found": True, "report_url": report_url}
        if response.status_code in {401, 403}:
            return {"source": "VirusTotal API", "error": "Invalid or restricted API key."}
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "source": "VirusTotal API",
            "report_url": report_url,
        }
    except Exception:
        return {"source": "VirusTotal API", "error": "Could not fetch live URL report."}


def scan_file_with_virustotal(file_path: str) -> dict[str, Any] | None:
    api_key = _get_api_key()
    if not api_key:
        return None

    file_hash = _sha256_file(file_path)
    vt_report = get_virustotal_report(file_hash)
    if vt_report and not vt_report.get("error"):
        return vt_report

    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": api_key}

    try:
        with open(file_path, "rb") as handle:
            files = {"file": (os.path.basename(file_path), handle, "application/octet-stream")}
            response = requests.post(url, files=files, headers=headers, timeout=30)
        if response.status_code in {400, 401, 403}:
            return {"source": "VirusTotal API", "error": "Invalid or restricted API key."}
        response.raise_for_status()
        payload = response.json()
        analysis_id = payload.get("data", {}).get("id")
        if not analysis_id:
            return {"source": "VirusTotal API", "error": "VirusTotal accepted the file but did not return an analysis ID."}

        analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        analysis_response = requests.get(analysis_url, headers=headers, timeout=20)
        analysis_response.raise_for_status()
        analysis_data = analysis_response.json()
        attributes = analysis_data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "source": "VirusTotal API",
            "report_url": f"https://www.virustotal.com/gui/file/{file_hash}",
        }
    except Exception:
        return {"source": "VirusTotal API", "error": "Could not perform live scan."}
