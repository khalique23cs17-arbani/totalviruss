# ThreatScan Pro

This project is a professional malware-scanning web app prototype. It combines local heuristic checks with a live VirusTotal API integration so files such as PDFs, DOC files, images, and suspicious executables can be reviewed for malicious indicators.

## Features

- Upload and analyze files such as executables, PDFs, DOCX files, images, scripts, and office documents
- Detect suspicious extensions and script-based malware indicators
- Recognize PE headers and Windows executable structures
- Compute a local risk score and classify results as clean, suspicious, or malicious
- Use a live VirusTotal API response when a VT key is configured
- Present a clean security dashboard for triage and review

## Run locally

From PowerShell in the project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Then open http://127.0.0.1:5000/

## VirusTotal integration

Copy the example environment file and add your key:

```powershell
Copy-Item .env.example .env
```

Then set your API key in the environment or in `.env`:

```text
VT_API_KEY="your_virustotal_api_key_here"
```

The app checks for `VT_API_KEY` automatically and uses it for live reputation scoring when available. Without it, the app continues in local heuristic mode.

## Safety note

This tool is intended for educational, security testing, and internal monitoring workflows. Use it only where you have permission to analyze the files.
