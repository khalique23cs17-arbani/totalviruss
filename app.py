import os
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.utils import secure_filename

from database import ScanHistory
from scanner import analyze_file, analyze_url
from virustotal_client import get_virustotal_url_report, scan_file_with_virustotal

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "threatscan-demo-secret")
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
scan_history = ScanHistory(os.path.join(app.root_path, "scan_history.db"))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.route("/")
def index():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        expected_user = os.getenv("APP_USERNAME", "admin")
        expected_pass = os.getenv("APP_PASSWORD", "admin123")
        if username == expected_user and password == expected_pass:
            session["logged_in"] = True
            return redirect(url_for("dashboard"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", api_ready=bool(os.getenv("VT_API_KEY")))


@app.route("/scan", methods=["POST"])
@login_required
def scan_file():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    files = request.files.getlist("file")
    if not files or all(not uploaded.filename for uploaded in files):
        return jsonify({"error": "No selected file."}), 400

    results = []
    for uploaded in files:
        if not uploaded.filename:
            continue
        filename = secure_filename(uploaded.filename)
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        uploaded.save(file_path)

        result = analyze_file(file_path)
        vt_result = scan_file_with_virustotal(file_path)

        if vt_result:
            result["virustotal"] = vt_result
            result["api_status"] = "connected" if not vt_result.get("error") else "error"
            if vt_result.get("malicious", 0) > 0 or vt_result.get("suspicious", 0) > 0:
                result["reasons"].append(
                    f"VirusTotal report: {vt_result.get('malicious', 0)} malicious, {vt_result.get('suspicious', 0)} suspicious, {vt_result.get('harmless', 0)} harmless."
                )
            if vt_result.get("report_url"):
                result["report_url"] = vt_result["report_url"]
        else:
            result["api_status"] = "not_configured"

        if result.get("status") == "clean" and vt_result and vt_result.get("malicious", 0) > 0:
            result["status"] = "malicious"
            result["risk_score"] = max(result.get("risk_score", 0), 85)

        scan_history.insert(
            filename=result.get("filename", filename),
            status=result.get("status", "unknown"),
            risk_score=int(result.get("risk_score", 0)),
            hash_value=result.get("hash"),
            details="; ".join(result.get("reasons", [])),
            file_type=result.get("extension", os.path.splitext(filename)[1]),
        )
        results.append(result)

    if len(results) == 1:
        return jsonify(results[0])
    return jsonify({"batch": True, "files": results, "summary": {"total": len(results), "malicious": sum(1 for r in results if r.get("status") == "malicious"), "suspicious": sum(1 for r in results if r.get("status") == "suspicious"), "clean": sum(1 for r in results if r.get("status") == "clean")}})


@app.route("/scan_url", methods=["POST"])
@login_required
def scan_url_route():
    url = request.form.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided."}), 400

    result = analyze_url(url)
    vt_result = get_virustotal_url_report(url)
    if vt_result:
        result["virustotal"] = vt_result
        result["api_status"] = "error" if vt_result.get("error") else "not_found" if vt_result.get("not_found") else "connected"
        if not vt_result.get("error") and not vt_result.get("not_found"):
            malicious = int(vt_result.get("malicious", 0))
            suspicious = int(vt_result.get("suspicious", 0))
            result["reasons"].append(
                f"VirusTotal URL report: {malicious} malicious, {suspicious} suspicious, "
                f"{vt_result.get('harmless', 0)} harmless, {vt_result.get('undetected', 0)} undetected."
            )
            if malicious:
                result["status"] = "malicious"
                result["risk_score"] = max(result.get("risk_score", 0), 95)
            elif suspicious and result["status"] == "clean":
                result["status"] = "suspicious"
                result["risk_score"] = max(result.get("risk_score", 0), 65)
    else:
        result["api_status"] = "not_configured"

    scan_history.insert(
        filename=url,
        status=result.get("status", "unknown"),
        risk_score=int(result.get("risk_score", 0)),
        hash_value=None,
        details="; ".join(result.get("reasons", [])),
        file_type="URL",
    )
    return jsonify(result)


@app.route("/history")
@login_required
def history():
    history_items = scan_history.get_recent(limit=10)
    summary = scan_history.get_summary()
    return jsonify({"history": history_items, "summary": summary})


@app.route("/health")
@login_required
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
