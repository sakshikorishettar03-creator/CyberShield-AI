"""CyberShield AI - Flask Web Application & REST API."""

from __future__ import annotations

import os
import re
import uuid
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from scanner.apk_inspector import inspect_apk_file
from scanner.database import DatabaseManager
from scanner.engine import analyze_message, mask_sensitive_content
from scanner.pdf_report import generate_scan_pdf

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
SAMPLES_DIR = os.path.join(BASE_DIR, "samples")
DB_PATH = os.path.join(BASE_DIR, "database.db")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(SAMPLES_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB max APK upload
app.config["JSON_SORT_KEYS"] = False

db = DatabaseManager(DB_PATH)

ALLOWED_APK_EXTENSIONS = {".apk"}
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@app.after_request
def add_security_headers(response):
    """Attach baseline defensive HTTP security headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_err):
    return jsonify({"error": "Uploaded file exceeds the 25 MB maximum size limit."}), 413


@app.errorhandler(404)
def handle_not_found(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Requested API endpoint was not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(500)
def handle_internal_error(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "An unexpected server error occurred while processing your request."}), 500
    return jsonify({"error": "Internal server error"}), 500


@app.route("/")
def index():
    """Serve the single-page CyberShield AI dashboard."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check endpoint."""
    return jsonify({"status": "ok", "service": "CyberShield AI"})


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Return live platform scan statistics from SQLite."""
    return jsonify({"stats": db.get_stats()})


@app.route("/api/scan", methods=["POST"])
def api_scan_message():
    """Analyze a suspicious message, email, or URL and store masked scan history."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    content = str(payload.get("content", "")).strip()
    scan_type = str(payload.get("scan_type", "auto")).strip().lower()
    if scan_type not in {"auto", "message", "url", "email", "sms"}:
        scan_type = "auto"

    if not content:
        return jsonify({"error": "Please enter a suspicious message, email, or URL to scan."}), 400
    if len(content) > 10000:
        return jsonify({"error": "Input is too long. Maximum allowed length is 10,000 characters."}), 400

    result = analyze_message(content, scan_type=scan_type)
    masked_preview = mask_sensitive_content(content, max_length=120)
    result["content_preview"] = masked_preview

    scan_id = db.save_scan(
        scan_type=result["scan_type"],
        content_preview=masked_preview,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        summary=result["summary_notice"],
        result_payload=result,
    )
    result["scan_id"] = scan_id
    return jsonify({"result": result, "stats": db.get_stats()}), 200


@app.route("/api/scan-apk", methods=["POST"])
def api_scan_apk():
    """Safely inspect an uploaded APK file statically without executing it."""
    if "file" not in request.files:
        return jsonify({"error": "No APK file was included in the upload request."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select an .apk file before scanning."}), 400

    safe_original = secure_filename(uploaded.filename)
    if not safe_original:
        return jsonify({"error": "Invalid file name."}), 400

    _, ext = os.path.splitext(safe_original.lower())
    if ext not in ALLOWED_APK_EXTENSIONS:
        return jsonify({"error": "Only .apk files are accepted for APK static inspection."}), 400

    temp_name = f"{uuid.uuid4().hex}_{safe_original}"
    temp_path = os.path.join(UPLOAD_DIR, temp_name)

    try:
        uploaded.save(temp_path)
        if os.path.getsize(temp_path) == 0:
            return jsonify({"error": "Uploaded APK file is empty (0 bytes)."}), 400

        result = inspect_apk_file(temp_path, safe_original)
        preview = f"APK: {safe_original} ({result['file_size_display']})"
        result["content_preview"] = preview

        scan_id = db.save_scan(
            scan_type="apk",
            content_preview=preview,
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            summary=f"{result['dangerous_permission_count']} high-risk permission(s) flagged; SHA-256 {result['sha256'][:16]}...",
            result_payload=result,
        )
        result["scan_id"] = scan_id
        return jsonify({"result": result, "stats": db.get_stats()}), 200
    finally:
        # Remove uploaded binary immediately after static hashing & inspection
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


@app.route("/api/scan-apk/demo", methods=["POST"])
def api_scan_demo_apk():
    """Run real static APK inspection against the bundled harmless educational test APK."""
    demo_path = os.path.join(SAMPLES_DIR, "cybershield_demo_sample.apk")
    if not os.path.isfile(demo_path):
        return jsonify({"error": "Educational demo APK sample is unavailable."}), 404

    result = inspect_apk_file(demo_path, "BankKYC_Update_Demo.apk")
    result["is_demo_sample"] = True
    preview = f"APK: BankKYC_Update_Demo.apk ({result['file_size_display']})"
    result["content_preview"] = preview

    scan_id = db.save_scan(
        scan_type="apk",
        content_preview=preview,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        summary=f"{result['dangerous_permission_count']} high-risk permission(s) flagged (Educational Demo APK)",
        result_payload=result,
    )
    result["scan_id"] = scan_id
    return jsonify({"result": result, "stats": db.get_stats()}), 200


@app.route("/api/history", methods=["GET"])
def api_list_history():
    """Return recent scan history records."""
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
    except ValueError:
        limit = 50
    return jsonify({"history": db.list_scans(limit=limit), "stats": db.get_stats()}), 200


@app.route("/api/history/<int:scan_id>", methods=["GET"])
def api_get_history_item(scan_id: int):
    """Fetch a single stored scan record with full details."""
    record = db.get_scan(scan_id)
    if not record:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"record": record}), 200


@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def api_delete_history_item(scan_id: int):
    """Delete a single scan history entry."""
    deleted = db.delete_scan(scan_id)
    if not deleted:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"deleted": True, "stats": db.get_stats()}), 200


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    """Clear all scan history entries."""
    removed_count = db.clear_scans()
    return jsonify({"cleared": True, "removed_count": removed_count, "stats": db.get_stats()}), 200


@app.route("/api/history/<int:scan_id>/pdf", methods=["GET"])
def api_download_history_pdf(scan_id: int):
    """Generate and download a PDF report for a saved scan record."""
    record = db.get_scan(scan_id)
    if not record:
        return jsonify({"error": "Scan record not found."}), 404
    pdf_bytes = generate_scan_pdf(record["result"])
    filename = f"CyberShield-Scan-Report-{scan_id}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/api/report/pdf", methods=["POST"])
def api_generate_pdf():
    """Generate and download a PDF report directly from a scan result payload."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid report payload."}), 400
    pdf_bytes = generate_scan_pdf(payload)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="CyberShield-Scan-Report.pdf"'},
    )


@app.route("/api/contact", methods=["POST"])
def api_contact():
    """Validate and save user feedback / contact inquiry."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    name = str(payload.get("name", "")).strip()
    email = str(payload.get("email", "")).strip()
    subject = str(payload.get("subject", "")).strip() or "General Feedback"
    message = str(payload.get("message", "")).strip()

    if len(name) < 2 or len(name) > 100:
        return jsonify({"error": "Please enter your name (2 to 100 characters)."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(message) < 10 or len(message) > 2000:
        return jsonify({"error": "Please enter a message between 10 and 2,000 characters."}), 400

    contact_id = db.save_contact(name=name, email=email, subject=subject[:120], message=message)
    return jsonify({
        "success": True,
        "contact_id": contact_id,
        "message": "Thank you! Your feedback has been recorded securely.",
    }), 201


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True)
