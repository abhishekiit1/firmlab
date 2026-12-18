"""Small web page for uploading firmware and reading results."""

from pathlib import Path
import tempfile

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, url_for

from firmlab.scanner import load_scan, scan_firmware
from firmlab.store import Store

MAX_UPLOAD_BYTES = 64 * 1024 * 1024


def create_app(db_path: Path) -> Flask:
    app = Flask(__name__)
    app.secret_key = "local-only"  # Only signs the one-time error message cookie.
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    store = Store(db_path)

    @app.get("/")
    def index():
        scans = [load_scan(store, scan["id"]) for scan in store.list_scans()]
        return render_template("index.html", scans=scans)

    @app.post("/scans")
    def create_scan():
        upload = request.files.get("firmware")
        if upload is None or not upload.filename:
            flash("Choose a firmware file first.")
            return redirect(url_for("index"))
        with tempfile.TemporaryDirectory(prefix="firmlab-upload-") as folder:
            # A fixed name on disk means the user's file name cannot affect the path.
            path = Path(folder, "firmware.bin")
            upload.save(path)
            try:
                scan_id = scan_firmware(path, store, name=upload.filename)
            except ValueError as error:
                flash(f"{upload.filename}: {error}")
                return redirect(url_for("index"))
        return redirect(url_for("show_scan", scan_id=scan_id))

    @app.get("/scans/<int:scan_id>")
    def show_scan(scan_id: int):
        scan = load_scan(store, scan_id) or abort(404)
        level = request.args.get("level")
        files = [item for item in scan["files"] if level in (None, item["level"])]
        return render_template("scan.html", scan=scan, files=files, level=level)

    @app.get("/api/scans/<int:scan_id>")
    def scan_json(scan_id: int):
        return jsonify(load_scan(store, scan_id) or abort(404))

    @app.errorhandler(413)
    def too_large(_):
        flash(f"That file is larger than {MAX_UPLOAD_BYTES // 2**20} MB.")
        return redirect(url_for("index"))

    return app
