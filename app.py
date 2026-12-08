from __future__ import annotations

import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request, send_from_directory

from main import PHASE_SCRIPTS, PROFILE_CONFIGS, run_pipeline
from scope import ALLOWLIST_ENV, allowed_targets, assert_authorized_target

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "scan_results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, static_folder=str(BASE_DIR), static_url_path="")
JOBS: dict[str, dict[str, Any]] = {}
JOBS_LOCK = threading.Lock()
JOB_WORKERS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="0xghost-scan")
MAX_ACTIVE_JOBS = 2
MAX_RETAINED_JOBS = 100


def _set_job(job_id: str, **updates: Any) -> None:
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id].update(updates)


def _set_phase(job_id: str, index: int, status: str) -> None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job and 0 <= index < len(job["phases"]):
            job["phases"][index]["status"] = status


def _run_job(job_id: str, target: str, profile: str, cancel_event: threading.Event) -> None:
    _set_job(job_id, status="running", started_at=time.time())
    try:
        report = run_pipeline(
            target,
            profile=profile,
            status_callback=lambda index, status: _set_phase(job_id, index, status),
            cancel_event=cancel_event,
            results_dir=RESULTS_DIR,
        )
        status = "cancelled" if cancel_event.is_set() else "done"
        _set_job(job_id, status=status, result=report, finished_at=time.time())
    except Exception as exc:
        _set_job(job_id, status="error", error=str(exc), finished_at=time.time())


def _public_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "job_id": job.get("job_id"),
        "status": job.get("status"),
        "target": job.get("target"),
        "profile": job.get("profile"),
        "phases": job.get("phases", []),
        "error": job.get("error"),
    }


@app.get("/")
def root():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/api/health")
def api_health():
    try:
        configured = bool(allowed_targets())
        config_error = None
    except ValueError as exc:
        configured = False
        config_error = str(exc)
    with JOBS_LOCK:
        job_count = len(JOBS)
    response = {
        "status": "ok",
        "service": "0xghost",
        "jobs": job_count,
        "authorized_scope_configured": configured,
        "scope_environment_variable": ALLOWLIST_ENV,
    }
    if config_error:
        response["configuration_error"] = config_error
    return jsonify(response)


@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form.to_dict()
    target = str(data.get("target", "")).strip()
    profile = str(data.get("profile", "FULL_ATTACK_PIPELINE")).strip()
    if not target:
        return jsonify({"error": "missing target"}), 400
    if len(target) > 255:
        return jsonify({"error": "target is too long"}), 400
    if profile not in PROFILE_CONFIGS:
        return jsonify({"error": "unknown scan profile"}), 400
    try:
        assert_authorized_target(target)
    except PermissionError as exc:
        return jsonify({"error": str(exc)}), 403
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    cancel_event = threading.Event()
    job_id = uuid.uuid4().hex
    with JOBS_LOCK:
        active = sum(job["status"] in ("queued", "running", "cancelling") for job in JOBS.values())
        if active >= MAX_ACTIVE_JOBS:
            return jsonify({"error": "scan capacity reached; retry when a running job finishes"}), 429
        JOBS[job_id] = {
            "job_id": job_id,
            "status": "queued",
            "target": target,
            "profile": profile,
            "phases": [{"name": name, "status": "QUEUED"} for name in PHASE_SCRIPTS],
            "cancel_event": cancel_event,
            "created_at": time.time(),
        }
        removable = sorted(
            (job for job in JOBS.values() if job["status"] in ("done", "cancelled", "error")),
            key=lambda job: job.get("finished_at", job.get("created_at", 0)),
        )
        for old_job in removable[: max(0, len(JOBS) - MAX_RETAINED_JOBS)]:
            JOBS.pop(old_job["job_id"], None)
        JOB_WORKERS.submit(_run_job, job_id, target, profile, cancel_event)

    return jsonify({
        "job_id": job_id,
        "status_url": f"/api/status/{job_id}",
        "result_url": f"/api/result/{job_id}",
    }), 202


@app.get("/api/status/<job_id>")
def api_status(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        snapshot = dict(job) if job else None
        if snapshot:
            snapshot["phases"] = [dict(phase) for phase in job.get("phases", [])]
    if snapshot is None:
        return jsonify({"error": "job not found"}), 404
    return jsonify(_public_job(snapshot))


@app.get("/api/result/<job_id>")
def api_result(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        snapshot = dict(job) if job else None
    if snapshot is None:
        return jsonify({"error": "job not found"}), 404
    if snapshot.get("status") == "error":
        return jsonify({"error": snapshot.get("error", "scan failed")}), 500
    if snapshot.get("status") not in ("done", "cancelled"):
        return jsonify({"error": "result not ready", "status": snapshot.get("status")}), 202
    return jsonify(snapshot.get("result", {}))


@app.delete("/api/scan/<job_id>")
def api_abort(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"error": "job not found"}), 404
        if job.get("status") in ("done", "cancelled", "error"):
            return jsonify({"job_id": job_id, "status": job.get("status")}), 200
        job["cancel_event"].set()
        job["status"] = "cancelling"
    return jsonify({"job_id": job_id, "status": "cancelling"}), 202


@app.get("/api/latest")
def api_latest():
    results_file = BASE_DIR / "results.json"
    if not results_file.exists():
        return jsonify({"error": "no results.json found"}), 404
    try:
        return jsonify(json.loads(results_file.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        return jsonify({"error": f"could not read results.json: {exc}"}), 500


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8080")),
        threaded=True,
    )
