import os
import time
import unittest
from unittest.mock import patch

import app as app_module
from scope import ALLOWLIST_ENV


class DashboardApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()
        with app_module.JOBS_LOCK:
            app_module.JOBS.clear()

    def test_health_reports_scope_configuration(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: ""}):
            response = self.client.get("/api/health")
        dashboard = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.get_json()["authorized_scope_configured"])
        self.assertIn(b"0xGHOST", dashboard.get_data())
        dashboard.close()

    def test_rejects_target_outside_authorized_scope(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: "example.com"}):
            response = self.client.post("/api/scan", json={"target": "other.example"})
        self.assertEqual(response.status_code, 403)

    def test_authorized_job_runs_pipeline_and_returns_report(self):
        def fake_pipeline(target, profile, status_callback, **kwargs):
            for index in range(len(app_module.PHASE_SCRIPTS)):
                status_callback(index, "RUNNING")
                status_callback(index, "COMPLETED")
            return {"target": target, "profile": profile, "summary": {"counts": {}}}

        with patch.dict(os.environ, {ALLOWLIST_ENV: "example.com"}), patch.object(
            app_module, "run_pipeline", side_effect=fake_pipeline
        ) as pipeline:
            response = self.client.post(
                "/api/scan",
                json={"target": "api.example.com", "profile": "AGGRESSIVE_RECON"},
            )
            self.assertEqual(response.status_code, 202)
            job_id = response.get_json()["job_id"]
            status = {}
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                status = self.client.get(f"/api/status/{job_id}").get_json()
                if status["status"] == "done":
                    break
                time.sleep(0.01)
        self.assertEqual(status["status"], "done")
        self.assertEqual(len(status["phases"]), len(app_module.PHASE_SCRIPTS))
        self.assertTrue(all(phase["status"] == "COMPLETED" for phase in status["phases"]))
        result = self.client.get(f"/api/result/{job_id}")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.get_json()["profile"], "AGGRESSIVE_RECON")
        pipeline.assert_called_once()


if __name__ == "__main__":
    unittest.main()
