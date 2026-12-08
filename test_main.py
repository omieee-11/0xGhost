import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import main
from scope import ALLOWLIST_ENV


class PipelineTests(unittest.TestCase):
    def test_pipeline_chains_only_in_scope_targets_and_builds_report(self):
        events = []

        def fake_run_script(script, targets, output_dir, profiles=None, timeout=None):
            events.append((script, list(targets), profiles))
            if script == "OSINT.PY":
                (output_dir / "example.com_osint_results.json").write_text(
                    json.dumps({
                        "subdomains": ["example.com", "api.example.com", "notexample.com"],
                        "live_hosts": [
                            {"url": "https://api.example.com"},
                            {"url": "https://outside.test"},
                        ],
                    }),
                    encoding="utf-8",
                )
            elif script == "NET.py":
                (output_dir / "example.com_net_results.json").write_text(
                    json.dumps({
                        "results": [{
                            "target": "example.com",
                            "profile_name": "FAST_TOP_100",
                            "ports_opened": [443],
                            "services_detected": {"443": {"name": "https"}},
                        }],
                    }),
                    encoding="utf-8",
                )
            return {"script": script, "targets": targets, "profiles": profiles or [], "rc": 0}

        with TemporaryDirectory() as temp_dir, patch.dict(
            "os.environ", {ALLOWLIST_ENV: "example.com"}
        ), patch.object(main, "REPO_ROOT", Path(temp_dir)), patch.object(
            main, "check_expected_tools", return_value={"nmap": True}
        ), patch.object(main, "run_script", side_effect=fake_run_script):
            report = main.run_pipeline(
                "example.com",
                profile="AGGRESSIVE_RECON",
                results_dir=Path(temp_dir) / "reports",
            )
            result_file_exists = (Path(report["run_dir"]) / "results.json").exists()

        net_call = next(call for call in events if call[0] == "NET.py")
        self.assertEqual(net_call[1], ["example.com", "api.example.com"])
        self.assertEqual(report["excluded_out_of_scope_targets"], ["https://outside.test", "notexample.com"])
        self.assertEqual(report["summary"]["counts"]["open_ports"], 1)
        self.assertTrue(result_file_exists)
        self.assertEqual(report["profile"], "AGGRESSIVE_RECON")


if __name__ == "__main__":
    unittest.main()
