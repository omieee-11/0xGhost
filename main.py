#!/usr/bin/env python3
"""Run the 0xGhost assessment phases and build a unified JSON report."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from scope import assert_authorized_target

REPO_ROOT = Path(__file__).parent.resolve()
SCAN_RESULTS_DIR = REPO_ROOT / "scan_results"
DEFAULT_TIMEOUT = 1800
MAX_CHAINED_HOSTS = 25
for _extra_path in (
    Path.home() / "go" / "bin",
    Path("/usr/local/go/bin"),
    Path.home() / ".local" / "bin",
):
    if _extra_path.is_dir() and str(_extra_path) not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{_extra_path}{os.pathsep}{os.environ.get('PATH', '')}"

EXPECTED_TOOLS = [
    "subfinder", "amass", "httpx", "katana", "nuclei", "gau",
    "waybackurls", "ffuf", "nmap", "testssl.sh", "corstest", "subzy",
]
PHASE_SCRIPTS = ["OSINT.PY", "NET.py", "VULN.py", "SECURITY.py", "LAST.py"]

PROFILE_CONFIGS: dict[str, dict[str, list[str]]] = {
    "FULL_ATTACK_PIPELINE": {
        "NET.py": ["FAST_TOP_100", "WEB_DB_SERVICE"],
        "VULN.py": ["ADMIN_PANELS", "EXPOSED_SECRETS", "XSS_PROBING", "CORS_AUDIT"],
        "SECURITY.py": ["HTTP_HEADERS", "SSL_TLS_AUDIT", "CLICKJACKING_TEST"],
        "LAST.py": ["DIRECTORY_BRUTE", "JS_ASSET_EXTRACTION", "URL_SCRAPING", "HISTORICAL_ARCHIVES"],
    },
    "AGGRESSIVE_RECON": {
        "NET.py": ["FAST_TOP_100", "WEB_DB_SERVICE"],
        "VULN.py": ["ADMIN_PANELS", "EXPOSED_SECRETS"],
        "SECURITY.py": ["HTTP_HEADERS"],
        "LAST.py": ["JS_ASSET_EXTRACTION", "URL_SCRAPING", "HISTORICAL_ARCHIVES"],
    },
    "DEEP_EXPLOIT_AUDIT": {
        "NET.py": ["WEB_DB_SERVICE", "DEEP_VULN"],
        "VULN.py": ["ADMIN_PANELS", "EXPOSED_SECRETS", "XSS_PROBING", "SQLI_DETECTION", "SSRF_DETECTION", "CORS_AUDIT"],
        "SECURITY.py": ["HTTP_HEADERS", "SSL_TLS_AUDIT", "CLICKJACKING_TEST"],
        "LAST.py": ["DIRECTORY_BRUTE", "JS_ASSET_EXTRACTION"],
    },
    "WEB_BRUTE": {
        "NET.py": ["FAST_TOP_100"],
        "VULN.py": ["ADMIN_PANELS", "EXPOSED_SECRETS"],
        "SECURITY.py": ["HTTP_HEADERS", "CLICKJACKING_TEST"],
        "LAST.py": ["DIRECTORY_BRUTE", "JS_ASSET_EXTRACTION", "URL_SCRAPING", "HISTORICAL_ARCHIVES"],
    },
}


def normalize_target(raw_target: str) -> dict[str, str]:
    raw = raw_target.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = assert_authorized_target(raw)
    scheme = parsed.scheme if "://" in raw else "https"
    netloc = parsed.netloc or host
    try:
        if ipaddress.ip_address(host).version == 6 and not netloc.startswith("["):
            netloc = f"[{host}]"
    except ValueError:
        pass
    base_url = f"{scheme}://{netloc}"
    slug = "".join(c if c.isalnum() or c in "._-" else "_" for c in host)
    return {"raw": raw, "host": host, "base_url": base_url, "slug": slug}


def is_tool_installed(tool: str) -> bool:
    if tool == "testssl.sh":
        alt = Path.home() / "testssl.sh" / "testssl.sh"
        return shutil.which(tool) is not None or (alt.exists() and os.access(alt, os.X_OK))
    return shutil.which(tool) is not None


def check_expected_tools() -> dict[str, bool]:
    return {tool: is_tool_installed(tool) for tool in EXPECTED_TOOLS}


def run_subprocess(
    cmd: list[str], timeout: int = DEFAULT_TIMEOUT, input_text: Optional[str] = None
) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, input=input_text,
            timeout=timeout, cwd=str(REPO_ROOT),
        )
        return {"cmd": cmd, "rc": proc.returncode, "stdout": proc.stdout or "", "stderr": proc.stderr or ""}
    except FileNotFoundError as exc:
        return {"cmd": cmd, "rc": None, "stdout": "", "stderr": str(exc)}
    except subprocess.TimeoutExpired as exc:
        return {"cmd": cmd, "rc": None, "stdout": exc.stdout or "", "stderr": "TIMEOUT"}


def _load_osint_targets(run_dir: Path, target_info: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    source = run_dir / f"{target_info['slug']}_osint_results.json"
    hosts: list[str] = []
    urls: list[str] = []
    excluded: list[str] = []
    if source.exists():
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
            candidates = [
                *(str(item) for item in data.get("subdomains", [])),
                *(str(item.get("url", "")) for item in data.get("live_hosts", []) if isinstance(item, dict)),
            ]
            for candidate in candidates:
                candidate = candidate.strip()
                if not candidate:
                    continue
                try:
                    host = assert_authorized_target(candidate)
                except (PermissionError, ValueError):
                    excluded.append(candidate)
                    continue
                if "://" in candidate:
                    if candidate not in urls:
                        urls.append(candidate)
                elif host not in hosts:
                    hosts.append(host)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[!] Could not parse OSINT output for chaining: {exc}")

    if target_info["host"] not in hosts:
        hosts.insert(0, target_info["host"])
    if not urls:
        urls = [target_info["base_url"]]
    return hosts[:MAX_CHAINED_HOSTS], urls[:MAX_CHAINED_HOSTS], excluded


def run_script(
    script_name: str,
    targets: list[str],
    output_dir: Path,
    profiles: Optional[list[str]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    print(f"\n==> Running {script_name} against {len(targets)} target(s)")
    if not (REPO_ROOT / script_name).is_file():
        reason = f"Script {script_name} not found in {REPO_ROOT}"
        return {"script": script_name, "skipped": True, "reason": reason, "targets": targets}

    python_bin = shutil.which("python3") or shutil.which("python") or sys.executable
    if script_name == "OSINT.PY":
        cmd = [python_bin, script_name, "-t", targets[0], "-o", str(output_dir)]
    else:
        cmd = [python_bin, script_name, "-t", ",".join(targets), "-o", str(output_dir)]
        if profiles:
            cmd.extend(["-p", *profiles])

    result = run_subprocess(cmd, timeout=timeout)
    rc = result.get("rc")
    if rc == 0:
        print(f"[+] {script_name} completed.")
    else:
        print(f"[!] {script_name} failed (rc={rc}): {result.get('stderr', '')[:500]}")
    return {
        "script": script_name,
        "skipped": False,
        "targets": targets,
        "profiles": profiles or [],
        "rc": rc,
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
    }


def collect_scan_results(run_dir: Path) -> dict[str, Any]:
    collected: dict[str, Any] = {}
    for path in sorted(run_dir.glob("*.json")):
        if path.name == "results.json":
            continue
        try:
            collected[path.stem] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            collected[path.stem] = {"error": f"Failed to parse JSON: {exc}"}
    return collected


def build_detailed_summary(collected: dict[str, Any]) -> dict[str, Any]:
    subdomains: list[str] = []
    live_hosts: list[dict[str, Any]] = []
    takeovers: list[dict[str, Any]] = []
    open_ports: list[dict[str, Any]] = []
    vulnerabilities: list[dict[str, Any]] = []
    security_checks: list[dict[str, Any]] = []
    discovered_urls: list[dict[str, Any]] = []

    for stem, data in collected.items():
        if not isinstance(data, dict):
            continue
        if stem.endswith("_osint_results"):
            subdomains.extend(data.get("subdomains", []))
            live_hosts.extend(data.get("live_hosts", []))
            takeovers.extend(data.get("takeover_findings", []))
        elif stem.endswith("_net_results"):
            for result in data.get("results", []):
                if result.get("ports_opened") or result.get("services_detected"):
                    open_ports.append({
                        "target": result.get("target"),
                        "profile": result.get("profile_name"),
                        "ports": result.get("ports_opened", []),
                        "services": result.get("services_detected", {}),
                    })
        elif stem.endswith("_vuln_results"):
            for result in data.get("results", []):
                for finding in result.get("vulnerabilities_found", []):
                    vulnerabilities.append({**finding, "target": result.get("target"), "profile": result.get("profile_name")})
        elif stem.endswith("_phase4_results"):
            for result in data.get("results", []):
                security_checks.append({
                    "target": result.get("target"),
                    "profile": result.get("profile_name"),
                    "success": result.get("success"),
                    "findings": result.get("findings", []),
                    "error": result.get("error_message"),
                })
        elif stem.endswith("_phase5_results"):
            for result in data.get("results", []):
                for finding in result.get("findings", []):
                    discovered_urls.append({**finding, "target": result.get("target"), "profile": result.get("profile_name")})

    severity_counts: dict[str, int] = {}
    for finding in vulnerabilities:
        severity = str(finding.get("severity", "INFO")).upper()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    return {
        "counts": {
            "subdomains": len(set(subdomains)),
            "live_hosts": len(live_hosts),
            "takeovers": len(takeovers),
            "open_ports": len(open_ports),
            "open_port_records": len(open_ports),
            "vulnerabilities": len(vulnerabilities),
            "discovered_urls": len(discovered_urls),
        },
        "severity_breakdown": severity_counts,
        "subdomains": sorted(set(subdomains)),
        "live_hosts": live_hosts,
        "takeovers": takeovers,
        "open_ports": open_ports,
        "vulnerabilities": vulnerabilities,
        "security_checks": security_checks,
        "discovered_urls": discovered_urls[:500],
    }


def _write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temporary.replace(path)


def run_pipeline(
    target: str,
    timeout_per_script: int = DEFAULT_TIMEOUT,
    profile: str = "FULL_ATTACK_PIPELINE",
    status_callback: Optional[Callable[[int, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    results_dir: Optional[Path] = None,
) -> dict[str, Any]:
    target_info = normalize_target(target)
    if profile not in PROFILE_CONFIGS:
        raise ValueError(f"unknown scan profile: {profile}")
    profile_config = PROFILE_CONFIGS[profile]
    started_at = datetime.now(timezone.utc).isoformat()
    tool_status = check_expected_tools()
    base_dir = Path(results_dir) if results_dir else SCAN_RESULTS_DIR
    run_id = (
        f"{target_info['slug']}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}"
        f"_{uuid.uuid4().hex[:8]}"
    )
    run_dir = base_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    hosts = [target_info["host"]]
    urls = [target_info["base_url"]]
    excluded_targets: list[str] = []
    run_log: list[dict[str, Any]] = []

    for index, script_name in enumerate(PHASE_SCRIPTS):
        if cancel_event and cancel_event.is_set():
            if status_callback:
                status_callback(index, "CANCELLED")
            run_log.append({"script": script_name, "skipped": True, "reason": "Cancelled by operator"})
            break
        if status_callback:
            status_callback(index, "RUNNING")

        if script_name == "OSINT.PY":
            phase_targets = [target_info["host"]]
        elif script_name == "NET.py":
            phase_targets = hosts
        else:
            phase_targets = urls

        result = run_script(
            script_name,
            phase_targets,
            run_dir,
            profiles=profile_config.get(script_name),
            timeout=timeout_per_script,
        )
        run_log.append(result)

        if script_name == "OSINT.PY":
            hosts, urls, excluded = _load_osint_targets(run_dir, target_info)
            excluded_targets.extend(excluded)
        if status_callback:
            status_callback(index, "COMPLETED" if result.get("rc") == 0 else "FAILED")

    collected = collect_scan_results(run_dir)
    finished_at = datetime.now(timezone.utc).isoformat()
    report = {
        "target": target_info["host"],
        "raw_target": target_info["raw"],
        "profile": profile,
        "run_dir": str(run_dir),
        "started_at": started_at,
        "finished_at": finished_at,
        "chained_targets": {"hosts": hosts, "urls": urls},
        "excluded_out_of_scope_targets": sorted(set(excluded_targets)),
        "missing_tools": [tool for tool, found in tool_status.items() if not found],
        "tool_check_details": tool_status,
        "run_log": run_log,
        "summary": build_detailed_summary(collected),
        "scans": collected,
        "cancelled": bool(cancel_event and cancel_event.is_set()),
    }
    _write_json(run_dir / "results.json", report)
    _write_json(REPO_ROOT / "results.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="0xGhost authorized security assessment pipeline")
    parser.add_argument("target", nargs="?", help="Hostname or URL within configured authorization scope")
    parser.add_argument("-p", "--profile", choices=list(PROFILE_CONFIGS), default="FULL_ATTACK_PIPELINE")
    args = parser.parse_args()
    target = (args.target or "").strip()
    if not target:
        try:
            target = input("Enter target within configured authorization scope: ").strip()
        except EOFError:
            target = ""
    if not target:
        parser.error("a target is required")
    try:
        report = run_pipeline(target, profile=args.profile)
    except (PermissionError, ValueError) as exc:
        parser.error(str(exc))
    failed = any(
        record.get("skipped") or record.get("rc") != 0
        for record in report["run_log"]
    )
    sys.exit(2 if failed or report["cancelled"] else 0)


if __name__ == "__main__":
    main()
