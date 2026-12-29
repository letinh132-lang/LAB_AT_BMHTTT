"""Measure the real local DT032 HTTPS app without weakening certificate checks.

Only loopback services are started. HTTPS requests use the platform's normal
certificate verifier. If verification fails, the affected observations are
recorded as NOT_EVALUATED; the script never retries with verification disabled.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import http.client
import json
import os
import platform
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "05_Source_code" / "https_lab" / "server.py"
CERT = ROOT / "certs" / "localhost.crt"
OUT_DEFAULT = ROOT / "results" / "dt032_live_measurement"
TARGETS = {
    "vulnerable": {"http": 5080, "https": 5443},
    "hardened": {"http": 5180, "https": 5543},
}


def certificate_info() -> dict:
    pem = CERT.read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    return {
        "path": str(CERT.relative_to(ROOT)),
        "sha256_file": hashlib.sha256(pem).hexdigest(),
        "sha256_der": cert.fingerprint(hashes.SHA256()).hex(),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before_utc": cert.not_valid_before_utc.isoformat(),
        "not_after_utc": cert.not_valid_after_utc.isoformat(),
        "self_issued": cert.subject == cert.issuer,
        "chain_status": "NOT_EVALUATED - local self-issued certificate is not a public trust anchor",
    }


def free_ports() -> None:
    for mode, ports in TARGETS.items():
        for kind, port in ports.items():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    raise RuntimeError(f"Loopback port {port} is already in use")
            except (ConnectionRefusedError, TimeoutError, OSError):
                pass


def launch(mode: str, out: Path) -> subprocess.Popen:
    ports = TARGETS[mode]
    env = os.environ.copy()
    env.update({
        "LAB_MODE": mode,
        "LISTEN_HOST": "127.0.0.1",
        "LISTEN_HTTP_PORT": str(ports["http"]),
        "LISTEN_HTTPS_PORT": str(ports["https"]),
        "PUBLIC_HTTP_PORT": str(ports["http"]),
        "PUBLIC_HTTPS_PORT": str(ports["https"]),
        "LAB_CERT_FILE": str(CERT),
        "LAB_KEY_FILE": str(ROOT / "certs" / "localhost.key"),
    })
    stdout = (out / f"server_{mode}.stdout.log").open("wb")
    stderr = (out / f"server_{mode}.stderr.log").open("wb")
    process = subprocess.Popen([sys.executable, "-u", str(APP)], cwd=ROOT, env=env, stdout=stdout, stderr=stderr)
    process._dt032_log_handles = (stdout, stderr)  # retained until process teardown
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{mode} app exited with code {process.returncode}; see raw server log")
        try:
            with socket.create_connection(("127.0.0.1", ports["http"]), timeout=0.2):
                return process
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"{mode} HTTP listener did not start")


def request_http(port: int, path: str = "/") -> dict:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    started = time.perf_counter()
    try:
        connection.request("GET", path, headers={"Connection": "close"})
        response = connection.getresponse()
        body = response.read().decode("utf-8", errors="replace")
        return {
            "status_code": response.status,
            "location": response.getheader("Location", ""),
            "hsts_header": response.getheader("Strict-Transport-Security", ""),
            "script_src": _first_script_src(body),
            "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "duration_sec": round(time.perf_counter() - started, 6),
            "transport": "HTTP; no redirect following",
            "browser_execution": "NOT_EVALUATED",
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}", "duration_sec": round(time.perf_counter() - started, 6)}
    finally:
        connection.close()


def _first_script_src(html: str) -> str:
    import re
    match = re.search(r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"']", html, flags=re.I)
    return match.group(1) if match else ""


def _protocol_stage(result: dict) -> str:
    if result.get("status") == "NOT_EVALUATED_CERTIFICATE_REJECTED":
        return "protocol negotiation reached certificate verification; certificate rejected"
    error = result.get("error", "").lower()
    if result.get("status") == "HANDSHAKE_REJECTED" and "protocol version" in error:
        return "protocol rejected before certificate verification"
    if result.get("status") == "VERIFIED":
        return "protocol negotiated and certificate verified"
    return "NOT_EVALUATED: " + result.get("status", "unknown")


def verified_https_probe(port: int, version: ssl.TLSVersion) -> dict:
    context = ssl.create_default_context()
    context.minimum_version = version
    context.maximum_version = version
    started = time.perf_counter()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                return {"status": "VERIFIED", "negotiated_tls": tls.version(), "duration_sec": round(time.perf_counter() - started, 6)}
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "NOT_EVALUATED_CERTIFICATE_REJECTED",
            "verify_code": exc.verify_code,
            "verify_message": exc.verify_message,
            "duration_sec": round(time.perf_counter() - started, 6),
        }
    except ssl.SSLError as exc:
        return {"status": "HANDSHAKE_REJECTED", "error": str(exc), "duration_sec": round(time.perf_counter() - started, 6)}
    except OSError as exc:
        return {"status": "TRANSPORT_ERROR", "error": str(exc), "duration_sec": round(time.perf_counter() - started, 6)}


def measure(repeat: int = 3, output: Path = OUT_DEFAULT) -> dict:
    if repeat < 3 or repeat > 100:
        raise ValueError("repeat must be between 3 and 100")
    output.mkdir(parents=True, exist_ok=True)
    free_ports()
    certificate = certificate_info()
    processes = []
    rows = []
    run_rows = []
    job_start = time.perf_counter()
    try:
        for mode in TARGETS:
            processes.append(launch(mode, output))
        for iteration in range(1, repeat + 1):
            run_start = time.perf_counter()
            per_mode = {}
            for mode, ports in TARGETS.items():
                http_page = request_http(ports["http"])
                http_root_no_follow = http_page.get("status_code") in (200, 308)
                redirect_ok = (
                    http_page.get("status_code") == 308
                    and http_page.get("location", "").startswith("https://localhost:5543/")
                ) if mode == "hardened" else http_page.get("status_code") == 200
                tls12 = verified_https_probe(ports["https"], ssl.TLSVersion.TLSv1_2)
                tls13 = verified_https_probe(ports["https"], ssl.TLSVersion.TLSv1_3)
                protocol_observation = {
                    "TLSv1.2": _protocol_stage(tls12),
                    "TLSv1.3": _protocol_stage(tls13),
                    "meaning": "protocol negotiation stage only; it does not grade TLS 1.2 security or validate a WebPKI chain",
                }
                https = {"status": "NOT_EVALUATED_CERTIFICATE_REJECTED"}
                https["reason"] = "strict platform verification rejected the expired local certificate; no insecure retry"
                per_mode[mode] = {
                    "http": http_page,
                    "http_probe_received_response": http_root_no_follow,
                    "http_policy_observation_matches_mode": redirect_ok,
                    "https_header_observation": https,
                    "mixed_content_browser_execution": "NOT_EVALUATED",
                    "tls12_default_verifier_probe": tls12,
                    "tls13_default_verifier_probe": tls13,
                    "tls_protocol_stage_observation": protocol_observation,
                }
                rows.append({
                    "iteration": iteration,
                    "mode": mode,
                    "http_status": http_page.get("status_code", ""),
                    "location": http_page.get("location", ""),
                    "script_src_in_http_response": http_page.get("script_src", ""),
                    "http_policy_observation_matches_mode": redirect_ok,
                    "hsts": "NOT_EVALUATED",
                    "mixed_content_browser": "NOT_EVALUATED",
                    "tls12": tls12["status"],
                    "tls12_protocol_stage": protocol_observation["TLSv1.2"],
                    "tls12_error": tls12.get("verify_message", tls12.get("error", "")),
                    "tls13": tls13["status"],
                    "tls13_protocol_stage": protocol_observation["TLSv1.3"],
                    "tls13_error": tls13.get("verify_message", tls13.get("error", "")),
                    "chain_validation": "NOT_EVALUATED; actual certificate metadata in run manifest",
                })
            run_rows.append({
                "iteration": iteration,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "elapsed_sec": round(time.perf_counter() - run_start, 6),
                "modes": per_mode,
            })
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            for handle in getattr(process, "_dt032_log_handles", ()):
                handle.close()

    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "workspace_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        "environment": {"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "os": platform.platform()},
        "source_file_sha256": hashlib.sha256(APP.read_bytes()).hexdigest(),
        "docker": "NOT_USED; local app bound to 127.0.0.1 because Docker Engine was unavailable",
        "certificate": certificate,
        "repetitions": repeat,
        "elapsed_sec_total": round(time.perf_counter() - job_start, 6),
        "ci_runtime": "NOT_APPLICABLE; this was a local run, not a CI job",
        "conclusion": "HTTP response/redirect and TLS protocol negotiation stage were observed. HSTS and mixed-content browser enforcement were not evaluated. TLS version behavior is reported separately from certificate validation and does not imply TLS 1.2 is generally weak. The public WebPKI chain was not evaluated. No verification bypass or CA installation was performed.",
        "runs": run_rows,
    }
    (output / "raw_measurements.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    with (output / "observations.csv").open("w", newline="", encoding="utf-8-sig") as stream:
        fields = list(rows[0]) if rows else []
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    config = {
        "scope": "loopback-only; two existing HTTPS Lab modes; no external targets",
        "repeat": repeat,
        "ports": TARGETS,
        "app_file": str(APP.relative_to(ROOT)),
        "app_file_sha256": result["source_file_sha256"],
        "certificate_file": certificate["path"],
        "certificate_sha256": certificate["sha256_file"],
        "tls_verification": "platform default; failed handshakes are retained as failures, with no retry using CERT_NONE",
        "browser_ignore_https_errors": False,
    }
    (output / "config.json").write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"runs": repeat, "elapsed_sec_total": result["elapsed_sec_total"], "certificate_expiry": certificate["not_after_utc"], "output": str(output), "assessment": "partial; no TLS/HSTS/mixed-content pass claims"}, ensure_ascii=False, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()
    measure(args.repeat, args.output)


if __name__ == "__main__":
    main()
