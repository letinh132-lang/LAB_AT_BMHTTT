"""Real TLS regression cases, including transport errors that must not pass."""
import socket

from tools.webpki_audit import audit_certificate
from tools.webpki_experiment import run_experiment


def test_certificate_matrix(tmp_path):
    result = run_experiment(1, tmp_path)
    assert result['scenario_count'] == 16
    assert result['all_correct'], [(r['case'], r['observation']) for r in result['results'] if not r['correct']]
    assert result['metrics']['errors'] == 0


def test_unreachable_is_error_not_secure(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from tools.webpki_experiment import issue
    cert, _ = issue('test root', ca=True)
    ca = tmp_path/'root.pem'
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        result = audit_certificate(port, ca)
    assert result['status'] == 'error'
    assert result['trust_valid'] is None
