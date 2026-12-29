"""Local TLS certificate audit. Trust failures and transport errors are distinct."""
import argparse
import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509


def audit_certificate(port, cafile, hostname='localhost', warn_days=30):
    if not 1 <= port <= 65535 or warn_days < 0:
        raise ValueError('Invalid port or warning threshold')
    result = {'hostname': hostname, 'port': port, 'status': 'error',
              'trust_valid': None, 'expiry_warning': None}
    # Connection destination is always loopback; hostname controls SNI/verification only.
    ctx = ssl.create_default_context(cafile=str(cafile))
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
                der = tls.getpeercert(binary_form=True)
                result.update(trust_valid=True, status='ok', protocol=tls.version())
    except ssl.SSLCertVerificationError as exc:
        result.update(trust_valid=False, status='violation',
                      verify_code=exc.verify_code, verify_message=exc.verify_message)
        # Inspect the presented leaf only. This second connection does NOT establish trust.
        inspect = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        inspect.check_hostname = False
        inspect.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=3) as raw:
                with inspect.wrap_socket(raw, server_hostname=hostname) as tls:
                    der = tls.getpeercert(binary_form=True)
        except (OSError, ssl.SSLError) as inspection_error:
            result['inspection_error'] = str(inspection_error)
            return result
    except (OSError, ssl.SSLError) as exc:
        result['error'] = str(exc)
        return result
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    days = (cert.not_valid_after_utc - now).total_seconds() / 86400
    result.update(not_before=cert.not_valid_before_utc.isoformat(),
                  not_after=cert.not_valid_after_utc.isoformat(),
                  remaining_days=round(days, 3), expired=now > cert.not_valid_after_utc,
                  not_yet_valid=now < cert.not_valid_before_utc,
                  expiry_warning=0 <= days <= warn_days)
    if result['trust_valid'] and result['expiry_warning']:
        result['status'] = 'warning'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--hostname', default='localhost')
    parser.add_argument('--warn-days', type=int, default=30)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--gate', action='store_true')
    args = parser.parse_args()
    result = audit_certificate(args.port, args.ca, args.hostname, args.warn_days)
    body = json.dumps(result, ensure_ascii=False, indent=2)
    print(body)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body, encoding='utf-8')
    return (2 if result['status'] == 'error' else
            1 if args.gate and result['status'] != 'ok' else 0)


if __name__ == '__main__':
    raise SystemExit(main())
