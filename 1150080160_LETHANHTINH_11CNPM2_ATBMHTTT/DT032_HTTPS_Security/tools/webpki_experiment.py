"""Generate ephemeral PKI, serve real TLS cases, and evaluate planted labels."""
import argparse
import json
import platform
import ssl
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from socketserver import BaseRequestHandler, TCPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tools.webpki_audit import audit_certificate

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / '06_Ket_qua_thuc_nghiem/webpki_extension'


def issue(name, issuer=None, ca=False, start=-1, end=90, san='localhost'):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_cert, issuer_key = issuer if issuer else (None, key)
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer_cert.subject if issuer_cert else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now + timedelta(days=start))
               .not_valid_after(now + timedelta(days=end))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                   key_encipherment=not ca, data_encipherment=False, key_agreement=False,
                   key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False), True))
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), False)
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
    return builder.sign(issuer_key, hashes.SHA256()), key


class TLSHandler(BaseRequestHandler):
    def handle(self):
        try:
            with self.server.context.wrap_socket(self.request, server_side=True):
                pass
        except (OSError, ssl.SSLError):
            pass  # Client rejection is expected for negative certificate fixtures.


@contextmanager
def serve(directory, leaf, intermediates=()):
    cert, key = leaf
    certfile, keyfile = directory / 'server.pem', directory / 'server.key'
    certfile.write_bytes(b''.join(c.public_bytes(serialization.Encoding.PEM) for c in (cert, *intermediates)))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)
    with TCPServer(('127.0.0.1', 0), TLSHandler) as server:
        server.context = context
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(timeout=5)


def run_experiment(repeat=3, output=OUTPUT):
    if not 1 <= repeat <= 100:
        raise ValueError('repeat must be between 1 and 100')
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix='dt032-pki-') as temp:
        directory = Path(temp)
        root = issue('DT032 trusted root', ca=True, end=365)
        other = issue('DT032 unknown root', ca=True, end=365)
        intermediate = issue('DT032 intermediate', root, ca=True, end=180)
        ca = directory / 'root.pem'
        ca.write_bytes(root[0].public_bytes(serialization.Encoding.PEM))
        cases = [
            ('valid_direct', issue('localhost', root), (), 'localhost', 'ok'),
            ('valid_chain', issue('localhost', intermediate), (intermediate[0],), 'localhost', 'ok'),
            ('expired', issue('localhost', root, start=-90, end=-1), (), 'localhost', 'violation'),
            ('future', issue('localhost', root, start=2, end=90), (), 'localhost', 'violation'),
            ('wrong_san', issue('localhost', root, san='wrong.test'), (), 'localhost', 'violation'),
            ('unknown_ca', issue('localhost', other), (), 'localhost', 'violation'),
            ('self_signed', issue('localhost'), (), 'localhost', 'violation'),
            ('missing_intermediate', issue('localhost', intermediate), (), 'localhost', 'violation'),
            ('expiring_soon', issue('localhost', root, end=7), (), 'localhost', 'warning'),
            ('outside_warning', issue('localhost', root, end=45), (), 'localhost', 'ok'),
            ('wildcard_match', issue('wildcard', root, san='*.example.test'), (), 'app.example.test', 'ok'),
            ('wildcard_apex', issue('wildcard', root, san='*.example.test'), (), 'example.test', 'violation'),
            ('wildcard_nested', issue('wildcard', root, san='*.example.test'), (), 'a.b.example.test', 'violation'),
            ('san_over_cn', issue('wrong.test', root), (), 'localhost', 'ok'),
            ('expired_chain_leaf', issue('localhost', intermediate, start=-90, end=-2), (intermediate[0],), 'localhost', 'violation'),
            ('chain_expiring_soon', issue('localhost', intermediate, end=7), (intermediate[0],), 'localhost', 'warning'),
        ]
        for name, leaf, chain, hostname, expected in cases:
            with serve(directory, leaf, chain) as port:
                for iteration in range(1, repeat + 1):
                    start = time.perf_counter()
                    observed = audit_certificate(port, ca, hostname)
                    rows.append(dict(case=name, iteration=iteration, expected=expected,
                        correct=observed['status'] == expected,
                        duration_sec=round(time.perf_counter()-start, 6), observation=observed))
    errors = sum(r['observation']['status'] == 'error' for r in rows)
    counts = dict(TP=0, TN=0, FP=0, FN=0)
    for row in rows:
        if row['observation']['status'] == 'error':
            continue
        actual = row['expected'] != 'ok'
        predicted = row['observation']['status'] != 'ok'
        counts['TP' if actual and predicted else 'FN' if actual else 'FP' if predicted else 'TN'] += 1
    def ratio(a, b):
        return a/b if b else None
    result = dict(timestamp_utc=datetime.now(timezone.utc).isoformat(),
        environment=dict(python=platform.python_version(), openssl=ssl.OPENSSL_VERSION),
        scenario_count=len(cases), repetitions=repeat, evaluation_count=len(rows),
        metrics=dict(**counts, errors=errors,
            precision=ratio(counts['TP'], counts['TP']+counts['FP']),
            recall=ratio(counts['TP'], counts['TP']+counts['FN']),
            fpr=ratio(counts['FP'], counts['FP']+counts['TN'])),
        all_correct=all(r['correct'] for r in rows), results=rows)
    (output/'results.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    table = '\n'.join(f"| {name} | {expected} | " + ', '.join(r['observation']['status'] for r in rows if r['case']==name) + ' |' for name, _, _, _, expected in cases)
    (output/'Bao_cao_mo_rong.md').write_text(f'''# Kết quả mở rộng kiểm tra WebPKI

Thời điểm UTC: {result['timestamp_utc']}. Python {platform.python_version()}, {ssl.OPENSSL_VERSION}.

Đã chạy {len(cases)} tình huống TLS thật trên loopback, mỗi tình huống {repeat} lần; tổng {len(rows)} lượt. Chứng chỉ và khóa được sinh tạm và tự xóa sau thí nghiệm. CA riêng chỉ được truyền vào client kiểm thử, không cài vào trust store hệ điều hành.

| Tình huống | Nhãn kỳ vọng | Kết quả từng lần |
|---|---|---|
{table}

Kết quả khớp toàn bộ nhãn: **{result['all_correct']}**. TP={counts['TP']}, TN={counts['TN']}, FP={counts['FP']}, FN={counts['FN']}, lỗi vận hành={errors}.

Ở đây positive nghĩa là cần xử lý: chứng chỉ bị từ chối hoặc sắp hết hạn trong 30 ngày. Ma trận này đánh giá quyết định cảnh báo tổng hợp; bảng trên còn kiểm tra đúng loại `ok`/`warning`/`violation`. Lỗi kết nối có trạng thái `error`, không được chấm là cấu hình đạt. Sắp hết hạn không đồng nghĩa chứng chỉ hiện tại mất tin cậy.

Đây là tập gieo lỗi nội bộ, không phải đánh giá độc lập hoặc so sánh với ZAP/testssl.sh. Chưa đo Nginx/Apache, thu hồi OCSP/CRL, CT, hay trust store trình duyệt. Thời gian trong JSON là thời gian probe, không gồm sinh khóa và dựng server. Không cộng số liệu này vào kết quả HTTPS cũ vì khác bộ tình huống.

Tái tạo: `python -m tools.webpki_experiment --repeat 3 --gate`.
''', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repeat', type=int, default=3, choices=range(1, 101))
    parser.add_argument('--output', type=Path, default=OUTPUT)
    parser.add_argument('--gate', action='store_true')
    args = parser.parse_args()
    result = run_experiment(args.repeat, args.output)
    print(json.dumps({k: v for k, v in result.items() if k != 'results'}, indent=2))
    return 1 if args.gate and not result['all_correct'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
