
import http.client
import ssl
import urllib.request

import pytest


TARGETS = {
    "vulnerable": {"http": 5080, "https": 5443},
    "hardened": {"http": 5180, "https": 5543},
}


def get_http(port):
    conn = http.client.HTTPConnection(
        "localhost", port, timeout=5
    )
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        return (
            response.status,
            dict(response.getheaders()),
            response.read().decode("utf-8", errors="replace"),
        )
    finally:
        conn.close()


def get_https(port):
    # Chỉ dùng để đọc nội dung lab tự ký.
    # KHÔNG dùng kết quả này để đánh giá X.509 trust.
    context = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection(
        "localhost", port, context=context, timeout=5
    )
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        return (
            response.status,
            dict(response.getheaders()),
            response.read().decode("utf-8", errors="replace"),
        )
    finally:
        conn.close()


def accepts_tls12(port):
    context = ssl._create_unverified_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2

    try:
        conn = http.client.HTTPSConnection(
            "localhost", port, context=context, timeout=5
        )
        try:
            conn.request("GET", "/")
            conn.getresponse().read()
            return True
        finally:
            conn.close()
    except ssl.SSLError:
        return False


@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_secure_redirect_policy(mode):
    port = TARGETS[mode]["http"]
    status, headers, _ = get_http(port)

    location = headers.get("Location", "")

    assert status in (301, 308), (
        f"{mode}: HTTP khong redirect an toan; status={status}"
    )
    assert location.startswith("https://"), (
        f"{mode}: redirect khong den HTTPS"
    )


@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_hsts_security_policy(mode):
    port = TARGETS[mode]["https"]
    _, headers, _ = get_https(port)

    hsts = headers.get("Strict-Transport-Security", "")

    assert "max-age=" in hsts.lower(), (
        f"{mode}: thieu HSTS header"
    )


@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_no_insecure_script(mode):
    port = TARGETS[mode]["https"]
    _, _, html = get_https(port)

    assert "http://localhost:5080/insecure.js" not in html, (
        f"{mode}: phat hien HTTP script trong HTTPS page"
    )


@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_tls13_only_project_policy(mode):
    port = TARGETS[mode]["https"]

    # Đây là chính sách riêng của dự án: TLS 1.3 only.
    # TLS 1.2 không mặc nhiên là giao thức không an toàn.
    assert not accepts_tls12(port), (
        f"{mode}: TLS 1.2 van duoc chap nhan, "
        "khong dat chinh sach TLS 1.3 only"
    )


@pytest.fixture(scope="module")
def webwolf():
    # Nếu WebWolf không chạy, pytest ghi nhận ERROR ở setup.
    return urllib.request.urlopen(
        "http://127.0.0.1:19090/WebWolf/login",
        timeout=5,
    )


def test_webwolf_connection(webwolf):
    assert webwolf.status == 200


def test_webwolf_response_headers(webwolf):
    assert webwolf.headers is not None
