
import re
from urllib.parse import urlparse

MIN_HSTS_AGE = 31536000

# Case data are controlled test fixtures, NOT paper data.
# Label 1 = violates the defined security policy.
# Label 0 = compliant with the policy.

CASES = [
    # REDIRECT
    ("RD01", "redirect", 1, dict(chain=[])),
    ("RD02", "redirect", 0, dict(chain=["https://lab.local/"])),
    ("RD03", "redirect", 1, dict(chain=[
        "https://lab.local/", "http://lab.local/home"
    ])),
    ("RD04", "redirect", 1, dict(
        chain=["https://lab.local/"], loop=True
    )),
    ("RD05", "redirect", 1, dict(chain=["http://lab.local/"])),
    ("RD06", "redirect", 0, dict(chain=["https://lab.local/login"])),
    ("RD07", "redirect", 0, dict(chain=[
        "https://lab.local/login",
        "https://lab.local/home"
    ])),
    ("RD08", "redirect", 1, dict(chain=[
        "https://lab.local/",
        "https://lab.local/auth",
        "http://lab.local/login"
    ])),

    # HSTS: DT032 policy requires at least one year
    ("HS01", "hsts", 1, dict(header="")),
    ("HS02", "hsts", 0, dict(header="max-age=31536000")),
    ("HS03", "hsts", 1, dict(header="max-age=0")),
    ("HS04", "hsts", 1, dict(header="max-age=abc")),
    ("HS05", "hsts", 1, dict(header="max-age=100")),
    ("HS06", "hsts", 0, dict(
        header="max-age=63072000; includeSubDomains"
    )),
    ("HS07", "hsts", 1, dict(
        header="max-age=31536000; max-age=0"
    )),
    ("HS08", "hsts", 0, dict(
        header="MAX-AGE=31536000; preload"
    )),

    # Mixed content: inspect references and observed URLs
    ("MC01", "mixed", 1, dict(
        html='<script src="http://lab.local/a.js"></script>'
    )),
    ("MC02", "mixed", 0, dict(
        html='<script src="https://lab.local/a.js"></script>'
    )),
    ("MC03", "mixed", 1, dict(
        html='<html></html>',
        runtime_urls=["http://lab.local/api"]
    )),
    ("MC04", "mixed", 1, dict(
        html='<style>body{background:url(http://lab.local/a.png)}</style>'
    )),
    ("MC05", "mixed", 0, dict(
        html='<img src="https://lab.local/a.png">'
    )),
    ("MC06", "mixed", 1, dict(
        html='<iframe src="http://lab.local/frame"></iframe>'
    )),
    ("MC07", "mixed", 0, dict(
        html='<link href="/app.css" rel="stylesheet">'
    )),
    ("MC08", "mixed", 1, dict(
        html='<html></html>',
        runtime_urls=["https://lab.local/", "http://lab.local/data"]
    )),

    # TLS: TLS 1.2 is allowed when secure.
    ("TLS01", "tls", 0, dict(
        versions=["TLSv1.3"], ciphers=["TLS_AES_256_GCM_SHA384"]
    )),
    ("TLS02", "tls", 0, dict(
        versions=["TLSv1.2"], ciphers=["ECDHE-RSA-AES128-GCM-SHA256"]
    )),
    ("TLS03", "tls", 1, dict(
        versions=["TLSv1.0", "TLSv1.2"],
        ciphers=["ECDHE-RSA-AES128-GCM-SHA256"]
    )),
    ("TLS04", "tls", 1, dict(
        versions=["TLSv1.1"], ciphers=["AES128-SHA"]
    )),
    ("TLS05", "tls", 1, dict(
        versions=["TLSv1.2"], ciphers=["RC4-SHA"]
    )),
    ("TLS06", "tls", 1, dict(
        versions=["TLSv1.2"], ciphers=["DES-CBC3-SHA"]
    )),
    ("TLS07", "tls", 0, dict(
        versions=["TLSv1.2", "TLSv1.3"],
        ciphers=["ECDHE-RSA-AES256-GCM-SHA384"]
    )),
    ("TLS08", "tls", 0, dict(
        versions=["TLSv1.3"],
        ciphers=["TLS_CHACHA20_POLY1305_SHA256"]
    )),
]


def baseline(control, data):
    if control == "redirect":
        chain = data["chain"]
        return int(
            not chain or not chain[0].startswith("https://")
        )

    if control == "hsts":
        return int(not data["header"].strip())

    if control == "mixed":
        html = data["html"].lower()
        return int(bool(re.search(
            r'<(?:script|img|iframe|link)\b[^>]*'
            r'(?:src|href)\s*=\s*["\']http://',
            html
        )))

    if control == "tls":
        return int(any(
            v in {"TLSv1.0", "TLSv1.1", "SSLv3"}
            for v in data["versions"]
        ))

    raise ValueError(control)


def proposed(control, data):
    if control == "redirect":
        chain = data["chain"]
        if not chain or data.get("loop", False):
            return 1

        return int(any(
            urlparse(url).scheme != "https"
            for url in chain
        ))

    if control == "hsts":
        header = data["header"]
        directives = [
            item.strip()
            for item in header.split(";")
            if item.strip()
        ]

        values = []
        for item in directives:
            match = re.fullmatch(
                r"max-age\s*=\s*(\d+)",
                item,
                re.IGNORECASE
            )
            if item.lower().startswith("max-age"):
                if not match:
                    return 1
                values.append(int(match.group(1)))

        return int(
            len(values) != 1
            or values[0] < MIN_HSTS_AGE
        )

    if control == "mixed":
        html = data["html"]
        urls = data.get("runtime_urls", [])

        return int(
            bool(re.search(r"http://", html, re.IGNORECASE))
            or any(
                url.lower().startswith("http://")
                for url in urls
            )
        )

    if control == "tls":
        legacy = {"SSLv3", "TLSv1.0", "TLSv1.1"}
        forbidden = ("RC4", "3DES", "DES-CBC3", "NULL", "EXPORT")

        return int(
            any(v in legacy for v in data["versions"])
            or any(
                any(x in cipher.upper() for x in forbidden)
                for cipher in data["ciphers"]
            )
        )

    raise ValueError(control)
