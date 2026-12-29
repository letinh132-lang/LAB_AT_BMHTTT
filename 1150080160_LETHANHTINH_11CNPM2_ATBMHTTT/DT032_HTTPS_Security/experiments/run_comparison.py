
import json
import re
import ssl
import socket
import time
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt
import requests
import urllib3
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

OUT = Path("results/comparison")
OUT.mkdir(parents=True, exist_ok=True)

# Policies configured in the existing controlled lab.
LAB = {
    "vulnerable": {"http": 5080, "https": 5443},
    "hardened": {"http": 5180, "https": 5543},
}

CONTROLS = [
    "redirect", "hsts", "mixed_content", "tls13_only"
]

# Ground truth must be confirmed against the lab configuration.
GROUND_TRUTH = {
    (mode, control): int(mode == "vulnerable")
    for mode in LAB
    for control in CONTROLS
}


def fetch(mode, scheme, follow=False):
    port = LAB[mode][scheme]
    return requests.get(
        f"{scheme}://127.0.0.1:{port}/",
        timeout=8,
        verify=False,
        allow_redirects=follow,
    )


def check_redirect(mode, enhanced):
    r = fetch(mode, "http")

    if not enhanced:
        return not (
            300 <= r.status_code < 400
            and r.headers.get(
                "Location", ""
            ).startswith("https://")
        )

    seen = set()
    url = f"http://127.0.0.1:{LAB[mode]['http']}/"

    for _ in range(8):
        if url in seen:
            return True

        seen.add(url)

        response = requests.get(
            url,
            allow_redirects=False,
            timeout=8,
            verify=False,
        )

        if response.is_redirect:
            from urllib.parse import urljoin
            url = urljoin(
                url, response.headers["Location"]
            )
            continue

        return not (
            url.startswith("https://")
            and response.status_code < 400
        )

    return True


def check_hsts(mode, enhanced):
    header = fetch(
        mode, "https"
    ).headers.get("Strict-Transport-Security", "")

    if not enhanced:
        return not bool(header)

    values = re.findall(
        r"(?:^|;)\s*max-age\s*=\s*(\d+)",
        header,
        re.IGNORECASE,
    )

    return not (
        len(values) == 1 and int(values[0]) > 0
    )


def check_mixed(mode, enhanced):
    r = fetch(mode, "https")
    soup = BeautifulSoup(r.text, "html.parser")

    urls = [
        tag.get("src") or tag.get("href") or ""
        for tag in soup.find_all(
            ["script", "link", "iframe", "img"]
        )
    ]

    static_found = any(
        url.lower().startswith("http://")
        for url in urls
    )

    if not enhanced:
        return static_found

    observed = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            ignore_https_errors=True
        )
        page = context.new_page()

        page.on(
            "request",
            lambda request: observed.append(request.url)
        )

        page.goto(
            f"https://127.0.0.1:{LAB[mode]['https']}/",
            wait_until="networkidle",
            timeout=15000,
        )

        rendered = BeautifulSoup(
            page.content(), "html.parser"
        )

        for tag in rendered.find_all(
            ["script", "link", "iframe", "img"]
        ):
            observed.append(
                tag.get("src")
                or tag.get("href")
                or ""
            )

        browser.close()

    return static_found or any(
        url.lower().startswith("http://")
        for url in observed
    )


def check_tls(mode, enhanced):
    port = LAB[mode]["https"]

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2

    try:
        with socket.create_connection(
            ("127.0.0.1", port), timeout=5
        ) as sock:
            with ctx.wrap_socket(
                sock, server_hostname="localhost"
            ):
                tls12_accepted = True

    except ssl.SSLError:
        tls12_accepted = False

    # Lab-specific TLS 1.3-only policy.
    # Not a claim that every TLS 1.2 service is insecure.
    return tls12_accepted


FUNCTIONS = {
    "redirect": check_redirect,
    "hsts": check_hsts,
    "mixed_content": check_mixed,
    "tls13_only": check_tls,
}


def score(data):
    tp = sum(
        a == 1 and p == 1 for a, p in data
    )
    tn = sum(
        a == 0 and p == 0 for a, p in data
    )
    fp = sum(
        a == 0 and p == 1 for a, p in data
    )
    fn = sum(
        a == 1 and p == 0 for a, p in data
    )

    def ratio(a, b):
        return a / b if b else None

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)

    f1 = (
        2 * precision * recall
        / (precision + recall)
        if precision is not None
        and recall is not None
        and precision + recall > 0
        else None
    )

    return dict(
        TP=tp, TN=tn, FP=fp, FN=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        coverage=len(data) / 8,
    )


def run():
    raw = []
    summary = []

    for run_id in range(1, 4):
        for method in ["baseline", "proposed"]:
            enhanced = method == "proposed"
            pairs = []
            total_start = time.perf_counter()

            for mode in LAB:
                for control in CONTROLS:
                    start = time.perf_counter()
                    actual = GROUND_TRUTH[(mode, control)]

                    try:
                        detected = int(
                            FUNCTIONS[control](
                                mode, enhanced
                            )
                        )
                        error = ""
                        pairs.append((actual, detected))
                    except Exception as exc:
                        detected = None
                        error = repr(exc)

                    elapsed = (
                        time.perf_counter() - start
                    ) * 1000

                    raw.append(dict(
                        run_id=run_id,
                        method=method,
                        mode=mode,
                        control=control,
                        ground_truth=actual,
                        prediction=detected,
                        runtime_ms=elapsed,
                        error=error,
                    ))

            metrics = score(pairs)
            metrics.update(
                run_id=run_id,
                method=method,
                runtime_s=(
                    time.perf_counter() - total_start
                ),
                assessed=len(pairs),
                missing=8-len(pairs),
            )

            summary.append(metrics)

    raw_df = pd.DataFrame(raw)
    summary_df = pd.DataFrame(summary)

    raw_df.to_csv(
        OUT / "raw_results.csv", index=False
    )
    summary_df.to_csv(
        OUT / "summary.csv", index=False
    )

    with (OUT / "settings.json").open(
        "w", encoding="utf-8"
    ) as f:
        json.dump(
            {
                "methods": ["baseline", "proposed"],
                "runs": 3,
                "controls": CONTROLS,
                "lab": LAB,
                "tls_policy": "TLS 1.3 only",
                "seed": "N/A: no randomized sampling",
            },
            f, indent=2
        )

    # Fail rather than silently report incomplete coverage.
    if summary_df["missing"].gt(0).any():
        print(summary_df.to_string(index=False))
        raise RuntimeError(
            "Some probes failed. Inspect raw_results.csv"
        )

    fig, ax = plt.subplots(figsize=(8, 5))

    for method, group in summary_df.groupby("method"):
        ax.plot(
            group["run_id"],
            group["runtime_s"],
            marker="o",
            label=method,
        )

    ax.set_xlabel("Experiment run")
    ax.set_ylabel("Runtime (seconds)")
    ax.set_title("Baseline vs Proposed - Runtime")
    ax.legend()
    fig.tight_layout()
    fig.savefig(
        OUT / "runtime_comparison.png", dpi=200
    )
    plt.close(fig)

    metrics = (
        summary_df.groupby("method")[
            ["precision", "recall", "f1"]
        ].mean()
    )

    ax = metrics.plot.bar(
        figsize=(9, 5), rot=0
    )
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title(
        "Baseline vs Proposed - Detection Metrics"
    )
    fig = ax.get_figure()
    fig.tight_layout()
    fig.savefig(
        OUT / "metrics_comparison.png", dpi=200
    )
    plt.close(fig)

    print(summary_df.to_string(index=False))
    print("Results saved in:", OUT)


if __name__ == "__main__":
    run()
