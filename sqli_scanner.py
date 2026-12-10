#!/usr/bin/env python3
"""
Syntecxhub - SQL Injection Scanner (educational)

Sirf apni local/test targets par use karein (DVWA, localhost apps).
Scanner error-based aur boolean-based indicators detect karta hai,
data extract nahi karta.

Example:
  python sqli_scanner.py \
    --url "http://localhost/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
    --cookie "PHPSESSID=abc123; security=low" \
    --threads 4 --delay 0.5 --output report.json
"""

import argparse
import json
import logging
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qsl

import requests

# ---- Safety: sirf allowed hosts ----
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}

# ---- Detection data ----
ERROR_PAYLOADS = ["'", '"', "')", "'--", "' OR '1'='1"]

BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("' AND 1=1-- -", "' AND 1=2-- -"),
]

ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning.*mysqli?_",
    r"mysqli?_sql_exception",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"pg_query\(\)|postgresql.*error",
    r"sqlite.*error|sqlite3::",
    r"ora-\d{5}",
    r"sqlstate\[",
]
ERROR_REGEX = re.compile("|".join(ERROR_SIGNATURES), re.IGNORECASE)


class RateLimiter:
    """Do requests ke beech minimum delay (thread-safe)."""

    def __init__(self, delay):
        self.delay = delay
        self.lock = threading.Lock()
        self.last = 0.0

    def wait(self):
        with self.lock:
            now = time.monotonic()
            gap = self.last + self.delay - now
            if gap > 0:
                time.sleep(gap)
            self.last = time.monotonic()


def send(session, base_url, params, param, value, limiter, timeout):
    test_params = dict(params)
    test_params[param] = value
    limiter.wait()
    logging.info("REQUEST %s %s=%r", base_url, param, value)
    return session.get(base_url, params=test_params, timeout=timeout)


def test_error_based(session, base_url, params, param, payload, limiter, timeout, baseline_text):
    value = params[param] + payload
    try:
        r = send(session, base_url, params, param, value, limiter, timeout)
    except requests.RequestException as e:
        logging.error("Request failed: %s", e)
        return None
    if ERROR_REGEX.search(r.text) and not ERROR_REGEX.search(baseline_text):
        logging.warning("ERROR-BASED hit: param=%s payload=%r", param, payload)
        return {
            "type": "error-based",
            "param": param,
            "payload": payload,
            "status": r.status_code,
            "evidence": ERROR_REGEX.search(r.text).group(0)[:120],
        }
    return None


def test_boolean_based(session, base_url, params, param, pair, limiter, timeout, baseline_len):
    true_p, false_p = pair
    try:
        r_true = send(session, base_url, params, param, params[param] + true_p, limiter, timeout)
        r_false = send(session, base_url, params, param, params[param] + false_p, limiter, timeout)
    except requests.RequestException as e:
        logging.error("Request failed: %s", e)
        return None
    len_true, len_false = len(r_true.text), len(r_false.text)
    # TRUE response normal page jaisa, FALSE response clearly different
    close_to_base = abs(len_true - baseline_len) <= max(20, baseline_len * 0.05)
    differs = abs(len_true - len_false) > max(20, baseline_len * 0.05)
    if close_to_base and differs:
        logging.warning("BOOLEAN-BASED hit: param=%s pair=%r", param, pair)
        return {
            "type": "boolean-based (possible)",
            "param": param,
            "payload": f"{true_p}  |  {false_p}",
            "status": r_true.status_code,
            "evidence": f"len(base)={baseline_len}, len(true)={len_true}, len(false)={len_false}",
        }
    return None


def main():
    ap = argparse.ArgumentParser(description="Basic SQL injection scanner (DVWA/local only)")
    ap.add_argument("--url", required=True, help="Target URL with query params")
    ap.add_argument("--cookie", default="", help='e.g. "PHPSESSID=xxx; security=low"')
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--delay", type=float, default=0.5, help="Min seconds between requests")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--output", default="report.json")
    ap.add_argument("--log", default="scanner.log")
    args = ap.parse_args()

    logging.basicConfig(
        filename=args.log, level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    parsed = urlparse(args.url)
    if parsed.hostname not in ALLOWED_HOSTS:
        print(f"[!] Host '{parsed.hostname}' allowed nahi hai. Sirf {sorted(ALLOWED_HOSTS)}.")
        sys.exit(1)

    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    params = dict(parse_qsl(parsed.query))
    if not params:
        print("[!] URL mein koi query parameter nahi mila (e.g. ?id=1).")
        sys.exit(1)

    session = requests.Session()
    if args.cookie:
        session.headers["Cookie"] = args.cookie
    session.headers["User-Agent"] = "Syntecxhub-SQLi-Scanner/1.0 (educational)"

    limiter = RateLimiter(args.delay)

    # Baseline response
    base = session.get(base_url, params=params, timeout=args.timeout)
    baseline_text, baseline_len = base.text, len(base.text)
    print(f"[*] Baseline: status={base.status_code}, length={baseline_len}")
    logging.info("Baseline status=%s length=%s", base.status_code, baseline_len)

    findings, jobs = [], []
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        for param in params:
            for payload in ERROR_PAYLOADS:
                jobs.append(pool.submit(
                    test_error_based, session, base_url, params, param,
                    payload, limiter, args.timeout, baseline_text))
            for pair in BOOLEAN_PAIRS:
                jobs.append(pool.submit(
                    test_boolean_based, session, base_url, params, param,
                    pair, limiter, args.timeout, baseline_len))
        for job in as_completed(jobs):
            res = job.result()
            if res:
                findings.append(res)

    report = {
        "target": args.url,
        "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_findings": len(findings),
        "findings": findings,
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"[+] Scan complete. Findings: {len(findings)}")
    for item in findings:
        print(f"    - [{item['type']}] param={item['param']} payload={item['payload']}")
    print(f"[+] Report: {args.output} | Log: {args.log}")


if __name__ == "__main__":
    main()
