"""
Shared utilities for the SQL Injection Detection Agent.
HTTP client wrapper, response comparison, encoding helpers, and logging.
"""

import requests
import time
import difflib
import urllib.parse
import logging
import sys
import io
import re
from datetime import datetime

# Force UTF-8 stdout on Windows to avoid cp1252 encoding errors
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

from .config import AgentConfig


def normalize_base_url(url):
    """
    Normalize user-supplied target URLs into a stable origin/path base.

    SPA targets are commonly copied as https://host/#/route. URL fragments are
    client-side only, so scanners must strip them before building HTTP paths.
    """
    raw_url = (url or AgentConfig.BASE_URL).strip()
    if "://" not in raw_url:
        raw_url = f"http://{raw_url}"

    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme or "http"
    netloc = parsed.netloc
    path = parsed.path or ""

    if not netloc and parsed.path:
        # Handles inputs such as localhost:5001 after urlsplit oddities.
        reparsed = urllib.parse.urlsplit(f"http://{raw_url}")
        scheme = reparsed.scheme
        netloc = reparsed.netloc
        path = reparsed.path or ""

    normalized_path = "" if path in ("", "/") else path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, normalized_path, "", ""))


def truncate_text(value, limit=1200):
    """Return a bounded string representation for evidence/report fields."""
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... [truncated {len(text) - limit} chars]"


def redact_sensitive(value):
    """Redact common credentials, cookies, and bearer tokens from report text."""
    text = "" if value is None else str(value)
    replacements = [
        (r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]"),
        (r"((?:token|authorization|cookie|set-cookie|password|passwd|pwd|secret|api_key|apikey)\s*[:=]\s*)['\"]?[^,'\"\s}]+", r"\1[REDACTED]"),
        (r"(\"(?:token|authorization|cookie|set-cookie|password|passwd|pwd|secret|api_key|apikey)\"\s*:\s*\")[^\"]+", r"\1[REDACTED]"),
    ]
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text


# ── Logging Setup ───────────────────────────────────────────────────────────

def setup_logger(name="sqli_agent", level=logging.INFO):
    """Configure and return a logger with colored console output."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(level)
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


log = setup_logger()


# ── HTTP Client ─────────────────────────────────────────────────────────────

class HTTPClient:
    """Thread-safe HTTP client with retry logic and timing."""

    def __init__(self, base_url=None, timeout=None):
        self.base_url = normalize_base_url(base_url or AgentConfig.BASE_URL)
        self.timeout = timeout or AgentConfig.REQUEST_TIMEOUT
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "SQLi-Detection-Agent/1.0",
            "Accept": "application/json",
        })

    def request(self, method, path, **kwargs):
        """
        Make an HTTP request and return a ResponseWrapper with timing info.
        """
        url = f"{self.base_url}{path}" if path.startswith("/") else path
        kwargs.setdefault("timeout", self.timeout)

        start_time = time.time()
        try:
            response = self.session.request(method, url, **kwargs)
            elapsed = time.time() - start_time
            return ResponseWrapper(response, elapsed)
        except requests.exceptions.Timeout:
            elapsed = time.time() - start_time
            return ResponseWrapper(None, elapsed, error="timeout")
        except requests.exceptions.ConnectionError:
            elapsed = time.time() - start_time
            return ResponseWrapper(None, elapsed, error="connection_error")
        except Exception as e:
            elapsed = time.time() - start_time
            return ResponseWrapper(None, elapsed, error=str(e))

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)

    def put(self, path, **kwargs):
        return self.request("PUT", path, **kwargs)

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)


class ResponseWrapper:
    """Wraps an HTTP response with additional metadata."""

    def __init__(self, response, elapsed, error=None):
        self.raw = response
        self.elapsed = elapsed
        self.error = error
        self.timestamp = datetime.now().isoformat()

        if response is not None:
            self.status_code = response.status_code
            self.text = response.text
            self.content_length = len(response.text)
            try:
                self.json_data = response.json()
            except Exception:
                self.json_data = None
            self.headers = dict(response.headers)
        else:
            self.status_code = 0
            self.text = ""
            self.content_length = 0
            self.json_data = None
            self.headers = {}

    @property
    def ok(self):
        return self.error is None and 200 <= self.status_code < 400

    def __repr__(self):
        if self.error:
            return f"<Response ERROR={self.error} time={self.elapsed:.3f}s>"
        return f"<Response {self.status_code} len={self.content_length} time={self.elapsed:.3f}s>"


# ── Response Comparison ─────────────────────────────────────────────────────

def response_similarity(text1, text2):
    """
    Calculate similarity ratio between two response texts.
    Returns float between 0.0 (completely different) and 1.0 (identical).
    """
    if not text1 and not text2:
        return 1.0
    if not text1 or not text2:
        return 0.0
    return difflib.SequenceMatcher(None, text1, text2).ratio()


def response_differs(baseline, test, threshold=None):
    """
    Check if two responses differ significantly.
    Returns True if the responses are different enough to suggest injection.
    """
    threshold = threshold or AgentConfig.BOOLEAN_DIFF_THRESHOLD
    similarity = response_similarity(baseline.text, test.text)
    diff = 1.0 - similarity

    # Also check structural differences
    status_differs = baseline.status_code != test.status_code
    length_ratio = abs(baseline.content_length - test.content_length) / max(baseline.content_length, 1)

    return diff > threshold or status_differs or length_ratio > 0.3


def time_differs(baseline_time, test_time, threshold=None):
    """
    Check if response time indicates a time-based blind injection.
    """
    threshold = threshold or AgentConfig.TIME_BLIND_THRESHOLD
    return test_time > (baseline_time + threshold)


# ── Encoding Helpers ────────────────────────────────────────────────────────

def url_encode(payload):
    """URL-encode a payload."""
    return urllib.parse.quote(payload, safe="")


def double_url_encode(payload):
    """Double URL-encode a payload."""
    return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")


def unicode_encode(payload):
    """Convert payload characters to Unicode escape sequences."""
    return "".join(f"%u{ord(c):04x}" if not c.isalnum() else c for c in payload)


def hex_encode(payload):
    """Convert payload to hex representation."""
    return "0x" + payload.encode().hex()


# ── Baseline Measurement ───────────────────────────────────────────────────

def measure_baseline(client, method, path, samples=None, **kwargs):
    """
    Take multiple baseline measurements and return average response profile.
    """
    samples = samples or AgentConfig.BASELINE_SAMPLES
    times = []
    responses = []

    for _ in range(samples):
        resp = client.request(method, path, **kwargs)
        times.append(resp.elapsed)
        responses.append(resp)
        time.sleep(0.05)

    avg_time = sum(times) / len(times)
    return {
        "avg_time": avg_time,
        "min_time": min(times),
        "max_time": max(times),
        "avg_length": sum(r.content_length for r in responses) / len(responses),
        "status_code": responses[0].status_code,
        "sample_response": responses[0],
    }


# ── Result Formatting ──────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",  # Red
    "HIGH":     "\033[93m",  # Yellow
    "MEDIUM":   "\033[33m",  # Orange
    "LOW":      "\033[36m",  # Cyan
    "INFO":     "\033[37m",  # White
}
RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[92m"
RED = "\033[91m"
BLUE = "\033[94m"
CYAN = "\033[96m"
DIM = "\033[2m"


def colored(text, color_code):
    """Wrap text in ANSI color codes."""
    return f"{color_code}{text}{RESET}"


def severity_colored(severity, text=None):
    """Color text based on severity level."""
    color = SEVERITY_COLORS.get(severity, RESET)
    return colored(text or severity, color)


def print_banner():
    """Print the agent startup banner."""
    line = colored('=' * 62, BLUE)
    title = colored('  SQL Injection Detection Agent v1.0', BOLD)
    l1 = colored('   ____   ___   _     _      _                    _   ', CYAN)
    l2 = colored('  / ___| / _  | |   (_)    / |   __ _  ___ _ __ | |_ ', CYAN)
    l3 = colored('   ___  | | | || |   | |   / _  / _` |/ _  ` _ | __|', CYAN)
    l4 = colored('   ___) | |_| || |___| |  / ___ ( _| |  __/ | | | |_ ', CYAN)
    l5 = colored('  |____/  __ _|_____|_| /_/    __,_| ___|_| |_| __|', CYAN)
    l6 = colored('                               |___/                  ', CYAN)
    print(f"\n{line}\n{l1}\n{l2}\n{l3}\n{l4}\n{l5}\n{l6}\n{title}\n{line}\n")
