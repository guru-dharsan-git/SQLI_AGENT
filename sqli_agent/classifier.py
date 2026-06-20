"""Gemini-backed SQL injection evidence classification."""

import json
import os
import random
import threading
import time
import warnings
from pathlib import Path

from dotenv import load_dotenv
from .utils import log, redact_sensitive, truncate_text


load_dotenv(Path(__file__).resolve().parents[1] / ".env")

DEFAULT_MODEL = "gemini-2.5-flash-lite"
DEFAULT_FALLBACK_MODELS = ("gemini-2.5-flash",)
PROVIDER = "Google Gemini"
TRANSIENT_CODES = {429, 500, 502, 503, 504}
TRANSIENT_MARKERS = (
    "RESOURCE_EXHAUSTED",
    "UNAVAILABLE",
    "DEADLINE_EXCEEDED",
    "INTERNAL",
    "HIGH DEMAND",
    "RATE LIMIT",
    "TIMED OUT",
    "TIMEOUT",
)

CLASSIFICATION_SCHEMA = {
    "type": "OBJECT",
    "required": [
        "status",
        "confidence",
        "category",
        "reasoning",
        "evidence_cited",
    ],
    "properties": {
        "status": {
            "type": "STRING",
            "enum": ["vulnerable", "not_vulnerable", "inconclusive"],
        },
        "confidence": {
            "type": "STRING",
            "enum": ["low", "medium", "high"],
        },
        "category": {"type": "STRING"},
        "reasoning": {"type": "STRING"},
        "evidence_cited": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
    },
}

SYSTEM_INSTRUCTION = """
You classify evidence from an authorized SQL injection scanner.
Use only the structured evidence supplied. A suspicious payload alone is never
proof. Return vulnerable only when the observed response behavior supports SQL
execution, not merely input reflection or a generic HTTP failure. Return
not_vulnerable when the evidence contradicts exploitation. Return inconclusive
when another probe tier is needed. Keep category equal to the supplied payload
category. Cite concrete evidence field names and keep reasoning concise.
""".strip()


class ClassificationError(RuntimeError):
    """Raised when Gemini cannot provide a valid classification."""


def _sanitize(value):
    if isinstance(value, dict):
        return {str(key): _sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive(truncate_text(value, 700))
    return value


class GeminiClassifier:
    """The only production component allowed to decide the SQLi verdict."""

    def __init__(
        self,
        api_key=None,
        model=None,
        client=None,
        fallback_models=None,
        max_attempts=None,
        retry_base_seconds=None,
        retry_max_seconds=None,
        min_interval_seconds=None,
        sleep_fn=None,
        monotonic_fn=None,
    ):
        self.model = model or os.getenv("GEMINI_MODEL", DEFAULT_MODEL)
        self.provider = PROVIDER
        self.calls = 0
        configured_fallbacks = fallback_models
        if configured_fallbacks is None:
            configured_fallbacks = os.getenv(
                "GEMINI_FALLBACK_MODELS",
                ",".join(DEFAULT_FALLBACK_MODELS),
            ).split(",")
        self.models = [self.model]
        for fallback in configured_fallbacks:
            fallback = fallback.strip()
            if fallback and fallback not in self.models:
                self.models.append(fallback)

        self.max_attempts = max(
            1,
            int(
                max_attempts
                or os.getenv("GEMINI_MAX_ATTEMPTS", "4")
            ),
        )
        self.retry_base_seconds = max(
            0.0,
            float(
                retry_base_seconds
                if retry_base_seconds is not None
                else os.getenv("GEMINI_RETRY_BASE_SECONDS", "2")
            ),
        )
        self.retry_max_seconds = max(
            self.retry_base_seconds,
            float(
                retry_max_seconds
                if retry_max_seconds is not None
                else os.getenv("GEMINI_RETRY_MAX_SECONDS", "20")
            ),
        )
        self.min_interval_seconds = max(
            0.0,
            float(
                min_interval_seconds
                if min_interval_seconds is not None
                else os.getenv("GEMINI_MIN_INTERVAL_SECONDS", "1")
            ),
        )
        self._sleep = sleep_fn or time.sleep
        self._monotonic = monotonic_fn or time.monotonic
        self._last_request_at = None
        self._request_lock = threading.Lock()

        if client is not None:
            self.client = client
            return

        key = api_key or os.getenv("GEMINI_API_KEY")
        if not key:
            raise ClassificationError(
                "GEMINI_API_KEY is required because Gemini is the final "
                "vulnerability decision authority."
            )
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", FutureWarning)
                warnings.simplefilter("ignore", DeprecationWarning)
                from google import genai
        except Exception as exc:
            raise ClassificationError(
                "The google-genai package is unavailable or broken. "
                "Install dependencies with: python -m pip install -r requirements.txt"
            ) from exc
        self.client = genai.Client(api_key=key)

    def classify(self, evidence, payload_category):
        """
        Return Gemini's schema-constrained vulnerability verdict.

        There is deliberately no rule-based verdict fallback. If Gemini cannot
        return a valid response after retries and LLM model fallbacks, the scan is
        marked incomplete instead of replacing the model with deterministic logic.
        """
        prompt = json.dumps(
            {
                "payload_category": payload_category,
                "evidence": _sanitize(evidence),
            },
            ensure_ascii=True,
            sort_keys=True,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            from google.genai import types

        last_error = None
        for model_index, active_model in enumerate(self.models):
            for attempt in range(1, self.max_attempts + 1):
                try:
                    self._pace_request()
                    response = self.client.models.generate_content(
                        model=active_model,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=SYSTEM_INSTRUCTION,
                            temperature=0,
                            response_mime_type="application/json",
                            response_schema=CLASSIFICATION_SCHEMA,
                        ),
                    )
                    result = json.loads(response.text or "")
                    self._validate(result, payload_category)
                    self.calls += 1
                    result["model"] = active_model
                    result["provider"] = self.provider
                    return result
                except Exception as exc:
                    last_error = exc
                    retryable = self._is_retryable(exc)
                    final_attempt = attempt >= self.max_attempts
                    if not retryable:
                        raise ClassificationError(
                            f"Gemini classification failed for "
                            f"{payload_category}: {self._error_text(exc)}"
                        ) from exc
                    if not final_attempt:
                        delay = self._retry_delay(attempt)
                        log.warning(
                            f"  [LLM] {active_model} temporarily unavailable "
                            f"({self._error_label(exc)}); retrying in "
                            f"{delay:.1f}s [{attempt}/{self.max_attempts}]"
                        )
                        self._sleep(delay)
                        continue
                    if model_index < len(self.models) - 1:
                        log.warning(
                            f"  [LLM] {active_model} remained unavailable "
                            f"after {self.max_attempts} attempts; switching to "
                            f"{self.models[model_index + 1]}"
                        )
                    break

        models = ", ".join(self.models)
        raise ClassificationError(
            f"Gemini classification remained unavailable for "
            f"{payload_category} after trying {models}. Last error: "
            f"{self._error_text(last_error)}"
        ) from last_error

    def _pace_request(self):
        with self._request_lock:
            now = self._monotonic()
            if self._last_request_at is not None:
                remaining = (
                    self.min_interval_seconds
                    - (now - self._last_request_at)
                )
                if remaining > 0:
                    self._sleep(remaining)
            self._last_request_at = self._monotonic()

    def _retry_delay(self, attempt):
        exponential = min(
            self.retry_max_seconds,
            self.retry_base_seconds * (2 ** (attempt - 1)),
        )
        if exponential <= 0:
            return 0.0
        return min(
            self.retry_max_seconds,
            exponential + random.uniform(0, exponential * 0.2),
        )

    @classmethod
    def _is_retryable(cls, exc):
        if isinstance(exc, (json.JSONDecodeError, ClassificationError)):
            return True
        for attribute in ("status_code", "code"):
            code = getattr(exc, attribute, None)
            try:
                if int(code) in TRANSIENT_CODES:
                    return True
            except (TypeError, ValueError):
                pass
        text = str(exc).upper()
        return any(
            str(code) in text for code in TRANSIENT_CODES
        ) or any(marker in text for marker in TRANSIENT_MARKERS)

    @staticmethod
    def _error_text(exc):
        return redact_sensitive(truncate_text(str(exc), 500))

    @classmethod
    def _error_label(cls, exc):
        text = cls._error_text(exc)
        for marker in TRANSIENT_MARKERS:
            if marker in text.upper():
                return marker.lower().replace("_", " ")
        for code in TRANSIENT_CODES:
            if str(code) in text:
                return f"HTTP {code}"
        return "invalid structured response"

    @staticmethod
    def _validate(result, payload_category):
        if not isinstance(result, dict):
            raise ClassificationError("Gemini returned a non-object classification.")
        required = {
            "status",
            "confidence",
            "category",
            "reasoning",
            "evidence_cited",
        }
        if not required.issubset(result):
            missing = ", ".join(sorted(required - set(result)))
            raise ClassificationError(
                f"Gemini classification omitted required fields: {missing}"
            )
        if result["status"] not in {
            "vulnerable",
            "not_vulnerable",
            "inconclusive",
        }:
            raise ClassificationError("Gemini returned an invalid status.")
        if result["confidence"] not in {"low", "medium", "high"}:
            raise ClassificationError("Gemini returned an invalid confidence.")
        if result["category"] != payload_category:
            raise ClassificationError(
                "Gemini changed the supplied payload category."
            )
        if not isinstance(result["reasoning"], str) or not result["reasoning"].strip():
            raise ClassificationError("Gemini returned empty reasoning.")
        if not isinstance(result["evidence_cited"], list):
            raise ClassificationError("Gemini returned invalid evidence_cited.")
