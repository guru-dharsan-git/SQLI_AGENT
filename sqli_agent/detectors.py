"""LLM-classified SQL injection detection over dynamically discovered inputs."""

import copy
import json
import re
import uuid
from datetime import datetime

from .classifier import GeminiClassifier
from .config import AgentConfig
from .payloads import PayloadLibrary
from .utils import (
    log,
    redact_sensitive,
    response_similarity,
    severity_colored,
    truncate_text,
)


def verdict_action(status, confidence):
    if status == "vulnerable" and confidence in {"medium", "high"}:
        return "record finding and stop this input"
    if status == "not_vulnerable":
        return "stop this input without a finding"
    return "escalate to the next probe tier"


class Finding:
    """One Gemini-confirmed SQL injection finding."""

    def __init__(
        self,
        vuln_type,
        endpoint,
        method,
        payload,
        evidence,
        description,
        verdict,
        remediation=None,
    ):
        score = AgentConfig.SEVERITY_MAP.get(
            vuln_type,
            {"severity": "HIGH", "cvss": 7.5},
        )
        self.status = verdict["status"]
        self.vuln_type = vuln_type
        self.endpoint = endpoint
        self.method = method
        self.severity = score["severity"]
        self.cvss = score["cvss"]
        self.confidence = verdict["confidence"]
        self.reasoning = verdict["reasoning"]
        self.evidence_cited = verdict["evidence_cited"]
        self.classification_model = verdict.get("model", "mock")
        self.classification_provider = verdict.get("provider", "mock")
        self.classification_action = verdict.get(
            "action",
            verdict_action(self.status, self.confidence),
        )
        self.payload = payload
        self.evidence = json.dumps(evidence, sort_keys=True, ensure_ascii=False)
        self.description = description
        self.remediation = remediation or (
            "Use parameterized queries for every database operation, validate "
            "input types, return generic database errors, and apply least-privilege "
            "database permissions."
        )
        self.timestamp = datetime.now().isoformat()

    def to_dict(self):
        reasoning = redact_sensitive(
            truncate_text(self.reasoning, 1400)
        )
        cited = [
            redact_sensitive(truncate_text(item, 300))
            for item in self.evidence_cited
        ]
        llm_classification = {
            "status": self.status,
            "confidence": self.confidence,
            "provider": self.classification_provider,
            "model": self.classification_model,
            "reasoning": reasoning,
            "evidence_cited": cited,
            "action": self.classification_action,
        }
        return {
            "status": self.status,
            "vuln_type": self.vuln_type,
            "endpoint": self.endpoint,
            "method": self.method,
            "severity": self.severity,
            "cvss": self.cvss,
            "confidence": self.confidence,
            "llm_classification": llm_classification,
            "llm_reasoning": reasoning,
            "llm_action": self.classification_action,
            "evidence_cited": cited,
            "classification_model": self.classification_model,
            "classification_provider": self.classification_provider,
            "payload": redact_sensitive(truncate_text(self.payload, 800)),
            "evidence": redact_sensitive(truncate_text(self.evidence, 1800)),
            "description": self.description,
            "remediation": self.remediation,
            "timestamp": self.timestamp,
        }


class BaseDetector:
    NAME = "base"

    def __init__(
        self,
        client,
        endpoints=None,
        options=None,
        classifier=None,
    ):
        self.client = client
        self.endpoints = endpoints or []
        self.options = options or {}
        self.classifier = classifier or GeminiClassifier()
        self.findings = []
        self.skipped = []
        self.tested_vectors = []
        self.classification_results = []
        self._finding_keys = set()

    def detect(self):
        raise NotImplementedError

    def evaluate(
        self,
        evidence,
        payload_category,
        endpoint_label,
        method,
        payload,
        description,
    ):
        """
        Ask Gemini only when deterministic evidence is worth reviewing.

        The rule-based layer decides only "ask or skip." It cannot assign a
        vulnerable verdict. Gemini's returned status controls stop/escalate/find.
        """
        if not self.should_classify(evidence):
            return "continue"

        verdict = self.classifier.classify(evidence, payload_category)
        reasoning = redact_sensitive(
            truncate_text(verdict["reasoning"], 360)
        )
        cited = ", ".join(
            redact_sensitive(truncate_text(item, 120))
            for item in verdict["evidence_cited"]
        ) or "none"

        next_action = verdict_action(
            verdict["status"],
            verdict["confidence"],
        )
        verdict = {
            **verdict,
            "action": next_action,
        }
        self.classification_results.append({
            "detector": self.NAME,
            "endpoint": endpoint_label,
            "method": method,
            "payload_category": payload_category,
            **verdict,
        })

        log.info(
            f"  [LLM] {payload_category} -> {verdict['status']} "
            f"({verdict['confidence']})"
        )
        log.info(
            f"        Model: {verdict.get('provider', 'LLM')} / "
            f"{verdict.get('model', 'unknown')}"
        )
        log.info(f"        Why: {reasoning}")
        log.info(f"        Cited: {cited}")
        log.info(f"        Action: {next_action}")

        if (
            verdict["status"] == "vulnerable"
            and verdict["confidence"] in {"medium", "high"}
        ):
            self.add_finding(
                verdict["category"],
                endpoint_label,
                method,
                payload,
                evidence,
                description,
                verdict,
            )
            return "confirmed"
        if verdict["status"] == "not_vulnerable":
            return "stop"
        return "escalate"

    @staticmethod
    def should_classify(evidence):
        """Cost gate only: true means the extracted signal merits LLM review."""
        signals = evidence.get("signals") or {}
        return any(bool(value) for value in signals.values())

    def add_finding(
        self,
        vuln_type,
        endpoint,
        method,
        payload,
        evidence,
        description,
        verdict,
        remediation=None,
    ):
        key = (vuln_type, endpoint, method)
        if key in self._finding_keys:
            return None
        self._finding_keys.add(key)
        finding = Finding(
            vuln_type,
            endpoint,
            method,
            payload,
            evidence,
            description,
            verdict,
            remediation,
        )
        self.findings.append(finding)
        log.info(
            f"  [!] {severity_colored(finding.severity)} | "
            f"{finding.vuln_type} | {finding.endpoint}"
        )
        return finding

    def record_test(self, endpoint, location, name, technique):
        self.tested_vectors.append({
            "endpoint": endpoint.display_path(),
            "method": endpoint.method,
            "vector": f"{location}:{name}",
            "technique": technique,
        })

    def skip(self, reason, endpoint=None):
        self.skipped.append({
            "detector": self.NAME,
            "endpoint": endpoint.display_path() if endpoint else None,
            "method": endpoint.method if endpoint else None,
            "reason": reason,
        })

    def response_text(self, response):
        if response.json_data is not None:
            try:
                return json.dumps(
                    response.json_data,
                    sort_keys=True,
                    ensure_ascii=False,
                )
            except Exception:
                pass
        return response.text or ""

    def normalized_text(self, response):
        text = self.response_text(response)
        text = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b",
            "<uuid>",
            text,
            flags=re.IGNORECASE,
        )
        text = re.sub(
            r"\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?",
            "<timestamp>",
            text,
        )
        text = re.sub(
            r'"(?:token|access_token|refresh_token)"\s*:\s*"[^"]+"',
            '"token":"<redacted>"',
            text,
            flags=re.IGNORECASE,
        )
        return text

    def response_summary(self, response):
        return {
            "status_code": response.status_code,
            "elapsed_seconds": round(response.elapsed, 4),
            "content_length": response.content_length,
            "transport_error": response.error,
            "database_error_signature": self.error_pattern(response),
            "body_snippet": redact_sensitive(
                truncate_text(self.response_text(response), 450)
            ),
        }

    def error_pattern(self, response):
        text = self.response_text(response)
        for pattern in AgentConfig.DB_ERROR_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                return pattern
        return None

    def marker_exposed(self, response, marker):
        """Detect a UNION marker outside diagnostic/reflection fields."""
        ignored_keys = {
            "error",
            "errors",
            "query",
            "query_debug",
            "sql",
            "debug",
            "stack",
            "trace",
            "traceback",
            "request",
        }

        def walk(value, parent_key=""):
            if parent_key.lower() in ignored_keys:
                return False
            if isinstance(value, dict):
                return any(walk(item, str(key)) for key, item in value.items())
            if isinstance(value, list):
                return any(walk(item, parent_key) for item in value)
            return marker in str(value)

        if response.json_data is not None:
            return walk(response.json_data)
        return response.status_code < 400 and marker in (response.text or "")

    def mutate(self, endpoint, location, name, value):
        params = copy.deepcopy(endpoint.params)
        body = copy.deepcopy(endpoint.body_fields)
        form = copy.deepcopy(endpoint.form_fields)
        path_fields = copy.deepcopy(endpoint.path_fields)
        headers = copy.deepcopy(endpoint.headers)
        cookies = copy.deepcopy(endpoint.cookies)

        targets = {
            "query": params,
            "json": body,
            "form": form,
            "path": path_fields,
            "header": headers,
            "cookie": cookies,
        }
        targets[location][name] = value

        kwargs = {}
        if params:
            kwargs["params"] = params
        if body:
            kwargs["json"] = body
        if form:
            kwargs["data"] = form
        if headers:
            kwargs["headers"] = headers
        if cookies:
            kwargs["cookies"] = cookies
        return self.client.request(
            endpoint.method,
            endpoint.render_path(path_fields),
            **kwargs,
        )

    def baseline_response(self, endpoint):
        if endpoint.baseline and endpoint.baseline.get("sample_response"):
            return endpoint.baseline["sample_response"]
        return self.client.request(
            endpoint.method,
            endpoint.render_path(),
            **endpoint.request_kwargs(),
        )

    def vector_label(self, endpoint, location, name):
        return f"{endpoint.path_template} [{location}:{name}]"

    def boolean_metrics(self, true_response, false_response, repeat_response):
        true_text = self.normalized_text(true_response)
        false_text = self.normalized_text(false_response)
        repeat_text = self.normalized_text(repeat_response)
        repeat_similarity = response_similarity(true_text, repeat_text)
        pair_similarity = response_similarity(true_text, false_text)
        length_ratio = (
            abs(true_response.content_length - false_response.content_length)
            / max(
                true_response.content_length,
                false_response.content_length,
                1,
            )
        )
        stable = (
            repeat_similarity >= AgentConfig.RESPONSE_STABILITY_THRESHOLD
        )
        materially_different = (
            true_response.status_code
            and false_response.status_code
            and true_response.status_code < 500
            and false_response.status_code < 500
            and (
                pair_similarity
                <= AgentConfig.BOOLEAN_SIMILARITY_THRESHOLD
                or true_response.status_code != false_response.status_code
                or length_ratio >= AgentConfig.BOOLEAN_LENGTH_THRESHOLD
            )
        )
        borderline = (
            stable
            and true_response.status_code < 500
            and false_response.status_code < 500
            and (
                pair_similarity < 0.94
                or true_response.status_code != false_response.status_code
                or length_ratio >= 0.12
            )
        )
        return {
            "stable": stable,
            "materially_different": bool(materially_different),
            "borderline_difference": bool(borderline),
            "true_false_similarity": round(pair_similarity, 4),
            "true_repeat_similarity": round(repeat_similarity, 4),
            "length_difference_ratio": round(length_ratio, 4),
        }

    def boolean_evidence(
        self,
        endpoint,
        location,
        name,
        context,
        true_response,
        false_response,
        repeat_response,
    ):
        metrics = self.boolean_metrics(
            true_response,
            false_response,
            repeat_response,
        )
        return {
            "endpoint": endpoint.path_template,
            "method": endpoint.method,
            "input": f"{location}:{name}",
            "probe_context": context,
            "metrics": metrics,
            "true_response": self.response_summary(true_response),
            "false_response": self.response_summary(false_response),
            "repeat_true_response": self.response_summary(repeat_response),
            "signals": {
                "stable_material_difference": (
                    metrics["stable"] and metrics["materially_different"]
                ),
                "stable_borderline_difference": (
                    metrics["stable"] and metrics["borderline_difference"]
                ),
            },
        }


class DynamicSQLiDetector(BaseDetector):
    """Staged LLM-driven SQLi analysis for every scalar request input."""

    NAME = "Dynamic Input Analysis"

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        vector_count = 0
        for endpoint in self.endpoints:
            for location, name, original in endpoint.vectors():
                vector_count += 1
                try:
                    self._test_vector(endpoint, location, name, original)
                except Exception:
                    raise
        if vector_count == 0:
            self.skip("no scalar request inputs were discovered")
        return self.findings

    def _test_vector(self, endpoint, location, name, original):
        original = "" if original is None else original
        label = self.vector_label(endpoint, location, name)
        baseline = self.baseline_response(endpoint)
        baseline_error = self.error_pattern(baseline)
        advanced_safe = self._advanced_safe(endpoint)
        escalation_requested = False

        for payload in PayloadLibrary.ERROR_PROBES:
            self.record_test(endpoint, location, name, "error")
            response = self.mutate(endpoint, location, name, payload)
            pattern = self.error_pattern(response)
            evidence = {
                "endpoint": endpoint.path_template,
                "method": endpoint.method,
                "input": f"{location}:{name}",
                "baseline": self.response_summary(baseline),
                "probe": self.response_summary(response),
                "new_database_error_signature": (
                    pattern if pattern and pattern != baseline_error else None
                ),
                "signals": {
                    "new_database_error": bool(
                        pattern and pattern != baseline_error
                    ),
                },
            }
            action = self.evaluate(
                evidence,
                "error_based",
                label,
                endpoint.method,
                payload,
                "Gemini classified the extracted error-probe evidence as SQL injection.",
            )
            if action in {"confirmed", "stop"}:
                return
            if action == "escalate":
                escalation_requested = True
                break

        if advanced_safe:
            for true_template, false_template, context in (
                PayloadLibrary.BOOLEAN_PAIRS
            ):
                true_payload = true_template.format(value=original)
                false_payload = false_template.format(value=original)
                self.record_test(endpoint, location, name, "boolean")
                true_response = self.mutate(
                    endpoint,
                    location,
                    name,
                    true_payload,
                )
                false_response = self.mutate(
                    endpoint,
                    location,
                    name,
                    false_payload,
                )
                repeat_response = self.mutate(
                    endpoint,
                    location,
                    name,
                    true_payload,
                )
                evidence = self.boolean_evidence(
                    endpoint,
                    location,
                    name,
                    context,
                    true_response,
                    false_response,
                    repeat_response,
                )
                action = self.evaluate(
                    evidence,
                    "boolean_blind",
                    label,
                    endpoint.method,
                    f"TRUE: {true_payload} | FALSE: {false_payload}",
                    "Gemini classified stable true/false response evidence as blind SQL injection.",
                )
                if action in {"confirmed", "stop"}:
                    return
                if action == "escalate":
                    escalation_requested = True
                    break

        if escalation_requested and advanced_safe:
            for payload, marker, column_count in PayloadLibrary.union_probes(
                AgentConfig.MAX_UNION_COLUMNS
            ):
                self.record_test(endpoint, location, name, "union")
                response = self.mutate(endpoint, location, name, payload)
                marker_match = self.marker_exposed(response, marker)
                evidence = {
                    "endpoint": endpoint.path_template,
                    "method": endpoint.method,
                    "input": f"{location}:{name}",
                    "column_count": column_count,
                    "unique_marker": marker,
                    "probe": self.response_summary(response),
                    "signals": {
                        "marker_in_returned_application_data": marker_match,
                    },
                }
                action = self.evaluate(
                    evidence,
                    "union_based",
                    label,
                    endpoint.method,
                    payload,
                    "Gemini classified returned marker evidence as UNION-based SQL injection.",
                )
                if action in {"confirmed", "stop"}:
                    return

        if advanced_safe:
            action = self._test_time(
                endpoint,
                location,
                name,
                original,
                label,
                escalation_requested,
            )
            if action in {"confirmed", "stop"}:
                return
            action = self._test_clause_context(
                endpoint,
                location,
                name,
                label,
            )
            if action in {"confirmed", "stop"}:
                return

        if endpoint.method == "POST" and not self._login_like(endpoint):
            self._test_stacked_time(
                endpoint,
                location,
                name,
                label,
                escalation_requested,
            )

    def _test_time(
        self,
        endpoint,
        location,
        name,
        original,
        label,
        escalation_requested,
    ):
        if (
            escalation_requested
            and not self._time_likely_name(name, endpoint.path_template)
        ):
            return "continue"
        if (
            not escalation_requested
            and not self._sql_likely_name(name, endpoint.path_template)
        ):
            return "continue"
        baseline = self.baseline_response(endpoint)
        baseline_time = (
            endpoint.baseline["avg_time"]
            if endpoint.baseline
            else baseline.elapsed
        )
        for true_template, false_template, database in (
            PayloadLibrary.TIME_PAIRS
        ):
            true_payload = true_template.format(value=original)
            false_payload = false_template.format(value=original)
            self.record_test(endpoint, location, name, "time")
            false_response = self.mutate(
                endpoint,
                location,
                name,
                false_payload,
            )
            true_response = self.mutate(
                endpoint,
                location,
                name,
                true_payload,
            )
            delta = true_response.elapsed - max(
                false_response.elapsed,
                baseline_time,
            )
            category = (
                "stacked_queries" if ";" in true_payload else "time_blind"
            )
            evidence = {
                "endpoint": endpoint.path_template,
                "method": endpoint.method,
                "input": f"{location}:{name}",
                "database_payload_family": database,
                "baseline_elapsed_seconds": round(baseline_time, 4),
                "delay_response": self.response_summary(true_response),
                "control_response": self.response_summary(false_response),
                "delay_delta_seconds": round(delta, 4),
                "signals": {
                    "delay_threshold_met": (
                        delta >= AgentConfig.TIME_BLIND_THRESHOLD
                    ),
                    "borderline_delay": (
                        delta
                        >= max(
                            0.75,
                            AgentConfig.TIME_BLIND_THRESHOLD / 2,
                        )
                    ),
                },
            }
            action = self.evaluate(
                evidence,
                category,
                label,
                endpoint.method,
                true_payload,
                "Gemini classified controlled response-delay evidence as SQL injection.",
            )
            if action in {"confirmed", "stop"}:
                return action
        return "continue"

    def _test_clause_context(self, endpoint, location, name, label):
        lowered = name.lower()
        if not any(
            token in lowered
            for token in ("sort", "order", "having", "group")
        ):
            return "continue"
        for true_payload, false_payload, context in (
            PayloadLibrary.ORDER_BY_PAIRS
        ):
            self.record_test(endpoint, location, name, "clause")
            true_response = self.mutate(
                endpoint,
                location,
                name,
                true_payload,
            )
            false_response = self.mutate(
                endpoint,
                location,
                name,
                false_payload,
            )
            repeat_response = self.mutate(
                endpoint,
                location,
                name,
                true_payload,
            )
            evidence = self.boolean_evidence(
                endpoint,
                location,
                name,
                context,
                true_response,
                false_response,
                repeat_response,
            )
            action = self.evaluate(
                evidence,
                "clause_injection",
                label,
                endpoint.method,
                f"TRUE: {true_payload} | FALSE: {false_payload}",
                "Gemini classified structural SQL-clause response evidence as injection.",
            )
            if action in {"confirmed", "stop"}:
                return action
        return "continue"

    def _test_stacked_time(
        self,
        endpoint,
        location,
        name,
        label,
        escalation_requested,
    ):
        if not escalation_requested or location not in {"json", "form"}:
            return "continue"
        for true_payload, false_payload, context in (
            PayloadLibrary.STACKED_TIME_PAIRS
        ):
            self.record_test(endpoint, location, name, "stacked_time")
            false_response = self.mutate(
                endpoint,
                location,
                name,
                false_payload,
            )
            true_response = self.mutate(
                endpoint,
                location,
                name,
                true_payload,
            )
            delta = true_response.elapsed - false_response.elapsed
            evidence = {
                "endpoint": endpoint.path_template,
                "method": endpoint.method,
                "input": f"{location}:{name}",
                "close_context": context,
                "delay_response": self.response_summary(true_response),
                "control_response": self.response_summary(false_response),
                "delay_delta_seconds": round(delta, 4),
                "signals": {
                    "delay_threshold_met": (
                        delta >= AgentConfig.TIME_BLIND_THRESHOLD
                    ),
                    "borderline_delay": (
                        delta
                        >= max(
                            0.75,
                            AgentConfig.TIME_BLIND_THRESHOLD / 2,
                        )
                    ),
                },
            }
            action = self.evaluate(
                evidence,
                "stacked_queries",
                label,
                endpoint.method,
                true_payload,
                "Gemini classified delay-only additional-statement evidence as stacked SQL injection.",
            )
            if action in {"confirmed", "stop"}:
                return action
        return "continue"

    @staticmethod
    def _login_like(endpoint):
        return any(
            token in endpoint.path_template.lower()
            for token in (
                "login",
                "signin",
                "sign-in",
                "session",
                "token",
                "auth",
            )
        )

    def _advanced_safe(self, endpoint):
        return endpoint.method == "GET" or (
            endpoint.method == "POST" and self._login_like(endpoint)
        )

    @staticmethod
    def _sql_likely_name(name, path):
        text = f"{name} {path}".lower()
        return any(
            token in text
            for token in (
                "id",
                "q",
                "query",
                "search",
                "filter",
                "user",
                "name",
                "category",
                "sort",
                "order",
                "having",
                "item",
                "like",
            )
        )

    @staticmethod
    def _time_likely_name(name, path):
        text = f"{name} {path}".lower()
        return any(
            token in text
            for token in (
                "check",
                "verify",
                "validate",
                "exists",
                "availability",
                "health",
            )
        )


class AuthBypassDetector(BaseDetector):
    """Collects login evidence and lets Gemini decide authentication bypass."""

    NAME = "Authentication Bypass"

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        for endpoint in self.endpoints:
            if endpoint.method not in {"POST", "PUT"}:
                continue
            for location, fields in (
                ("json", endpoint.body_fields),
                ("form", endpoint.form_fields),
            ):
                identity_fields = [
                    name
                    for name in fields
                    if any(
                        token in name.lower()
                        for token in (
                            "email",
                            "user",
                            "login",
                            "account",
                        )
                    )
                ]
                password_fields = [
                    name for name in fields if "pass" in name.lower()
                ]
                if identity_fields and password_fields:
                    self._test_login(
                        endpoint,
                        location,
                        identity_fields,
                    )
        return self.findings

    def _test_login(self, endpoint, location, identity_fields):
        for identity in identity_fields:
            missing_identity = (
                f"missing_{uuid.uuid4().hex[:10]}@example.invalid"
                if "mail" in identity.lower()
                else f"missing_{uuid.uuid4().hex[:10]}"
            )
            baseline = self.mutate(
                endpoint,
                location,
                identity,
                missing_identity,
            )
            baseline_text = self.response_text(baseline).lower()
            baseline_failed = (
                baseline.status_code >= 400
                or any(
                    token in baseline_text
                    for token in (
                        "invalid",
                        "unauthorized",
                        "wrong",
                        "forbidden",
                        "error",
                    )
                )
            )
            for payload in PayloadLibrary.AUTH_PAYLOADS:
                self.record_test(
                    endpoint,
                    location,
                    identity,
                    "auth_bypass",
                )
                response = self.mutate(
                    endpoint,
                    location,
                    identity,
                    payload,
                )
                text = self.response_text(response).lower()
                success_indicator = (
                    response.status_code < 400
                    and any(
                        token in text
                        for token in (
                            '"token"',
                            "access_token",
                            "authentication",
                            "authenticated",
                            '"success": true',
                            '"success":true',
                            '"role"',
                            "bearer",
                        )
                    )
                )
                evidence = {
                    "endpoint": endpoint.path_template,
                    "method": endpoint.method,
                    "input": f"{location}:{identity}",
                    "invalid_login_baseline": self.response_summary(baseline),
                    "injected_login_response": self.response_summary(response),
                    "baseline_failed": baseline_failed,
                    "authentication_success_indicator": success_indicator,
                    "signals": {
                        "failed_baseline_then_authentication_success": (
                            baseline_failed and success_indicator
                        ),
                    },
                }
                action = self.evaluate(
                    evidence,
                    "auth_bypass",
                    self.vector_label(endpoint, location, identity),
                    endpoint.method,
                    payload,
                    "Gemini classified the failed-baseline and authenticated-response evidence as SQLi login bypass.",
                )
                if action in {"confirmed", "stop"}:
                    return


class SecondOrderDetector(BaseDetector):
    """Collects storage/lookup evidence for Gemini second-order classification."""

    NAME = "Second-Order Workflow"

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        stores = [
            endpoint
            for endpoint in self.endpoints
            if endpoint.method == "POST"
            and any(
                token in endpoint.path_template.lower()
                for token in (
                    "register",
                    "signup",
                    "profile",
                    "account",
                    "user",
                )
            )
        ]
        lookups = [
            endpoint
            for endpoint in self.endpoints
            if endpoint.method == "GET" and endpoint.params
        ]
        for store in stores:
            fields = store.body_fields or store.form_fields
            identity = next(
                (
                    name
                    for name in fields
                    if any(
                        token in name.lower()
                        for token in (
                            "username",
                            "user",
                            "email",
                            "name",
                        )
                    )
                ),
                None,
            )
            if not identity:
                continue
            location = "json" if store.body_fields else "form"
            for lookup in lookups:
                lookup_field = next(
                    (
                        name
                        for name in lookup.params
                        if self._same_identity_family(identity, name)
                    ),
                    None,
                )
                if lookup_field:
                    self._test_flow(
                        store,
                        location,
                        identity,
                        lookup,
                        lookup_field,
                    )
        return self.findings

    def _test_flow(
        self,
        store,
        location,
        identity,
        lookup,
        lookup_field,
    ):
        nonce = uuid.uuid4().hex[:10]
        marker = f"sqli_{nonce}' OR '1'='1'--"
        self.record_test(
            store,
            location,
            identity,
            "second_order_store",
        )
        body = copy.deepcopy(store.body_fields)
        form = copy.deepcopy(store.form_fields)
        fields = body if location == "json" else form
        fields[identity] = marker
        for field in fields:
            if "mail" in field.lower() and field != identity:
                fields[field] = f"sqli_{nonce}@example.invalid"
            elif "pass" in field.lower():
                fields[field] = f"Scanner_{nonce}!"
        kwargs = {"json": body} if location == "json" else {"data": form}
        stored = self.client.request(
            store.method,
            store.render_path(),
            **kwargs,
        )
        if not stored.status_code or stored.status_code >= 500:
            return

        baseline = self.mutate(
            lookup,
            "query",
            lookup_field,
            f"missing_{uuid.uuid4().hex[:8]}",
        )
        self.record_test(
            lookup,
            "query",
            lookup_field,
            "second_order_trigger",
        )
        triggered = self.mutate(
            lookup,
            "query",
            lookup_field,
            marker,
        )
        if triggered.status_code >= 500 or not triggered.status_code:
            return

        similarity = response_similarity(
            self.normalized_text(baseline),
            self.normalized_text(triggered),
        )
        length_growth = (
            triggered.content_length - baseline.content_length
        )
        evidence = {
            "storage_endpoint": store.path_template,
            "lookup_endpoint": lookup.path_template,
            "stored_response": self.response_summary(stored),
            "missing_identity_baseline": self.response_summary(baseline),
            "stored_identity_lookup": self.response_summary(triggered),
            "response_similarity": round(similarity, 4),
            "length_growth": length_growth,
            "signals": {
                "stored_value_changes_later_lookup": (
                    similarity
                    <= AgentConfig.BOOLEAN_SIMILARITY_THRESHOLD
                    and length_growth > 100
                ),
            },
        }
        self.evaluate(
            evidence,
            "second_order",
            f"{store.path_template} -> {lookup.path_template}",
            f"{store.method} -> {lookup.method}",
            marker,
            "Gemini classified the correlated storage and lookup evidence as second-order SQL injection.",
        )

    @staticmethod
    def _same_identity_family(left, right):
        families = (
            {"username", "user", "name", "account"},
            {"email", "mail"},
            {"id", "userid", "user_id"},
        )
        left = left.lower()
        right = right.lower()
        return any(
            any(token in left for token in family)
            and any(token in right for token in family)
            for family in families
        )


class HeaderCookieDetector(BaseDetector):
    """Collects implicit input evidence for Gemini classification."""

    NAME = "Header and Cookie Inputs"
    COMMON_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For")

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        cookies = {
            cookie.name: cookie.value
            for cookie in self.client.session.cookies
        }
        for endpoint in self.endpoints:
            self._test_headers(endpoint)
            for name, value in cookies.items():
                self._test_implicit_vector(
                    endpoint,
                    "cookie",
                    name,
                    value,
                )
            if any(
                token in endpoint.path_template.lower()
                for token in ("cookie", "preference", "session")
            ):
                for name in (
                    "session",
                    "user",
                    "session_user",
                    "preference",
                ):
                    if name not in cookies:
                        self._test_implicit_vector(
                            endpoint,
                            "cookie",
                            name,
                            "scanner",
                        )
        return self.findings

    def _test_headers(self, endpoint):
        for header in self.COMMON_HEADERS:
            full_analysis = any(
                token in endpoint.path_template.lower()
                for token in (
                    "log",
                    "audit",
                    "event",
                    "track",
                    "analytic",
                )
            )
            self._test_implicit_vector(
                endpoint,
                "header",
                header,
                "sqli-scanner",
                full_analysis=full_analysis,
            )

    def _test_implicit_vector(
        self,
        endpoint,
        location,
        name,
        original,
        full_analysis=True,
    ):
        baseline = self.baseline_response(endpoint)
        baseline_error = self.error_pattern(baseline)
        self.record_test(endpoint, location, name, "error")
        quote_response = self.mutate(endpoint, location, name, "'")
        pattern = self.error_pattern(quote_response)
        label = self.vector_label(endpoint, location, name)
        category = f"{location}_injection"
        evidence = {
            "endpoint": endpoint.path_template,
            "method": endpoint.method,
            "input": f"{location}:{name}",
            "baseline": self.response_summary(baseline),
            "probe": self.response_summary(quote_response),
            "new_database_error_signature": (
                pattern
                if pattern and pattern != baseline_error
                else None
            ),
            "signals": {
                "new_database_error": bool(
                    pattern and pattern != baseline_error
                ),
            },
        }
        action = self.evaluate(
            evidence,
            category,
            label,
            endpoint.method,
            "'",
            f"Gemini classified SQL evidence originating from an HTTP {location}.",
        )
        if action in {"confirmed", "stop"}:
            return
        if not full_analysis and action != "escalate":
            return

        true_payload = f"{original}' OR '1'='1'--"
        false_payload = f"{original}' AND '1'='2'--"
        self.record_test(endpoint, location, name, "boolean")
        true_response = self.mutate(
            endpoint,
            location,
            name,
            true_payload,
        )
        false_response = self.mutate(
            endpoint,
            location,
            name,
            false_payload,
        )
        repeat_response = self.mutate(
            endpoint,
            location,
            name,
            true_payload,
        )
        boolean_evidence = self.boolean_evidence(
            endpoint,
            location,
            name,
            f"{location} true/false predicate",
            true_response,
            false_response,
            repeat_response,
        )
        self.evaluate(
            boolean_evidence,
            category,
            label,
            endpoint.method,
            f"TRUE: {true_payload} | FALSE: {false_payload}",
            f"Gemini classified true/false SQL evidence originating from an HTTP {location}.",
        )


ALL_DETECTORS = (
    AuthBypassDetector,
    SecondOrderDetector,
    DynamicSQLiDetector,
    HeaderCookieDetector,
)
