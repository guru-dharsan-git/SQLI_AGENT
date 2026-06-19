"""Generic SQL injection detection over dynamically discovered REST inputs."""

import copy
import json
import re
import uuid
from datetime import datetime

from .config import AgentConfig
from .payloads import PayloadLibrary
from .utils import (
    log,
    redact_sensitive,
    response_similarity,
    severity_colored,
    truncate_text,
)


class Finding:
    """One evidence-backed SQL injection finding."""

    def __init__(
        self,
        vuln_type,
        endpoint,
        method,
        payload,
        evidence,
        description,
        confidence="confirmed",
        remediation=None,
    ):
        score = AgentConfig.SEVERITY_MAP.get(vuln_type, {"severity": "HIGH", "cvss": 7.5})
        self.vuln_type = vuln_type
        self.endpoint = endpoint
        self.method = method
        self.severity = score["severity"]
        self.cvss = score["cvss"]
        self.payload = payload
        self.evidence = evidence
        self.description = description
        self.confidence = confidence
        self.remediation = remediation or (
            "Use parameterized queries for every database operation, validate input types, "
            "return generic database errors, and apply least-privilege database permissions."
        )
        self.timestamp = datetime.now().isoformat()

    def to_dict(self):
        return {
            "vuln_type": self.vuln_type,
            "endpoint": self.endpoint,
            "method": self.method,
            "severity": self.severity,
            "cvss": self.cvss,
            "confidence": self.confidence,
            "payload": redact_sensitive(truncate_text(self.payload, 800)),
            "evidence": redact_sensitive(truncate_text(self.evidence, 1400)),
            "description": self.description,
            "remediation": self.remediation,
            "timestamp": self.timestamp,
        }


class BaseDetector:
    NAME = "base"

    def __init__(self, client, endpoints=None, options=None):
        self.client = client
        self.endpoints = endpoints or []
        self.options = options or {}
        self.findings = []
        self.skipped = []
        self.tested_vectors = []
        self._finding_keys = set()

    def detect(self):
        raise NotImplementedError

    def add_finding(
        self,
        vuln_type,
        endpoint,
        method,
        payload,
        evidence,
        description,
        confidence="confirmed",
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
            confidence,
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
                return json.dumps(response.json_data, sort_keys=True, ensure_ascii=False)
            except Exception:
                pass
        return response.text or ""

    def normalized_text(self, response):
        text = self.response_text(response)
        text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", text, flags=re.IGNORECASE)
        text = re.sub(r"\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?", "<timestamp>", text)
        text = re.sub(r'"(?:token|access_token|refresh_token)"\s*:\s*"[^"]+"', '"token":"<redacted>"', text, flags=re.IGNORECASE)
        return text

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

    def is_boolean_difference(self, true_response, false_response, repeat_response):
        if not true_response.status_code or not false_response.status_code:
            return False, 1.0
        if true_response.status_code >= 500 or false_response.status_code >= 500:
            return False, 1.0

        true_text = self.normalized_text(true_response)
        false_text = self.normalized_text(false_response)
        repeat_text = self.normalized_text(repeat_response)
        repeat_similarity = response_similarity(true_text, repeat_text)
        pair_similarity = response_similarity(true_text, false_text)
        stable = repeat_similarity >= AgentConfig.RESPONSE_STABILITY_THRESHOLD
        materially_different = (
            pair_similarity <= AgentConfig.BOOLEAN_SIMILARITY_THRESHOLD
            or true_response.status_code != false_response.status_code
            or abs(true_response.content_length - false_response.content_length)
            / max(true_response.content_length, false_response.content_length, 1)
            >= AgentConfig.BOOLEAN_LENGTH_THRESHOLD
        )
        return stable and materially_different, pair_similarity

    def candidate_signal(self, endpoint, location, name, original):
        baseline = self.baseline_response(endpoint)
        baseline_error = self.error_pattern(baseline)
        quote = self.mutate(endpoint, location, name, f"{original}'")
        if self.error_pattern(quote) and self.error_pattern(quote) != baseline_error:
            return True
        true_payload = f"{original}' OR '1'='1'--"
        false_payload = f"{original}' AND '1'='2'--"
        true_response = self.mutate(endpoint, location, name, true_payload)
        false_response = self.mutate(endpoint, location, name, false_payload)
        repeat_response = self.mutate(endpoint, location, name, true_payload)
        detected, _ = self.is_boolean_difference(true_response, false_response, repeat_response)
        return detected


class DynamicSQLiDetector(BaseDetector):
    """Staged SQLi analysis for every discovered scalar request input."""

    NAME = "Dynamic Input Analysis"

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        vector_count = 0
        for endpoint in self.endpoints:
            for location, name, original in endpoint.vectors():
                vector_count += 1
                try:
                    self._test_vector(endpoint, location, name, original)
                except Exception as exc:
                    self.skip(f"vector test failed: {exc}", endpoint)
        if vector_count == 0:
            self.skip("no scalar request inputs were discovered")
        return self.findings

    def _test_vector(self, endpoint, location, name, original):
        original = "" if original is None else original
        label = self.vector_label(endpoint, location, name)
        baseline = self.baseline_response(endpoint)
        baseline_error = self.error_pattern(baseline)
        candidate = False
        advanced_safe = self._advanced_safe(endpoint)

        for payload in PayloadLibrary.ERROR_PROBES:
            self.record_test(endpoint, location, name, "error")
            response = self.mutate(endpoint, location, name, payload)
            pattern = self.error_pattern(response)
            if pattern and pattern != baseline_error:
                candidate = True
                self.add_finding(
                    "error_based",
                    label,
                    endpoint.method,
                    payload,
                    f"Payload introduced database error pattern '{pattern}' with HTTP {response.status_code}. "
                    f"Response excerpt: {truncate_text(self.response_text(response), 450)}",
                    "The input reaches a database query and exposes database error details.",
                )
                break

        boolean_detected = False
        if advanced_safe:
            for true_template, false_template, context in PayloadLibrary.BOOLEAN_PAIRS:
                true_payload = true_template.format(value=original)
                false_payload = false_template.format(value=original)
                self.record_test(endpoint, location, name, "boolean")
                true_response = self.mutate(endpoint, location, name, true_payload)
                false_response = self.mutate(endpoint, location, name, false_payload)
                repeat_response = self.mutate(endpoint, location, name, true_payload)
                detected, similarity = self.is_boolean_difference(
                    true_response,
                    false_response,
                    repeat_response,
                )
                if detected:
                    candidate = True
                    boolean_detected = True
                    self.add_finding(
                        "boolean_blind",
                        label,
                        endpoint.method,
                        f"TRUE: {true_payload} | FALSE: {false_payload}",
                        f"Stable TRUE/FALSE response difference via {context}; similarity={similarity:.2f}, "
                        f"statuses={true_response.status_code}/{false_response.status_code}, "
                        f"lengths={true_response.content_length}/{false_response.content_length}.",
                        "Injected SQL truth conditions produce repeatable response differences.",
                        confidence="high",
                    )
                    break

        if candidate and advanced_safe:
            for payload, marker, column_count in PayloadLibrary.union_probes(
                AgentConfig.MAX_UNION_COLUMNS
            ):
                self.record_test(endpoint, location, name, "union")
                response = self.mutate(endpoint, location, name, payload)
                if self.marker_exposed(response, marker):
                    self.add_finding(
                        "union_based",
                        label,
                        endpoint.method,
                        payload,
                        f"UNION probe returned the unique marker using {column_count} columns.",
                        "The input permits attacker-controlled UNION SELECT rows in the response.",
                    )
                    break

        if advanced_safe:
            self._test_time(endpoint, location, name, original, label, candidate or boolean_detected)
            self._test_clause_context(endpoint, location, name, label)
        if endpoint.method == "POST" and not self._login_like(endpoint):
            self._test_stacked_time(endpoint, location, name, label, candidate)

    def _test_time(self, endpoint, location, name, original, label, candidate):
        if candidate and not self._time_likely_name(name, endpoint.path_template):
            return
        if not candidate and not self._sql_likely_name(name, endpoint.path_template):
            return
        baseline = self.baseline_response(endpoint)
        baseline_time = endpoint.baseline["avg_time"] if endpoint.baseline else baseline.elapsed
        for true_template, false_template, database in PayloadLibrary.TIME_PAIRS:
            true_payload = true_template.format(value=original)
            false_payload = false_template.format(value=original)
            self.record_test(endpoint, location, name, "time")
            false_response = self.mutate(endpoint, location, name, false_payload)
            true_response = self.mutate(endpoint, location, name, true_payload)
            delta = true_response.elapsed - max(false_response.elapsed, baseline_time)
            if delta >= AgentConfig.TIME_BLIND_THRESHOLD:
                vuln_type = "stacked_queries" if ";" in true_payload else "time_blind"
                self.add_finding(
                    vuln_type,
                    label,
                    endpoint.method,
                    true_payload,
                    f"{database} delay probe took {true_response.elapsed:.2f}s versus "
                    f"{false_response.elapsed:.2f}s control and {baseline_time:.2f}s baseline.",
                    "The server executed an injected database delay expression.",
                    confidence="high",
                )
                break

    def _test_clause_context(self, endpoint, location, name, label):
        lowered = name.lower()
        if not any(token in lowered for token in ("sort", "order", "having", "group")):
            return
        for true_payload, false_payload, context in PayloadLibrary.ORDER_BY_PAIRS:
            self.record_test(endpoint, location, name, "clause")
            true_response = self.mutate(endpoint, location, name, true_payload)
            false_response = self.mutate(endpoint, location, name, false_payload)
            repeat_response = self.mutate(endpoint, location, name, true_payload)
            detected, similarity = self.is_boolean_difference(
                true_response,
                false_response,
                repeat_response,
            )
            if detected:
                self.add_finding(
                    "clause_injection",
                    label,
                    endpoint.method,
                    f"TRUE: {true_payload} | FALSE: {false_payload}",
                    f"{context} changed the response deterministically; similarity={similarity:.2f}.",
                    "A structural SQL clause is directly controlled by request input.",
                    confidence="high",
                )
                break

    def _test_stacked_time(self, endpoint, location, name, label, candidate):
        if not candidate or location not in {"json", "form"}:
            return
        for true_payload, false_payload, context in PayloadLibrary.STACKED_TIME_PAIRS:
            self.record_test(endpoint, location, name, "stacked_time")
            false_response = self.mutate(endpoint, location, name, false_payload)
            true_response = self.mutate(endpoint, location, name, true_payload)
            if true_response.elapsed - false_response.elapsed >= AgentConfig.TIME_BLIND_THRESHOLD:
                self.add_finding(
                    "stacked_queries",
                    label,
                    endpoint.method,
                    true_payload,
                    f"Delay-only stacked statement ({context}) took {true_response.elapsed:.2f}s "
                    f"versus {false_response.elapsed:.2f}s control.",
                    "The input permits execution of an additional SQL statement.",
                    confidence="high",
                )
                break

    @staticmethod
    def _login_like(endpoint):
        return any(
            token in endpoint.path_template.lower()
            for token in ("login", "signin", "sign-in", "session", "token", "auth")
        )

    def _advanced_safe(self, endpoint):
        return endpoint.method == "GET" or (
            endpoint.method == "POST" and self._login_like(endpoint)
        )

    @staticmethod
    def _sql_likely_name(name, path):
        text = f"{name} {path}".lower()
        return any(token in text for token in (
            "id", "q", "query", "search", "filter", "user", "name",
            "category", "sort", "order", "having", "item", "like",
        ))

    @staticmethod
    def _time_likely_name(name, path):
        text = f"{name} {path}".lower()
        return any(token in text for token in (
            "check", "verify", "validate", "exists", "availability", "health",
        ))


class AuthBypassDetector(BaseDetector):
    """Detects SQL injection in login-shaped JSON and form requests."""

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
                    name for name in fields
                    if any(token in name.lower() for token in ("email", "user", "login", "account"))
                ]
                password_fields = [name for name in fields if "pass" in name.lower()]
                if not identity_fields or not password_fields:
                    continue
                self._test_login(endpoint, location, identity_fields, password_fields)
        return self.findings

    def _test_login(self, endpoint, location, identity_fields, password_fields):
        for identity in identity_fields:
            missing_identity = (
                f"missing_{uuid.uuid4().hex[:10]}@example.invalid"
                if "mail" in identity.lower()
                else f"missing_{uuid.uuid4().hex[:10]}"
            )
            baseline = self.mutate(endpoint, location, identity, missing_identity)
            for payload in PayloadLibrary.AUTH_PAYLOADS:
                self.record_test(endpoint, location, identity, "auth_bypass")
                response = self.mutate(endpoint, location, identity, payload)
                if self._authenticated(response, baseline):
                    self.add_finding(
                        "auth_bypass",
                        self.vector_label(endpoint, location, identity),
                        endpoint.method,
                        payload,
                        f"Invalid baseline returned HTTP {baseline.status_code}; injection returned "
                        f"HTTP {response.status_code} with an authentication success indicator. "
                        f"Sensitive tokens were redacted.",
                        "SQL injection bypasses credential validation and creates an authenticated session.",
                    )
                    return

    def _authenticated(self, response, baseline):
        if response.status_code >= 400:
            return False
        text = self.response_text(response).lower()
        baseline_text = self.response_text(baseline).lower()
        success = any(token in text for token in (
            '"token"', "access_token", "authentication", "authenticated",
            '"success": true', '"success":true', '"role"', "bearer",
        ))
        baseline_failed = baseline.status_code >= 400 or any(token in baseline_text for token in (
            "invalid", "unauthorized", "wrong", "forbidden", "error",
        ))
        return success and baseline_failed


class SecondOrderDetector(BaseDetector):
    """Correlates storage endpoints with lookup endpoints to find second-order SQLi."""

    NAME = "Second-Order Workflow"

    def detect(self):
        log.info(f"  [*] Testing: {self.NAME}")
        stores = [
            endpoint for endpoint in self.endpoints
            if endpoint.method == "POST"
            and any(token in endpoint.path_template.lower() for token in (
                "register", "signup", "profile", "account", "user",
            ))
        ]
        lookups = [
            endpoint for endpoint in self.endpoints
            if endpoint.method == "GET" and endpoint.params
        ]
        for store in stores:
            fields = store.body_fields or store.form_fields
            identity = next(
                (
                    name for name in fields
                    if any(token in name.lower() for token in ("username", "user", "email", "name"))
                ),
                None,
            )
            if not identity:
                continue
            location = "json" if store.body_fields else "form"
            for lookup in lookups:
                lookup_field = next(
                    (
                        name for name in lookup.params
                        if self._same_identity_family(identity, name)
                    ),
                    None,
                )
                if lookup_field:
                    self._test_flow(store, location, identity, lookup, lookup_field)
        return self.findings

    def _test_flow(self, store, location, identity, lookup, lookup_field):
        nonce = uuid.uuid4().hex[:10]
        marker = f"sqli_{nonce}' OR '1'='1'--"
        self.record_test(store, location, identity, "second_order_store")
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
        stored = self.client.request(store.method, store.render_path(), **kwargs)
        if not stored.status_code or stored.status_code >= 500:
            return

        baseline = self.mutate(lookup, "query", lookup_field, f"missing_{uuid.uuid4().hex[:8]}")
        self.record_test(lookup, "query", lookup_field, "second_order_trigger")
        triggered = self.mutate(lookup, "query", lookup_field, marker)
        if triggered.status_code >= 500 or not triggered.status_code:
            return

        similarity = response_similarity(
            self.normalized_text(baseline),
            self.normalized_text(triggered),
        )
        length_growth = triggered.content_length - baseline.content_length
        if similarity <= AgentConfig.BOOLEAN_SIMILARITY_THRESHOLD and length_growth > 100:
            self.add_finding(
                "second_order",
                f"{store.path_template} -> {lookup.path_template}",
                f"{store.method} -> {lookup.method}",
                marker,
                f"Stored payload was later consumed by a lookup request. Trigger response grew by "
                f"{length_growth} bytes with similarity={similarity:.2f}.",
                "A value stored through one endpoint is later embedded unsafely into another SQL query.",
                confidence="high",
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
    """Tests implicit header and observed cookie input channels."""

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
                self._test_implicit_vector(endpoint, "cookie", name, value)
            if any(token in endpoint.path_template.lower() for token in ("cookie", "preference", "session")):
                for name in ("session", "user", "session_user", "preference"):
                    if name not in cookies:
                        self._test_implicit_vector(endpoint, "cookie", name, "scanner")
        return self.findings

    def _test_headers(self, endpoint):
        for header in self.COMMON_HEADERS:
            full_analysis = any(
                token in endpoint.path_template.lower()
                for token in ("log", "audit", "event", "track", "analytic")
            )
            self._test_implicit_vector(
                endpoint,
                "header",
                header,
                "sqli-scanner",
                full_analysis=full_analysis,
            )

    def _test_implicit_vector(self, endpoint, location, name, original, full_analysis=True):
        baseline = self.baseline_response(endpoint)
        baseline_error = self.error_pattern(baseline)
        self.record_test(endpoint, location, name, "error")
        quote_response = self.mutate(endpoint, location, name, "'")
        pattern = self.error_pattern(quote_response)
        label = self.vector_label(endpoint, location, name)
        if pattern and pattern != baseline_error:
            self.add_finding(
                f"{location}_injection",
                label,
                endpoint.method,
                "'",
                f"Database error pattern '{pattern}' appeared only after mutating {location} {name}.",
                f"The application embeds an HTTP {location} value directly into a SQL query.",
            )
            return
        if not full_analysis:
            return

        true_payload = f"{original}' OR '1'='1'--"
        false_payload = f"{original}' AND '1'='2'--"
        true_response = self.mutate(endpoint, location, name, true_payload)
        false_response = self.mutate(endpoint, location, name, false_payload)
        repeat_response = self.mutate(endpoint, location, name, true_payload)
        detected, similarity = self.is_boolean_difference(
            true_response,
            false_response,
            repeat_response,
        )
        if detected:
            self.add_finding(
                f"{location}_injection",
                label,
                endpoint.method,
                f"TRUE: {true_payload} | FALSE: {false_payload}",
                f"Header/cookie TRUE and FALSE conditions changed the response; similarity={similarity:.2f}.",
                f"The application embeds an HTTP {location} value directly into a SQL query.",
                confidence="high",
            )


ALL_DETECTORS = (
    AuthBypassDetector,
    SecondOrderDetector,
    DynamicSQLiDetector,
    HeaderCookieDetector,
)
