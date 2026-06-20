import json
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

import requests

from sqli_agent.agent import SQLiDetectionAgent
from sqli_agent.classifier import ClassificationError, GeminiClassifier
from sqli_agent.config import AgentConfig
from sqli_agent.detectors import (
    AuthBypassDetector,
    DynamicSQLiDetector,
    Finding,
)
from sqli_agent.reporter import ReportGenerator
from sqli_agent.scanner import EndpointInfo, Scanner
from sqli_agent.utils import ResponseWrapper, normalize_base_url


class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self.headers = {}
        self._json_data = json_data

    def json(self):
        if self._json_data is None:
            raise ValueError("response is not JSON")
        return self._json_data


def wrapped(status=200, text="", json_data=None, elapsed=0.01):
    if json_data is not None and not text:
        text = json.dumps(json_data)
    return ResponseWrapper(FakeResponse(status, text, json_data), elapsed)


class FakeClient:
    def __init__(self, responses=None):
        self.base_url = "http://example.test"
        self.responses = responses or {}
        self.requests = []
        self.session = requests.Session()

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def request(self, method, path, **kwargs):
        self.requests.append((method, path, kwargs))
        handler = self.responses.get((method, path))
        if handler:
            return handler(kwargs) if callable(handler) else handler
        return wrapped(404, "not found")


class ScriptedClassifier:
    provider = "Mock Gemini"
    model = "mock-gemini"

    def __init__(self, verdicts):
        self.verdicts = list(verdicts)
        self.calls = []

    def classify(self, evidence, payload_category):
        self.calls.append({
            "evidence": evidence,
            "payload_category": payload_category,
        })
        verdict = dict(self.verdicts.pop(0))
        verdict.setdefault("category", payload_category)
        verdict.setdefault("reasoning", "mock reasoning")
        verdict.setdefault("evidence_cited", ["signals"])
        verdict.setdefault("model", self.model)
        verdict.setdefault("provider", self.provider)
        return verdict


class FakeModelResponse:
    def __init__(self, value):
        self.text = json.dumps(value)


class TransientGeminiError(RuntimeError):
    status_code = 503


class FakeModels:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def generate_content(self, model, contents, config):
        self.calls.append(model)
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return FakeModelResponse(value)


class FakeGeminiClient:
    def __init__(self, responses):
        self.models = FakeModels(responses)


class StaticScanner:
    def __init__(self, endpoint):
        self.endpoints = [endpoint]
        self.skipped = []

    def discover(self):
        return self.endpoints

    def profile(self):
        return self.endpoints

    def get_scan_summary(self):
        return {
            "strategy": "dynamic",
            "total_endpoints": len(self.endpoints),
            "by_method": {"GET": 1},
            "by_source": {"test": 1},
            "endpoints": [
                endpoint.to_dict() for endpoint in self.endpoints
            ],
            "skipped": [],
        }


class DynamicScannerTests(unittest.TestCase):
    def test_url_normalization_removes_spa_fragment(self):
        self.assertEqual(
            normalize_base_url("https://example.test/#/route"),
            "https://example.test",
        )
        self.assertEqual(normalize_base_url("localhost:8080"), "http://localhost:8080")

    def test_openapi_builds_query_path_and_json_vectors(self):
        scanner = Scanner(FakeClient())
        document = {
            "openapi": "3.0.0",
            "paths": {
                "/v1/users/{id}": {
                    "put": {
                        "parameters": [
                            {"name": "id", "in": "path", "schema": {"type": "integer"}},
                            {"name": "include", "in": "query", "schema": {"type": "string"}},
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {"type": "string"},
                                            "displayName": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                    }
                }
            },
        }
        endpoints = scanner._parse_openapi(document, "test-openapi")
        self.assertEqual(len(endpoints), 1)
        endpoint = endpoints[0]
        self.assertEqual(endpoint.method, "PUT")
        self.assertEqual(endpoint.path, "/v1/users/999999999")
        self.assertIn("include", endpoint.params)
        self.assertEqual(set(endpoint.body_fields), {"email", "displayName"})
        self.assertIn("id", endpoint.path_fields)

    def test_root_json_catalog_builds_request_models(self):
        root = wrapped(
            200,
            json_data={
                "endpoints": [
                    {"method": "GET", "path": "/api/search?q=<query>"},
                    {"method": "POST", "path": "/api/login"},
                ]
            },
        )
        scanner = Scanner(FakeClient())
        endpoints = scanner._discover_root_catalog(root)
        self.assertTrue(any(ep.method == "GET" and "q" in ep.params for ep in endpoints))
        login_models = [ep for ep in endpoints if ep.path == "/api/login"]
        self.assertTrue(any("username" in ep.body_fields for ep in login_models))
        self.assertTrue(any("email" in ep.body_fields for ep in login_models))

    def test_javascript_route_method_and_query_are_inferred(self):
        scanner = Scanner(FakeClient())
        javascript = (
            'search(value){return this.http.get(`${host}/rest/items/search?q=${value}`)}'
            'login(body){return this.http.post(this.host+"/api/session/login",body)}'
        )
        endpoints = scanner._routes_from_text(javascript, "test-js")
        search = next(ep for ep in endpoints if ep.path == "/rest/items/search")
        login = next(ep for ep in endpoints if ep.path == "/api/session/login")
        self.assertEqual(search.method, "GET")
        self.assertIn("q", search.params)
        self.assertEqual(login.method, "POST")
        self.assertTrue(any("password" in ep.body_fields for ep in endpoints if ep.path == login.path))

    def test_dynamic_detector_reports_error_based_sqli(self):
        def search_handler(kwargs):
            value = (kwargs.get("params") or {}).get("q", "")
            if value == "'":
                return wrapped(500, "SQLITE_ERROR: unrecognized token")
            return wrapped(200, json_data={"data": []})

        client = FakeClient({("GET", "/api/search"): search_handler})
        endpoint = EndpointInfo("/api/search", "GET", params={"q": "test"})
        classifier = ScriptedClassifier([{
            "status": "vulnerable",
            "confidence": "high",
        }])
        detector = DynamicSQLiDetector(
            client,
            [endpoint],
            classifier=classifier,
        )
        findings = detector.detect()
        self.assertTrue(any(finding.vuln_type == "error_based" for finding in findings))

    def test_union_marker_ignores_diagnostic_reflection(self):
        detector = DynamicSQLiDetector(
            FakeClient(),
            [],
            classifier=ScriptedClassifier([]),
        )
        marker = "sqli_probe_marker_7f3a"
        reflected = wrapped(500, json_data={"error": {"query": f"SELECT '{marker}'"}})
        exposed = wrapped(200, json_data={"data": [{"name": marker}]})
        self.assertFalse(detector.marker_exposed(reflected, marker))
        self.assertTrue(detector.marker_exposed(exposed, marker))

    def test_auth_detector_reports_injected_login_success(self):
        def login_handler(kwargs):
            body = kwargs.get("json") or {}
            if body.get("username") == "' OR 1=1--":
                return wrapped(200, json_data={"authentication": {"token": "secret"}})
            return wrapped(401, json_data={"error": "invalid credentials"})

        client = FakeClient({("POST", "/api/login"): login_handler})
        endpoint = EndpointInfo(
            "/api/login",
            "POST",
            body_fields={"username": "scanner_user", "password": "invalid_password"},
        )
        classifier = ScriptedClassifier([{
            "status": "vulnerable",
            "confidence": "high",
        }])
        detector = AuthBypassDetector(
            client,
            [endpoint],
            classifier=classifier,
        )
        findings = detector.detect()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "auth_bypass")

    def test_inconclusive_escalates_and_vulnerable_stops(self):
        def search_handler(kwargs):
            value = (kwargs.get("params") or {}).get("q", "")
            if value == "'":
                return wrapped(500, "SQLITE_ERROR: unrecognized token")
            if "AND 1=1" in value:
                return wrapped(200, json_data={"data": [{"id": 1}, {"id": 2}]})
            if "AND 1=2" in value:
                return wrapped(200, json_data={"data": []})
            return wrapped(200, json_data={"data": [{"id": 1}]})

        classifier = ScriptedClassifier([
            {
                "status": "inconclusive",
                "confidence": "medium",
                "reasoning": "The SQL error alone needs behavioral confirmation.",
            },
            {
                "status": "vulnerable",
                "confidence": "high",
                "reasoning": "Stable true and false responses prove predicate control.",
                "evidence_cited": [
                    "metrics.stable",
                    "metrics.materially_different",
                ],
            },
        ])
        client = FakeClient({("GET", "/api/search"): search_handler})
        endpoint = EndpointInfo("/api/search", "GET", params={"q": "test"})
        detector = DynamicSQLiDetector(
            client,
            [endpoint],
            classifier=classifier,
        )

        findings = detector.detect()

        self.assertEqual(
            [call["payload_category"] for call in classifier.calls],
            ["error_based", "boolean_blind"],
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, "vulnerable")
        self.assertEqual(findings[0].confidence, "high")
        self.assertEqual(
            findings[0].reasoning,
            "Stable true and false responses prove predicate control.",
        )
        self.assertEqual(
            findings[0].classification_action,
            "record finding and stop this input",
        )
        self.assertEqual(
            detector.classification_results[0]["action"],
            "escalate to the next probe tier",
        )
        self.assertEqual(
            detector.classification_results[1]["action"],
            "record finding and stop this input",
        )

    def test_llm_not_vulnerable_overrides_strong_rule_signal_in_report(self):
        def search_handler(kwargs):
            value = (kwargs.get("params") or {}).get("q", "")
            if value == "'":
                return wrapped(500, "SQLITE_ERROR: unrecognized token")
            return wrapped(200, json_data={"data": []})

        classifier = ScriptedClassifier([{
            "status": "not_vulnerable",
            "confidence": "high",
            "reasoning": "The response is an application diagnostic, not proof of SQL execution.",
            "evidence_cited": ["new_database_error_signature"],
        }])
        client = FakeClient({("GET", "/api/search"): search_handler})
        endpoint = EndpointInfo("/api/search", "GET", params={"q": "test"})
        detector = DynamicSQLiDetector(
            client,
            [endpoint],
            classifier=classifier,
        )

        findings = detector.detect()

        self.assertEqual(findings, [])
        self.assertTrue(
            detector.classification_results[0]["status"]
            == "not_vulnerable"
        )

        agent = SQLiDetectionAgent(
            "http://example.test",
            classifier=classifier,
        )
        agent.start_time = datetime.now()
        agent.classification_results = detector.classification_results
        agent._finalize_results()

        old_report_dir = AgentConfig.REPORT_DIR
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                AgentConfig.REPORT_DIR = temp_dir
                path = ReportGenerator(
                    [],
                    agent.scan_metadata,
                )._generate_json()
                with open(path, encoding="utf-8") as report_file:
                    report = json.load(report_file)
        finally:
            AgentConfig.REPORT_DIR = old_report_dir

        self.assertEqual(report["findings"], [])
        self.assertEqual(
            report["metadata"]["classifications"][0]["status"],
            "not_vulnerable",
        )
        self.assertEqual(
            report["metadata"]["classifications"][0]["action"],
            "stop this input without a finding",
        )

    def test_prefilter_only_returns_ask_or_skip_boolean(self):
        evidence = {
            "signals": {
                "new_database_error": True,
            }
        }
        self.assertIs(
            DynamicSQLiDetector.should_classify(evidence),
            True,
        )

    def test_classifier_retries_503_then_uses_llm_fallback(self):
        verdict = {
            "status": "vulnerable",
            "confidence": "high",
            "category": "error_based",
            "reasoning": "Fallback model confirmed the database error evidence.",
            "evidence_cited": ["signals.new_database_error"],
        }
        client = FakeGeminiClient([
            TransientGeminiError("503 UNAVAILABLE high demand"),
            TransientGeminiError("503 UNAVAILABLE high demand"),
            verdict,
        ])
        classifier = GeminiClassifier(
            client=client,
            model="gemini-primary",
            fallback_models=["gemini-fallback"],
            max_attempts=2,
            retry_base_seconds=0,
            retry_max_seconds=0,
            min_interval_seconds=0,
        )

        result = classifier.classify(
            {"signals": {"new_database_error": True}},
            "error_based",
        )

        self.assertEqual(
            client.models.calls,
            ["gemini-primary", "gemini-primary", "gemini-fallback"],
        )
        self.assertEqual(result["model"], "gemini-fallback")
        self.assertEqual(result["status"], "vulnerable")

    def test_exhausted_llm_outage_writes_incomplete_partial_report(self):
        endpoint = EndpointInfo("/api/search", "GET", params={"q": "test"})
        verdict = {
            "status": "vulnerable",
            "confidence": "high",
            "category": "error_based",
            "reasoning": "Previously completed Gemini classification.",
            "evidence_cited": ["signals.new_database_error"],
            "model": "mock-gemini",
            "provider": "Mock Gemini",
        }

        class FailingDetector:
            NAME = "Failing detector"

            def __init__(self, client, endpoints, classifier):
                self.findings = [
                    Finding(
                        "error_based",
                        "/api/search [query:q]",
                        "GET",
                        "'",
                        {"signals": {"new_database_error": True}},
                        "Completed before the provider outage.",
                        verdict,
                    )
                ]
                self.skipped = []
                self.tested_vectors = [{
                    "endpoint": "/api/search?q=test",
                    "method": "GET",
                    "vector": "query:q",
                    "technique": "error",
                }]
                self.classification_results = [{
                    "detector": self.NAME,
                    "endpoint": "/api/search [query:q]",
                    "method": "GET",
                    "payload_category": "error_based",
                    **verdict,
                }]

            def detect(self):
                raise ClassificationError(
                    "Gemini remained unavailable after retries."
                )

        classifier = ScriptedClassifier([])
        agent = SQLiDetectionAgent(
            "http://example.test",
            classifier=classifier,
        )
        agent.scanner = StaticScanner(endpoint)
        old_report_dir = AgentConfig.REPORT_DIR
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                AgentConfig.REPORT_DIR = temp_dir
                with patch(
                    "sqli_agent.agent.ALL_DETECTORS",
                    (FailingDetector,),
                ):
                    with self.assertRaises(ClassificationError):
                        agent.run()
                with open(
                    f"{temp_dir}/sqli_report.json",
                    encoding="utf-8",
                ) as report_file:
                    report = json.load(report_file)
        finally:
            AgentConfig.REPORT_DIR = old_report_dir

        self.assertEqual(report["metadata"]["scan_status"], "incomplete")
        self.assertEqual(len(report["metadata"]["scan_errors"]), 1)
        self.assertEqual(len(report["findings"]), 1)
        llm_result = report["findings"][0]["llm_classification"]
        self.assertEqual(llm_result["status"], "vulnerable")
        self.assertEqual(llm_result["confidence"], "high")
        self.assertEqual(
            llm_result["action"],
            "record finding and stop this input",
        )

    def test_html_report_shows_complete_gemini_decision(self):
        verdict = {
            "status": "vulnerable",
            "confidence": "high",
            "category": "error_based",
            "reasoning": "Gemini confirmed the database error evidence.",
            "evidence_cited": ["signals.new_database_error"],
            "model": "mock-gemini",
            "provider": "Mock Gemini",
            "action": "record finding and stop this input",
        }
        finding = Finding(
            "error_based",
            "/api/search [query:q]",
            "GET",
            "'",
            {"signals": {"new_database_error": True}},
            "Gemini-confirmed finding.",
            verdict,
        )
        old_report_dir = AgentConfig.REPORT_DIR
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                AgentConfig.REPORT_DIR = temp_dir
                path = ReportGenerator(
                    [finding],
                    {
                        "target": "http://example.test",
                        "scan_status": "complete",
                        "discovery_strategy": "dynamic",
                        "llm_model": "mock-gemini",
                        "llm_classification_calls": 1,
                    },
                )._generate_html()
                with open(path, encoding="utf-8") as report_file:
                    html = report_file.read()
        finally:
            AgentConfig.REPORT_DIR = old_report_dir

        self.assertIn("Gemini Decision Output", html)
        self.assertIn("Gemini Reasoning", html)
        self.assertIn("Evidence Cited by LLM", html)
        self.assertIn("Workflow Action Selected", html)
        self.assertIn("record finding and stop this input", html)


if __name__ == "__main__":
    unittest.main()
