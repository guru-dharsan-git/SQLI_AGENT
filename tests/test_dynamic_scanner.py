import json
import unittest

import requests

from sqli_agent.detectors import AuthBypassDetector, DynamicSQLiDetector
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
        detector = DynamicSQLiDetector(client, [endpoint])
        findings = detector.detect()
        self.assertTrue(any(finding.vuln_type == "error_based" for finding in findings))

    def test_union_marker_ignores_diagnostic_reflection(self):
        detector = DynamicSQLiDetector(FakeClient(), [])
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
        detector = AuthBypassDetector(client, [endpoint])
        findings = detector.detect()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "auth_bypass")


if __name__ == "__main__":
    unittest.main()
