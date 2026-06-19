"""Target-agnostic REST endpoint discovery and request modeling."""

import re
import uuid
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .config import AgentConfig
from .utils import log, measure_baseline, colored, BOLD


HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
)
PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._-])/(?:api|rest|v[0-9]+|graphql|auth|oauth|services?)"
    r"(?:/[A-Za-z0-9_.~!$&'()*+,;=:@%{}<>-]*)*"
    r"(?:\?[A-Za-z0-9_.~!$&'()*+,;=:@%{}<>?/-]*)?",
    re.IGNORECASE,
)
JS_ASSET_RE = re.compile(r"""["']([^"'?#]+\.js(?:\?[^"']*)?)["']""", re.IGNORECASE)
HTTP_CALL_RE = re.compile(r"\.(get|post|put|patch|delete)\s*\(", re.IGNORECASE)


def sample_value(name, schema=None):
    """Generate a harmless baseline value from a field name and optional schema."""
    schema = schema or {}
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]

    field = (name or "value").lower()
    field_type = schema.get("type")
    if field_type in ("integer", "number") or field.endswith("id") or field in {
        "item",
        "page",
        "limit",
        "offset",
        "count",
        "rating",
    }:
        return 999999999 if field == "id" else 1
    if field_type == "boolean":
        return False
    if "email" in field:
        return "scanner@example.invalid"
    if "pass" in field:
        return "invalid_password"
    if any(token in field for token in ("user", "login", "account")):
        return "scanner_user"
    if any(token in field for token in ("search", "query", "term")) or field in {"q", "like"}:
        return "test"
    if "sort" in field or "order" in field:
        return "id"
    if "having" in field:
        return "COUNT(*)>0"
    if "category" in field:
        return "test"
    if "rating" in field:
        return 1
    if "url" in field:
        return "https://example.invalid"
    return "test"


def infer_body_models(path, method):
    """
    Infer common REST body shapes from endpoint semantics.

    This is schema inference, not target identification: the same rules apply
    to every application when no OpenAPI/form schema is available.
    """
    if method not in {"POST", "PUT", "PATCH"}:
        return []

    lowered = path.lower()
    marker = uuid.uuid4().hex[:10]
    if any(token in lowered for token in ("login", "signin", "sign-in", "session", "token")):
        return [
            {"username": f"missing_{marker}", "password": f"invalid_{marker}"},
            {"email": f"missing_{marker}@example.invalid", "password": f"invalid_{marker}"},
        ]
    if any(token in lowered for token in ("register", "signup", "sign-up")):
        return [{
            "username": f"scanner_{marker}",
            "email": f"scanner_{marker}@example.invalid",
            "password": f"Scanner_{marker}!",
        }]
    if "password" in lowered and any(token in lowered for token in ("reset", "change")):
        return [{
            "email": "scanner@example.invalid",
            "current": "invalid_password",
            "new": "ScannerPassword123!",
            "repeat": "ScannerPassword123!",
        }]
    if method in {"PUT", "PATCH"}:
        return [{"name": "test", "email": "scanner@example.invalid"}]
    if any(token in lowered for token in ("search", "filter", "query", "import")):
        return [{"query": "test", "filter": "test", "name": "test"}]
    if any(token in lowered for token in ("feedback", "comment", "review", "message")):
        return [{"message": "scanner test", "rating": 1}]
    return []


class EndpointInfo:
    """A concrete REST request template and its injectable input vectors."""

    def __init__(
        self,
        path,
        method="GET",
        params=None,
        body_fields=None,
        form_fields=None,
        path_template=None,
        path_fields=None,
        headers=None,
        cookies=None,
        source="discovery",
        content_type="application/json",
    ):
        self.path = path or "/"
        self.method = method.upper()
        self.params = params or {}
        self.body_fields = body_fields or {}
        self.form_fields = form_fields or {}
        self.path_template = path_template or self.path
        self.path_fields = path_fields or {}
        self.headers = headers or {}
        self.cookies = cookies or {}
        self.source = source
        self.content_type = content_type
        self.baseline = None

    def display_path(self):
        if not self.params:
            return self.path
        return f"{self.path}?{urlencode(self.params, doseq=True)}"

    def key(self):
        return (
            self.method,
            self.path_template,
            tuple(sorted(self.params)),
            tuple(sorted(self.body_fields)),
            tuple(sorted(self.form_fields)),
            tuple(sorted(self.path_fields)),
        )

    def vectors(self):
        for location, values in (
            ("query", self.params),
            ("json", self.body_fields),
            ("form", self.form_fields),
            ("path", self.path_fields),
            ("header", self.headers),
            ("cookie", self.cookies),
        ):
            for name, value in values.items():
                if isinstance(value, (str, int, float, bool)) or value is None:
                    yield location, name, value

    def request_kwargs(self):
        kwargs = {}
        if self.params:
            kwargs["params"] = self.params
        if self.body_fields:
            kwargs["json"] = self.body_fields
        if self.form_fields:
            kwargs["data"] = self.form_fields
        if self.headers:
            kwargs["headers"] = self.headers
        if self.cookies:
            kwargs["cookies"] = self.cookies
        return kwargs

    def render_path(self, path_fields=None):
        rendered = self.path_template
        values = path_fields or self.path_fields
        for name, value in values.items():
            rendered = re.sub(
                rf"(?:\{{{re.escape(name)}\}}|<{re.escape(name)}>|:{re.escape(name)}\b)",
                lambda _match, replacement=str(value): replacement,
                rendered,
            )
        return rendered

    def to_dict(self):
        return {
            "path": self.path,
            "path_template": self.path_template,
            "display_path": self.display_path(),
            "method": self.method,
            "params": sorted(self.params),
            "body_fields": sorted(self.body_fields),
            "form_fields": sorted(self.form_fields),
            "path_fields": sorted(self.path_fields),
            "headers": sorted(self.headers),
            "cookies": sorted(self.cookies),
            "source": self.source,
            "content_type": self.content_type,
            "has_baseline": self.baseline is not None,
        }


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []
        self.forms = []
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        url = attrs.get("href") or attrs.get("src")
        if url:
            self.urls.append(url)
        if tag == "form":
            self.current_form = {
                "action": attrs.get("action") or "/",
                "method": (attrs.get("method") or "GET").upper(),
                "fields": {},
            }
        elif tag in ("input", "textarea", "select") and self.current_form is not None:
            name = attrs.get("name")
            if name:
                self.current_form["fields"][name] = attrs.get("value") or sample_value(name)

    def handle_endtag(self, tag):
        if tag == "form" and self.current_form is not None:
            self.forms.append(self.current_form)
            self.current_form = None


class Scanner:
    """Discovers REST request templates without target-specific route lists."""

    def __init__(self, client):
        self.client = client
        self.endpoints = []
        self.skipped = []
        self.discovery_sources = {}

    def discover(self):
        log.info(f"{colored('PHASE 1: DISCOVERY', BOLD)}")
        log.info(f"  |== Target: {self.client.base_url}")

        root = self.client.get("/")
        if root.error:
            log.error(f"  |== Target connection failed: {root.error}")
            return []
        candidates = []
        candidates.extend(self._discover_specs())
        candidates.extend(self._discover_root_catalog(root))
        candidates.extend(self._discover_web_assets(root))

        active = []
        for endpoint in self._dedupe(candidates):
            if endpoint.method not in HTTP_METHODS:
                continue
            if endpoint.method in {"POST", "PUT", "PATCH", "DELETE"}:
                active.append(endpoint)
                continue
            response = self.client.request(
                endpoint.method,
                endpoint.render_path(),
                **endpoint.request_kwargs(),
            )
            trusted_source = endpoint.source.startswith(("root-json", "openapi:"))
            if response.status_code and response.status_code != 405 and (
                trusted_source or response.status_code != 404
            ):
                active.append(endpoint)
            else:
                self.skipped.append({
                    "endpoint": endpoint.display_path(),
                    "method": endpoint.method,
                    "reason": response.error or f"validation returned HTTP {response.status_code}",
                    "source": endpoint.source,
                })

        self.endpoints = active
        for endpoint in active:
            self.discovery_sources[endpoint.source] = self.discovery_sources.get(endpoint.source, 0) + 1

        log.info(f"  |== Discovered {colored(str(len(active)), BOLD)} active request templates")
        log.info(f"  +={'=' * 50}")
        return active

    def profile(self):
        log.info(f"\n{colored('PHASE 2: PROFILING', BOLD)}")
        for endpoint in self.endpoints:
            baseline = measure_baseline(
                self.client,
                endpoint.method,
                endpoint.render_path(),
                samples=AgentConfig.BASELINE_SAMPLES,
                **endpoint.request_kwargs(),
            )
            endpoint.baseline = baseline
            log.info(
                f"  |== {endpoint.method:6s} {endpoint.display_path():45s} | "
                f"status={baseline['status_code']} | "
                f"time={baseline['avg_time']*1000:.0f}ms | "
                f"len={baseline['avg_length']:.0f}"
            )
        log.info(f"  +={'=' * 50}")
        return self.endpoints

    def _discover_specs(self):
        endpoints = []
        for path in SPEC_PATHS:
            response = self.client.get(path)
            document = response.json_data
            if not response.ok or not isinstance(document, dict) or "paths" not in document:
                continue
            endpoints.extend(self._parse_openapi(document, f"openapi:{path}"))
        return endpoints

    def _parse_openapi(self, document, source):
        endpoints = []
        for path_template, operations in (document.get("paths") or {}).items():
            if not isinstance(operations, dict):
                continue
            shared_parameters = operations.get("parameters") or []
            for method, operation in operations.items():
                method = method.upper()
                if method not in HTTP_METHODS or not isinstance(operation, dict):
                    continue

                params = {}
                headers = {}
                cookies = {}
                path_fields = {}
                all_parameters = shared_parameters + (operation.get("parameters") or [])
                for parameter in all_parameters:
                    parameter = self._resolve_ref(document, parameter)
                    if not isinstance(parameter, dict):
                        continue
                    name = parameter.get("name")
                    location = parameter.get("in")
                    if not name:
                        continue
                    schema = self._resolve_ref(document, parameter.get("schema") or {})
                    value = parameter.get("example", sample_value(name, schema))
                    if location == "query":
                        params[name] = value
                    elif location == "path":
                        path_fields[name] = value
                    elif location == "header":
                        headers[name] = value
                    elif location == "cookie":
                        cookies[name] = value

                body_fields = {}
                form_fields = {}
                content_type = "application/json"
                request_body = self._resolve_ref(document, operation.get("requestBody") or {})
                content = request_body.get("content") if isinstance(request_body, dict) else {}
                if isinstance(content, dict):
                    for media_type in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
                        media = content.get(media_type)
                        if not isinstance(media, dict):
                            continue
                        schema = self._resolve_ref(document, media.get("schema") or {})
                        fields = self._sample_object(document, schema)
                        if media_type == "application/json":
                            body_fields = fields
                        else:
                            form_fields = fields
                        content_type = media_type
                        break

                rendered_path = self._render_path(path_template, path_fields)
                models = [body_fields] if body_fields else infer_body_models(path_template, method) or [{}]
                for model in models:
                    endpoints.append(EndpointInfo(
                        rendered_path,
                        method,
                        params=params,
                        body_fields=model,
                        form_fields=form_fields,
                        path_template=path_template,
                        path_fields=path_fields,
                        headers=headers,
                        cookies=cookies,
                        source=source,
                        content_type=content_type,
                    ))
        return endpoints

    def _resolve_ref(self, document, value):
        if not isinstance(value, dict) or "$ref" not in value:
            return value
        ref = value["$ref"]
        if not ref.startswith("#/"):
            return value
        current = document
        for part in ref[2:].split("/"):
            current = current.get(part.replace("~1", "/").replace("~0", "~"), {})
        return current

    def _sample_object(self, document, schema):
        schema = self._resolve_ref(document, schema)
        if not isinstance(schema, dict):
            return {}
        properties = schema.get("properties") or {}
        return {
            name: sample_value(name, self._resolve_ref(document, field_schema))
            for name, field_schema in properties.items()
        }

    def _discover_root_catalog(self, root):
        if not isinstance(root.json_data, (dict, list)):
            return []
        endpoints = []
        for item in self._walk_json(root.json_data):
            method = str(item.get("method", "GET")).upper()
            raw_path = item.get("path") or item.get("url") or item.get("endpoint")
            if method not in HTTP_METHODS or not isinstance(raw_path, str):
                continue
            endpoints.extend(self._models_from_route(raw_path, method, "root-json"))
        return endpoints

    def _walk_json(self, value):
        if isinstance(value, dict):
            if any(key in value for key in ("path", "url", "endpoint")):
                yield value
            for nested in value.values():
                yield from self._walk_json(nested)
        elif isinstance(value, list):
            for nested in value:
                yield from self._walk_json(nested)

    def _discover_web_assets(self, root):
        endpoints = []
        parser = _PageParser()
        if root.text:
            try:
                parser.feed(root.text)
            except Exception:
                pass

        if root.json_data is None:
            endpoints.extend(self._routes_from_text(root.text or "", "root-page"))
        endpoints.extend(self._models_from_forms(parser.forms))

        queue = deque()
        for url in parser.urls:
            same_origin = self._same_origin_url(url)
            if same_origin and urlsplit(same_origin).path.lower().endswith(".js"):
                queue.append(same_origin)

        seen = set()
        while queue and len(seen) < AgentConfig.MAX_JS_ASSETS:
            asset_url = queue.popleft()
            if asset_url in seen:
                continue
            seen.add(asset_url)
            response = self.client.get(asset_url)
            if not response.ok or len(response.text) > AgentConfig.MAX_JS_BYTES:
                continue
            source = f"javascript:{urlsplit(asset_url).path}"
            endpoints.extend(self._routes_from_text(response.text, source))
            for match in JS_ASSET_RE.finditer(response.text):
                nested = self._same_origin_url(match.group(1))
                if nested and nested not in seen:
                    queue.append(nested)
        return endpoints

    def _routes_from_text(self, text, source):
        endpoints = []
        for match in PATH_RE.finditer(text or ""):
            raw_path = self._clean_route(match.group(0))
            method = self._method_near(text, match.start())
            endpoints.extend(self._models_from_route(raw_path, method, source))
        return endpoints

    def _method_near(self, text, position):
        prefix = text[max(0, position - 220):position]
        matches = list(HTTP_CALL_RE.finditer(prefix))
        return matches[-1].group(1).upper() if matches else "GET"

    def _clean_route(self, raw_path):
        route = re.sub(r"\$\{[^}]+\}", "{value}", raw_path)
        route = route.rstrip("`'\"),;")
        return route

    def _models_from_route(self, raw_path, method, source):
        full_url = self._same_origin_url(raw_path)
        if not full_url:
            return []
        parsed = urlsplit(full_url)
        path_template = parsed.path or "/"
        params = {}
        for name, value in parse_qsl(parsed.query, keep_blank_values=True):
            params[name] = self._placeholder_value(name, value)

        path_fields = {}
        for name in re.findall(r"\{([^}]+)\}|<([^>]+)>|:([A-Za-z_][A-Za-z0-9_]*)", path_template):
            field = next(part for part in name if part)
            path_fields[field] = sample_value(field)
        rendered_path = self._render_path(path_template, path_fields)

        models = infer_body_models(path_template, method) or [{}]
        return [
            EndpointInfo(
                rendered_path,
                method,
                params=params,
                body_fields=model,
                path_template=path_template,
                path_fields=path_fields,
                source=source,
            )
            for model in models
        ]

    def _models_from_forms(self, forms):
        endpoints = []
        for form in forms:
            full_url = self._same_origin_url(form["action"])
            if not full_url:
                continue
            path = urlsplit(full_url).path or "/"
            method = form["method"]
            fields = form["fields"]
            endpoints.append(EndpointInfo(
                path,
                method,
                params=fields if method == "GET" else {},
                form_fields=fields if method != "GET" else {},
                source="html-form",
                content_type="application/x-www-form-urlencoded",
            ))
        return endpoints

    def _placeholder_value(self, name, value):
        if not value or re.search(r"(?:\{.*\}|<.*>|\$\{.*\})", value):
            return sample_value(name)
        return value

    def _render_path(self, path_template, path_fields):
        rendered = path_template
        for name, value in path_fields.items():
            rendered = re.sub(
                rf"(?:\{{{re.escape(name)}\}}|<{re.escape(name)}>|:{re.escape(name)}\b)",
                lambda _match, replacement=str(value): replacement,
                rendered,
            )
        return rendered

    def _same_origin_url(self, raw_url):
        if not raw_url or raw_url.startswith(("data:", "mailto:", "javascript:")):
            return None
        full_url = urljoin(f"{self.client.base_url}/", raw_url)
        base = urlsplit(self.client.base_url)
        parsed = urlsplit(full_url)
        if parsed.scheme != base.scheme or parsed.netloc != base.netloc:
            return None
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))

    def _dedupe(self, endpoints):
        unique = []
        seen = set()
        for endpoint in endpoints:
            key = endpoint.key()
            if key in seen:
                continue
            seen.add(key)
            unique.append(endpoint)
        return unique

    def get_scan_summary(self):
        summary = {
            "strategy": "dynamic",
            "total_endpoints": len(self.endpoints),
            "by_method": {},
            "by_source": dict(self.discovery_sources),
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "skipped": list(self.skipped),
        }
        for endpoint in self.endpoints:
            summary["by_method"][endpoint.method] = summary["by_method"].get(endpoint.method, 0) + 1
        return summary
