# SQL Injection Detection Agent

This project dynamically discovers and tests REST API inputs for SQL injection.
Use it only against systems you own or are explicitly authorized to assess.

## Setup

```powershell
python -m pip install -r requirements.txt
python run_agent.py --target http://localhost:3000/#/
```

URL fragments are removed automatically. JSON and HTML reports are written to
`reports/`. Gemini settings are loaded automatically from the ignored `.env`
file. Use `.env.example` as the safe configuration template.

## Discovery

The scanner builds request templates from:

- OpenAPI and Swagger documents
- JSON endpoint catalogs returned by the target
- Same-origin HTML links and forms
- Same-origin JavaScript route and HTTP method references
- Query strings, path parameters, JSON fields, form fields, headers, and cookies

It infers safe sample values from field names and route semantics. The scanner
contains no application-specific endpoint list or target profile.

## Detection Flow

1. Establish a normal baseline response.
2. Collect quote and syntax-probe evidence.
3. Compare paired true and false predicates.
4. Escalate inconclusive inputs through UNION, timing, and contextual probes.
5. Test login-shaped requests, second-order workflows, headers, and cookies.
6. Deduplicate Gemini-confirmed findings and generate reports.

## LLM Classification

Deterministic probes collect and summarize evidence, but they never assign a vulnerable verdict. `GeminiClassifier.classify()` in `sqli_agent/classifier.py` sends the structured evidence to Google Gemini using `gemini-2.5-flash-lite` and `GEMINI_API_KEY`, then requires a schema-constrained vulnerable, not_vulnerable, or inconclusive result with confidence and reasoning. An inconclusive result explicitly escalates that input to the next probe tier and asks Gemini again, while a medium/high vulnerable result stops escalation and becomes the reported finding. A lightweight gate skips Gemini only when the extracted evidence is trivially empty, which controls API cost without producing a verdict. There is no rule-based vulnerable fallback; a missing key, API failure, or malformed model response fails the scan rather than replacing Gemini's judgment.

Transient Gemini `429` and `5xx` responses are retried with exponential backoff
and request pacing. If Flash-Lite remains unavailable, classification switches
to the configured Gemini fallback model. If every LLM attempt fails, the scan is
marked `incomplete` and fresh partial reports are generated; deterministic code
still does not create a verdict. Retry behavior is configured with
`GEMINI_FALLBACK_MODELS`, `GEMINI_MAX_ATTEMPTS`,
`GEMINI_RETRY_BASE_SECONDS`, `GEMINI_RETRY_MAX_SECONDS`, and
`GEMINI_MIN_INTERVAL_SECONDS` in `.env`.

## Safety

The scanner does not use data-destruction payloads. Broad true-condition and
mutation probes are restricted on state-changing request methods. Delay-based
stacked probes contain delay statements only. Evidence sent to Gemini and written
to reports is bounded and redacted.

## Reports

Reports include:

- discovered request templates and input fields
- tested vectors, classifications, and skipped probes
- Gemini status, confidence, reasoning, and cited evidence
- finding severity, payload, evidence, and remediation
- target, provider, model, and classification-call metadata

## Tests

```powershell
python -m unittest discover -s tests
python run_tests.py
```

The mocked tests prove that an inconclusive verdict escalates, a confident
vulnerable verdict stops escalation, and a Gemini `not_vulnerable` verdict
overrides a strong deterministic SQL-error signal.

## Limits

Dynamic discovery cannot reach endpoints hidden behind unavailable credentials,
undocumented workflows, unsupported protocols, CAPTCHAs, or WAF blocks. A clean
scan means no SQL injection was confirmed in reachable inputs; it does not prove
that the entire application is free of SQL injection.
