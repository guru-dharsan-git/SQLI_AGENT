# SQL Injection Detection Agent

This project discovers and tests REST API inputs without relying on target-specific
endpoint lists. Use it only against systems you own or are explicitly authorized
to assess.

## Run

```powershell
python run_agent.py --target http://localhost:3000/#/
```

URL fragments are removed automatically. JSON and HTML reports are written to
`reports/`. Gemini configuration is loaded automatically from the ignored
project-root `.env` file; `.env.example` contains safe placeholder values.

## Discovery

The scanner builds request templates from:

- OpenAPI and Swagger documents
- JSON endpoint catalogs returned by the target
- Same-origin HTML links and forms
- Same-origin JavaScript route and HTTP method references
- Query strings, path parameters, JSON fields, form fields, headers, and cookies

It infers safe sample values from field names and route semantics. There are no
application names, fixed vulnerable routes, profiles, or target-specific payloads
in the scanner.

## Detection Flow

Each discovered input is tested in stages:

1. Establish a normal baseline response.
2. Send quote and syntax probes and look for database error signatures.
3. Compare paired true and false predicates for repeatable response differences.
4. Enumerate UNION column shapes and require a unique marker in returned data.
5. Compare control and delay payloads for time-based evidence.
6. Test login-shaped JSON endpoints for authentication bypass.
7. Exercise contextual clause, header, cookie, and second-order workflow probes
   when the discovered request shape supports them.

Findings require response evidence rather than merely observing an HTTP error.
Diagnostic reflection fields such as stack traces and echoed SQL are excluded
from marker-based UNION confirmation.

## LLM Classification

Deterministic probes collect and summarize evidence, but they never assign a vulnerable verdict. `GeminiClassifier.classify()` in `sqli_agent/classifier.py` sends the structured evidence to Google Gemini using `gemini-2.5-flash-lite` and `GEMINI_API_KEY`, then requires a schema-constrained vulnerable, not_vulnerable, or inconclusive result with confidence and reasoning. An inconclusive result explicitly escalates that input to the next probe tier and asks Gemini again, while a medium/high vulnerable result stops escalation and becomes the reported finding. A lightweight gate skips Gemini only when the extracted evidence is trivially empty, which controls API cost without producing a verdict. There is no rule-based vulnerable fallback; a missing key, API failure, or malformed model response fails the scan rather than replacing Gemini's judgment.

Transient `429` and `5xx` Gemini failures are retried with bounded exponential
backoff and request pacing. The scanner can switch from Flash-Lite to the
configured Gemini fallback model. If every LLM attempt remains unavailable, the
scan is marked incomplete and writes fresh partial reports instead of discarding
completed findings.

## Safety

The scanner does not use data-destruction payloads. State-changing endpoints are
discovered and syntax-tested conservatively, while broad true-condition and
mutation probes are restricted to request shapes where they cannot mass-update
or delete records. Time-based stacked probes contain delay statements only.

## Reports

Reports include:

- discovered request templates and input fields
- tested vectors and skipped probes
- finding severity, Gemini confidence/reasoning, payload, and cited evidence
- target and dynamic discovery metadata
- Gemini provider, model, and classification-call count

Evidence is truncated, and sensitive token/cookie values are redacted.

## Limits

Dynamic discovery cannot reach endpoints hidden behind unavailable credentials,
undocumented workflows, unsupported protocols, CAPTCHAs, or WAF blocks. An
OpenAPI document or authenticated session improves coverage. A clean scan means
no SQL injection was confirmed in the reachable inputs; it is not proof that the
entire application is free of SQL injection.
