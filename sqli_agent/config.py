"""Configuration for the dynamic SQL injection scanner."""


class AgentConfig:
    BASE_URL = "http://127.0.0.1:5001"
    REQUEST_TIMEOUT = 15
    BASELINE_SAMPLES = 1

    MAX_JS_ASSETS = 80
    MAX_JS_BYTES = 5_000_000
    MAX_UNION_COLUMNS = 12

    TIME_BLIND_THRESHOLD = 2.4
    BOOLEAN_DIFF_THRESHOLD = 0.18
    RESPONSE_STABILITY_THRESHOLD = 0.90
    BOOLEAN_SIMILARITY_THRESHOLD = 0.82
    BOOLEAN_LENGTH_THRESHOLD = 0.30

    REPORT_DIR = "reports"

    SEVERITY_MAP = {
        "auth_bypass": {"severity": "CRITICAL", "cvss": 9.8},
        "union_based": {"severity": "CRITICAL", "cvss": 9.1},
        "stacked_queries": {"severity": "CRITICAL", "cvss": 9.8},
        "second_order": {"severity": "CRITICAL", "cvss": 9.1},
        "error_based": {"severity": "HIGH", "cvss": 7.5},
        "boolean_blind": {"severity": "HIGH", "cvss": 7.5},
        "time_blind": {"severity": "HIGH", "cvss": 7.5},
        "clause_injection": {"severity": "HIGH", "cvss": 7.5},
        "header_injection": {"severity": "HIGH", "cvss": 8.1},
        "cookie_injection": {"severity": "HIGH", "cvss": 8.1},
    }

    DB_ERROR_PATTERNS = (
        # SQLite
        r"near \".*?\": syntax error",
        r"unrecognized token",
        r"no such table",
        r"no such column",
        r"selects to the left and right of union",
        r"sqlite_error",
        r"sqlite3\.(?:operational|database)error",
        # MySQL / MariaDB
        r"you have an error in your sql syntax",
        r"check the manual that corresponds to your .* server version",
        r"unknown column .* in",
        r"table .* doesn't exist",
        r"mysqlsyntaxerrorexception",
        r"sqlstate\[42000\]",
        # PostgreSQL
        r"syntax error at or near",
        r"unterminated quoted string",
        r"psqlexception",
        r"invalid input syntax for",
        # SQL Server
        r"unclosed quotation mark",
        r"incorrect syntax near",
        r"the multi-part identifier .* could not be bound",
        r"sqlexception",
        # Oracle
        r"ora-\d{5}",
        r"quoted string not properly terminated",
        r"sql command not properly ended",
        # Generic framework/driver errors
        r"sql syntax.*error",
        r"(?:operational|programming|integrity|database)error",
        r"driver.*sql[\s_-]*server",
    )
