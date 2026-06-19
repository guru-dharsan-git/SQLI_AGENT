"""
Vulnerable Flask REST API — Intentionally insecure for SQL injection testing.

WARNING: This application contains INTENTIONAL SQL injection vulnerabilities.
         NEVER deploy this to a production or public-facing server.
         For educational and testing purposes ONLY.

Endpoints organized by SQL injection category:
  1.  GET  /api/users?id=           → Classic In-Band
  2.  POST /api/login               → Authentication Bypass
  3.  GET  /api/search?q=           → Union-Based
  4.  GET  /api/products?category=  → Error-Based
  5.  GET  /api/profile?username=   → Boolean-Based Blind
  6.  GET  /api/check?item=         → Time-Based Blind
  7.  POST /api/feedback            → Stacked Queries
  8.  POST /api/register            → Second-Order (store)
  8b. GET  /api/user-details?user=  → Second-Order (trigger)
  9.  GET  /api/logs                → HTTP Header Injection
  10. GET  /api/orders?sort=        → ORDER BY Injection
  11. GET  /api/reports?having=     → HAVING Clause Injection
  12. PUT  /api/users/<id>          → UPDATE Injection
  13. DELETE /api/users?id=         → DELETE Injection
  14. GET  /api/items?like=         → LIKE Clause Injection
  15. POST /api/import              → JSON Body Injection
  16. GET  /api/cookie-pref         → Cookie-Based Injection
"""

from flask import Flask, request, jsonify, make_response
import sqlite3
import os
import time
import traceback

# ── App Setup ───────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnerable.db")


def _sqlite_sleep(seconds):
    """Custom SQLite sleep function for time-based blind injection demos."""
    time.sleep(seconds)
    return 1


def get_db():
    """Get a database connection with custom functions registered."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # Register custom sleep function (simulates MySQL SLEEP / PG pg_sleep)
    conn.create_function("sleep", 1, _sqlite_sleep)
    return conn


def rows_to_dicts(rows):
    """Convert sqlite3.Row objects to list of dicts."""
    return [dict(row) for row in rows]


# ── Health Check ────────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "status": "running",
        "app": "Vulnerable SQL Injection Test API",
        "warning": "INTENTIONALLY INSECURE — DO NOT DEPLOY TO PRODUCTION",
        "endpoints": [
            {"method": "GET", "path": "/api/users?id=<id>", "vuln": "Classic In-Band"},
            {"method": "POST", "path": "/api/login", "vuln": "Auth Bypass"},
            {"method": "GET", "path": "/api/search?q=<query>", "vuln": "Union-Based"},
            {"method": "GET", "path": "/api/products?category=<cat>", "vuln": "Error-Based"},
            {"method": "GET", "path": "/api/profile?username=<name>", "vuln": "Boolean Blind"},
            {"method": "GET", "path": "/api/check?item=<id>", "vuln": "Time-Based Blind"},
            {"method": "POST", "path": "/api/feedback", "vuln": "Stacked Queries"},
            {"method": "POST", "path": "/api/register", "vuln": "Second-Order (store)"},
            {"method": "GET", "path": "/api/user-details?user=<name>", "vuln": "Second-Order (trigger)"},
            {"method": "GET", "path": "/api/logs", "vuln": "Header Injection"},
            {"method": "GET", "path": "/api/orders?sort=<col>", "vuln": "ORDER BY"},
            {"method": "GET", "path": "/api/reports?having=<cond>", "vuln": "HAVING Clause"},
            {"method": "PUT", "path": "/api/users/<id>", "vuln": "UPDATE Injection"},
            {"method": "DELETE", "path": "/api/users?id=<id>", "vuln": "DELETE Injection"},
            {"method": "GET", "path": "/api/items?like=<pattern>", "vuln": "LIKE Clause"},
            {"method": "POST", "path": "/api/import", "vuln": "JSON Body"},
            {"method": "GET", "path": "/api/cookie-pref", "vuln": "Cookie-Based"},
        ]
    })


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 1. CLASSIC IN-BAND SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/users", methods=["GET"])
def get_user():
    """
    VULNERABLE: Direct string concatenation in WHERE clause.
    Normal: /api/users?id=1
    Attack: /api/users?id=1 OR 1=1
    """
    user_id = request.args.get("id", "")
    if not user_id:
        return jsonify({"error": "Missing 'id' parameter"}), 400

    try:
        conn = get_db()
        # VULNERABLE: String concatenation
        query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"
        result = conn.execute(query).fetchall()
        conn.close()
        return jsonify({"users": rows_to_dicts(result), "query_debug": query})
    except Exception as e:
        return jsonify({"error": str(e), "query_debug": query}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 2. AUTHENTICATION BYPASS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/login", methods=["POST"])
def login():
    """
    VULNERABLE: Auth bypass via SQLi in username/password fields.
    Normal: {"username": "admin", "password": "admin123"}
    Attack: {"username": "' OR '1'='1'--", "password": "anything"}
    """
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    try:
        conn = get_db()
        # VULNERABLE: String formatting in auth query
        query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            return jsonify({
                "success": True,
                "message": f"Welcome, {dict(user)['username']}!",
                "user": dict(user),
                "token": "fake-jwt-token-12345"
            })
        else:
            return jsonify({"success": False, "message": "Invalid credentials"}), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 3. UNION-BASED SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/search", methods=["GET"])
def search():
    """
    VULNERABLE: String concat allows UNION SELECT to extract data from other tables.
    Normal: /api/search?q=laptop
    Attack: /api/search?q=' UNION SELECT id, key_name, key_value, NULL FROM secret_data--
    """
    query_param = request.args.get("q", "")
    if not query_param:
        return jsonify({"error": "Missing 'q' parameter"}), 400

    try:
        conn = get_db()
        # VULNERABLE: String concatenation allows UNION injection
        query = f"SELECT id, name, category, price FROM products WHERE name LIKE '%{query_param}%'"
        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({
            "results": rows_to_dicts(results),
            "count": len(results),
            "search_term": query_param
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 4. ERROR-BASED SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/products", methods=["GET"])
def get_products():
    """
    VULNERABLE: Verbose error messages reveal database structure.
    Normal: /api/products?category=electronics
    Attack: /api/products?category='
    """
    category = request.args.get("category", "")
    if not category:
        return jsonify({"error": "Missing 'category' parameter"}), 400

    try:
        conn = get_db()
        # VULNERABLE: String concatenation with verbose errors
        query = f"SELECT * FROM products WHERE category = '{category}'"
        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({"products": rows_to_dicts(results)})
    except Exception as e:
        # VULNERABLE: Leaking full error details and traceback
        return jsonify({
            "error": str(e),
            "type": type(e).__name__,
            "traceback": traceback.format_exc(),
            "hint": "SQL syntax error detected"
        }), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 5. BOOLEAN-BASED BLIND SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/profile", methods=["GET"])
def get_profile():
    """
    VULNERABLE: Boolean conditions change response content.
    Normal: /api/profile?username=admin
    Attack: /api/profile?username=admin' AND 1=1--   (returns profile)
            /api/profile?username=admin' AND 1=2--   (returns not found)
    """
    username = request.args.get("username", "")
    if not username:
        return jsonify({"error": "Missing 'username' parameter"}), 400

    try:
        conn = get_db()
        # VULNERABLE: String concatenation enables boolean inference
        query = f"SELECT id, username, email, role FROM users WHERE username = '{username}'"
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            return jsonify({
                "found": True,
                "profile": dict(user),
                "message": "User profile retrieved successfully"
            })
        else:
            return jsonify({
                "found": False,
                "message": "User not found"
            }), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 6. TIME-BASED BLIND SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/check", methods=["GET"])
def check_item():
    """
    VULNERABLE: Time delays via CASE WHEN with heavy operations.
    Normal: /api/check?item=1
    Attack: /api/check?item=1 AND (SELECT CASE WHEN (1=1) THEN
            (SELECT unicode(zeroblob(100000000))) ELSE 1 END)
    Note: SQLite doesn't have SLEEP(), so we use zeroblob() for delays.
    """
    item_id = request.args.get("item", "")
    if not item_id:
        return jsonify({"error": "Missing 'item' parameter"}), 400

    try:
        conn = get_db()
        start_time = time.time()
        # VULNERABLE: String concatenation allows time-based inference
        query = f"SELECT id, name, stock FROM products WHERE id = {item_id}"
        result = conn.execute(query).fetchone()
        elapsed = time.time() - start_time
        conn.close()

        if result:
            return jsonify({
                "exists": True,
                "item": dict(result),
                "response_time_ms": round(elapsed * 1000, 2)
            })
        else:
            return jsonify({
                "exists": False,
                "message": "Item not found",
                "response_time_ms": round(elapsed * 1000, 2)
            })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 7. STACKED QUERIES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/feedback", methods=["POST"])
def submit_feedback():
    """
    VULNERABLE: executescript allows multiple semicolon-separated statements.
    Normal: {"user_id": 1, "message": "Great!", "rating": 5}
    Attack: {"user_id": 1, "message": "test'; INSERT INTO users
            (username,password,role) VALUES ('hacker','hacked','admin');--",
            "rating": 5}
    """
    data = request.get_json(force=True, silent=True) or {}
    user_id = data.get("user_id", 1)
    message = data.get("message", "")
    rating = data.get("rating", 5)

    try:
        conn = get_db()
        # VULNERABLE: executescript allows stacked queries
        sql = (
            f"INSERT INTO feedback (user_id, message, rating) "
            f"VALUES ({user_id}, '{message}', {rating})"
        )
        conn.executescript(sql)
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "message": "Feedback submitted successfully"
        }), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 8. SECOND-ORDER SQL INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/register", methods=["POST"])
def register():
    """
    VULNERABLE: Stores malicious input that gets used in a later query.
    Step 1 (store): POST /api/register {"username": "admin'--", "password": "x", "email": "x@x.com"}
    Step 2 (trigger): GET /api/user-details?user=admin'--
    """
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    email = data.get("email", "")

    if not username:
        return jsonify({"error": "Username is required"}), 400

    try:
        conn = get_db()
        # Store phase: uses parameterized query (safe), but stores malicious data
        conn.execute(
            "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, 'user')",
            (username, password, email)
        )
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "message": f"User '{username}' registered successfully"
        }), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": f"Username '{username}' already exists"}), 409
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/user-details", methods=["GET"])
def user_details():
    """
    VULNERABLE: Retrieves stored data and uses it unsafely in a query.
    This is the "trigger" phase of second-order injection.
    """
    username = request.args.get("user", "")
    if not username:
        return jsonify({"error": "Missing 'user' parameter"}), 400

    try:
        conn = get_db()
        # First, retrieve the stored username (safe query)
        user = conn.execute(
            "SELECT username FROM users WHERE username = ?", (username,)
        ).fetchone()

        if not user:
            conn.close()
            return jsonify({"error": "User not found"}), 404

        stored_username = user["username"]

        # VULNERABLE: Uses stored (potentially malicious) data in raw query
        query = f"SELECT id, username, email, role, secret_note FROM users WHERE username = '{stored_username}'"
        details = conn.execute(query).fetchall()
        conn.close()
        return jsonify({"details": rows_to_dicts(details)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 9. HTTP HEADER INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/logs", methods=["GET"])
def log_access():
    """
    VULNERABLE: HTTP headers (User-Agent, Referer, X-Forwarded-For) are
    inserted directly into SQL queries.
    Attack: Set User-Agent header to: ' OR '1'='1
    """
    user_agent = request.headers.get("User-Agent", "Unknown")
    referer = request.headers.get("Referer", "Direct")
    forwarded_for = request.headers.get("X-Forwarded-For", request.remote_addr)

    try:
        conn = get_db()
        # VULNERABLE: Headers inserted directly into SQL
        log_query = (
            f"INSERT INTO audit_log (action, details, ip_address, user_agent, referer) "
            f"VALUES ('access', 'API log access', '{forwarded_for}', '{user_agent}', '{referer}')"
        )
        conn.executescript(log_query)

        # Also vulnerable retrieval
        retrieve_query = (
            f"SELECT * FROM audit_log WHERE user_agent = '{user_agent}' "
            f"ORDER BY logged_at DESC LIMIT 5"
        )
        logs = conn.execute(retrieve_query).fetchall()
        conn.close()
        return jsonify({
            "logged": True,
            "recent_logs": rows_to_dicts(logs),
            "your_ip": forwarded_for,
            "your_agent": user_agent
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 10. ORDER BY INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/orders", methods=["GET"])
def get_orders():
    """
    VULNERABLE: ORDER BY clause constructed from user input.
    Normal: /api/orders?sort=order_date
    Attack: /api/orders?sort=(CASE WHEN (SELECT 1 FROM users WHERE username='admin')
            THEN order_date ELSE total_price END)
    """
    sort_col = request.args.get("sort", "id")

    try:
        conn = get_db()
        # VULNERABLE: User-controlled ORDER BY
        query = f"SELECT id, user_id, product_id, quantity, status, total_price FROM orders ORDER BY {sort_col}"
        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({"orders": rows_to_dicts(results)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 11. HAVING CLAUSE INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/reports", methods=["GET"])
def get_reports():
    """
    VULNERABLE: HAVING clause from user input.
    Normal: /api/reports?having=count(*)>1
    Attack: /api/reports?having=1=1 UNION SELECT 1,username,password FROM users--
    """
    having_clause = request.args.get("having", "1=1")

    try:
        conn = get_db()
        # VULNERABLE: User-controlled HAVING clause
        query = (
            f"SELECT category, COUNT(*) as count, AVG(price) as avg_price "
            f"FROM products GROUP BY category HAVING {having_clause}"
        )
        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({"reports": rows_to_dicts(results)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 12. UPDATE INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/users/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    """
    VULNERABLE: UPDATE SET clause injection.
    Normal: PUT /api/users/2 {"email": "new@email.com"}
    Attack: PUT /api/users/2 {"email": "x', role='admin' WHERE id=2--"}
    """
    data = request.get_json(force=True, silent=True) or {}
    email = data.get("email", "")

    try:
        conn = get_db()
        # VULNERABLE: String concatenation in UPDATE
        query = f"UPDATE users SET email = '{email}' WHERE id = {user_id}"
        conn.executescript(query)
        conn.close()
        return jsonify({"success": True, "message": f"User {user_id} updated"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 13. DELETE INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/users", methods=["DELETE"])
def delete_user():
    """
    VULNERABLE: DELETE WHERE clause injection.
    Normal: DELETE /api/users?id=6
    Attack: DELETE /api/users?id=6 OR 1=1
    """
    user_id = request.args.get("id", "")
    if not user_id:
        return jsonify({"error": "Missing 'id' parameter"}), 400

    try:
        conn = get_db()
        # Count before delete
        count_before = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]

        # VULNERABLE: String concatenation in DELETE
        query = f"DELETE FROM users WHERE id = {user_id}"
        conn.executescript(query)

        count_after = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
        deleted = count_before - count_after
        conn.close()
        return jsonify({
            "success": True,
            "deleted_count": deleted,
            "remaining_users": count_after
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 14. LIKE CLAUSE INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/items", methods=["GET"])
def search_items():
    """
    VULNERABLE: LIKE pattern from user input.
    Normal: /api/items?like=Laptop
    Attack: /api/items?like=%' OR '1'='1
    """
    pattern = request.args.get("like", "")
    if not pattern:
        return jsonify({"error": "Missing 'like' parameter"}), 400

    try:
        conn = get_db()
        # VULNERABLE: User input in LIKE clause
        query = f"SELECT id, name, category, price FROM products WHERE name LIKE '%{pattern}%'"
        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({
            "items": rows_to_dicts(results),
            "count": len(results),
            "pattern": pattern
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 15. JSON BODY INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/import", methods=["POST"])
def import_data():
    """
    VULNERABLE: JSON body fields used in SQL query.
    Normal: {"table": "products", "filter_name": "Laptop"}
    Attack: {"table": "products", "filter_name": "' OR '1'='1"}
    """
    data = request.get_json(force=True, silent=True) or {}
    table = data.get("table", "products")
    filter_name = data.get("filter_name", "")

    # Basic allowlist for table name (but filter_name is still vulnerable)
    allowed_tables = ["products", "orders", "feedback"]
    if table not in allowed_tables:
        return jsonify({"error": f"Table must be one of: {allowed_tables}"}), 400

    try:
        conn = get_db()
        # VULNERABLE: filter_name is user-controlled string concatenation
        query = f"SELECT * FROM {table} WHERE 1=1"
        if filter_name:
            if table == "products":
                query += f" AND name LIKE '%{filter_name}%'"
            elif table == "orders":
                query += f" AND status = '{filter_name}'"
            elif table == "feedback":
                query += f" AND message LIKE '%{filter_name}%'"

        results = conn.execute(query).fetchall()
        conn.close()
        return jsonify({
            "data": rows_to_dicts(results),
            "count": len(results),
            "source_table": table
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 16. COOKIE-BASED INJECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.route("/api/cookie-pref", methods=["GET"])
def cookie_preferences():
    """
    VULNERABLE: Cookie values used in SQL query.
    Normal: Cookie: session_user=admin
    Attack: Cookie: session_user=admin' OR '1'='1
    """
    session_user = request.cookies.get("session_user", "guest")

    try:
        conn = get_db()
        # VULNERABLE: Cookie value in SQL query
        query = (
            f"SELECT u.username, up.theme, up.language "
            f"FROM users u JOIN user_preferences up ON u.id = up.user_id "
            f"WHERE u.username = '{session_user}'"
        )
        result = conn.execute(query).fetchall()
        conn.close()

        resp = make_response(jsonify({
            "preferences": rows_to_dicts(result),
            "session_user": session_user
        }))
        return resp
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Error Handlers
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error", "details": str(e)}), 500


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Entry Point
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def run_app(host="127.0.0.1", port=5001):
    """Run the vulnerable app (for use by the test runner)."""
    from database import init_db
    init_db()
    app.run(host=host, port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    from database import init_db
    init_db()
    print("\n" + "=" * 60)
    print("⚠️  VULNERABLE SQL INJECTION TEST SERVER")
    print("⚠️  DO NOT DEPLOY TO PRODUCTION")
    print("=" * 60 + "\n")
    app.run(host="127.0.0.1", port=5001, debug=True)
