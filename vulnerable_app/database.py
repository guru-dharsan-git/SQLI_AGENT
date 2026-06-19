"""
Database initialization and seed data for the vulnerable web application.
Uses SQLite for portability. Contains users, products, orders, feedback,
and audit_log tables with realistic seed data.

WARNING: This database is intentionally designed to be exploitable.
         NEVER use this in production.
"""

import sqlite3
import os
import hashlib

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnerable.db")


def get_db():
    """Get a database connection with row_factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # Enable support for multiple statements (needed for stacked queries demo)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    """Initialize the database schema and seed data."""
    # Remove existing DB for clean state
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # ── Schema ──────────────────────────────────────────────────────────

    cursor.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            secret_note TEXT,
            credit_card TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL,
            description TEXT,
            stock INTEGER DEFAULT 0,
            sku TEXT UNIQUE
        );

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            product_id INTEGER,
            quantity INTEGER DEFAULT 1,
            status TEXT DEFAULT 'pending',
            order_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            total_price REAL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (product_id) REFERENCES products(id)
        );

        CREATE TABLE feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            message TEXT,
            rating INTEGER,
            submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            referer TEXT,
            logged_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE user_preferences (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            theme TEXT DEFAULT 'light',
            language TEXT DEFAULT 'en',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE secret_data (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_name TEXT NOT NULL,
            key_value TEXT NOT NULL
        );
    """)

    # ── Seed Data: Users ────────────────────────────────────────────────

    users = [
        ("admin", hashlib.md5(b"admin123").hexdigest(), "admin@company.com",
         "admin", "Admin master key: AX-7742-PRIV", "4532-XXXX-XXXX-8901"),
        ("john_doe", hashlib.md5(b"password123").hexdigest(), "john@company.com",
         "user", "John's SSN: 123-45-6789", "4716-XXXX-XXXX-3456"),
        ("jane_smith", hashlib.md5(b"jane2024").hexdigest(), "jane@company.com",
         "editor", "Project Titan access code: ZETA-9", "5412-XXXX-XXXX-7890"),
        ("bob_wilson", hashlib.md5(b"bob_pass").hexdigest(), "bob@company.com",
         "user", "VPN token: 8f3a-b2c1-d4e5", "3782-XXXX-XXXX-1234"),
        ("alice_chen", hashlib.md5(b"alice!secure").hexdigest(), "alice@company.com",
         "manager", "Budget approval limit: $500K", "6011-XXXX-XXXX-5678"),
        ("test_user", hashlib.md5(b"test").hexdigest(), "test@test.com",
         "user", "Test account - no sensitive data", "0000-0000-0000-0000"),
    ]

    cursor.executemany(
        "INSERT INTO users (username, password, email, role, secret_note, credit_card) "
        "VALUES (?, ?, ?, ?, ?, ?)", users
    )

    # ── Seed Data: Products ─────────────────────────────────────────────

    products = [
        ("Laptop Pro 15", "electronics", 1299.99,
         "High-performance laptop with 16GB RAM", 45, "ELEC-LP15"),
        ("Wireless Mouse", "electronics", 29.99,
         "Ergonomic wireless mouse", 200, "ELEC-WM01"),
        ("USB-C Hub", "electronics", 49.99,
         "7-in-1 USB-C hub adapter", 150, "ELEC-UC07"),
        ("Mechanical Keyboard", "electronics", 89.99,
         "RGB mechanical keyboard, Cherry MX", 80, "ELEC-MK01"),
        ("Running Shoes", "sports", 119.99,
         "Lightweight running shoes, breathable mesh", 60, "SPRT-RS01"),
        ("Yoga Mat", "sports", 34.99,
         "Non-slip yoga mat, 6mm thick", 100, "SPRT-YM01"),
        ("Water Bottle", "sports", 24.99,
         "Insulated stainless steel, 32oz", 300, "SPRT-WB01"),
        ("Python Cookbook", "books", 44.99,
         "Advanced Python programming recipes", 75, "BOOK-PC01"),
        ("SQL Mastery", "books", 39.99,
         "Complete SQL reference guide", 50, "BOOK-SM01"),
        ("Desk Lamp", "office", 59.99,
         "LED desk lamp with adjustable brightness", 90, "OFFC-DL01"),
        ("Standing Desk", "office", 499.99,
         "Electric standing desk, 60x30 inches", 20, "OFFC-SD01"),
        ("Monitor Arm", "office", 79.99,
         "Dual monitor arm mount", 65, "OFFC-MA01"),
        ("Coffee Mug", "kitchen", 14.99,
         "Ceramic coffee mug, 16oz", 500, "KTCH-CM01"),
        ("Blender", "kitchen", 69.99,
         "High-speed blender, 1000W", 40, "KTCH-BL01"),
    ]

    cursor.executemany(
        "INSERT INTO products (name, category, price, description, stock, sku) "
        "VALUES (?, ?, ?, ?, ?, ?)", products
    )

    # ── Seed Data: Orders ───────────────────────────────────────────────

    orders = [
        (1, 1, 1, "completed", "2024-01-15 10:30:00", 1299.99),
        (2, 3, 2, "completed", "2024-01-16 14:20:00", 99.98),
        (1, 5, 1, "shipped", "2024-02-01 09:15:00", 119.99),
        (3, 8, 1, "pending", "2024-02-10 16:45:00", 44.99),
        (4, 2, 3, "completed", "2024-02-12 11:00:00", 89.97),
        (2, 10, 1, "processing", "2024-03-01 08:30:00", 59.99),
        (5, 11, 1, "pending", "2024-03-05 13:20:00", 499.99),
        (3, 13, 4, "completed", "2024-03-10 15:00:00", 59.96),
        (1, 4, 1, "shipped", "2024-03-15 10:00:00", 89.99),
        (4, 7, 2, "completed", "2024-03-20 12:30:00", 49.98),
    ]

    cursor.executemany(
        "INSERT INTO orders (user_id, product_id, quantity, status, order_date, total_price) "
        "VALUES (?, ?, ?, ?, ?, ?)", orders
    )

    # ── Seed Data: Feedback ─────────────────────────────────────────────

    feedback = [
        (1, "Great products, fast shipping!", 5),
        (2, "Good quality but a bit expensive.", 4),
        (3, "The laptop arrived with a scratch.", 2),
        (4, "Excellent customer service!", 5),
        (5, "Delivery was delayed by 3 days.", 3),
        (1, "Love the mechanical keyboard!", 5),
        (2, "Running shoes are very comfortable.", 4),
    ]

    cursor.executemany(
        "INSERT INTO feedback (user_id, message, rating) VALUES (?, ?, ?)",
        feedback
    )

    # ── Seed Data: Audit Log ────────────────────────────────────────────

    audit_entries = [
        ("login", "User admin logged in", "192.168.1.1",
         "Mozilla/5.0", "https://company.com"),
        ("view", "User john viewed products", "192.168.1.2",
         "Chrome/120.0", "https://company.com/products"),
        ("purchase", "User jane purchased item #8", "10.0.0.5",
         "Safari/17.0", "https://company.com/checkout"),
    ]

    cursor.executemany(
        "INSERT INTO audit_log (action, details, ip_address, user_agent, referer) "
        "VALUES (?, ?, ?, ?, ?)", audit_entries
    )

    # ── Seed Data: User Preferences ─────────────────────────────────────

    prefs = [
        (1, "dark", "en"),
        (2, "light", "en"),
        (3, "dark", "fr"),
        (4, "light", "es"),
        (5, "auto", "en"),
    ]

    cursor.executemany(
        "INSERT INTO user_preferences (user_id, theme, language) VALUES (?, ?, ?)",
        prefs
    )

    # ── Seed Data: Secret Data (for UNION extraction demos) ─────────────

    secrets = [
        ("API_KEY", "sk-live-4f3a8b2c1d9e7f6a5b4c3d2e1f"),
        ("DB_PASSWORD", "super_secret_db_pass_2024!"),
        ("AWS_SECRET", "AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMI"),
        ("JWT_SECRET", "my-jwt-secret-key-do-not-share"),
        ("ENCRYPTION_KEY", "aes-256-cbc-iv-f8a3b2c1d4e5"),
    ]

    cursor.executemany(
        "INSERT INTO secret_data (key_name, key_value) VALUES (?, ?)", secrets
    )

    conn.commit()
    conn.close()
    print(f"[+] Database initialized at {DB_PATH}")
    print(f"    - {len(users)} users")
    print(f"    - {len(products)} products")
    print(f"    - {len(orders)} orders")
    print(f"    - {len(feedback)} feedback entries")
    print(f"    - {len(secrets)} secret entries")


if __name__ == "__main__":
    init_db()
