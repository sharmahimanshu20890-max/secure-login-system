import hashlib
import hmac
import html
import os
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

DB_PATH = "users.db"
SESSIONS = {}
PENDING_2FA = {}


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            two_fa_enabled INTEGER DEFAULT 0,
            two_fa_secret TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return digest.hex(), salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    computed_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(computed_hash, stored_hash)


def generate_otp(secret: str) -> str:
    code = int(hmac.new(secret.encode("utf-8"), b"2fa-step", hashlib.sha256).hexdigest(), 16) % 1000000
    return f"{code:06d}"


def get_session_user(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("session_id="):
            token = part.split("=", 1)[1]
            return SESSIONS.get(token)
    return None


def page_template(title: str, body: str) -> bytes:
    doc = f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: Arial, sans-serif; max-width: 520px; margin: 40px auto; padding: 0 16px; }}
    input, button {{ width: 100%; padding: 8px; margin: 6px 0; box-sizing: border-box; }}
    .box {{ border: 1px solid #ccc; padding: 16px; border-radius: 6px; margin-bottom: 16px; }}
    .msg {{ background: #f2f6ff; padding: 10px; border-left: 4px solid #2b6cb0; margin-bottom: 12px; }}
  </style>
</head>
<body>
  <h2>Secure Login System</h2>
  {body}
</body>
</html>"""
    return doc.encode("utf-8")


class AuthHandler(BaseHTTPRequestHandler):
    def send_html(self, content: bytes, status: int = 200, extra_headers: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        user = get_session_user(self.headers.get("Cookie"))
        if self.path == "/dashboard":
            if not user:
                self.send_html(page_template("Login Required", '<p>Please <a href="/">log in</a> first.</p>'), 401)
                return
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT two_fa_enabled FROM users WHERE username = ?", (user,))
            row = cur.fetchone()
            conn.close()
            tfa_status = "Enabled" if row and row[0] else "Disabled"
            body = f"""
            <div class="msg">Logged in as <b>{html.escape(user)}</b> | 2FA: <b>{tfa_status}</b></div>
            <div class="box">
              <h3>Session & 2FA Controls</h3>
              <form method="POST" action="/toggle-2fa">
                <button type="submit">Toggle Two-Factor Authentication (2FA)</button>
              </form>
              <form method="POST" action="/logout">
                <button type="submit">Logout</button>
              </form>
            </div>
            """
            self.send_html(page_template("Dashboard", body))
            return

        body = """
        <div class="box">
          <h3>Login</h3>
          <form method="POST" action="/login">
            <input type="text" name="username" placeholder="Username (3-20 chars)" required>
            <input type="password" name="password" placeholder="Password (min 6 chars)" required>
            <button type="submit">Login</button>
          </form>
        </div>
        <div class="box">
          <h3>Register</h3>
          <form method="POST" action="/register">
            <input type="text" name="username" placeholder="New Username (letters/numbers/_)" required>
            <input type="password" name="password" placeholder="Create Password (min 6 chars)" required>
            <label><input type="checkbox" name="enable_2fa" style="width:auto;"> Enable 2FA (Demo OTP)</label>
            <button type="submit">Register</button>
          </form>
        </div>
        """
        self.send_html(page_template("Login / Register", body))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = parse_qs(self.rfile.read(length).decode("utf-8"))

        if self.path == "/register":
            username = data.get("username", [""])[0].strip()
            password = data.get("password", [""])[0]
            enable_2fa = 1 if "enable_2fa" in data else 0

            if not username.replace("_", "").isalnum() or not (3 <= len(username) <= 20):
                self.send_html(page_template("Error", '<div class="msg">Invalid username format.</div><a href="/">Back</a>'), 400)
                return
            if len(password) < 6:
                self.send_html(page_template("Error", '<div class="msg">Password must be at least 6 characters.</div><a href="/">Back</a>'), 400)
                return

            pw_hash, salt = hash_password(password)
            tfa_secret = secrets.token_hex(8) if enable_2fa else None
            try:
                conn = sqlite3.connect(DB_PATH)
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO users (username, password_hash, salt, two_fa_enabled, two_fa_secret) VALUES (?, ?, ?, ?, ?)",
                    (username, pw_hash, salt, enable_2fa, tfa_secret),
                )
                conn.commit()
                conn.close()
                self.send_html(page_template("Registered", '<div class="msg">Account created! You can log in now.</div><a href="/">Go to Login</a>'))
            except sqlite3.IntegrityError:
                self.send_html(page_template("Exists", '<div class="msg">Username already taken.</div><a href="/">Try Again</a>'), 409)
            return

        if self.path == "/login":
            username = data.get("username", [""])[0].strip()
            password = data.get("password", [""])[0]

            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT password_hash, salt, two_fa_enabled, two_fa_secret FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            conn.close()

            if not row or not verify_password(password, row[0], row[1]):
                self.send_html(page_template("Login Failed", '<div class="msg">Invalid username or password.</div><a href="/">Back</a>'), 401)
                return

            if row[2] == 1 and row[3]:
                pending_token = secrets.token_hex(16)
                PENDING_2FA[pending_token] = username
                demo_code = generate_otp(row[3])
                body = f"""
                <div class="msg">2FA Required! Demo OTP code: <b>{demo_code}</b></div>
                <form method="POST" action="/verify-2fa">
                  <input type="hidden" name="pending_token" value="{pending_token}">
                  <input type="text" name="otp" placeholder="Enter 6-digit OTP" required>
                  <button type="submit">Verify & Login</button>
                </form>
                """
                self.send_html(page_template("2FA Verification", body))
                return

            session_token = secrets.token_hex(24)
            SESSIONS[session_token] = username
            self.send_html(
                page_template("Success", f'<div class="msg">Welcome, {html.escape(username)}!</div><a href="/dashboard">Open Dashboard</a>'),
                extra_headers={"Set-Cookie": f"session_id={session_token}; HttpOnly; Path=/"},
            )
            return

        if self.path == "/verify-2fa":
            pending_token = data.get("pending_token", [""])[0]
            otp_input = data.get("otp", [""])[0].strip()
            username = PENDING_2FA.get(pending_token)
            if not username:
                self.send_html(page_template("Expired", '<div class="msg">2FA session expired.</div><a href="/">Login Again</a>'), 400)
                return

            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT two_fa_secret FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            conn.close()

            expected_otp = generate_otp(row[0]) if row and row[0] else ""
            if hmac.compare_digest(otp_input, expected_otp):
                del PENDING_2FA[pending_token]
                session_token = secrets.token_hex(24)
                SESSIONS[session_token] = username
                self.send_html(
                    page_template("2FA Verified", f'<div class="msg">2FA passed! Welcome, {html.escape(username)}.</div><a href="/dashboard">Open Dashboard</a>'),
                    extra_headers={"Set-Cookie": f"session_id={session_token}; HttpOnly; Path=/"},
                )
            else:
                self.send_html(page_template("Wrong OTP", '<div class="msg">Incorrect OTP code.</div><a href="/">Try Again</a>'), 401)
            return

        if self.path == "/toggle-2fa":
            user = get_session_user(self.headers.get("Cookie"))
            if not user:
                self.send_html(page_template("Unauthorized", '<a href="/">Login first</a>'), 401)
                return
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT two_fa_enabled, two_fa_secret FROM users WHERE username = ?", (user,))
            enabled, secret = cur.fetchone()
            new_state = 0 if enabled else 1
            new_secret = secret or secrets.token_hex(8)
            cur.execute("UPDATE users SET two_fa_enabled = ?, two_fa_secret = ? WHERE username = ?", (new_state, new_secret, user))
            conn.commit()
            conn.close()
            self.send_html(page_template("Updated", '<div class="msg">2FA setting updated.</div><a href="/dashboard">Back to Dashboard</a>'))
            return

        if self.path == "/logout":
            cookie_header = self.headers.get("Cookie", "")
            for part in cookie_header.split(";"):
                part = part.strip()
                if part.startswith("session_id="):
                    token = part.split("=", 1)[1]
                    SESSIONS.pop(token, None)
            self.send_html(
                page_template("Logged Out", '<div class="msg">You have been logged out.</div><a href="/">Login Again</a>'),
                extra_headers={"Set-Cookie": "session_id=; HttpOnly; Path=/; Max-Age=0"},
            )
            return

        self.send_html(page_template("Not Found", '<p>Page not found.</p><a href="/">Home</a>'), 404)

    def log_message(self, format, *args):
        return


def main():
    init_db()
    server = HTTPServer(("127.0.0.1", 8000), AuthHandler)
    print("Secure Login System running at http://127.0.0.1:8000")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        if os.path.exists(DB_PATH):
            pass


if __name__ == "__main__":
    main()