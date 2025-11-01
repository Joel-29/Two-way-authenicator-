import os, io, base64, sqlite3, time, json
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from argon2 import PasswordHasher, exceptions as argon2_exceptions
import pyotp, qrcode

# --- Flask Setup ---
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "CHANGE_ME_TO_A_STRONG_SECRET")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,  # True if using HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)
limiter = Limiter(get_remote_address, app=app, default_limits=["10 per minute"])

# --- Security Constants ---
LOCK_THRESHOLD = 5        # failed attempts before lock
LOCK_DURATION = 5 * 60    # 5 minutes lockout

DB_PATH = "users.db"
LOG_PATH = "security_log.json"
ph = PasswordHasher()

# --- Database ---
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL;")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db: db.close()

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            otp_secret TEXT NOT NULL,
            failed_logins INTEGER DEFAULT 0,
            locked_until INTEGER DEFAULT 0
        )
    """)
    db.commit()

def log_event(event, data):
    entry = {"time": datetime.now().isoformat(), "event": event, "data": data}
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")

@app.before_request
def setup():
    init_db()

# --- Routes ---

@app.route("/")
def index():
    if "user" in session:
        return f"Welcome, {session['user']}! <a href='/logout'>Logout</a>"
    return redirect(url_for("login"))

# Registration
@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]
        db = get_db()
        if db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone():
            flash("User already exists.", "danger")
            return redirect(url_for("register"))
        hash_ = ph.hash(password)
        otp_secret = pyotp.random_base32()
        db.execute("INSERT INTO users(username,password_hash,otp_secret) VALUES(?,?,?)",
                   (username, hash_, otp_secret))
        db.commit()
        uri = pyotp.totp.TOTP(otp_secret).provisioning_uri(name=username, issuer_name="Secure2FA")
        img = qrcode.make(uri)
        buf = io.BytesIO(); img.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode()
        flash("User registered successfully. Scan QR below.", "success")
        log_event("register", {"username": username})
        return render_template("register.html", qr=qr_b64, otp_secret=otp_secret)
    return render_template("register.html")

# Login Step 1: Password
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            flash("Invalid credentials.", "danger")
            log_event("login_fail", {"username": username})
            return redirect(url_for("login"))

        # Lockout check
        now = int(time.time())
        if user["locked_until"] and now < user["locked_until"]:
            remain = user["locked_until"] - now
            flash(f"Account locked for {remain} seconds.", "danger")
            return redirect(url_for("login"))

        try:
            ph.verify(user["password_hash"], password)
            db.execute("UPDATE users SET failed_logins=0 WHERE username=?", (username,))
            db.commit()
            session["pre_2fa_user"] = username
            session["otp_secret"] = user["otp_secret"]
            return redirect(url_for("verify"))
        except argon2_exceptions.VerifyMismatchError:
            fails = user["failed_logins"] + 1
            lock_until = 0
            if fails >= LOCK_THRESHOLD:
                lock_until = int(time.time()) + LOCK_DURATION
                flash(f"Too many attempts. Locked for {LOCK_DURATION//60} min.", "danger")
                log_event("account_lock", {"username": username})
            db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE username=?",
                       (fails, lock_until, username))
            db.commit()
            flash("Invalid credentials.", "danger")
    return render_template("login.html")

# Login Step 2: OTP
@app.route("/verify", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def verify():
    if "pre_2fa_user" not in session:
        flash("Session expired.", "warning")
        return redirect(url_for("login"))
    if request.method == "POST":
        otp = request.form["otp"].strip()
        totp = pyotp.TOTP(session["otp_secret"])
        if totp.verify(otp, valid_window=1):
            user = session.pop("pre_2fa_user")
            session.pop("otp_secret", None)
            session["user"] = user
            flash("Login successful.", "success")
            log_event("login_success", {"username": user})
            return redirect(url_for("index"))
        else:
            flash("Invalid OTP.", "danger")
            log_event("otp_fail", {"username": session['pre_2fa_user']})
    return render_template("verify.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("login"))

# Simple security report view
@app.route("/report")
def report():
    logs = []
    if os.path.exists(LOG_PATH):
        with open(LOG_PATH) as f:
            logs = [json.loads(l) for l in f.readlines()]
    return render_template("report.html", logs=logs[::-1])

if __name__ == "__main__":
    app.run(debug=True)
