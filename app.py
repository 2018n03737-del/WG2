"""
WiseGem AI — Backend API
Handles: License activation/validation, device binding, user data via Firebase
Deploy to: Railway / Render (free tier)
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import hashlib
import secrets
import time
import json
import os
from datetime import datetime, timedelta
from functools import wraps
import firebase_admin
from firebase_admin import credentials, firestore, auth as firebase_auth

app = Flask(__name__)
CORS(app, origins=["chrome-extension://*", "https://wisegem.ai"])

# ─────────────────────────────────────────────
# Firebase Init (set GOOGLE_APPLICATION_CREDENTIALS env var)
# ─────────────────────────────────────────────
try:
    cred = credentials.ApplicationDefault()
    firebase_admin.initialize_app(cred)
    db_firestore = firestore.client()
    print("✅ Firebase connected")
except Exception as e:
    print(f"⚠️  Firebase not configured: {e}")
    db_firestore = None

# ─────────────────────────────────────────────
# SQLite for License Management
# ─────────────────────────────────────────────
DB_PATH = os.environ.get("DB_PATH", "wisegem_licenses.db")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS licenses (
            key         TEXT PRIMARY KEY,
            plan        TEXT DEFAULT 'basic',       -- basic / pro / family
            max_devices INTEGER DEFAULT 1,
            created_at  TEXT,
            expires_at  TEXT,                       -- NULL = lifetime
            status      TEXT DEFAULT 'active',      -- active / revoked / expired
            email       TEXT,
            notes       TEXT
        );

        CREATE TABLE IF NOT EXISTS devices (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT,
            device_id   TEXT,
            device_name TEXT,
            activated_at TEXT,
            last_seen   TEXT,
            UNIQUE(license_key, device_id),
            FOREIGN KEY (license_key) REFERENCES licenses(key)
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT,
            device_id   TEXT,
            token       TEXT UNIQUE,
            created_at  TEXT,
            expires_at  TEXT,
            revoked     INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()
    print("✅ Database initialized")

init_db()

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────
def generate_session_token(license_key: str, device_id: str) -> str:
    raw = f"{license_key}:{device_id}:{secrets.token_hex(16)}"
    return hashlib.sha256(raw.encode()).hexdigest()

def token_required(f):
    """Decorator: validates session token on protected routes"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("X-Session-Token")
        if not token:
            return jsonify({"error": "No token provided"}), 401

        conn = get_db()
        session = conn.execute(
            "SELECT * FROM sessions WHERE token=? AND revoked=0", (token,)
        ).fetchone()
        conn.close()

        if not session:
            return jsonify({"error": "Invalid token"}), 401

        if session["expires_at"] and datetime.fromisoformat(session["expires_at"]) < datetime.utcnow():
            return jsonify({"error": "Session expired"}), 401

        request.license_key = session["license_key"]
        request.device_id   = session["device_id"]
        return f(*args, **kwargs)
    return decorated

# ─────────────────────────────────────────────
# LICENSE ROUTES
# ─────────────────────────────────────────────

@app.route("/api/license/activate", methods=["POST"])
def activate_license():
    """
    Called when user enters license key in extension.
    Registers device, returns session token.
    """
    data = request.get_json()
    license_key = (data.get("license_key") or "").strip().upper()
    device_id   = data.get("device_id", "")
    device_name = data.get("device_name", "Unknown Device")

    if not license_key or not device_id:
        return jsonify({"success": False, "error": "Missing license_key or device_id"}), 400

    conn = get_db()
    license = conn.execute("SELECT * FROM licenses WHERE key=?", (license_key,)).fetchone()

    if not license:
        conn.close()
        return jsonify({"success": False, "error": "Invalid license key"}), 404

    if license["status"] == "revoked":
        conn.close()
        return jsonify({"success": False, "error": "This license has been revoked"}), 403

    # Check expiry
    if license["expires_at"]:
        if datetime.fromisoformat(license["expires_at"]) < datetime.utcnow():
            conn.execute("UPDATE licenses SET status='expired' WHERE key=?", (license_key,))
            conn.commit()
            conn.close()
            return jsonify({"success": False, "error": "License has expired"}), 403

    # Check if this device is already registered
    existing_device = conn.execute(
        "SELECT * FROM devices WHERE license_key=? AND device_id=?",
        (license_key, device_id)
    ).fetchone()

    if not existing_device:
        # New device — check slot availability
        device_count = conn.execute(
            "SELECT COUNT(*) as c FROM devices WHERE license_key=?", (license_key,)
        ).fetchone()["c"]

        if device_count >= license["max_devices"]:
            devices = conn.execute(
                "SELECT device_name, activated_at FROM devices WHERE license_key=?", (license_key,)
            ).fetchall()
            conn.close()
            return jsonify({
                "success": False,
                "error": f"Maximum devices ({license['max_devices']}) reached for this license.",
                "registered_devices": [dict(d) for d in devices]
            }), 403

        # Register new device
        conn.execute(
            "INSERT INTO devices (license_key, device_id, device_name, activated_at, last_seen) VALUES (?,?,?,?,?)",
            (license_key, device_id, device_name, datetime.utcnow().isoformat(), datetime.utcnow().isoformat())
        )
    else:
        # Update last seen
        conn.execute(
            "UPDATE devices SET last_seen=? WHERE license_key=? AND device_id=?",
            (datetime.utcnow().isoformat(), license_key, device_id)
        )

    # Create session token (24h expiry)
    token = generate_session_token(license_key, device_id)
    expires = (datetime.utcnow() + timedelta(hours=24)).isoformat()
    conn.execute(
        "INSERT INTO sessions (license_key, device_id, token, created_at, expires_at) VALUES (?,?,?,?,?)",
        (license_key, device_id, token, datetime.utcnow().isoformat(), expires)
    )
    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "token": token,
        "expires_at": expires,
        "plan": license["plan"],
        "max_devices": license["max_devices"]
    })


@app.route("/api/license/validate", methods=["POST"])
def validate_license():
    """
    Called every time extension starts. Quick check if token is still valid.
    """
    token = request.get_json().get("token")
    if not token:
        return jsonify({"valid": False}), 400

    conn = get_db()
    session = conn.execute(
        "SELECT s.*, l.status, l.expires_at as lic_expires FROM sessions s "
        "JOIN licenses l ON s.license_key = l.key "
        "WHERE s.token=? AND s.revoked=0",
        (token,)
    ).fetchone()

    if not session:
        conn.close()
        return jsonify({"valid": False, "reason": "invalid_token"})

    if session["expires_at"] and datetime.fromisoformat(session["expires_at"]) < datetime.utcnow():
        conn.close()
        return jsonify({"valid": False, "reason": "session_expired"})

    if session["status"] != "active":
        conn.close()
        return jsonify({"valid": False, "reason": "license_" + session["status"]})

    # Refresh token expiry
    new_expiry = (datetime.utcnow() + timedelta(hours=24)).isoformat()
    conn.execute("UPDATE sessions SET expires_at=? WHERE token=?", (new_expiry, token))

    # Update device last_seen
    conn.execute(
        "UPDATE devices SET last_seen=? WHERE license_key=? AND device_id=?",
        (datetime.utcnow().isoformat(), session["license_key"], session["device_id"])
    )
    conn.commit()
    conn.close()

    return jsonify({"valid": True, "plan": session["plan"] if "plan" in session.keys() else "basic"})


@app.route("/api/license/deactivate", methods=["POST"])
@token_required
def deactivate_device():
    """User can deactivate their device to free up a slot."""
    conn = get_db()
    conn.execute(
        "DELETE FROM devices WHERE license_key=? AND device_id=?",
        (request.license_key, request.device_id)
    )
    conn.execute(
        "UPDATE sessions SET revoked=1 WHERE license_key=? AND device_id=?",
        (request.license_key, request.device_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Device deactivated. You can now activate on another device."})


# ─────────────────────────────────────────────
# USER DATA ROUTES (Firebase-backed)
# ─────────────────────────────────────────────

@app.route("/api/user/link-google", methods=["POST"])
@token_required
def link_google_account():
    """
    Links a Google UID to a license key.
    Called after user signs in with Google in the extension.
    """
    data = request.get_json()
    google_uid   = data.get("google_uid")
    google_email = data.get("google_email")

    if not google_uid:
        return jsonify({"success": False, "error": "Missing google_uid"}), 400

    if db_firestore:
        db_firestore.collection("users").document(google_uid).set({
            "license_key": request.license_key,
            "email": google_email,
            "linked_at": firestore.SERVER_TIMESTAMP,
            "plan": "basic"
        }, merge=True)

    return jsonify({"success": True})


@app.route("/api/user/save-session", methods=["POST"])
@token_required
def save_session_data():
    """
    Saves a child's AI interaction session to Firestore.
    """
    data = request.get_json()
    google_uid = data.get("google_uid")

    if not google_uid or not db_firestore:
        return jsonify({"success": False, "error": "Missing google_uid or Firebase not configured"}), 400

    session_data = {
        "license_key":       request.license_key,
        "timestamp":         firestore.SERVER_TIMESTAMP,
        "child_name":        data.get("child_name", "Child"),
        "duration_seconds":  data.get("duration_seconds", 0),
        "ai_interactions":   data.get("ai_interactions", []),
        "topics_explored":   data.get("topics_explored", []),
        "cognitive_score":   data.get("cognitive_score", 0),
        "words_learned":     data.get("words_learned", []),
        "questions_asked":   data.get("questions_asked", 0),
    }

    db_firestore.collection("users").document(google_uid)\
        .collection("sessions").add(session_data)

    return jsonify({"success": True})


@app.route("/api/user/data/<google_uid>", methods=["GET"])
@token_required
def get_user_data(google_uid):
    """Fetch all sessions for a user (for dashboard)."""
    if not db_firestore:
        return jsonify({"error": "Firebase not configured"}), 500

    sessions_ref = db_firestore.collection("users").document(google_uid)\
        .collection("sessions").order_by("timestamp", direction=firestore.Query.DESCENDING).limit(50)

    sessions = []
    for doc in sessions_ref.stream():
        s = doc.to_dict()
        # Convert Firestore timestamp to string
        if s.get("timestamp"):
            s["timestamp"] = s["timestamp"].isoformat()
        sessions.append(s)

    return jsonify({"success": True, "sessions": sessions})


# ─────────────────────────────────────────────
# ADMIN ROUTES (for your local license manager)
# ─────────────────────────────────────────────

ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-this-secret")

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.headers.get("X-Admin-Key") != ADMIN_KEY:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


@app.route("/api/admin/create-license", methods=["POST"])
@admin_required
def create_license():
    """Create a new license key (called from your local manager tool)."""
    data      = request.get_json()
    plan      = data.get("plan", "basic")
    max_devs  = {"basic": 1, "pro": 2, "family": 5}.get(plan, 1)
    email     = data.get("email", "")
    notes     = data.get("notes", "")
    days_valid = data.get("days_valid")  # None = lifetime

    # Generate key: WISE-XXXX-XXXX-XXXX
    parts = [secrets.token_hex(2).upper() for _ in range(3)]
    key   = f"WISE-{parts[0]}-{parts[1]}-{parts[2]}"

    expires = None
    if days_valid:
        expires = (datetime.utcnow() + timedelta(days=int(days_valid))).isoformat()

    conn = get_db()
    conn.execute(
        "INSERT INTO licenses (key, plan, max_devices, created_at, expires_at, email, notes) VALUES (?,?,?,?,?,?,?)",
        (key, plan, max_devs, datetime.utcnow().isoformat(), expires, email, notes)
    )
    conn.commit()
    conn.close()

    return jsonify({"success": True, "key": key, "plan": plan, "max_devices": max_devs, "expires_at": expires})


@app.route("/api/admin/revoke-license", methods=["POST"])
@admin_required
def revoke_license():
    key = request.get_json().get("license_key", "").upper()
    conn = get_db()
    conn.execute("UPDATE licenses SET status='revoked' WHERE key=?", (key,))
    conn.execute("UPDATE sessions SET revoked=1 WHERE license_key=?", (key,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/admin/licenses", methods=["GET"])
@admin_required
def list_licenses():
    conn = get_db()
    licenses = conn.execute("SELECT * FROM licenses ORDER BY created_at DESC").fetchall()
    result = []
    for lic in licenses:
        lic_dict = dict(lic)
        devices = conn.execute(
            "SELECT device_name, activated_at, last_seen FROM devices WHERE license_key=?", (lic["key"],)
        ).fetchall()
        lic_dict["devices"] = [dict(d) for d in devices]
        result.append(lic_dict)
    conn.close()
    return jsonify(result)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "time": datetime.utcnow().isoformat()})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5002))
    app.run(host="0.0.0.0", port=port, debug=False)
