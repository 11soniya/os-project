#!/usr/bin/env python3
"""
Secure File Management System - Full Stack (Single File)

- Flask backend
- HTML + CSS + JS frontend served from "/"
- Features:
  - Registration, Login
  - Password hashing (PBKDF2-HMAC-SHA256 + salt)
  - Two-factor auth (OTP)
  - File encryption (Fernet)
  - Access control + sharing
  - Threat detection:
      * "buffer overflow style" (huge files, long repeated chars)
      * simple malware keyword scan
"""

import os
import json
import base64
import hashlib
import secrets
import string
import time
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

from flask import Flask, request, jsonify, make_response

from cryptography.fernet import Fernet

# ---------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------

USER_DB_FILE = "users.json"
FILE_DB_FILE = "files.json"
STORAGE_DIR = "storage"
KEY_FILE = "encryption.key"

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB
SUSPICIOUS_PATTERNS = [
    "virus", "malware", "trojan", "worm",
    "rm -rf", "powershell", "cmd.exe", "shutdown -s",
    "format c:", "keylogger"
]

# Email Configuration (Update with your SMTP settings)
SMTP_SERVER = "smtp.gmail.com"  # Change to your SMTP server
SMTP_PORT = 587
SMTP_EMAIL = "your_email@gmail.com"  # Change to your email
SMTP_PASSWORD = "your_app_password"  # Change to your app password
EMAIL_ENABLED = False  # Set to True when you configure email settings

# In-memory for sessions and OTP
SESSIONS = {}     # token -> {username, created_at}
PENDING_OTPS = {} # username -> {otp, created_at, valid_for}

app = Flask(__name__)

# ---------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------

def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def ensure_environment():
    os.makedirs(STORAGE_DIR, exist_ok=True)
    if not os.path.exists(USER_DB_FILE):
        save_json(USER_DB_FILE, {})
    if not os.path.exists(FILE_DB_FILE):
        save_json(FILE_DB_FILE, {})
    if not os.exists(KEY_FILE):
        pass  # (We'll fix this below)

# Fix: correct os.path.exists usage
def ensure_environment():
    os.makedirs(STORAGE_DIR, exist_ok=True)
    if not os.path.exists(USER_DB_FILE):
        save_json(USER_DB_FILE, {})
    if not os.path.exists(FILE_DB_FILE):
        save_json(FILE_DB_FILE, {})
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)


def get_cipher():
    with open(KEY_FILE, "rb") as f:
        key = f.read()
    return Fernet(key)


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ---------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------

def hash_password(password: str, salt: str = None):
    if salt is None:
        salt = base64.b64encode(os.urandom(16)).decode("utf-8")
    pwd_bytes = password.encode("utf-8")
    salt_bytes = salt.encode("utf-8")
    pwd_hash = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt_bytes, 100_000)
    pwd_hash_b64 = base64.b64encode(pwd_hash).decode("utf-8")
    return salt, pwd_hash_b64


def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    _, new_hash = hash_password(password, salt)
    return secrets.compare_digest(new_hash, stored_hash)


def generate_otp(length: int = 6) -> str:
    digits = string.digits
    return "".join(secrets.choice(digits) for _ in range(length))


def send_otp_email(recipient_email: str, otp: str, username: str) -> bool:
    """
    Send OTP via email using SMTP.
    Returns True if email was sent successfully, False otherwise.
    """
    if not EMAIL_ENABLED:
        print(f"[Email Disabled] OTP for {username}: {otp}")
        return False
    
    try:
        # Create message
        msg = MIMEMultipart()
        msg['From'] = SMTP_EMAIL
        msg['To'] = recipient_email
        msg['Subject'] = "Your OTP for Secure File Management System"
        
        body = f"""
        Hello {username},
        
        Your One-Time Password (OTP) for login is: {otp}
        
        This OTP is valid for 2 minutes.
        
        If you did not request this OTP, please ignore this email.
        
        Best regards,
        Secure File Management System
        """
        
        msg.attach(MIMEText(body, 'plain'))
        
        # Connect to SMTP server and send email
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()
        
        print(f"[Email Sent] OTP sent to {recipient_email}")
        return True
        
    except Exception as e:
        print(f"[Email Error] Failed to send OTP: {str(e)}")
        return False


def create_session(username: str) -> str:
    token = base64.urlsafe_b64encode(os.urandom(24)).decode("utf-8").rstrip("=")
    SESSIONS[token] = {
        "username": username,
        "created_at": time.time()
    }
    return token


def get_user_by_token(token: str):
    if not token:
        return None
    info = SESSIONS.get(token)
    if not info:
        return None
    return info["username"]


# ---------------------------------------------------------------------
# Threat detection
# ---------------------------------------------------------------------

def detect_buffer_overflow_style(content: bytes) -> bool:
    if len(content) > MAX_FILE_SIZE_BYTES:
        return True

    try:
        decoded = content.decode("utf-8", errors="ignore")
    except Exception:
        decoded = ""

    if decoded:
        max_run = 1
        cur = 1
        for i in range(1, len(decoded)):
            if decoded[i] == decoded[i - 1]:
                cur += 1
                if cur > max_run:
                    max_run = cur
            else:
                cur = 1
        if max_run > 5000:
            return True
    return False


def detect_malware(content: bytes) -> bool:
    try:
        decoded = content.decode("utf-8", errors="ignore").lower()
    except Exception:
        decoded = ""
    for p in SUSPICIOUS_PATTERNS:
        if p in decoded:
            return True
    return False


def analyze_for_threats(content: bytes) -> dict:
    overflow = detect_buffer_overflow_style(content)
    malware = detect_malware(content)
    return {
        "buffer_overflow_suspected": overflow,
        "malware_suspected": malware,
        "any_threat": overflow or malware
    }

# ---------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------

def load_users():
    return load_json(USER_DB_FILE, {})


def save_users(users):
    save_json(USER_DB_FILE, users)


def load_files():
    return load_json(FILE_DB_FILE, {})


def save_files(files):
    save_json(FILE_DB_FILE, files)

# ---------------------------------------------------------------------
# API: Auth
# ---------------------------------------------------------------------

@app.post("/api/register")
def api_register():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    email = (data.get("email") or "").strip()

    if not username or not password or not email:
        return jsonify({"status": "error", "message": "Username, password, and email required"}), 400

    users = load_users()
    if username in users:
        return jsonify({"status": "error", "message": "Username already exists"}), 400

    salt, pwd_hash = hash_password(password)
    users[username] = {
        "salt": salt,
        "password_hash": pwd_hash,
        "email": email,
        "role": "user",
        "created_at": now_str()
    }
    save_users(users)
    return jsonify({"status": "ok", "message": "User registered successfully"})


@app.post("/api/login")
def api_login():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"status": "error", "message": "Username and password required"}), 400

    users = load_users()
    if username not in users:
        return jsonify({"status": "error", "message": "User does not exist"}), 400

    user = users[username]
    if not verify_password(password, user["salt"], user["password_hash"]):
        return jsonify({"status": "error", "message": "Incorrect password"}), 400

    # Generate OTP and store in memory
    otp = generate_otp()
    PENDING_OTPS[username] = {
        "otp": otp,
        "created_at": time.time(),
        "valid_for": 120  # seconds
    }

    # Send OTP via email
    user_email = user.get("email", "N/A")
    email_sent = send_otp_email(user_email, otp, username)
    
    # For demo, we return OTP in response so you can see it.
    # In production, remove debug_otp from response.
    return jsonify({
        "status": "otp_required",
        "message": f"OTP sent to {user_email}. Please check your email." if email_sent else f"OTP generated for {user_email}. (Email disabled)",
        "debug_otp": otp,  # Remove this in production
        "email": user_email,
        "email_sent": email_sent
    })


@app.post("/api/verify-otp")
def api_verify_otp():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    otp_input = (data.get("otp") or "").strip()

    if not username or not otp_input:
        return jsonify({"status": "error", "message": "Username and OTP required"}), 400

    record = PENDING_OTPS.get(username)
    if not record:
        return jsonify({"status": "error", "message": "No OTP pending for this user"}), 400

    if time.time() - record["created_at"] > record["valid_for"]:
        del PENDING_OTPS[username]
        return jsonify({"status": "error", "message": "OTP expired"}), 400

    if not secrets.compare_digest(otp_input, record["otp"]):
        return jsonify({"status": "error", "message": "Incorrect OTP"}), 400

    # Success: delete OTP and create session
    del PENDING_OTPS[username]
    token = create_session(username)
    return jsonify({
        "status": "ok",
        "message": "Login successful",
        "token": token,
        "username": username
    })

# ---------------------------------------------------------------------
# API: Files
# ---------------------------------------------------------------------

def require_auth():
    token = request.headers.get("X-Auth-Token") or ""
    username = get_user_by_token(token)
    if not username:
        return None, (jsonify({"status": "error", "message": "Unauthorized"}), 401)
    return username, None


@app.get("/api/files")
def api_list_files():
    username, err = require_auth()
    if err:
        return err

    files = load_files()
    accessible = []
    for fid, meta in files.items():
        if meta["owner"] == username or username in meta.get("shared_with", []):
            accessible.append({
                "file_id": fid,
                "original_name": meta["original_name"],
                "owner": meta["owner"],
                "threat_any": meta["threat_analysis"]["any_threat"]
            })

    return jsonify({"status": "ok", "files": accessible})


@app.post("/api/upload")
def api_upload():
    username, err = require_auth()
    if err:
        return err

    cipher = get_cipher()
    files = load_files()

    # multipart/form-data
    file = request.files.get("file")
    text_content = request.form.get("textContent") or ""
    text_filename = request.form.get("textFilename") or "textfile.txt"

    if file and file.filename:
        content = file.read()
        original_name = file.filename
    elif text_content.strip():
        content = text_content.encode("utf-8")
        original_name = text_filename
    else:
        return jsonify({"status": "error", "message": "No file or text content provided"}), 400

    threats = analyze_for_threats(content)
    encrypted = cipher.encrypt(content)

    file_id = base64.urlsafe_b64encode(os.urandom(9)).decode("utf-8").rstrip("=")
    storage_path = os.path.join(STORAGE_DIR, f"{file_id}.bin")

    with open(storage_path, "wb") as f:
        f.write(encrypted)

    size_bytes = len(content)
    sha256_hash = hashlib.sha256(content).hexdigest()

    files[file_id] = {
        "owner": username,
        "original_name": original_name,
        "storage_path": storage_path,
        "created_at": now_str(),
        "last_accessed": None,
        "size_bytes": size_bytes,
        "sha256": sha256_hash,
        "shared_with": [],
        "threat_analysis": threats
    }
    save_files(files)

    return jsonify({
        "status": "ok",
        "file_id": file_id,
        "suspicious": threats["any_threat"],
        "message": "Stored but marked suspicious" if threats["any_threat"] else "Stored securely"
    })


@app.get("/api/file/<file_id>")
def api_read_file(file_id):
    username, err = require_auth()
    if err:
        return err

    files = load_files()
    meta = files.get(file_id)
    if not meta:
        return jsonify({"status": "error", "message": "File not found"}), 404

    if not (meta["owner"] == username or username in meta["shared_with"]):
        return jsonify({"status": "error", "message": "Access denied"}), 403

    if meta["threat_analysis"]["any_threat"]:
        return jsonify({"status": "error", "message": "File marked suspicious; cannot be opened"}), 403

    cipher = get_cipher()
    with open(meta["storage_path"], "rb") as f:
        encrypted = f.read()
    decrypted = cipher.decrypt(encrypted)
    content_str = decrypted.decode("utf-8", errors="ignore")

    files[file_id]["last_accessed"] = now_str()
    save_files(files)

    return jsonify({"status": "ok", "content": content_str})


@app.post("/api/file/<file_id>/share")
def api_share_file(file_id):
    username, err = require_auth()
    if err:
        return err

    data = request.get_json(force=True, silent=True) or {}
    target_user = (data.get("target_user") or "").strip()
    if not target_user:
        return jsonify({"status": "error", "message": "Target user required"}), 400

    users = load_users()
    if target_user not in users:
        return jsonify({"status": "error", "message": "Target user does not exist"}), 400

    files = load_files()
    meta = files.get(file_id)
    if not meta:
        return jsonify({"status": "error", "message": "File not found"}), 404

    if meta["owner"] != username:
        return jsonify({"status": "error", "message": "Only owner can share"}), 403

    if target_user == username:
        return jsonify({"status": "error", "message": "You already own this file"}), 400

    if target_user not in meta["shared_with"]:
        meta["shared_with"].append(target_user)
        files[file_id] = meta
        save_files(files)

    return jsonify({"status": "ok", "message": f"File shared with {target_user}"})


@app.get("/api/file/<file_id>/meta")
def api_file_meta(file_id):
    username, err = require_auth()
    if err:
        return err

    files = load_files()
    meta = files.get(file_id)
    if not meta:
        return jsonify({"status": "error", "message": "File not found"}), 404

    if not (meta["owner"] == username or username in meta["shared_with"]):
        return jsonify({"status": "error", "message": "Access denied"}), 403

    ta = meta["threat_analysis"]

    return jsonify({
        "status": "ok",
        "metadata": {
            "file_id": file_id,
            "original_name": meta["original_name"],
            "owner": meta["owner"],
            "shared_with": meta["shared_with"],
            "created_at": meta["created_at"],
            "last_accessed": meta["last_accessed"],
            "size_bytes": meta["size_bytes"],
            "sha256": meta["sha256"],
            "storage_path": meta["storage_path"],
            "threat_analysis": ta
        }
    })

# ---------------------------------------------------------------------
# Frontend: Single HTML page
# ---------------------------------------------------------------------

INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure File Management System</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #101820;
            color: #fff;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            padding: 20px;
        }
        .card {
            display: none;
            width: 550px;
            max-width: 90vw;
            background: #1c1f26;
            padding: 40px;
            border-radius: 15px;
            text-align: center;
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.5),
                        0 0 30px rgba(79, 195, 247, 0.4),
                        0 0 60px rgba(79, 195, 247, 0.2);
            border: 2px solid rgba(79, 195, 247, 0.3);
            animation: glow 2s ease-in-out infinite alternate;
        }
        @keyframes glow {
            from {
                box-shadow: 0 10px 40px rgba(0, 0, 0, 0.5),
                            0 0 20px rgba(79, 195, 247, 0.3),
                            0 0 40px rgba(79, 195, 247, 0.2);
            }
            to {
                box-shadow: 0 10px 40px rgba(0, 0, 0, 0.5),
                            0 0 40px rgba(79, 195, 247, 0.6),
                            0 0 80px rgba(79, 195, 247, 0.4);
            }
        }
        .visible {
            display: block;
        }
        input, textarea, select {
            width: 90%;
            padding: 12px;
            margin: 10px 0;
            border-radius: 8px;
            border: none;
            font-size: 14px;
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        input:hover, textarea:hover, select:hover {
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(79, 195, 247, 0.3);
        }
        input:focus, textarea:focus, select:focus {
            outline: 2px solid #4fc3f7;
            transform: translateY(-2px);
        }
        textarea {
            height: 120px;
        }
        button {
            padding: 12px 24px;
            background: #4fc3f7;
            border: none;
            border-radius: 8px;
            margin-top: 10px;
            margin-left: 5px;
            margin-right: 5px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 600;
            transition: all 0.3s ease;
            color: #fff;
        }
        button:hover {
            background: #29b6f6;
            transform: translateY(-3px);
            box-shadow: 0 6px 20px rgba(79, 195, 247, 0.4);
        }
        button:active {
            transform: translateY(-1px);
        }
        button.logout {
            background: #ff5252;
        }
        button.logout:hover {
            background: #ff1744;
            box-shadow: 0 6px 20px rgba(255, 82, 82, 0.4);
        }
        button.back {
            background: #757575;
        }
        button.back:hover {
            background: #616161;
            box-shadow: 0 6px 20px rgba(117, 117, 117, 0.4);
        }
        .link {
            color: #4fc3f7;
            cursor: pointer;
            transition: all 0.2s ease;
            text-decoration: underline;
        }
        .link:hover {
            color: #29b6f6;
            text-shadow: 0 0 8px rgba(79, 195, 247, 0.6);
        }
        pre {
            background: #00000080;
            padding: 15px;
            text-align: left;
            white-space: pre-wrap;
            border-radius: 8px;
            max-height: 250px;
            overflow-y: auto;
            transition: box-shadow 0.2s ease;
        }
        pre:hover {
            box-shadow: 0 4px 12px rgba(79, 195, 247, 0.2);
        }
        .msg {
            margin-top: 6px;
            font-size: 0.9rem;
            color: #ffcc80;
        }
        input[type="file"] {
            cursor: pointer;
            padding: 10px;
        }
        input[type="file"]:hover {
            background: #e3f2fd;
        }
    </style>
</head>
<body>
<div id="container">

    <!-- Login -->
    <div id="login-box" class="card visible">
        <h2>Login</h2>
        <input type="text" id="login-username" placeholder="Username">
        <input type="password" id="login-password" placeholder="Password">
        <button onclick="login()">Login</button>
        <p>Don’t have an account? <span class="link" onclick="showRegister()">Register</span></p>
        <div id="login-msg" class="msg"></div>
    </div>

    <!-- OTP -->
    <div id="otp-box" class="card">
        <h2>Two-Factor Authentication</h2>
        <p>Enter the OTP sent to your registered contact.</p>
        <input type="text" id="otp-input" placeholder="Enter OTP">
        <button onclick="verifyOtp()">Verify OTP</button>
        <p class="msg" id="otp-debug"></p>
        <button class="back" onclick="showLogin()">Back</button>
        <div id="otp-msg" class="msg"></div>
    </div>

    <!-- Register -->
    <div id="register-box" class="card">
        <h2>Register</h2>
        <input type="text" id="reg-username" placeholder="Username">
        <input type="email" id="reg-email" placeholder="Email">
        <input type="password" id="reg-password" placeholder="Password">
        <button onclick="registerUser()">Register</button>
        <p>Already have an account? <span class="link" onclick="showLogin()">Login</span></p>
        <div id="reg-msg" class="msg"></div>
    </div>

    <!-- Dashboard -->
    <div id="dashboard" class="card">
        <h2 id="welcome"></h2>
        <button onclick="showUpload()">Upload / Create File</button>
        <button onclick="showRead()">Read File</button>
        <button onclick="showShare()">Share File</button>
        <button onclick="showMetadata()">View Metadata</button>
        <button class="logout" onclick="logout()">Logout</button>
        <div id="dash-msg" class="msg"></div>
    </div>

    <!-- Upload -->
    <div id="upload-box" class="card">
        <h2>Upload or Create File</h2>
        <input type="file" id="upload-file"><br><br>
        <input type="text" id="text-filename" placeholder="Text filename (for created text)" value="notes.txt">
        <textarea id="create-text" placeholder="Or type content here..."></textarea><br>
        <button onclick="uploadFile()">Submit</button>
        <button class="back" onclick="showDashboard()">Back</button>
        <div id="upload-msg" class="msg"></div>
    </div>

    <!-- Read -->
    <div id="read-box" class="card">
        <h2>Read File</h2>
        <select id="read-select"></select><br><br>
        <button onclick="readFile()">Read</button>
        <button class="back" onclick="showDashboard()">Back</button>
        <pre id="read-output"></pre>
        <div id="read-msg" class="msg"></div>
    </div>

    <!-- Share -->
    <div id="share-box" class="card">
        <h2>Share File</h2>
        <select id="share-select"></select><br><br>
        <input type="text" id="share-user" placeholder="Enter username to share with">
        <button onclick="shareFile()">Share</button>
        <button class="back" onclick="showDashboard()">Back</button>
        <div id="share-msg" class="msg"></div>
    </div>

    <!-- Metadata -->
    <div id="meta-box" class="card">
        <h2>File Metadata</h2>
        <select id="meta-select"></select><br><br>
        <button onclick="viewMetadata()">View Metadata</button>
        <button class="back" onclick="showDashboard()">Back</button>
        <pre id="meta-output"></pre>
        <div id="meta-msg" class="msg"></div>
    </div>

</div>

<script>
let authToken = null;
let currentUser = null;
let pendingUser = null;

// Basic helpers
function hideAll() {
    document.querySelectorAll(".card").forEach(c => c.classList.remove("visible"));
}
function showLogin() { hideAll(); document.getElementById("login-box").classList.add("visible"); clearMsgs(); }
function showRegister() { hideAll(); document.getElementById("register-box").classList.add("visible"); clearMsgs(); }
function showDashboard() { hideAll(); document.getElementById("dashboard").classList.add("visible"); clearMsgs(); }
function showUpload() { hideAll(); document.getElementById("upload-box").classList.add("visible"); clearMsgs(); }
function showRead() { hideAll(); document.getElementById("read-box").classList.add("visible"); clearMsgs(); loadFilesIntoSelects(); }
function showShare() { hideAll(); document.getElementById("share-box").classList.add("visible"); clearMsgs(); loadFilesIntoSelects(); }
function showMetadata() { hideAll(); document.getElementById("meta-box").classList.add("visible"); clearMsgs(); loadFilesIntoSelects(); }
function showOtpBox() { hideAll(); document.getElementById("otp-box").classList.add("visible"); clearMsgs(); }

function clearMsgs() {
    ["login-msg","reg-msg","dash-msg","upload-msg","read-msg","share-msg","meta-msg","otp-msg"].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.textContent = "";
    });
}

// Register
function registerUser() {
    const u = document.getElementById("reg-username").value.trim();
    const e = document.getElementById("reg-email").value.trim();
    const p = document.getElementById("reg-password").value;

    if (!u || !e || !p) {
        document.getElementById("reg-msg").textContent = "Fill all fields.";
        return;
    }

    fetch("/api/register", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({username: u, email: e, password: p})
    }).then(r => r.json()).then(data => {
        if (data.status === "ok") {
            document.getElementById("reg-msg").textContent = data.message;
            setTimeout(showLogin, 800);
        } else {
            document.getElementById("reg-msg").textContent = data.message || "Error";
        }
    }).catch(() => {
        document.getElementById("reg-msg").textContent = "Network error.";
    });
}

// Login -> OTP
function login() {
    const u = document.getElementById("login-username").value.trim();
    const p = document.getElementById("login-password").value;

    if (!u || !p) {
        document.getElementById("login-msg").textContent = "Enter username & password.";
        return;
    }

    fetch("/api/login", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({username: u, password: p})
    }).then(r => r.json()).then(data => {
        if (data.status === "otp_required") {
            pendingUser = u;
            const emailInfo = data.email ? " (Sent to: " + data.email + ")" : "";
            document.getElementById("otp-debug").textContent = "Demo OTP" + emailInfo + ": " + (data.debug_otp || "");
            showOtpBox();
        } else {
            document.getElementById("login-msg").textContent = data.message || "Login failed.";
        }
    }).catch(() => {
        document.getElementById("login-msg").textContent = "Network error.";
    });
}

// Verify OTP
function verifyOtp() {
    const otp = document.getElementById("otp-input").value.trim();
    if (!pendingUser || !otp) {
        document.getElementById("otp-msg").textContent = "Enter OTP.";
        return;
    }

    fetch("/api/verify-otp", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({username: pendingUser, otp: otp})
    }).then(r => r.json()).then(data => {
        if (data.status === "ok") {
            authToken = data.token;
            currentUser = data.username;
            document.getElementById("welcome").textContent = "Welcome, " + currentUser;
            pendingUser = null;
            document.getElementById("otp-input").value = "";
            showDashboard();
        } else {
            document.getElementById("otp-msg").textContent = data.message || "OTP failed.";
        }
    }).catch(() => {
        document.getElementById("otp-msg").textContent = "Network error.";
    });
}

// Logout
function logout() {
    authToken = null;
    currentUser = null;
    pendingUser = null;
    showLogin();
}

// Fetch accessible files
function loadFilesIntoSelects() {
    if (!authToken) return;
    fetch("/api/files", {
        headers: {"X-Auth-Token": authToken}
    }).then(r => r.json()).then(data => {
        if (data.status !== "ok") {
            document.getElementById("dash-msg").textContent = data.message || "Error loading files.";
            return;
        }
        const files = data.files || [];
        const selects = ["read-select","share-select","meta-select"].map(id => document.getElementById(id));
        selects.forEach(sel => { if (sel) sel.innerHTML = ""; });

        files.forEach(f => {
            const label = f.original_name + " [ID: " + f.file_id + "]" + (f.threat_any ? " (SUSPICIOUS)" : "");
            selects.forEach(sel => {
                if (sel) {
                    const opt = document.createElement("option");
                    opt.value = f.file_id;
                    opt.textContent = label;
                    sel.appendChild(opt);
                }
            });
        });
    }).catch(() => {
        document.getElementById("dash-msg").textContent = "Network error fetching files.";
    });
}

// Upload or create file
function uploadFile() {
    if (!authToken) return;

    const fileInput = document.getElementById("upload-file");
    const textContent = document.getElementById("create-text").value;
    const textFilename = document.getElementById("text-filename").value || "notes.txt";

    const formData = new FormData();
    if (fileInput.files.length > 0) {
        formData.append("file", fileInput.files[0]);
    }
    formData.append("textContent", textContent);
    formData.append("textFilename", textFilename);

    fetch("/api/upload", {
        method: "POST",
        headers: {"X-Auth-Token": authToken},
        body: formData
    }).then(r => r.json()).then(data => {
        if (data.status === "ok") {
            document.getElementById("upload-msg").textContent = data.message + " (File ID: " + data.file_id + ")";
            fileInput.value = "";
            document.getElementById("create-text").value = "";
            loadFilesIntoSelects();
        } else {
            document.getElementById("upload-msg").textContent = data.message || "Upload failed.";
        }
    }).catch(() => {
        document.getElementById("upload-msg").textContent = "Network error.";
    });
}

// Read file
function readFile() {
    if (!authToken) return;
    const sel = document.getElementById("read-select");
    const fid = sel.value;
    if (!fid) {
        document.getElementById("read-msg").textContent = "No file selected.";
        return;
    }

    fetch("/api/file/" + encodeURIComponent(fid), {
        headers: {"X-Auth-Token": authToken}
    }).then(r => r.json()).then(data => {
        if (data.status === "ok") {
            document.getElementById("read-output").textContent = data.content;
        } else {
            document.getElementById("read-output").textContent = "";
            document.getElementById("read-msg").textContent = data.message || "Could not read file.";
        }
    }).catch(() => {
        document.getElementById("read-msg").textContent = "Network error.";
    });
}

// Share file
function shareFile() {
    if (!authToken) return;
    const sel = document.getElementById("share-select");
    const fid = sel.value;
    const target = document.getElementById("share-user").value.trim();
    if (!fid || !target) {
        document.getElementById("share-msg").textContent = "Select file and enter username.";
        return;
    }

    fetch("/api/file/" + encodeURIComponent(fid) + "/share", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Auth-Token": authToken},
        body: JSON.stringify({target_user: target})
    }).then(r => r.json()).then(data => {
        document.getElementById("share-msg").textContent = data.message || "Share action done.";
        document.getElementById("share-user").value = "";
    }).catch(() => {
        document.getElementById("share-msg").textContent = "Network error.";
    });
}

// View metadata
function viewMetadata() {
    if (!authToken) return;
    const sel = document.getElementById("meta-select");
    const fid = sel.value;
    if (!fid) {
        document.getElementById("meta-msg").textContent = "Select a file.";
        return;
    }

    fetch("/api/file/" + encodeURIComponent(fid) + "/meta", {
        headers: {"X-Auth-Token": authToken}
    }).then(r => r.json()).then(data => {
        if (data.status === "ok") {
            const m = data.metadata;
            const ta = m.threat_analysis;
            const txt = [
                "File ID        : " + m.file_id,
                "Original Name  : " + m.original_name,
                "Owner          : " + m.owner,
                "Shared With    : " + (m.shared_with.length ? m.shared_with.join(", ") : "None"),
                "Created At     : " + m.created_at,
                "Last Accessed  : " + (m.last_accessed || "Never"),
                "Size (bytes)   : " + m.size_bytes,
                "SHA256         : " + m.sha256,
                "",
                "Threat Analysis:",
                "  - Buffer overflow suspected: " + ta.buffer_overflow_suspected,
                "  - Malware suspected        : " + ta.malware_suspected,
                "  - Any threat               : " + ta.any_threat
            ].join("\\n");
            document.getElementById("meta-output").textContent = txt;
        } else {
            document.getElementById("meta-output").textContent = "";
            document.getElementById("meta-msg").textContent = data.message || "Error fetching metadata.";
        }
    }).catch(() => {
        document.getElementById("meta-msg").textContent = "Network error.";
    });
}
</script>

</body>
</html>
"""

@app.get("/")
def index():
    resp = make_response(INDEX_HTML)
    resp.headers["Content-Type"] = "text/html"
    return resp

# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------

if __name__ == "__main__":
    ensure_environment()
    # debug=True for development; change to False for submission
    app.run(debug=True)
