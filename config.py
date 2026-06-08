"""
config.py — Application configuration
Loads all sensitive settings from environment variables (.env file).
Never hardcode secrets directly in source code.
"""

import os
from datetime import timedelta
from dotenv import load_dotenv

# Load variables from .env file into the environment
load_dotenv()


class Config:
    # ── Core Security ────────────────────────────────────────────────────────
    # Used to sign session cookies and CSRF tokens — must be long and random
    SECRET_KEY = os.environ.get("SECRET_KEY", "fallback-dev-key-change-in-production")

    # ── Database ─────────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///plagiarism_portal.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False  # Suppress unnecessary SQLAlchemy warnings

    # ── File Uploads ─────────────────────────────────────────────────────────
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024))  # 5MB max
    ALLOWED_EXTENSIONS = {"pdf", "docx", "txt"}  # Whitelist — only these file types accepted

    # ── Session Security ─────────────────────────────────────────────────────
    SESSION_COOKIE_HTTPONLY = True    # JS cannot access session cookie (prevents XSS theft)
    SESSION_COOKIE_SAMESITE = "Lax"  # Mitigates CSRF via cross-origin requests
    SESSION_COOKIE_SECURE = False     # Set True in production (requires HTTPS)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # Auto-expire after 30min inactivity

    # ── JWT (API Authentication) ──────────────────────────────────────────────
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "fallback-jwt-key-change-in-production")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)  # API tokens expire after 1 hour

    # ── WTForms CSRF Protection ───────────────────────────────────────────────
    WTF_CSRF_ENABLED = True           # Enable CSRF tokens on all forms
    WTF_CSRF_TIME_LIMIT = 3600        # CSRF token valid for 1 hour
