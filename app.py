import asyncio
import json
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from os import environ

from dotenv import load_dotenv
from flask import Flask, g, jsonify, render_template, request, session
from werkzeug.middleware.proxy_fix import ProxyFix

from service import get_copilot_service, clear_copilot_service


load_dotenv()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)


# ---------------------------------------------------------------------
# App / Security Config
# ---------------------------------------------------------------------

app.secret_key = environ.get("FLASK_SECRET_KEY")
if not app.secret_key:
    raise ValueError("FLASK_SECRET_KEY is required")

DEBUG_MODE = environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
app.config["DEBUG"] = DEBUG_MODE

SESSION_TIMEOUT = timedelta(minutes=int(environ.get("SESSION_TIMEOUT_MINUTES", "10")))

LOG_DIR = environ.get("LOG_DIR", "logs")
CHAT_DIR = environ.get("CHAT_DIR", "chats")
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(CHAT_DIR, exist_ok=True)

LOG_LEVEL = environ.get("LOG_LEVEL", "INFO").upper()
LOG_FILE = os.path.join(LOG_DIR, environ.get("LOG_FILE", "app.log"))

USER_COOKIE_NAME = "user_id"
USER_COOKIE_MAX_AGE = 30 * 24 * 60 * 60  # 30 days

SESSION_SECURE = environ.get(
    "SESSION_COOKIE_SECURE",
    "false" if DEBUG_MODE else "true"
).lower() in ("1", "true", "yes")

# Important for WordPress iframe:
# - If chatbot is embedded from azurewebsites.net inside arpatech.com, use COOKIE_SAMESITE=None.
# - If chatbot is on chatbot.arpatech.com and WordPress is on www.arpatech.com, Lax usually works.
COOKIE_SAMESITE_RAW = environ.get("COOKIE_SAMESITE", "Lax").strip().lower()
if COOKIE_SAMESITE_RAW == "none":
    COOKIE_SAMESITE = "None"
elif COOKIE_SAMESITE_RAW == "strict":
    COOKIE_SAMESITE = "Strict"
else:
    COOKIE_SAMESITE = "Lax"

app.config.update(
    SESSION_COOKIE_SAMESITE=COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE=SESSION_SECURE,
    SESSION_COOKIE_HTTPONLY=True,
    PERMANENT_SESSION_LIFETIME=86400,
    PREFERRED_URL_SCHEME="https",
)

# Add your WordPress domains through env:
# ALLOWED_FRAME_ANCESTORS='self' https://arpatech.com https://www.arpatech.com
ALLOWED_FRAME_ANCESTORS = environ.get(
    "ALLOWED_FRAME_ANCESTORS",
    "'self'"
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------

def configure_logging():
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(LOG_LEVEL)

    # Prevent duplicate handlers on reload / gunicorn workers
    if not any(isinstance(handler, RotatingFileHandler) for handler in root_logger.handlers):
        file_handler = RotatingFileHandler(
            LOG_FILE,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        file_handler.setLevel(LOG_LEVEL)
        root_logger.addHandler(file_handler)

    if not any(isinstance(handler, logging.StreamHandler) for handler in root_logger.handlers):
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.setLevel(LOG_LEVEL)
        root_logger.addHandler(console_handler)

    logger.setLevel(LOG_LEVEL)


configure_logging()


# ---------------------------------------------------------------------
# Security Headers / Cookies
# ---------------------------------------------------------------------

@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"

    # Do NOT use X-Frame-Options DENY because WordPress iframe will be blocked.
    response.headers.pop("X-Frame-Options", None)

    # This allows only your approved WordPress/domain pages to embed the chatbot.
    response.headers["Content-Security-Policy"] = (
        f"frame-ancestors {ALLOWED_FRAME_ANCESTORS};"
    )

    response.headers["Referrer-Policy"] = "no-referrer-when-downgrade"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=()"

    if SESSION_SECURE:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    user_id = get_user_id()
    response.set_cookie(
        USER_COOKIE_NAME,
        user_id,
        max_age=USER_COOKIE_MAX_AGE,
        httponly=True,
        secure=SESSION_SECURE,
        samesite=COOKIE_SAMESITE,
    )

    return response


# ---------------------------------------------------------------------
# User / Chat History Helpers
# ---------------------------------------------------------------------

def get_user_id():
    if hasattr(g, "user_id"):
        return g.user_id

    user_id = request.cookies.get(USER_COOKIE_NAME)

    if not user_id:
        user_id = str(uuid.uuid4())

    g.user_id = user_id
    return user_id


def session_history_file(user_id):
    safe_user_id = re.sub(r"[^a-zA-Z0-9_-]", "", user_id)
    return os.path.join(CHAT_DIR, f"{safe_user_id}.txt")


def append_chat_message(user_id, role, message):
    file_path = session_history_file(user_id)

    payload = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "role": role,
        "message": message,
    }

    with open(file_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")


def load_chat_history(user_id, limit=20, start_after=0):
    file_path = session_history_file(user_id)

    if not os.path.exists(file_path):
        return []

    entries = []

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()

            if not line:
                continue

            try:
                payload = json.loads(line)
                entries.append({
                    "role": payload.get("role", "agent"),
                    "message": remove_citations(payload.get("message", "")),
                })
            except ValueError:
                parsed = parse_legacy_log_line(line)
                if parsed:
                    entries.append(parsed)

    entries = entries[start_after:]

    if len(entries) <= limit:
        return entries

    return entries[-limit:]


def count_chat_messages(user_id):
    file_path = session_history_file(user_id)

    if not os.path.exists(file_path):
        return 0

    with open(file_path, "r", encoding="utf-8") as f:
        return sum(1 for _ in f)


def parse_legacy_log_line(line):
    try:
        if line.startswith("["):
            parts = line.split("] ")

            if len(parts) >= 3:
                role_part = parts[1].strip("[] ")
                message_part = "] ".join(parts[2:])

                return {
                    "role": role_part.lower(),
                    "message": remove_citations(message_part),
                }
    except Exception:
        pass

    return None


# ---------------------------------------------------------------------
# Session State
# ---------------------------------------------------------------------

def is_session_active():
    last_active = session.get("last_active")

    if last_active is None:
        return False

    now = datetime.now(timezone.utc)
    last_active_dt = datetime.fromtimestamp(last_active, tz=timezone.utc)

    return now - last_active_dt <= SESSION_TIMEOUT


def ensure_session_state():
    session.permanent = True

    active = is_session_active()

    if not active:
        session["last_active"] = None
        session["chat_cleared"] = False
        session["clear_index"] = 0

    session.setdefault("chat_cleared", False)
    session.setdefault("clear_index", 0)

    return active


# ---------------------------------------------------------------------
# Text Formatting Helpers
# ---------------------------------------------------------------------

def remove_citations(text: str) -> str:
    """Remove citations and citation references from Copilot responses."""
    if not text:
        return text

    # Remove citation definitions like [1]: cite:1 "Citation-1" or [1]: https://...
    text = re.sub(r"\[\s*\d+\s*\]:.*(?:\r?\n|$)", "", text, flags=re.MULTILINE)

    # Remove inline citation references like [1], [2], [123]
    text = re.sub(r"\[\s*\d+\s*\]", "", text)

    # Collapse extra whitespace
    text = re.sub(r"\s{2,}", " ", text)

    return text.strip()


def format_as_paragraphs(text: str) -> str:
    """Format text into clean paragraphs for frontend rendering."""
    if not text:
        return text

    paragraphs = re.split(r"\n\s*\n", text)

    formatted_paragraphs = []

    for paragraph in paragraphs:
        paragraph = paragraph.replace("\n", " ")
        paragraph = re.sub(r"\s{2,}", " ", paragraph).strip()

        if paragraph:
            formatted_paragraphs.append(paragraph)

    return "\n\n".join(formatted_paragraphs)


def is_invalid_email_like_input(message: str) -> bool:
    """
    If user input looks like an email but is invalid,
    block it before sending to Copilot.
    """
    email_like = "@" in message and len(message) <= 254

    if not email_like:
        return False

    email_pattern = (
        r"^[A-Za-z0-9][A-Za-z0-9._%+-]*@"
        r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$"
    )

    return re.match(email_pattern, message) is None


# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------

@app.route("/", methods=["GET"])
def chat_ui():
    get_user_id()
    return render_template("index.html")


@app.route("/health", methods=["GET"])
def health():
    """
    Lightweight health check for Azure App Service.
    Does not trigger Copilot authentication.
    """
    return jsonify({
        "status": "ok",
        "debug": DEBUG_MODE,
    })


@app.route("/init", methods=["POST"])
def init():
    try:
        user_id = get_user_id()
        active = ensure_session_state()

        cleared = session.get("chat_cleared", False)
        clear_index = session.get("clear_index", 0)

        history = []

        if not cleared:
            history = load_chat_history(
                user_id,
                limit=20,
                start_after=clear_index,
            )

        response = None

        if not history and not cleared:
            # Lazy auth happens here only when chatbot is actually opened.
            copilot_service = get_copilot_service(user_id)

            response = asyncio.run(copilot_service.get_initial_greeting())
            response = remove_citations(response)
            response = format_as_paragraphs(response)

            append_chat_message(user_id, "agent", response)

            history = [{
                "role": "agent",
                "message": response,
            }]

        return jsonify({
            "response": response,
            "user_id": user_id,
            "history": history,
            "cleared": cleared,
            "active_session": active,
        })

    except Exception:
        logger.exception("[Init] Error")
        return jsonify({
            "error": "Failed to initialize chatbot."
        }), 500


@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(silent=True)
    user_message = data.get("message") if isinstance(data, dict) else None

    if not user_message or not user_message.strip():
        return jsonify({
            "error": "Message is required."
        }), 400

    user_message = user_message.strip()

    try:
        user_id = get_user_id()

        now = datetime.now(timezone.utc)
        session["last_active"] = now.timestamp()
        session["chat_cleared"] = False

        append_chat_message(user_id, "user", user_message)

        if is_invalid_email_like_input(user_message):
            response = "Please enter a valid email."
            response = remove_citations(response)
            response = format_as_paragraphs(response)

            append_chat_message(user_id, "agent", response)

            return jsonify({
                "response": response,
                "history": [],
            })

        # Lazy auth + per-user Copilot service.
        copilot_service = get_copilot_service(user_id)

        response = asyncio.run(copilot_service.send_message(user_message))
        response = remove_citations(response)
        response = format_as_paragraphs(response)

        append_chat_message(user_id, "agent", response)

        return jsonify({
            "response": response,
            "history": [],
        })

    except Exception:
        logger.exception("[Chat] Error")
        return jsonify({
            "error": "Failed to get chatbot response."
        }), 500


@app.route("/reset", methods=["POST"])
def reset():
    try:
        user_id = get_user_id()

        session["chat_cleared"] = True
        session["clear_index"] = count_chat_messages(user_id)

        # Important: clear backend Copilot conversation/service for this user too.
        clear_copilot_service(user_id)

        return jsonify({
            "message": "Chat history cleared.",
            "cleared": True,
        })

    except Exception:
        logger.exception("[Reset] Error")
        return jsonify({
            "error": "Failed to reset chat."
        }), 500


# ---------------------------------------------------------------------
# Local Development Entry
# ---------------------------------------------------------------------

if __name__ == "__main__":
    host = environ.get("HOST", "0.0.0.0")
    port = int(environ.get("PORT", "5000"))

    app.run(
        host=host,
        port=port,
        debug=DEBUG_MODE,
    )