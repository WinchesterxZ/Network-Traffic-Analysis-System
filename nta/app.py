"""Flask application factory.

Security defaults:
  * binds to 127.0.0.1 unless NTA_HOST says otherwise;
  * a non-local bind requires NTA_AUTH_TOKEN (login page / Bearer);
  * CSRF token required on state-changing API calls;
  * captured packet content is escaped by the frontend (textContent)
    and redacted at parse time, so stored XSS via packet fields is
    not possible through the normal UI paths.
"""
from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

from flask import (Flask, jsonify, redirect, render_template, request,
                   session, url_for)

from . import config as app_config
from .context import AppContext
from .routes.api import api
from .routes.pages import pages

WEB_DIR = Path(__file__).parent / "web"
PUBLIC_ENDPOINTS = {"login", "static", "api.health"}


def _secret_key(data_dir: Path) -> str:
    env = os.environ.get("NTA_SECRET_KEY")
    if env:
        return env
    key_file = data_dir / ".secret_key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    key = secrets.token_hex(32)
    key_file.write_text(key, encoding="utf-8")
    try:
        key_file.chmod(0o600)
    except OSError:
        pass
    return key


def create_app(context: AppContext | None = None) -> Flask:
    context = context or AppContext()
    app = Flask(__name__, template_folder=str(WEB_DIR / "templates"),
                static_folder=str(WEB_DIR / "static"),
                static_url_path="/static")
    app.config.update(
        SECRET_KEY=_secret_key(context.data_dir),
        MAX_CONTENT_LENGTH=51 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        JSON_SORT_KEYS=False,
    )
    app.extensions["nta"] = context
    app.register_blueprint(pages)
    app.register_blueprint(api)

    @app.before_request
    def _security():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(16)
        token = app_config.auth_token()
        bearer = request.headers.get("Authorization", "")
        bearer_ok = bool(token) and hmac.compare_digest(
            bearer.encode(), f"Bearer {token}".encode())
        if token and request.endpoint not in PUBLIC_ENDPOINTS \
                and not session.get("authenticated") and not bearer_ok:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login", next=request.path))
        if request.method in ("POST", "PUT", "PATCH", "DELETE") \
                and request.path.startswith("/api/") and not bearer_ok:
            sent = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(sent.encode(),
                                       session.get("csrf_token", "").encode()):
                return jsonify({"error": "Missing or invalid CSRF token. "
                                         "Reload the page and try again."}), 403
        return None

    @app.after_request
    def _headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'")
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        token = app_config.auth_token()
        if not token:
            return redirect(url_for("pages.overview"))
        error = ""
        if request.method == "POST":
            supplied = request.form.get("token", "")
            if hmac.compare_digest(supplied.encode(), token.encode()):
                session["authenticated"] = True
                session["csrf_token"] = secrets.token_hex(16)
                next_path = request.args.get("next", "")
                if (next_path.startswith("/") and not next_path.startswith("//")
                        and "\\" not in next_path and next_path.isprintable()):
                    return redirect(next_path)
                return redirect(url_for("pages.overview"))
            error = "Incorrect token."
        return render_template("login.html", page="login", title="Sign in",
                               error=error)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.errorhandler(404)
    def not_found(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found."}), 404
        return render_template("404.html", page="", title="Not found"), 404

    @app.errorhandler(413)
    def too_large(_exc):
        return jsonify({"error": "Upload is over the 50 MB limit."}), 413

    @app.context_processor
    def _inject():
        return {"csrf_token": session.get("csrf_token", ""),
                "auth_enabled": bool(app_config.auth_token())}

    return app


def main() -> None:
    host, port = app_config.host_port()
    if host not in ("127.0.0.1", "localhost", "::1") \
            and not app_config.auth_token() \
            and os.environ.get("NTA_ALLOW_INSECURE_BIND") != "1":
        raise SystemExit(
            f"Refusing to bind to {host} without authentication. "
            "Set NTA_AUTH_TOKEN, or NTA_ALLOW_INSECURE_BIND=1 if you "
            "understand the risk (not recommended).")
    app = create_app()
    print("Network Traffic Analysis System")
    print(f"Dashboard: http://{host}:{port}")
    print("Live capture needs root/administrator rights "
          "(CAP_NET_RAW on Linux, Npcap on Windows).")
    # Threaded so SSE streams and API calls do not block each other.
    app.run(host=host, port=port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
