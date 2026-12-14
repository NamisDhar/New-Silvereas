"""
Lightweight stateless JWT authentication.

Three roles exist:
  - "patient"   -> logged in via OTP or 4-digit caretaker passcode
  - "caregiver" -> logged in via email/phone + PIN
  - "nurse"     -> logged in via PIN only
"""
from datetime import datetime, timedelta, timezone
from functools import wraps
import os

import jwt
from flask import current_app, jsonify, request, g


def create_token(payload: dict) -> str:
    to_encode = payload.copy()
    hours = int(current_app.config.get("JWT_EXPIRES_HOURS", 12))
    now = datetime.now(timezone.utc)
    to_encode["exp"] = now + timedelta(hours=hours)
    to_encode["iat"] = now
    return jwt.encode(to_encode, current_app.config["SECRET_KEY"], algorithm="HS256")


def decode_token(token: str):
    return jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])


def _extract_token():
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:].strip()
    return None


def login_required(roles=None):
    """Decorator that requires a valid JWT, optionally restricted to `roles`."""
    if callable(roles):
        fn = roles
        roles = None

        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _extract_token()
            if not token:
                return jsonify({"error": "Missing bearer token"}), 401
            try:
                payload = decode_token(token)
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Session expired, please sign in again"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid authentication token"}), 401

            g.current_user = payload
            return fn(*args, **kwargs)

        return wrapper

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _extract_token()
            if not token:
                return jsonify({"error": "Missing bearer token"}), 401
            try:
                payload = decode_token(token)
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Session expired, please sign in again"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid authentication token"}), 401

            allowed_roles = [roles] if isinstance(roles, str) else roles
            if allowed_roles and payload.get("role") not in allowed_roles:
                return jsonify({"error": "You do not have access to this resource"}), 403

            g.current_user = payload
            return fn(*args, **kwargs)

        return wrapper

    return decorator
