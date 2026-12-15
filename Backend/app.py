"""
SilverEase backend API.

A Flask + SQLAlchemy REST API that backs the SilverEase senior medication
guardian frontend: patient/caregiver/nurse authentication (OTP, passcode,
PIN), patient & family management, medication schedules, dose
verification (manual / voice / photo), photo proof storage, adherence
logs & metrics, a prescription-OCR simulation endpoint, and emergency SOS
logging.

Run locally:
    pip install -r requirements.txt
    python app.py

The API listens on http://localhost:5000 by default. See README.md for
the full endpoint list and example requests.
"""
import hmac
import os
import random
import json
import time
import io
import csv
import re
import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("silverease")

from flask import Flask, request, jsonify, g, send_from_directory, Response, current_app
from flask_cors import CORS
from dotenv import load_dotenv
from sqlalchemy import func, desc
from werkzeug.security import generate_password_hash, check_password_hash

from models import (
    db,
    Patient,
    FamilyMember,
    Medication,
    DoseLog,
    PhotoProof,
    OtpCode,
    SosEvent,
    SiteVisitorLog,
    VisitorEvent,
    SiteVisitorLead,
    NewsletterSubscriber,
    gen_id,
)
from auth import create_token, login_required

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_BASE_DIR, "..", ".env"))
load_dotenv(os.path.join(_BASE_DIR, ".env"))


def _normalize_database_url(url: str) -> str:
    """Normalize Postgres URLs for SQLAlchemy + psycopg v3."""
    if not url:
        return "sqlite:///silverease.db"
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _ensure_db_schema():
    """Ensure newly added columns exist in existing SQLite databases."""
    try:
        engine = db.engine
        if engine.dialect.name != "sqlite":
            return
        with engine.connect() as conn:
            result = conn.execute(db.text("PRAGMA table_info(family_members)"))
            existing_cols = {row[1] for row in result.fetchall()}
            if existing_cols:
                if "email" not in existing_cols:
                    conn.execute(db.text("ALTER TABLE family_members ADD COLUMN email VARCHAR(120)"))
                if "pin" not in existing_cols:
                    conn.execute(db.text("ALTER TABLE family_members ADD COLUMN pin VARCHAR(255)"))
                if "created_at" not in existing_cols:
                    conn.execute(db.text("ALTER TABLE family_members ADD COLUMN created_at DATETIME"))
                if "owner_caregiver_id" not in existing_cols:
                    conn.execute(db.text("ALTER TABLE family_members ADD COLUMN owner_caregiver_id VARCHAR(40)"))

            p_result = conn.execute(db.text("PRAGMA table_info(patients)"))
            p_cols = {row[1] for row in p_result.fetchall()}
            if p_cols and "caregiver_id" not in p_cols:
                conn.execute(db.text("ALTER TABLE patients ADD COLUMN caregiver_id VARCHAR(40)"))
            conn.commit()
    except Exception as e:
        logger.debug("Schema check warning: %s", e)


def create_app(config_override=None):
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")
    db_uri = _normalize_database_url(
        os.environ.get("DATABASE_URL", "sqlite:///silverease.db").strip()
    )
    app.config["SQLALCHEMY_DATABASE_URI"] = db_uri
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["JWT_EXPIRES_HOURS"] = os.environ.get("JWT_EXPIRES_HOURS", 12)
    app.config["ADMIN_API_KEY"] = os.environ.get("ADMIN_API_KEY", "").strip()
    app.config["ENABLE_VISITOR_TRACKING"] = os.environ.get("ENABLE_VISITOR_TRACKING", "0") == "1"
    app.json.sort_keys = False

    if config_override:
        app.config.update(config_override)

    final_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if final_uri.startswith("postgresql"):
        app.config.setdefault(
            "SQLALCHEMY_ENGINE_OPTIONS",
            {"pool_pre_ping": True, "pool_recycle": 300},
        )

    origins = os.environ.get("CORS_ORIGINS", "*")
    CORS(app, resources={r"/api/*": {"origins": origins}})

    db.init_app(app)

    with app.app_context():
        db.create_all()
        _ensure_db_schema()

    setup_request_tracking(app)
    register_routes(app)
    return app


# ---------------------------------------------------------------------------
# Visitor Metadata Extraction & Automatic Traffic Logging
# ---------------------------------------------------------------------------
def parse_user_agent(ua_string: str):
    """Classify browser, operating system, and device type from User-Agent string."""
    if not ua_string:
        return "Unknown", "Unknown", "desktop"
    ua = ua_string.lower()

    # Device type detection
    if any(bot in ua for bot in ["bot", "crawler", "spider", "slurp", "facebookexternalhit", "curl", "python-requests"]):
        device_type = "bot"
    elif "tablet" in ua or "ipad" in ua or ("android" in ua and "mobile" not in ua):
        device_type = "tablet"
    elif any(mob in ua for mob in ["mobile", "iphone", "ipod", "android", "blackberry", "windows phone"]):
        device_type = "mobile"
    else:
        device_type = "desktop"

    # Browser detection
    if "edg/" in ua or "edge/" in ua:
        browser = "Edge"
    elif "opr/" in ua or "opera" in ua:
        browser = "Opera"
    elif "chrome/" in ua or "crios/" in ua:
        browser = "Chrome"
    elif "firefox/" in ua or "fxios/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    elif "msie" in ua or "trident/" in ua:
        browser = "Internet Explorer"
    elif "postman" in ua:
        browser = "Postman"
    elif "curl" in ua:
        browser = "cURL"
    elif "python-requests" in ua or "python" in ua:
        browser = "Python Client"
    else:
        browser = "Other"

    # Operating System detection
    if "windows" in ua:
        os_name = "Windows"
    elif "iphone" in ua or "ipad" in ua or "ipod" in ua:
        os_name = "iOS"
    elif "macintosh" in ua or "mac os" in ua:
        os_name = "macOS"
    elif "android" in ua:
        os_name = "Android"
    elif "linux" in ua:
        os_name = "Linux"
    elif "cros" in ua:
        os_name = "Chrome OS"
    else:
        os_name = "Other"

    return browser, os_name, device_type


def extract_client_ip(req) -> str:
    """Safely extract the real client IP behind reverse proxies and CDNs."""
    for header in [
        "CF-Connecting-IP",
        "X-Forwarded-For",
        "X-Real-IP",
        "True-Client-IP",
    ]:
        val = req.headers.get(header)
        if val:
            ip = val.split(",")[0].strip()
            if ip:
                return ip
    return req.remote_addr or "127.0.0.1"


def extract_visitor_metadata(req):
    """Extract comprehensive telemetry and marketing UTM parameters from request."""
    ip = extract_client_ip(req)
    ua_str = req.headers.get("User-Agent", "")
    browser, os_name, device_type = parse_user_agent(ua_str)

    visitor_id = (
        req.headers.get("X-Visitor-Id")
        or req.cookies.get("silverease_visitor_id")
        or (req.args.get("visitorId") if req.args else None)
    )
    session_id = (
        req.headers.get("X-Session-Id")
        or req.cookies.get("silverease_session_id")
        or (req.args.get("sessionId") if req.args else None)
    )

    args = req.args or {}
    utm_source = args.get("utm_source") or req.headers.get("X-UTM-Source")
    utm_medium = args.get("utm_medium") or req.headers.get("X-UTM-Medium")
    utm_campaign = args.get("utm_campaign") or req.headers.get("X-UTM-Campaign")
    utm_term = args.get("utm_term") or req.headers.get("X-UTM-Term")
    utm_content = args.get("utm_content") or req.headers.get("X-UTM-Content")

    referrer = req.referrer or req.headers.get("Referer") or args.get("ref")

    country = req.headers.get("CF-IPCountry") or req.headers.get("X-Country")
    city = req.headers.get("CF-IPCity") or req.headers.get("X-City")
    region = req.headers.get("CF-Region") or req.headers.get("X-Region")

    return {
        "ip_address": ip,
        "user_agent": ua_str[:500] if ua_str else None,
        "browser": browser,
        "os": os_name,
        "device_type": device_type,
        "visitor_id": visitor_id,
        "session_id": session_id,
        "referrer": referrer[:500] if referrer else None,
        "utm_source": utm_source,
        "utm_medium": utm_medium,
        "utm_campaign": utm_campaign,
        "utm_term": utm_term,
        "utm_content": utm_content,
        "country": country,
        "city": city,
        "region": region,
    }


def setup_request_tracking(app):
    """Automatically logs visits and API traffic to SiteVisitorLog."""
    @app.before_request
    def record_request_start():
        g._req_start_time = time.time()

    @app.after_request
    def log_visitor_traffic(response):
        if not app.config.get("ENABLE_VISITOR_TRACKING", True):
            return response

        path = request.path
        # Ignore noisy static assets and favicon
        if path.endswith((".ico", ".map", ".png", ".jpg", ".jpeg", ".svg", ".css")):
            return response

        # Prevent double-logging for dedicated analytics track beacon
        if path == "/api/analytics/track":
            return response

        try:
            duration_ms = None
            if hasattr(g, "_req_start_time"):
                duration_ms = int((time.time() - g._req_start_time) * 1000)

            user_id = None
            user_role = "guest"
            if hasattr(g, "current_user") and g.current_user:
                user_id = g.current_user.get("sub") or g.current_user.get("id")
                user_role = g.current_user.get("role", "user")

            meta = extract_visitor_metadata(request)

            log_entry = SiteVisitorLog(
                visitor_id=meta["visitor_id"],
                session_id=meta["session_id"],
                ip_address=meta["ip_address"],
                user_agent=meta["user_agent"],
                browser=meta["browser"],
                os=meta["os"],
                device_type=meta["device_type"],
                path=path[:250],
                method=request.method,
                status_code=response.status_code,
                referrer=meta["referrer"],
                utm_source=meta["utm_source"],
                utm_medium=meta["utm_medium"],
                utm_campaign=meta["utm_campaign"],
                utm_term=meta["utm_term"],
                utm_content=meta["utm_content"],
                country=meta["country"],
                city=meta["city"],
                region=meta["region"],
                user_id=user_id,
                user_role=user_role,
                duration_ms=duration_ms,
            )
            db.session.add(log_entry)
            db.session.commit()
        except Exception:
            try:
                db.session.rollback()
            except Exception:
                pass

        return response



# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def gen_otp() -> str:
    return str(random.randint(100000, 999999))


def bad_request(msg, code=400):
    return jsonify({"error": msg}), code


def normalize_phone(phone: str) -> str:
    if not phone:
        return ""
    return re.sub(r"[^\d+]", "", phone.strip())


def hash_secret(secret: str) -> str:
    return generate_password_hash(secret)


def verify_secret(stored_value: str, candidate: str) -> bool:
    if not stored_value or not candidate:
        return False
    if stored_value.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_value, candidate)
    return hmac.compare_digest(stored_value, candidate)


def find_patient_by_phone(phone: str):
    cleaned = (phone or "").strip()
    if not cleaned:
        return None
    patient = Patient.query.filter_by(phone=cleaned).first()
    if patient:
        return patient
    norm = normalize_phone(cleaned)
    if not norm:
        return None
    for p in Patient.query.all():
        if normalize_phone(p.phone) == norm:
            return p
    return None


def find_caregiver_by_identifier(identifier: str):
    clean_val = (identifier or "").strip()
    if not clean_val:
        return None
    member = FamilyMember.query.filter(
        FamilyMember.pin.isnot(None),
        FamilyMember.email.ilike(clean_val),
    ).first()
    if member:
        return member
    member = FamilyMember.query.filter(
        FamilyMember.pin.isnot(None),
        FamilyMember.phone == clean_val,
    ).first()
    if member:
        return member
    norm = normalize_phone(clean_val)
    if norm:
        for m in FamilyMember.query.filter(FamilyMember.pin.isnot(None)).all():
            if m.phone and normalize_phone(m.phone) == norm:
                return m
    return None


def get_patient_or_404(patient_id):
    if not patient_id:
        return None
    return db.session.get(Patient, str(patient_id))


def get_authorized_patient(patient_id, require_caregiver=False):
    """Fetch a patient and enforce strict per-account ownership."""
    patient = get_patient_or_404(patient_id)
    if not patient:
        return None, bad_request("Patient not found.", 404)

    user = g.current_user
    role = user.get("role")
    sub = user.get("sub")

    if require_caregiver:
        if role != "caregiver" or not patient.caregiver_id or patient.caregiver_id != sub:
            return None, bad_request("You do not have access to this patient's records.", 403)
        return patient, None

    if role == "patient":
        if sub != patient.id:
            return None, bad_request("You may only access your own records.", 403)
        return patient, None

    if role == "caregiver":
        if not patient.caregiver_id or patient.caregiver_id != sub:
            return None, bad_request("You do not have access to this patient's records.", 403)
        return patient, None

    return None, bad_request("You do not have access to this resource.", 403)


def require_admin_key():
    admin_key = (current_app.config.get("ADMIN_API_KEY") or "").strip()
    provided = (request.headers.get("X-Admin-Key") or "").strip()
    if not admin_key or not hmac.compare_digest(provided, admin_key):
        return bad_request("Administrator access is required for this resource.", 403)
    return None


def recompute_adherence(patient_id):
    meds = Medication.query.filter_by(patient_id=patient_id).all()
    total = len(meds)
    verified = len([m for m in meds if m.status == "verified"])
    missed = len([m for m in meds if m.status == "missed"])
    percent = round((verified / total) * 100) if total else 0
    return {
        "total": total,
        "verified": verified,
        "missed": missed,
        "percent": percent,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
def register_routes(app):

    @app.get("/")
    def index():
        return send_from_directory(".", "index.html")

    @app.get("/api.js")
    def serve_api_js():
        return send_from_directory(".", "api.js")

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "time": datetime.now(timezone.utc).isoformat()})

    # ------------------------------------------------------------------
    # SMS DISPATCH HELPER
    # ------------------------------------------------------------------
    def send_sms(to_phone: str, body: str) -> bool:
        account_sid = os.environ.get("TWILIO_ACCOUNT_SID")
        auth_token = os.environ.get("TWILIO_AUTH_TOKEN")
        from_phone = os.environ.get("TWILIO_PHONE_NUMBER")

        if not (account_sid and auth_token and from_phone):
            app.logger.info(f"[SMS Gateway (Local/Dev)] Target: {to_phone} | Message: {body}")
            return False

        import urllib.parse
        import urllib.request
        import base64

        url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
        data = urllib.parse.urlencode({
            "To": to_phone,
            "From": from_phone,
            "Body": body,
        }).encode("utf-8")

        auth_header = "Basic " + base64.b64encode(f"{account_sid}:{auth_token}".encode("utf-8")).decode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Authorization": auth_header})

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                app.logger.info(f"[SMS Gateway] Dispatched SMS to {to_phone} (HTTP {resp.status})")
                return True
        except Exception as exc:
            app.logger.error(f"[SMS Gateway Error] Failed to send SMS to {to_phone}: {exc}")
            return False

    # ------------------------------------------------------------------
    # AUTH
    # ------------------------------------------------------------------
    @app.post("/api/auth/otp/send")
    def send_login_otp():
        """Send verification OTP to a registered patient's phone via configured SMS gateway."""
        data = request.get_json(force=True, silent=True) or {}
        phone = (data.get("phone") or "").strip()

        if not phone:
            return bad_request("Please provide your registered phone number.")

        patient = find_patient_by_phone(phone)
        if not patient:
            return bad_request("Patient account not found. Please ask your caretaker to register you.", 404)

        code = gen_otp()
        otp = OtpCode(
            phone=patient.phone,
            code=code,
            purpose="login",
            patient_id=patient.id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        db.session.add(otp)
        db.session.commit()

        sms_sent = send_sms(patient.phone, f"Your SilverEase verification code is {code}. Valid for 5 minutes.")
        if not sms_sent:
            return bad_request(
                "SMS verification is not configured on this server. Please sign in using your phone number and 4-digit passcode.",
                503,
            )

        return jsonify(
            {
                "message": "Verification code sent to your registered phone.",
                "smsSent": True,
                "expiresInSeconds": 300,
            }
        )

    @app.post("/api/auth/otp/verify")
    def verify_login_otp():
        data = request.get_json(force=True, silent=True) or {}
        code = (data.get("code") or "").strip()
        phone = (data.get("phone") or "").strip()

        if not phone or not code:
            return bad_request("Please enter your registered phone number and 6-digit verification code.")

        patient = find_patient_by_phone(phone)
        if not patient:
            return bad_request("Incorrect or expired OTP code.", 401)

        otp = (
            OtpCode.query.filter_by(
                code=code, purpose="login", patient_id=patient.id, consumed=False
            )
            .order_by(OtpCode.created_at.desc())
            .first()
        )

        if not otp:
            return bad_request("Incorrect or expired OTP code.", 401)

        expires_at = (
            otp.expires_at.replace(tzinfo=timezone.utc)
            if otp.expires_at.tzinfo is None
            else otp.expires_at
        )
        if expires_at < datetime.now(timezone.utc):
            return bad_request("This OTP code has expired. Please request a new one.", 401)

        otp.consumed = True
        db.session.commit()

        token = create_token({"sub": patient.id, "role": "patient", "name": patient.name})
        return jsonify(
            {
                "token": token,
                "user": {
                    "id": patient.id,
                    "name": patient.name,
                    "role": "patient",
                    "phone": patient.phone,
                },
                "patient": patient.to_dict(),
            }
        )

    @app.post("/api/auth/passcode")
    def login_with_passcode():
        data = request.get_json(force=True, silent=True) or {}
        phone = (data.get("phone") or "").strip()
        passcode = (data.get("passcode") or "").strip()

        if not phone or not passcode:
            return bad_request("Please enter both your registered mobile number and 4-digit passcode.")

        patient = find_patient_by_phone(phone)
        if not patient or not verify_secret(patient.passcode, passcode):
            return bad_request("Invalid mobile number or passcode.", 401)

        token = create_token(
            {
                "sub": patient.id,
                "role": "patient",
                "name": patient.name,
                "phone": patient.phone,
            }
        )
        return jsonify(
            {
                "token": token,
                "user": {
                    "id": patient.id,
                    "name": patient.name,
                    "role": "patient",
                    "phone": patient.phone,
                },
                "patient": patient.to_dict(),
            }
        )

    @app.post("/api/auth/caregiver/register")
    def register_caregiver():
        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        email = (data.get("email") or "").strip().lower()
        phone = (data.get("phone") or "").strip()
        role = (data.get("role") or "Family Caretaker").strip()
        pin = (data.get("pin") or "").strip()
        duty = (data.get("duty") or "Medication reminders & daily care").strip()
        parent_name = (data.get("parentName") or "").strip()
        parent_phone = (data.get("parentPhone") or "").strip()
        parent_passcode = (data.get("parentPasscode") or "").strip()

        if not name:
            return bad_request("Please provide your full name.")
        if not email and not phone:
            return bad_request("Please provide an email address or mobile phone number.")
        if not pin or not pin.isdigit() or len(pin) < 4 or len(pin) > 6:
            return bad_request("Please enter a 4-to-6 digit numeric security PIN.")

        if parent_name and not parent_phone:
            return bad_request("Please provide your elder's mobile phone number to create their private profile.")

        # Prevent account takeover: reject duplicate email or phone
        if email and FamilyMember.query.filter(FamilyMember.email.ilike(email)).first():
            return bad_request("An account with this email already exists. Please sign in instead.", 409)
        if phone:
            norm_phone = normalize_phone(phone)
            for existing in FamilyMember.query.filter(FamilyMember.pin.isnot(None)).all():
                if existing.phone and normalize_phone(existing.phone) == norm_phone:
                    return bad_request("An account with this phone number already exists. Please sign in instead.", 409)

        if parent_phone and find_patient_by_phone(parent_phone):
            return bad_request("A patient with this phone number already exists.", 409)

        member_id = gen_id("f")
        member = FamilyMember(
            id=member_id,
            owner_caregiver_id=member_id,
            name=name,
            role=role,
            phone=phone or "",
            email=email or None,
            pin=hash_secret(pin),
            duty=duty,
            alerts=True,
            is_primary=True,
        )
        db.session.add(member)

        linked_patient = None
        plain_passcode = None
        if parent_name and parent_phone:
            plain_passcode = parent_passcode if (parent_passcode.isdigit() and len(parent_passcode) == 4) else f"{random.randint(1000, 9999)}"
            linked_patient = Patient(
                caregiver_id=member_id,
                name=parent_name,
                phone=parent_phone,
                caretaker_phone=phone or "",
                passcode=hash_secret(plain_passcode),
            )
            db.session.add(linked_patient)

        db.session.commit()

        token = create_token({"sub": member.id, "role": "caregiver", "name": member.name, "email": member.email or ""})
        resp = {
            "message": "Caregiver account registered successfully.",
            "token": token,
            "user": {
                "id": member.id,
                "name": member.name,
                "role": "caregiver",
                "email": member.email,
                "phone": member.phone,
                "relation": member.role,
            },
            "linkedPatient": linked_patient.to_dict() if linked_patient else None,
        }
        if plain_passcode:
            resp["generatedPasscode"] = plain_passcode
        return jsonify(resp), 201

    @app.post("/api/auth/caregiver")
    def login_caregiver():
        data = request.get_json(force=True, silent=True) or {}
        identifier = (data.get("email") or data.get("phone") or "").strip()
        pin = (data.get("pin") or "").strip()

        if not identifier or not pin:
            return bad_request("Please enter your email or phone number and security PIN.")

        member = find_caregiver_by_identifier(identifier)
        if not member or not verify_secret(member.pin, pin):
            return bad_request("Invalid email/phone or security PIN.", 401)

        token = create_token({"sub": member.id, "role": "caregiver", "name": member.name, "email": member.email or ""})
        return jsonify(
            {
                "token": token,
                "user": {
                    "id": member.id,
                    "name": member.name,
                    "role": "caregiver",
                    "email": member.email,
                    "phone": member.phone,
                    "relation": member.role,
                },
            }
        )

    @app.post("/api/auth/nurse")
    def login_nurse():
        return bad_request("Shared nurse portal access is disabled for individual data privacy.", 410)

    @app.get("/api/auth/me")
    @login_required()
    def whoami():
        return jsonify({"user": g.current_user})

    @app.post("/api/auth/logout")
    @login_required()
    def logout():
        return jsonify({"message": "Logged out."})

    # ------------------------------------------------------------------
    # PATIENT REGISTRATION (caregiver adds a new senior)
    # ------------------------------------------------------------------
    @app.post("/api/patients/register/otp/send")
    @login_required(roles=["caregiver"])
    def register_patient_send_otp():
        data = request.get_json(force=True, silent=True) or {}
        required = ["name", "phone", "caretakerPhone"]
        missing = [f for f in required if not (data.get(f) and str(data.get(f)).strip())]
        if missing:
            return bad_request(f"Missing required fields: {', '.join(missing)}")

        phone = str(data["phone"]).strip()
        if find_patient_by_phone(phone):
            return bad_request("A patient with this phone number already exists.", 409)

        code = gen_otp()
        caretaker_phone = str(data["caretakerPhone"]).strip()
        sms_sent = send_sms(caretaker_phone, f"Your SilverEase elder registration code is {code}. Valid for 5 minutes.")
        if not sms_sent:
            return bad_request(
                "SMS gateway is not configured. Please add your elder directly with a 4-digit passcode.",
                503,
            )

        otp = OtpCode(
            phone=caretaker_phone,
            code=code,
            purpose="register",
            pending_patient_json=json.dumps({**data, "caregiverId": g.current_user["sub"]}),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        db.session.add(otp)
        db.session.commit()

        return jsonify(
            {
                "message": f"Registration OTP sent to caretaker phone {caretaker_phone}",
                "smsSent": True,
                "expiresInSeconds": 300,
            }
        )

    @app.post("/api/patients/register/otp/verify")
    @login_required(roles=["caregiver"])
    def register_patient_verify_otp():
        data = request.get_json(force=True, silent=True) or {}
        code = (data.get("code") or "").strip()

        if not code:
            return bad_request("Please enter the 6-digit verification code.")

        otp = (
            OtpCode.query.filter_by(code=code, purpose="register", consumed=False)
            .order_by(OtpCode.created_at.desc())
            .first()
        )

        if not otp:
            return bad_request("Incorrect or expired OTP code.", 401)

        expires_at = (
            otp.expires_at.replace(tzinfo=timezone.utc)
            if otp.expires_at.tzinfo is None
            else otp.expires_at
        )
        if expires_at < datetime.now(timezone.utc):
            return bad_request("This OTP code has expired. Please request a new one.", 401)

        try:
            payload = json.loads(otp.pending_patient_json or "{}")
        except (json.JSONDecodeError, TypeError):
            return bad_request("Invalid registration data.", 400)

        if payload.get("caregiverId") != g.current_user["sub"]:
            return bad_request("You cannot verify another caregiver's registration request.", 403)

        phone = str(payload.get("phone", "")).strip()
        if not phone or not payload.get("name") or not payload.get("caretakerPhone"):
            return bad_request("Incomplete registration data.", 400)

        if find_patient_by_phone(phone):
            return bad_request("A patient with this phone number already exists.", 409)

        age = payload.get("age")
        if age is not None and str(age).strip():
            try:
                age = int(age)
            except (ValueError, TypeError):
                age = None
        else:
            age = None

        plain_passcode = str(payload.get("passcode") or random.randint(1000, 9999)).strip()
        patient = Patient(
            caregiver_id=g.current_user["sub"],
            name=str(payload["name"]).strip(),
            phone=phone,
            age=age,
            passcode=hash_secret(plain_passcode),
            caretaker_phone=str(payload["caretakerPhone"]).strip(),
        )
        otp.consumed = True
        db.session.add(patient)
        db.session.commit()

        return jsonify({"patient": patient.to_dict(), "generatedPasscode": plain_passcode}), 201

    # ------------------------------------------------------------------
    # PATIENTS (strictly scoped to owning caregiver or self)
    # ------------------------------------------------------------------
    @app.get("/api/patients")
    @login_required(roles=["caregiver"])
    def list_patients():
        patients = Patient.query.filter_by(caregiver_id=g.current_user["sub"]).all()
        return jsonify({"patients": [p.to_dict() for p in patients]})

    @app.get("/api/patients/<patient_id>")
    @login_required(roles=["patient", "caregiver"])
    def get_patient(patient_id):
        patient, err = get_authorized_patient(patient_id)
        if err:
            return err
        return jsonify({"patient": patient.to_dict()})

    @app.post("/api/patients")
    @login_required(roles=["caregiver"])
    def create_patient_direct():
        """Caregiver adds an elder to their private account."""
        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        phone = (data.get("phone") or "").strip()
        if not name or not phone:
            return bad_request("Elder full name and mobile phone number are required.")

        if find_patient_by_phone(phone):
            return bad_request("A patient with this phone number already exists.", 409)

        raw_passcode = str(data.get("passcode") or "").strip()
        if raw_passcode:
            if not raw_passcode.isdigit() or len(raw_passcode) != 4:
                return bad_request("Patient passcode must be exactly 4 digits.")
            plain_passcode = raw_passcode
        else:
            plain_passcode = str(random.randint(1000, 9999))

        age = data.get("age")
        if age is not None and str(age).strip() != "":
            try:
                age = int(age)
            except (ValueError, TypeError):
                return bad_request("Age must be a valid number.")
        else:
            age = None

        caregiver = db.session.get(FamilyMember, g.current_user["sub"])
        caretaker_phone = (data.get("caretakerPhone") or "").strip() or (caregiver.phone if caregiver else "")

        patient = Patient(
            caregiver_id=g.current_user["sub"],
            name=name,
            phone=phone,
            age=age,
            passcode=hash_secret(plain_passcode),
            caretaker_phone=caretaker_phone,
        )
        db.session.add(patient)
        db.session.commit()
        return jsonify({"patient": patient.to_dict(), "generatedPasscode": plain_passcode}), 201

    @app.put("/api/patients/<patient_id>")
    @login_required(roles=["caregiver"])
    def update_patient(patient_id):
        patient, err = get_authorized_patient(patient_id, require_caregiver=True)
        if err:
            return err

        data = request.get_json(force=True, silent=True) or {}
        if "phone" in data and data["phone"] != patient.phone:
            existing = find_patient_by_phone(data["phone"])
            if existing and existing.id != patient.id:
                return bad_request("A patient with this phone number already exists.", 409)

        if "passcode" in data and data["passcode"] is not None:
            new_pass = str(data["passcode"]).strip()
            if not new_pass.isdigit() or len(new_pass) != 4:
                return bad_request("Patient passcode must be exactly 4 digits.")
            patient.passcode = hash_secret(new_pass)

        for field, attr in [
            ("name", "name"),
            ("phone", "phone"),
            ("age", "age"),
            ("caretakerPhone", "caretaker_phone"),
        ]:
            if field in data:
                setattr(patient, attr, data[field])

        db.session.commit()
        return jsonify({"patient": patient.to_dict()})

    @app.delete("/api/patients/<patient_id>")
    @login_required(roles=["caregiver"])
    def delete_patient(patient_id):
        patient, err = get_authorized_patient(patient_id, require_caregiver=True)
        if err:
            return err

        db.session.delete(patient)
        db.session.commit()
        return jsonify({"message": "Patient removed."})

    # ------------------------------------------------------------------
    # FAMILY MEMBERS (strictly scoped to owning caregiver)
    # ------------------------------------------------------------------
    @app.get("/api/family")
    @login_required(roles=["patient", "caregiver"])
    def list_family():
        user = g.current_user
        if user.get("role") == "caregiver":
            members = FamilyMember.query.filter_by(owner_caregiver_id=user["sub"]).all()
            return jsonify({"familyMembers": [m.to_dict() for m in members]})

        patient = db.session.get(Patient, user["sub"])
        if not patient or not patient.caregiver_id:
            return jsonify({"familyMembers": []})
        members = FamilyMember.query.filter_by(owner_caregiver_id=patient.caregiver_id).all()
        return jsonify({"familyMembers": [m.to_dict_contact() for m in members]})

    @app.post("/api/family")
    @login_required(roles=["caregiver"])
    def add_family_member():
        data = request.get_json(force=True, silent=True) or {}
        if not data.get("name") or not data.get("phone"):
            return bad_request("Name and phone are required.")

        member = FamilyMember(
            owner_caregiver_id=g.current_user["sub"],
            name=str(data["name"]).strip(),
            role=str(data.get("role") or "Family Member").strip(),
            phone=str(data["phone"]).strip(),
            duty=str(data.get("duty") or "").strip(),
            alerts=bool(data.get("alerts", True)),
            is_primary=bool(data.get("isPrimary", False)),
            pin=None,
        )
        db.session.add(member)
        db.session.commit()
        return jsonify({"familyMember": member.to_dict()}), 201

    @app.put("/api/family/<member_id>")
    @login_required(roles=["caregiver"])
    def update_family_member(member_id):
        member = db.session.get(FamilyMember, member_id)
        if not member:
            return bad_request("Family member not found.", 404)
        if member.owner_caregiver_id != g.current_user["sub"]:
            return bad_request("You do not have access to this family member.", 403)

        data = request.get_json(force=True, silent=True) or {}
        for field, attr in [
            ("name", "name"),
            ("role", "role"),
            ("phone", "phone"),
            ("duty", "duty"),
            ("alerts", "alerts"),
            ("isPrimary", "is_primary"),
        ]:
            if field in data:
                setattr(member, attr, data[field])

        db.session.commit()
        return jsonify({"familyMember": member.to_dict()})

    @app.delete("/api/family/<member_id>")
    @login_required(roles=["caregiver"])
    def delete_family_member(member_id):
        member = db.session.get(FamilyMember, member_id)
        if not member:
            return bad_request("Family member not found.", 404)
        if member.owner_caregiver_id != g.current_user["sub"]:
            return bad_request("You do not have access to this family member.", 403)
        if member.id == g.current_user["sub"]:
            return bad_request("You cannot delete your own primary caregiver account here.", 400)
        db.session.delete(member)
        db.session.commit()
        return jsonify({"message": "Family member removed."})

    # ------------------------------------------------------------------
    # MEDICATIONS / SCHEDULE (strictly scoped to patient or owning caregiver)
    # ------------------------------------------------------------------
    @app.get("/api/patients/<patient_id>/medications")
    @login_required(roles=["patient", "caregiver"])
    def list_medications(patient_id):
        _, err = get_authorized_patient(patient_id)
        if err:
            return err

        meds = Medication.query.filter_by(patient_id=patient_id).order_by(Medication.time).all()
        return jsonify({"medications": [m.to_dict() for m in meds]})

    @app.post("/api/patients/<patient_id>/medications")
    @login_required(roles=["patient", "caregiver"])
    def add_medication(patient_id):
        _, err = get_authorized_patient(patient_id)
        if err:
            return err

        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        if not name:
            return bad_request("Medication name is required.")

        time_str = data.get("time", "08:00 AM")
        category = data.get("category", "general")
        category_label = {
            "sugar": "Blood Sugar (Diabetes)",
            "bp": "Blood Pressure (Hypertension)",
            "heart": "Heart & Cardiovascular",
        }.get(category, data.get("categoryLabel", "Daily Medication"))

        dup = Medication.query.filter_by(patient_id=patient_id, name=name, time=time_str).first()
        if dup:
            return bad_request(f"{name} is already scheduled for {time_str}.", 409)

        med = Medication(
            patient_id=patient_id,
            name=name,
            category=category,
            category_label=data.get("categoryLabel") or category_label,
            dosage=data.get("dosage", "1 Tablet"),
            time=time_str,
            period=data.get("period", ""),
            status="pending",
            instructions=data.get("instructions", "Take as directed."),
            icon=data.get("icon", "pill"),
        )
        db.session.add(med)
        db.session.flush()

        log = DoseLog(
            patient_id=patient_id,
            medication_id=med.id,
            med_name=f"{med.name} ({med.dosage})",
            status="Added to Schedule",
            method=None,
        )
        db.session.add(log)
        db.session.commit()

        return jsonify({"medication": med.to_dict()}), 201

    @app.delete("/api/medications/<med_id>")
    @login_required(roles=["patient", "caregiver"])
    def delete_medication(med_id):
        med = db.session.get(Medication, med_id)
        if not med:
            return bad_request("Medication not found.", 404)

        _, err = get_authorized_patient(med.patient_id)
        if err:
            return err

        DoseLog.query.filter_by(medication_id=med.id).update({"medication_id": None})
        db.session.delete(med)
        db.session.commit()
        return jsonify({"message": f"{med.name} removed from schedule."})

    @app.post("/api/medications/<med_id>/verify")
    @login_required(roles=["patient", "caregiver"])
    def verify_medication(med_id):
        """Mark a dose as taken."""
        med = db.session.get(Medication, med_id)
        if not med:
            return bad_request("Medication not found.", 404)

        _, err = get_authorized_patient(med.patient_id)
        if err:
            return err

        data = request.get_json(force=True, silent=True) or {}
        method = data.get("method", "Manual Button Tap")
        photo_data_url = data.get("photo")  # optional base64 data URL

        med.status = "verified"
        med.method = method
        med.verified_at = datetime.now(timezone.utc)

        photo_proof = None
        if photo_data_url:
            photo_proof = PhotoProof(
                patient_id=med.patient_id,
                med_name=f"{med.name} {med.dosage}",
                image_data=photo_data_url,
                size_label=data.get("sizeLabel", ""),
            )
            db.session.add(photo_proof)
            db.session.flush()

        log = DoseLog(
            patient_id=med.patient_id,
            medication_id=med.id,
            med_name=f"{med.name} - {med.dosage}",
            status="Verified",
            method=method,
            photo_proof_id=photo_proof.id if photo_proof else None,
        )
        db.session.add(log)
        db.session.commit()

        return jsonify(
            {
                "medication": med.to_dict(),
                "log": log.to_dict(),
                "photoProof": photo_proof.to_dict() if photo_proof else None,
                "adherence": recompute_adherence(med.patient_id),
            }
        )

    @app.post("/api/medications/<med_id>/miss")
    @login_required(roles=["patient", "caregiver"])
    def miss_medication(med_id):
        """Mark a dose as missed."""
        med = db.session.get(Medication, med_id)
        if not med:
            return bad_request("Medication not found.", 404)

        _, err = get_authorized_patient(med.patient_id)
        if err:
            return err

        med.status = "missed"
        log = DoseLog(
            patient_id=med.patient_id,
            medication_id=med.id,
            med_name=f"{med.name} - {med.dosage}",
            status="Missed",
            method=None,
        )
        db.session.add(log)
        db.session.commit()
        return jsonify(
            {
                "medication": med.to_dict(),
                "adherence": recompute_adherence(med.patient_id),
            }
        )

    # ------------------------------------------------------------------
    # LOGS
    # ------------------------------------------------------------------
    @app.get("/api/patients/<patient_id>/logs")
    @login_required(roles=["patient", "caregiver"])
    def list_logs(patient_id):
        _, err = get_authorized_patient(patient_id)
        if err:
            return err

        try:
            limit = max(1, min(1000, int(request.args.get("limit", 100))))
        except (ValueError, TypeError):
            limit = 100

        logs = (
            DoseLog.query.filter_by(patient_id=patient_id)
            .order_by(DoseLog.timestamp.desc())
            .limit(limit)
            .all()
        )
        return jsonify({"logs": [l.to_dict() for l in logs]})

    # ------------------------------------------------------------------
    # PHOTO PROOFS
    # ------------------------------------------------------------------
    @app.get("/api/patients/<patient_id>/photos")
    @login_required(roles=["patient", "caregiver"])
    def list_photos(patient_id):
        _, err = get_authorized_patient(patient_id)
        if err:
            return err

        include_image = request.args.get("includeImage", "true").lower() != "false"
        photos = (
            PhotoProof.query.filter_by(patient_id=patient_id)
            .order_by(PhotoProof.timestamp.desc())
            .all()
        )
        return jsonify({"photoProofs": [p.to_dict(include_image=include_image) for p in photos]})

    @app.get("/api/photos/<photo_id>")
    @login_required(roles=["patient", "caregiver"])
    def get_photo(photo_id):
        photo = db.session.get(PhotoProof, photo_id)
        if not photo:
            return bad_request("Photo not found.", 404)

        _, err = get_authorized_patient(photo.patient_id)
        if err:
            return err

        return jsonify({"photoProof": photo.to_dict()})

    # ------------------------------------------------------------------
    # ADHERENCE METRICS
    # ------------------------------------------------------------------
    @app.get("/api/patients/<patient_id>/adherence")
    @login_required(roles=["patient", "caregiver"])
    def adherence(patient_id):
        _, err = get_authorized_patient(patient_id)
        if err:
            return err
        return jsonify(recompute_adherence(patient_id))

    # ------------------------------------------------------------------
    # PRESCRIPTION OCR (no simulated/hardcoded demo extraction)
    # ------------------------------------------------------------------
    @app.post("/api/ocr/scan")
    @login_required(roles=["patient", "caregiver"])
    def ocr_scan():
        return bad_request(
            "Prescription OCR scanning is not configured. Please add medications manually.",
            501,
        )

    # ------------------------------------------------------------------
    # EMERGENCY SOS
    # ------------------------------------------------------------------
    @app.post("/api/sos")
    @login_required(roles=["patient", "caregiver"])
    def trigger_sos():
        data = request.get_json(force=True, silent=True) or {}
        user = g.current_user
        patient_id = data.get("patientId") or (user["sub"] if user["role"] == "patient" else None)
        if not patient_id:
            return bad_request("patientId is required.")

        patient, err = get_authorized_patient(patient_id)
        if err:
            return err

        event = SosEvent(patient_id=patient.id, note=data.get("note", ""))
        db.session.add(event)
        db.session.commit()

        return (
            jsonify(
                {
                    "message": "Emergency alert logged. Primary family caregiver notified.",
                    "hotline": patient.caretaker_phone or os.environ.get("EMERGENCY_HOTLINE", ""),
                    "event": event.to_dict(),
                }
            ),
            201,
        )

    # ------------------------------------------------------------------
    # VISITOR TELEMETRY & EVENT TRACKING (disabled by default for privacy)
    # ------------------------------------------------------------------
    @app.post("/api/analytics/track")
    def track_visitor_event():
        if not app.config.get("ENABLE_VISITOR_TRACKING", False):
            return jsonify({"status": "disabled"}), 200
        """Public beacon endpoint for client-side pageviews, time-on-page, clicks, and custom events."""
        data = request.get_json(force=True, silent=True) or {}
        event_name = (data.get("eventName") or data.get("event") or "page_view").strip()
        category = (data.get("category") or "engagement").strip()
        page_url = (data.get("pageUrl") or data.get("path") or "/").strip()
        meta_dict = data.get("metaData") or data.get("metadata") or {}
        if not isinstance(meta_dict, dict):
            meta_dict = {"value": meta_dict}

        meta = extract_visitor_metadata(request)
        visitor_id = data.get("visitorId") or meta["visitor_id"]
        session_id = data.get("sessionId") or meta["session_id"]

        user_id = None
        user_role = "guest"
        if hasattr(g, "current_user") and g.current_user:
            user_id = g.current_user.get("sub") or g.current_user.get("id")
            user_role = g.current_user.get("role", "guest")
        elif data.get("userId"):
            user_id = str(data.get("userId"))
            user_role = str(data.get("userRole", "guest"))

        evt = VisitorEvent(
            visitor_id=visitor_id,
            session_id=session_id,
            event_name=event_name,
            category=category,
            page_url=page_url[:250],
            meta_data=json.dumps(meta_dict) if meta_dict else None,
            user_id=user_id,
            user_role=user_role,
            ip_address=meta["ip_address"],
        )
        db.session.add(evt)

        if event_name == "page_view" or data.get("recordPageview", False):
            log_entry = SiteVisitorLog(
                visitor_id=visitor_id,
                session_id=session_id,
                ip_address=meta["ip_address"],
                user_agent=meta["user_agent"],
                browser=meta["browser"],
                os=meta["os"],
                device_type=meta["device_type"],
                path=page_url[:250],
                method="PAGEVIEW",
                status_code=200,
                referrer=data.get("referrer") or meta["referrer"],
                utm_source=data.get("utm_source") or meta["utm_source"],
                utm_medium=data.get("utm_medium") or meta["utm_medium"],
                utm_campaign=data.get("utm_campaign") or meta["utm_campaign"],
                utm_term=data.get("utm_term") or meta["utm_term"],
                utm_content=data.get("utm_content") or meta["utm_content"],
                country=meta["country"],
                city=meta["city"],
                region=meta["region"],
                user_id=user_id,
                user_role=user_role,
                duration_ms=data.get("durationMs"),
            )
            db.session.add(log_entry)

        db.session.commit()
        return (
            jsonify(
                {
                    "status": "ok",
                    "eventId": evt.id,
                    "visitorId": visitor_id,
                    "timestamp": evt.timestamp.isoformat() if evt.timestamp else None,
                }
            ),
            201,
        )

    # ------------------------------------------------------------------
    # ANALYTICS DASHBOARD & INSIGHTS (admin-key protected)
    # ------------------------------------------------------------------
    @app.get("/api/analytics/overview")
    def analytics_overview():
        """High-level metrics for visitors, traffic sources, device breakdown, leads, and events."""
        err = require_admin_key()
        if err:
            return err
        now = datetime.now(timezone.utc)
        today_start = datetime(now.year, now.month, now.day, tzinfo=timezone.utc)
        week_start = today_start - timedelta(days=7)

        total_visits = SiteVisitorLog.query.count()
        today_visits = SiteVisitorLog.query.filter(SiteVisitorLog.timestamp >= today_start).count()
        week_visits = SiteVisitorLog.query.filter(SiteVisitorLog.timestamp >= week_start).count()

        unique_visitors = (
            db.session.query(
                func.count(
                    func.distinct(func.coalesce(SiteVisitorLog.visitor_id, SiteVisitorLog.ip_address))
                )
            ).scalar()
            or 0
        )

        today_unique = (
            db.session.query(
                func.count(
                    func.distinct(func.coalesce(SiteVisitorLog.visitor_id, SiteVisitorLog.ip_address))
                )
            )
            .filter(SiteVisitorLog.timestamp >= today_start)
            .scalar()
            or 0
        )

        total_events = VisitorEvent.query.count()
        total_leads = SiteVisitorLead.query.count()
        new_leads = SiteVisitorLead.query.filter_by(status="new").count()
        total_subscribers = NewsletterSubscriber.query.filter_by(is_active=True).count()

        top_paths_query = (
            db.session.query(SiteVisitorLog.path, func.count(SiteVisitorLog.id).label("cnt"))
            .group_by(SiteVisitorLog.path)
            .order_by(desc("cnt"))
            .limit(10)
            .all()
        )
        top_paths = [{"path": p, "count": c} for p, c in top_paths_query]

        device_query = (
            db.session.query(SiteVisitorLog.device_type, func.count(SiteVisitorLog.id))
            .group_by(SiteVisitorLog.device_type)
            .all()
        )
        device_breakdown = {d: c for d, c in device_query if d}

        browser_query = (
            db.session.query(SiteVisitorLog.browser, func.count(SiteVisitorLog.id).label("cnt"))
            .group_by(SiteVisitorLog.browser)
            .order_by(desc("cnt"))
            .limit(6)
            .all()
        )
        browser_breakdown = {b: c for b, c in browser_query if b}

        referrer_query = (
            db.session.query(SiteVisitorLog.referrer, func.count(SiteVisitorLog.id).label("cnt"))
            .filter(SiteVisitorLog.referrer.isnot(None), SiteVisitorLog.referrer != "")
            .group_by(SiteVisitorLog.referrer)
            .order_by(desc("cnt"))
            .limit(6)
            .all()
        )
        top_referrers = [{"referrer": r, "count": c} for r, c in referrer_query]

        recent_visitors = (
            SiteVisitorLog.query.order_by(SiteVisitorLog.timestamp.desc()).limit(15).all()
        )
        recent_events = (
            VisitorEvent.query.order_by(VisitorEvent.timestamp.desc()).limit(15).all()
        )
        recent_leads = (
            SiteVisitorLead.query.order_by(SiteVisitorLead.created_at.desc()).limit(5).all()
        )

        return jsonify(
            {
                "metrics": {
                    "totalVisits": total_visits,
                    "todayVisits": today_visits,
                    "weekVisits": week_visits,
                    "uniqueVisitors": unique_visitors,
                    "todayUniqueVisitors": today_unique,
                    "totalEvents": total_events,
                    "totalLeads": total_leads,
                    "newLeads": new_leads,
                    "totalSubscribers": total_subscribers,
                },
                "topPaths": top_paths,
                "deviceBreakdown": device_breakdown,
                "browserBreakdown": browser_breakdown,
                "topReferrers": top_referrers,
                "recentVisitors": [v.to_dict() for v in recent_visitors],
                "recentEvents": [e.to_dict() for e in recent_events],
                "recentLeads": [l.to_dict() for l in recent_leads],
            }
        )

    @app.get("/api/analytics/visitors")
    def list_visitor_logs():
        """Paginated list of visitor traffic logs with optional search & filter."""
        err = require_admin_key()
        if err:
            return err
        page = max(1, int(request.args.get("page", 1)))
        limit = min(200, max(1, int(request.args.get("limit", 50))))
        path_filter = request.args.get("path")
        visitor_id = request.args.get("visitorId")
        device_type = request.args.get("deviceType")
        search = request.args.get("search")

        query = SiteVisitorLog.query
        if path_filter:
            query = query.filter(SiteVisitorLog.path.ilike(f"%{path_filter}%"))
        if visitor_id:
            query = query.filter_by(visitor_id=visitor_id)
        if device_type:
            query = query.filter_by(device_type=device_type)
        if search:
            query = query.filter(
                (SiteVisitorLog.ip_address.ilike(f"%{search}%"))
                | (SiteVisitorLog.path.ilike(f"%{search}%"))
                | (SiteVisitorLog.user_agent.ilike(f"%{search}%"))
                | (SiteVisitorLog.referrer.ilike(f"%{search}%"))
            )

        total = query.count()
        logs = (
            query.order_by(SiteVisitorLog.timestamp.desc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )

        return jsonify(
            {
                "total": total,
                "page": page,
                "limit": limit,
                "pages": (total + limit - 1) // limit if limit else 1,
                "visitors": [l.to_dict() for l in logs],
            }
        )

    @app.get("/api/analytics/events")
    def list_visitor_events():
        """Paginated list of custom visitor events."""
        err = require_admin_key()
        if err:
            return err
        page = max(1, int(request.args.get("page", 1)))
        limit = min(200, max(1, int(request.args.get("limit", 50))))
        event_name = request.args.get("eventName")
        category = request.args.get("category")
        visitor_id = request.args.get("visitorId")

        query = VisitorEvent.query
        if event_name:
            query = query.filter_by(event_name=event_name)
        if category:
            query = query.filter_by(category=category)
        if visitor_id:
            query = query.filter_by(visitor_id=visitor_id)

        total = query.count()
        events = (
            query.order_by(VisitorEvent.timestamp.desc())
            .offset((page - 1) * limit)
            .limit(limit)
            .all()
        )

        return jsonify(
            {
                "total": total,
                "page": page,
                "limit": limit,
                "pages": (total + limit - 1) // limit if limit else 1,
                "events": [e.to_dict() for e in events],
            }
        )

    # ------------------------------------------------------------------
    # VISITOR LEADS & CONTACT INQUIRIES
    # ------------------------------------------------------------------
    @app.post("/api/leads")
    def create_lead():
        """Public endpoint to capture contact form inquiries, demo requests, and care consultations."""
        data = request.get_json(force=True, silent=True) or {}
        name = (data.get("name") or "").strip()
        email = (data.get("email") or "").strip()
        message = (data.get("message") or "").strip()

        if not name:
            return bad_request("Please provide your name.")
        if not email or "@" not in email:
            return bad_request("Please provide a valid email address.")
        if not message:
            return bad_request("Please provide a message or inquiry details.")

        meta = extract_visitor_metadata(request)
        visitor_id = data.get("visitorId") or meta["visitor_id"]

        lead = SiteVisitorLead(
            name=name,
            email=email,
            phone=(data.get("phone") or "").strip(),
            role_interest=data.get("roleInterest") or data.get("role") or "Family Caregiver",
            subject=data.get("subject") or "Inquiry",
            message=message,
            source=data.get("source") or "contact_form",
            visitor_id=visitor_id,
            ip_address=meta["ip_address"],
            status="new",
            notes=data.get("notes", ""),
        )
        db.session.add(lead)

        evt = VisitorEvent(
            visitor_id=visitor_id,
            session_id=meta["session_id"],
            event_name="lead_submission",
            category="conversion",
            page_url=request.path,
            meta_data=json.dumps({"name": name, "email": email, "interest": lead.role_interest}),
            ip_address=meta["ip_address"],
        )
        db.session.add(evt)
        db.session.commit()

        return (
            jsonify(
                {
                    "status": "ok",
                    "message": "Thank you for reaching out! A SilverEase care specialist will contact you shortly.",
                    "lead": lead.to_dict(),
                }
            ),
            201,
        )

    @app.get("/api/leads")
    def list_leads():
        err = require_admin_key()
        if err:
            return err
        status = request.args.get("status")
        search = request.args.get("search")

        query = SiteVisitorLead.query
        if status:
            query = query.filter_by(status=status)
        if search:
            query = query.filter(
                (SiteVisitorLead.name.ilike(f"%{search}%"))
                | (SiteVisitorLead.email.ilike(f"%{search}%"))
                | (SiteVisitorLead.phone.ilike(f"%{search}%"))
                | (SiteVisitorLead.message.ilike(f"%{search}%"))
            )

        leads = query.order_by(SiteVisitorLead.created_at.desc()).all()
        return jsonify({"leads": [l.to_dict() for l in leads], "total": len(leads)})

    @app.get("/api/leads/<lead_id>")
    def get_lead(lead_id):
        err = require_admin_key()
        if err:
            return err
        lead = db.session.get(SiteVisitorLead, lead_id)
        if not lead:
            return bad_request("Lead not found.", 404)
        return jsonify({"lead": lead.to_dict()})

    @app.patch("/api/leads/<lead_id>")
    @app.put("/api/leads/<lead_id>")
    def update_lead(lead_id):
        err = require_admin_key()
        if err:
            return err
        lead = db.session.get(SiteVisitorLead, lead_id)
        if not lead:
            return bad_request("Lead not found.", 404)

        data = request.get_json(force=True, silent=True) or {}
        if "status" in data:
            lead.status = str(data["status"]).strip()
        if "notes" in data:
            lead.notes = str(data["notes"]).strip()
        if "roleInterest" in data:
            lead.role_interest = str(data["roleInterest"]).strip()
        if "name" in data:
            lead.name = str(data["name"]).strip()
        if "phone" in data:
            lead.phone = str(data["phone"]).strip()

        db.session.commit()
        return jsonify({"lead": lead.to_dict()})

    @app.delete("/api/leads/<lead_id>")
    def delete_lead(lead_id):
        err = require_admin_key()
        if err:
            return err
        lead = db.session.get(SiteVisitorLead, lead_id)
        if not lead:
            return bad_request("Lead not found.", 404)
        db.session.delete(lead)
        db.session.commit()
        return jsonify({"message": "Lead deleted successfully."})

    # ------------------------------------------------------------------
    # NEWSLETTER & WAITLIST SUBSCRIBERS
    # ------------------------------------------------------------------
    @app.post("/api/newsletter/subscribe")
    def subscribe_newsletter():
        data = request.get_json(force=True, silent=True) or {}
        email = (data.get("email") or "").strip().lower()
        if not email or "@" not in email:
            return bad_request("Please provide a valid email address.")

        existing = NewsletterSubscriber.query.filter_by(email=email).first()
        if existing:
            if not existing.is_active:
                existing.is_active = True
                db.session.commit()
            return (
                jsonify(
                    {
                        "status": "ok",
                        "message": "You are already subscribed to SilverEase updates!",
                        "subscriber": existing.to_dict(),
                    }
                ),
                200,
            )

        meta = extract_visitor_metadata(request)
        sub = NewsletterSubscriber(
            email=email,
            name=(data.get("name") or "").strip() or None,
            source=data.get("source") or "newsletter_form",
            ip_address=meta["ip_address"],
            is_active=True,
        )
        db.session.add(sub)

        evt = VisitorEvent(
            visitor_id=meta["visitor_id"],
            session_id=meta["session_id"],
            event_name="newsletter_subscribe",
            category="conversion",
            page_url=request.path,
            meta_data=json.dumps({"email": email, "source": sub.source}),
            ip_address=meta["ip_address"],
        )
        db.session.add(evt)
        db.session.commit()

        return (
            jsonify(
                {
                    "status": "ok",
                    "message": "Thank you for subscribing to SilverEase updates!",
                    "subscriber": sub.to_dict(),
                }
            ),
            201,
        )

    @app.get("/api/newsletter/subscribers")
    def list_subscribers():
        err = require_admin_key()
        if err:
            return err
        subs = NewsletterSubscriber.query.order_by(NewsletterSubscriber.created_at.desc()).all()
        return jsonify({"subscribers": [s.to_dict() for s in subs], "total": len(subs)})

    # ------------------------------------------------------------------
    # ANALYTICS & VISITOR DATA EXPORT (JSON / CSV)
    # ------------------------------------------------------------------
    @app.get("/api/analytics/export")
    def export_analytics():
        """Export visitor traffic, leads, or subscribers as JSON or CSV."""
        err = require_admin_key()
        if err:
            return err
        export_type = request.args.get("type", "visitors").lower()
        export_format = request.args.get("format", "json").lower()

        if export_type == "leads":
            records = [
                l.to_dict()
                for l in SiteVisitorLead.query.order_by(SiteVisitorLead.created_at.desc()).all()
            ]
            filename = f"silverease_leads_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        elif export_type == "subscribers":
            records = [
                s.to_dict()
                for s in NewsletterSubscriber.query.order_by(
                    NewsletterSubscriber.created_at.desc()
                ).all()
            ]
            filename = (
                f"silverease_subscribers_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
            )
        elif export_type == "events":
            records = [
                e.to_dict()
                for e in VisitorEvent.query.order_by(VisitorEvent.timestamp.desc())
                .limit(1000)
                .all()
            ]
            filename = f"silverease_events_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        else:
            records = [
                v.to_dict()
                for v in SiteVisitorLog.query.order_by(SiteVisitorLog.timestamp.desc())
                .limit(1000)
                .all()
            ]
            filename = (
                f"silverease_visitors_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
            )

        if export_format == "csv":
            output = io.StringIO()
            if records:
                keys = list(records[0].keys())
                writer = csv.DictWriter(output, fieldnames=keys)
                writer.writeheader()
                for r in records:
                    row = {}
                    for k, v in r.items():
                        if isinstance(v, dict):
                            row[k] = json.dumps(v)
                        else:
                            row[k] = v
                    writer.writerow(row)
            return Response(
                output.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": f"attachment; filename={filename}.csv"},
            )

        return jsonify({"type": export_type, "count": len(records), "data": records})

    # ------------------------------------------------------------------
    # ERROR HANDLERS
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def handle_bad_request(e):
        return jsonify({"error": getattr(e, "description", "Bad request.")}), 400

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def server_error(e):
        return jsonify({"error": "Internal server error."}), 500


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "1") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)
