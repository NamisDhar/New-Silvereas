"""
SQLAlchemy models for SilverEase.

These map directly onto the data shapes used by the original front-end's
in-memory `state` object (patients, familyMembers, schedulesByPatient,
logs, photoProofs) so that swapping the frontend from local mock state to
real HTTP calls is a close to 1:1 mapping.
"""
from datetime import datetime, timezone
import uuid

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc)


def gen_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class Patient(db.Model):
    __tablename__ = "patients"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("p"))
    caregiver_id = db.Column(
        db.String(40),
        db.ForeignKey("family_members.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    name = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(40), unique=True, nullable=False)
    age = db.Column(db.Integer, nullable=True)
    passcode = db.Column(db.String(255), nullable=False)  # hashed 4-digit caretaker passcode
    caretaker_phone = db.Column(db.String(40), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)

    medications = db.relationship(
        "Medication", backref="patient", cascade="all, delete-orphan", lazy="dynamic"
    )
    logs = db.relationship(
        "DoseLog", backref="patient", cascade="all, delete-orphan", lazy="dynamic"
    )
    photo_proofs = db.relationship(
        "PhotoProof", backref="patient", cascade="all, delete-orphan", lazy="dynamic"
    )
    sos_events = db.relationship(
        "SosEvent", backref="patient", cascade="all, delete-orphan", lazy="dynamic"
    )
    otp_codes = db.relationship(
        "OtpCode", backref="patient", cascade="all, delete-orphan", lazy="dynamic"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "caregiverId": self.caregiver_id,
            "name": self.name,
            "phone": self.phone,
            "age": self.age,
            "caretakerPhone": self.caretaker_phone,
            # passcode intentionally omitted from serialization
        }

    def to_dict_admin(self):
        return self.to_dict()


class FamilyMember(db.Model):
    __tablename__ = "family_members"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("f"))
    owner_caregiver_id = db.Column(
        db.String(40),
        db.ForeignKey("family_members.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    name = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(40), nullable=False)
    email = db.Column(db.String(120), nullable=True, unique=True)
    pin = db.Column(db.String(255), nullable=True)  # hashed 4-6 digit caretaker security PIN
    duty = db.Column(db.String(255), nullable=True)
    alerts = db.Column(db.Boolean, default=True)
    is_primary = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "ownerCaregiverId": self.owner_caregiver_id,
            "name": self.name,
            "role": self.role,
            "phone": self.phone,
            "email": self.email,
            "duty": self.duty,
            "alerts": self.alerts,
            "isPrimary": self.is_primary,
        }

    def to_dict_contact(self):
        return {
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "phone": self.phone,
            "duty": self.duty,
            "alerts": self.alerts,
            "isPrimary": self.is_primary,
        }


class Medication(db.Model):
    __tablename__ = "medications"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("m"))
    patient_id = db.Column(db.String(40), db.ForeignKey("patients.id", ondelete="CASCADE"), nullable=False)

    name = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(30), default="general")  # sugar | bp | heart | general
    category_label = db.Column(db.String(80), default="Daily Medication")
    dosage = db.Column(db.String(80), nullable=False)
    time = db.Column(db.String(20), nullable=False)  # e.g. "08:00 AM"
    period = db.Column(db.String(80), default="")
    status = db.Column(db.String(20), default="pending")  # pending | verified | missed
    instructions = db.Column(db.Text, default="")
    icon = db.Column(db.String(40), default="pill")
    method = db.Column(db.String(60), nullable=True)
    verified_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "patientId": self.patient_id,
            "name": self.name,
            "category": self.category,
            "categoryLabel": self.category_label,
            "dosage": self.dosage,
            "time": self.time,
            "period": self.period,
            "status": self.status,
            "instructions": self.instructions,
            "icon": self.icon,
            "method": self.method,
            "verifiedAt": self.verified_at.strftime("%I:%M %p") if self.verified_at else None,
        }


class DoseLog(db.Model):
    __tablename__ = "dose_logs"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("l"))
    patient_id = db.Column(db.String(40), db.ForeignKey("patients.id", ondelete="CASCADE"), nullable=False)
    medication_id = db.Column(db.String(40), db.ForeignKey("medications.id", ondelete="SET NULL"), nullable=True)

    med_name = db.Column(db.String(150), nullable=False)
    status = db.Column(db.String(30), default="Verified")  # Verified | Added to Schedule | Missed
    method = db.Column(db.String(60), nullable=True)
    photo_proof_id = db.Column(db.String(40), db.ForeignKey("photo_proofs.id", ondelete="SET NULL"), nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "patientId": self.patient_id,
            "medicationId": self.medication_id,
            "med": self.med_name,
            "status": self.status,
            "method": self.method,
            "photoProofId": self.photo_proof_id,
            "time": "Today, " + self.timestamp.strftime("%I:%M %p"),
            "timestamp": self.timestamp.isoformat(),
        }


class PhotoProof(db.Model):
    __tablename__ = "photo_proofs"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("photo"))
    patient_id = db.Column(db.String(40), db.ForeignKey("patients.id", ondelete="CASCADE"), nullable=False)

    med_name = db.Column(db.String(150), nullable=False)
    # Base64 data URL (e.g. "data:image/jpeg;base64,...") stored per patient.
    image_data = db.Column(db.Text, nullable=False)
    size_label = db.Column(db.String(20), default="")
    timestamp = db.Column(db.DateTime, default=utc_now)

    def to_dict(self, include_image=True):
        d = {
            "id": self.id,
            "patientId": self.patient_id,
            "med": self.med_name,
            "time": self.timestamp.strftime("%I:%M %p"),
            "timestamp": self.timestamp.isoformat(),
            "size": self.size_label,
        }
        if include_image:
            d["url"] = self.image_data
        return d


class OtpCode(db.Model):
    """Short-lived one-time-passcodes for patient login / registration."""

    __tablename__ = "otp_codes"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    phone = db.Column(db.String(40), nullable=False)
    code = db.Column(db.String(6), nullable=False)
    purpose = db.Column(db.String(20), nullable=False)  # 'login' | 'register'
    patient_id = db.Column(db.String(40), db.ForeignKey("patients.id", ondelete="CASCADE"), nullable=True)  # set for 'login'
    pending_patient_json = db.Column(db.Text, nullable=True)  # set for 'register'
    created_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime, nullable=False)
    consumed = db.Column(db.Boolean, default=False)


class SosEvent(db.Model):
    __tablename__ = "sos_events"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("sos"))
    patient_id = db.Column(db.String(40), db.ForeignKey("patients.id", ondelete="CASCADE"), nullable=False)
    note = db.Column(db.String(255), default="")
    timestamp = db.Column(db.DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "patientId": self.patient_id,
            "note": self.note,
            "timestamp": self.timestamp.isoformat(),
        }


class SiteVisitorLog(db.Model):
    """Automatic and ping-based page views and API traffic telemetry."""

    __tablename__ = "site_visitor_logs"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("vis"))
    visitor_id = db.Column(db.String(64), index=True, nullable=True)
    session_id = db.Column(db.String(64), index=True, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)  # supports IPv4 & IPv6
    user_agent = db.Column(db.String(512), nullable=True)
    browser = db.Column(db.String(60), nullable=True)
    os = db.Column(db.String(60), nullable=True)
    device_type = db.Column(db.String(30), default="desktop")  # desktop | mobile | tablet | bot
    path = db.Column(db.String(255), nullable=False)
    method = db.Column(db.String(10), default="GET")
    status_code = db.Column(db.Integer, default=200)
    referrer = db.Column(db.String(512), nullable=True)
    utm_source = db.Column(db.String(80), nullable=True)
    utm_medium = db.Column(db.String(80), nullable=True)
    utm_campaign = db.Column(db.String(80), nullable=True)
    utm_term = db.Column(db.String(80), nullable=True)
    utm_content = db.Column(db.String(80), nullable=True)
    country = db.Column(db.String(60), nullable=True)
    city = db.Column(db.String(60), nullable=True)
    region = db.Column(db.String(60), nullable=True)
    user_id = db.Column(db.String(40), nullable=True)
    user_role = db.Column(db.String(40), default="guest")
    duration_ms = db.Column(db.Integer, nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "visitorId": self.visitor_id,
            "sessionId": self.session_id,
            "ipAddress": self.ip_address,
            "userAgent": self.user_agent,
            "browser": self.browser,
            "os": self.os,
            "deviceType": self.device_type,
            "path": self.path,
            "method": self.method,
            "statusCode": self.status_code,
            "referrer": self.referrer,
            "utm": {
                "source": self.utm_source,
                "medium": self.utm_medium,
                "campaign": self.utm_campaign,
                "term": self.utm_term,
                "content": self.utm_content,
            },
            "location": {
                "country": self.country,
                "city": self.city,
                "region": self.region,
            },
            "userId": self.user_id,
            "userRole": self.user_role,
            "durationMs": self.duration_ms,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class VisitorEvent(db.Model):
    """Custom interaction events (button clicks, modal opens, feature interactions)."""

    __tablename__ = "visitor_events"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("evt"))
    visitor_id = db.Column(db.String(64), index=True, nullable=True)
    session_id = db.Column(db.String(64), index=True, nullable=True)
    event_name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), default="engagement")  # navigation | engagement | conversion | emergency | system
    page_url = db.Column(db.String(255), nullable=True)
    meta_data = db.Column(db.Text, nullable=True)  # JSON payload with custom attributes
    user_id = db.Column(db.String(40), nullable=True)
    user_role = db.Column(db.String(40), default="guest")
    ip_address = db.Column(db.String(45), nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now, index=True)

    def to_dict(self):
        import json
        parsed_meta = {}
        if self.meta_data:
            try:
                parsed_meta = json.loads(self.meta_data)
            except Exception:
                parsed_meta = {"raw": self.meta_data}

        return {
            "id": self.id,
            "visitorId": self.visitor_id,
            "sessionId": self.session_id,
            "eventName": self.event_name,
            "category": self.category,
            "pageUrl": self.page_url,
            "metaData": parsed_meta,
            "userId": self.user_id,
            "userRole": self.user_role,
            "ipAddress": self.ip_address,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class SiteVisitorLead(db.Model):
    """Contact requests, caregiver inquiries, and consultations."""

    __tablename__ = "site_visitor_leads"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("lead"))
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), nullable=False, index=True)
    phone = db.Column(db.String(40), nullable=True)
    role_interest = db.Column(db.String(80), default="Family Caregiver")
    subject = db.Column(db.String(150), default="Inquiry")
    message = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(80), default="landing_page")
    visitor_id = db.Column(db.String(64), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    status = db.Column(db.String(30), default="new")  # new | contacted | in_progress | qualified | closed
    notes = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=utc_now, index=True)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "email": self.email,
            "phone": self.phone,
            "roleInterest": self.role_interest,
            "subject": self.subject,
            "message": self.message,
            "source": self.source,
            "visitorId": self.visitor_id,
            "ipAddress": self.ip_address,
            "status": self.status,
            "notes": self.notes,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }


class NewsletterSubscriber(db.Model):
    """Newsletter / waitlist / product update subscriptions."""

    __tablename__ = "newsletter_subscribers"

    id = db.Column(db.String(40), primary_key=True, default=lambda: gen_id("sub"))
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    name = db.Column(db.String(120), nullable=True)
    source = db.Column(db.String(80), default="footer")
    ip_address = db.Column(db.String(45), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "source": self.source,
            "ipAddress": self.ip_address,
            "isActive": self.is_active,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

