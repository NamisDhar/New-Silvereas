import unittest
import json
from datetime import datetime, timedelta, timezone
from app import create_app
from models import db, Patient, FamilyMember, Medication, DoseLog, PhotoProof, OtpCode, SosEvent
from auth import create_token


class SilverEaseTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "CAREGIVER_PIN": "1234",
            "NURSE_PIN": "1234",
        })
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        self._seed_test_fixtures()

    def _seed_test_fixtures(self):
        p1 = Patient(
            id="p1",
            name="Test Senior One",
            phone="+1 555-0144",
            age=78,
            passcode="1122",
            caretaker_phone="+1 555-CARE-99",
        )
        p2 = Patient(
            id="p2",
            name="Test Senior Two",
            phone="+1 555-0188",
            age=82,
            passcode="3344",
            caretaker_phone="+1 555-CARE-99",
        )
        db.session.add_all([p1, p2])

        db.session.add_all([
            FamilyMember(
                id="f1",
                name="Sarah Jenkins",
                role="Daughter & Primary Caregiver",
                phone="+1 555-CARE-99",
                duty="Daily medication schedules",
                alerts=True,
                is_primary=True,
            ),
            FamilyMember(
                id="f2",
                name="Michael Jenkins",
                role="Son",
                phone="+1 555-0199",
                duty="Evening check-ins",
                alerts=True,
                is_primary=False,
            ),
            FamilyMember(
                id="f3",
                name="Emily Jenkins",
                role="Granddaughter",
                phone="+1 555-0177",
                duty="Weekend visits",
                alerts=True,
                is_primary=False,
            ),
        ])

        db.session.add_all([
            Medication(
                id="m1",
                patient_id="p1",
                name="Metformin HCl",
                category="sugar",
                category_label="Blood Sugar",
                dosage="500mg",
                time="08:00 AM",
                period="Morning",
                status="pending",
                instructions="Take with breakfast",
            ),
            Medication(
                id="m2",
                patient_id="p1",
                name="Amlodipine Besylate",
                category="bp",
                category_label="Blood Pressure",
                dosage="5mg",
                time="08:30 AM",
                period="Morning",
                status="pending",
                instructions="Take daily",
            ),
            Medication(
                id="m3",
                patient_id="p1",
                name="Glimepiride",
                category="sugar",
                category_label="Blood Sugar",
                dosage="2mg",
                time="07:30 PM",
                period="Evening",
                status="pending",
                instructions="Take with dinner",
            ),
            Medication(
                id="m4",
                patient_id="p1",
                name="Lisinopril",
                category="bp",
                category_label="Blood Pressure",
                dosage="10mg",
                time="08:00 PM",
                period="Evening",
                status="pending",
                instructions="Take with water",
            ),
            Medication(
                id="m201",
                patient_id="p2",
                name="Metformin XR",
                category="sugar",
                category_label="Blood Sugar",
                dosage="850mg",
                time="08:00 AM",
                period="Morning",
                status="pending",
                instructions="Take with food",
            ),
            Medication(
                id="m202",
                patient_id="p2",
                name="Losartan Potassium",
                category="bp",
                category_label="Blood Pressure",
                dosage="50mg",
                time="08:30 AM",
                period="Morning",
                status="pending",
                instructions="Take daily",
            ),
            Medication(
                id="m203",
                patient_id="p2",
                name="Amlodipine Besylate",
                category="bp",
                category_label="Blood Pressure",
                dosage="10mg",
                time="08:00 PM",
                period="Evening",
                status="pending",
                instructions="Take with water",
            ),
        ])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def get_token(self, role="caregiver", sub="c1", name="Sarah Jenkins", email="sarah@example.com"):
        return create_token({"sub": sub, "role": role, "name": name, "email": email})

    def test_health(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertIn("time", data)

    def test_auth_caregiver(self):
        res = self.client.post("/api/auth/caregiver", json={"email": "test@test.com", "pin": "1234"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("token", res.get_json())
        self.assertEqual(res.get_json()["user"]["role"], "caregiver")

        # Wrong PIN
        res = self.client.post("/api/auth/caregiver", json={"email": "test@test.com", "pin": "0000"})
        self.assertEqual(res.status_code, 401)

    def test_caregiver_registration_and_login(self):
        # Register new caregiver
        res = self.client.post("/api/auth/caregiver/register", json={
            "name": "Jane Jenkins",
            "email": "jane.jenkins@family.org",
            "phone": "+1 202-555-0188",
            "role": "Daughter & Primary Caregiver",
            "pin": "5678",
            "parentName": "Robert"
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("token", data)
        self.assertEqual(data["user"]["name"], "Jane Jenkins")
        self.assertEqual(data["user"]["role"], "caregiver")

        # Login with email and custom PIN
        res = self.client.post("/api/auth/caregiver", json={
            "email": "jane.jenkins@family.org",
            "pin": "5678"
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["name"], "Jane Jenkins")

        # Login with phone and custom PIN
        res = self.client.post("/api/auth/caregiver", json={
            "email": "+1 202-555-0188",
            "pin": "5678"
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["name"], "Jane Jenkins")

        # Login with wrong PIN
        res = self.client.post("/api/auth/caregiver", json={
            "email": "jane.jenkins@family.org",
            "pin": "9999"
        })
        self.assertEqual(res.status_code, 401)

        # Validation failure: missing name
        res = self.client.post("/api/auth/caregiver/register", json={
            "email": "incomplete@family.org",
            "pin": "1234"
        })
        self.assertEqual(res.status_code, 400)

    def test_patient_passcode_login(self):
        # Valid passcode for seeded test patient
        res = self.client.post("/api/auth/passcode", json={"passcode": "1122"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("token", data)
        self.assertEqual(data["user"]["role"], "patient")
        self.assertEqual(data["user"]["id"], "p1")

        # Wrong passcode
        res = self.client.post("/api/auth/passcode", json={"passcode": "0000"})
        self.assertEqual(res.status_code, 401)

        # Empty passcode
        res = self.client.post("/api/auth/passcode", json={})
        self.assertEqual(res.status_code, 400)

    def test_auth_nurse(self):
        res = self.client.post("/api/auth/nurse", json={"pin": "1234"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("token", res.get_json())
        self.assertEqual(res.get_json()["user"]["role"], "nurse")

        res = self.client.post("/api/auth/nurse", json={"pin": "wrong"})
        self.assertEqual(res.status_code, 401)

    def test_auth_otp_send_and_verify(self):
        # Send OTP for existing patient phone
        res = self.client.post("/api/auth/otp/send", json={"phone": "+1 555-0144"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("simulatedOtp", data)
        otp = data["simulatedOtp"]

        # Verify OTP
        res = self.client.post("/api/auth/otp/verify", json={"code": otp, "patientId": "p1"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("token", res.get_json())
        self.assertEqual(res.get_json()["user"]["id"], "p1")

        # Verify that 123456 does not bypass authentication
        res = self.client.post("/api/auth/otp/verify", json={"code": "123456", "patientId": "p1"})
        self.assertEqual(res.status_code, 401)

        # Test invalid OTP
        res = self.client.post("/api/auth/otp/verify", json={"code": "000000", "patientId": "p1"})
        self.assertEqual(res.status_code, 401)

        # Send OTP for new phone number (auto-registers new patient)
        res = self.client.post("/api/auth/otp/send", json={"phone": "+1 999-9999"})
        self.assertEqual(res.status_code, 200)

    def test_auth_passcode(self):
        # Valid passcode for Eleanor (p1, passcode 1122)
        res = self.client.post("/api/auth/passcode", json={"phone": "+1 555-0144", "passcode": "1122"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["id"], "p1")

        # Passcode only
        res = self.client.post("/api/auth/passcode", json={"passcode": "3344"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["id"], "p2")

        # Wrong passcode
        res = self.client.post("/api/auth/passcode", json={"phone": "+1 555-0144", "passcode": "9999"})
        self.assertEqual(res.status_code, 401)

        # Missing passcode
        res = self.client.post("/api/auth/passcode", json={})
        self.assertEqual(res.status_code, 400)

    def test_whoami_and_logout(self):
        token = self.get_token("patient", sub="p1")
        headers = {"Authorization": f"Bearer {token}"}
        res = self.client.get("/api/auth/me", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["sub"], "p1")

        res = self.client.post("/api/auth/logout", headers=headers)
        self.assertEqual(res.status_code, 200)

        # Missing token
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.status_code, 401)

        # Invalid token
        res = self.client.get("/api/auth/me", headers={"Authorization": "Bearer invalid.token.here"})
        self.assertEqual(res.status_code, 401)

    def test_patient_registration_otp(self):
        caregiver_token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {caregiver_token}"}

        # Step 1: Send registration OTP
        res = self.client.post("/api/patients/register/otp/send", headers=headers, json={
            "name": "Grandpa Joe",
            "phone": "+1 555-8888",
            "age": 80,
            "caretakerPhone": "+1 555-CARE-99",
            "passcode": "9988"
        })
        self.assertEqual(res.status_code, 200)
        otp = res.get_json()["simulatedOtp"]

        # Step 2: Verify registration OTP
        res = self.client.post("/api/patients/register/otp/verify", headers=headers, json={
            "code": otp
        })
        self.assertEqual(res.status_code, 201)
        patient_data = res.get_json()["patient"]
        self.assertEqual(patient_data["name"], "Grandpa Joe")
        self.assertEqual(patient_data["phone"], "+1 555-8888")
        self.assertEqual(patient_data["passcode"], "9988")

    def test_patients_crud(self):
        caregiver_token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {caregiver_token}"}

        # List patients
        res = self.client.get("/api/patients", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.get_json()["patients"]), 2)

        # Get patient as caregiver
        res = self.client.get("/api/patients/p1", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("passcode", res.get_json()["patient"])

        # Create patient
        res = self.client.post("/api/patients", headers=headers, json={
            "name": "New Senior",
            "phone": "+1 555-9999",
            "age": 75,
            "caretakerPhone": "+1 555-CARE-99",
            "passcode": "5566"
        })
        self.assertEqual(res.status_code, 201)
        p_id = res.get_json()["patient"]["id"]

        # Duplicate phone should fail
        res = self.client.post("/api/patients", headers=headers, json={
            "name": "Another Senior",
            "phone": "+1 555-9999"
        })
        self.assertEqual(res.status_code, 409)

        # Update patient
        res = self.client.put(f"/api/patients/{p_id}", headers=headers, json={
            "name": "Updated Senior"
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["patient"]["name"], "Updated Senior")

        # Delete patient
        res = self.client.delete(f"/api/patients/{p_id}", headers=headers)
        self.assertEqual(res.status_code, 200)

        # Deleted patient not found
        res = self.client.get(f"/api/patients/{p_id}", headers=headers)
        self.assertEqual(res.status_code, 404)

    def test_patient_access_control(self):
        patient_token = self.get_token("patient", sub="p1")
        headers = {"Authorization": f"Bearer {patient_token}"}

        # Patient cannot list all patients
        res = self.client.get("/api/patients", headers=headers)
        self.assertEqual(res.status_code, 403)

        # Patient can view self
        res = self.client.get("/api/patients/p1", headers=headers)
        self.assertEqual(res.status_code, 200)
        # Passcode omitted for patient view
        self.assertNotIn("passcode", res.get_json()["patient"])

        # Patient cannot view other patients
        res = self.client.get("/api/patients/p2", headers=headers)
        self.assertEqual(res.status_code, 403)

    def test_family_crud(self):
        caregiver_token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {caregiver_token}"}

        # List family
        res = self.client.get("/api/family", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.get_json()["familyMembers"]), 3)

        # Add family member
        res = self.client.post("/api/family", headers=headers, json={
            "name": "Uncle Bob",
            "role": "Uncle",
            "phone": "+1 555-3322",
            "duty": "Weekend check-ins"
        })
        self.assertEqual(res.status_code, 201)
        f_id = res.get_json()["familyMember"]["id"]

        # Update family member
        res = self.client.put(f"/api/family/{f_id}", headers=headers, json={
            "duty": "Daily evening check-ins"
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["familyMember"]["duty"], "Daily evening check-ins")

        # Delete family member
        res = self.client.delete(f"/api/family/{f_id}", headers=headers)
        self.assertEqual(res.status_code, 200)

    def test_medication_crud_and_verify(self):
        patient_token = self.get_token("patient", sub="p1")
        headers = {"Authorization": f"Bearer {patient_token}"}

        # List meds
        res = self.client.get("/api/patients/p1/medications", headers=headers)
        self.assertEqual(res.status_code, 200)
        meds = res.get_json()["medications"]
        self.assertGreater(len(meds), 0)

        # Add med
        res = self.client.post("/api/patients/p1/medications", headers=headers, json={
            "name": "Vitamin D3",
            "dosage": "1000 IU",
            "time": "12:00 PM"
        })
        self.assertEqual(res.status_code, 201)
        med_id = res.get_json()["medication"]["id"]

        # Duplicate med at same time
        res = self.client.post("/api/patients/p1/medications", headers=headers, json={
            "name": "Vitamin D3",
            "dosage": "1000 IU",
            "time": "12:00 PM"
        })
        self.assertEqual(res.status_code, 409)

        # Verify med
        res = self.client.post(f"/api/medications/{med_id}/verify", headers=headers, json={
            "method": "Manual Button Tap"
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["medication"]["status"], "verified")

        # Delete med
        res = self.client.delete(f"/api/medications/{med_id}", headers=headers)
        self.assertEqual(res.status_code, 200)

    def test_patient_delete_with_cascade_and_adherence(self):
        caregiver_token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {caregiver_token}"}

        patient_token = self.get_token("patient", sub="p1")
        p_headers = {"Authorization": f"Bearer {patient_token}"}

        # Verify with photo
        res = self.client.post("/api/medications/m1/verify", headers=p_headers, json={
            "method": "Photo Verification",
            "photo": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        })
        self.assertEqual(res.status_code, 200)
        photo_id = res.get_json()["photoProof"]["id"]

        # Get adherence
        res = self.client.get("/api/patients/p1/adherence", headers=p_headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreater(res.get_json()["percent"], 0)

        # Get logs
        res = self.client.get("/api/patients/p1/logs", headers=p_headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreater(len(res.get_json()["logs"]), 0)

        # Get photos
        res = self.client.get("/api/patients/p1/photos", headers=p_headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreater(len(res.get_json()["photoProofs"]), 0)

        # Get specific photo
        res = self.client.get(f"/api/photos/{photo_id}", headers=p_headers)
        self.assertEqual(res.status_code, 200)

        # SOS event
        res = self.client.post("/api/sos", headers=p_headers, json={"note": "Test emergency"})
        self.assertEqual(res.status_code, 201)

        # Delete patient p1
        res = self.client.delete("/api/patients/p1", headers=headers)
        self.assertEqual(res.status_code, 200)

    def test_ocr_simulation(self):
        patient_token = self.get_token("patient", sub="p1")
        headers = {"Authorization": f"Bearer {patient_token}"}
        res = self.client.post("/api/ocr/scan", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("extractedMedications", res.get_json())

    # ------------------------------------------------------------------
    # VISITOR TELEMETRY & LEAD STORAGE TESTS
    # ------------------------------------------------------------------
    def test_automatic_visitor_logging(self):
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
            "X-Forwarded-For": "203.0.113.42, 198.51.100.1",
            "X-Visitor-Id": "v_test_12345",
            "X-Session-Id": "s_test_67890",
        }
        res = self.client.get("/api/health?utm_source=google&utm_campaign=summer_care", headers=headers)
        self.assertEqual(res.status_code, 200)

        # Check that visit log was recorded
        from models import SiteVisitorLog
        log = SiteVisitorLog.query.filter_by(visitor_id="v_test_12345").first()
        self.assertIsNotNone(log)
        self.assertEqual(log.ip_address, "203.0.113.42")
        self.assertEqual(log.browser, "Chrome")
        self.assertEqual(log.os, "Windows")
        self.assertEqual(log.device_type, "desktop")
        self.assertEqual(log.utm_source, "google")
        self.assertEqual(log.utm_campaign, "summer_care")

    def test_visitor_tracking_beacon(self):
        payload = {
            "visitorId": "v_beacon_user",
            "sessionId": "s_beacon_session",
            "eventName": "sos_button_click",
            "category": "emergency",
            "pageUrl": "/#emergency-sos",
            "metaData": {"triggerSource": "hero_quick_button", "screen": "1920x1080"},
        }
        res = self.client.post("/api/analytics/track", json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertIn("eventId", data)

        from models import VisitorEvent
        evt = VisitorEvent.query.filter_by(visitor_id="v_beacon_user").first()
        self.assertIsNotNone(evt)
        self.assertEqual(evt.event_name, "sos_button_click")
        self.assertEqual(evt.category, "emergency")
        self.assertIn("hero_quick_button", evt.meta_data)

    def test_lead_capture_lifecycle(self):
        # 1. Validation tests
        res = self.client.post("/api/leads", json={"name": "", "email": "invalid"})
        self.assertEqual(res.status_code, 400)

        res = self.client.post("/api/leads", json={"name": "Alice Smith", "email": "invalid-email", "message": "Help"})
        self.assertEqual(res.status_code, 400)

        # 2. Valid lead submission
        lead_payload = {
            "name": "Alice Smith",
            "email": "alice@example.com",
            "phone": "+1 555-8888",
            "roleInterest": "Family Caregiver",
            "subject": "Senior Remote Care Consultation",
            "message": "I want to set up medication guardian monitoring for my mother.",
            "source": "contact_modal",
            "visitorId": "v_lead_test",
        }
        res = self.client.post("/api/leads", json=lead_payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        lead_id = data["lead"]["id"]
        self.assertEqual(data["lead"]["status"], "new")

        # 3. Caregiver lists leads
        token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {token}"}
        res = self.client.get("/api/leads", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(res.get_json()["total"], 1)

        # 4. Caregiver gets specific lead
        res = self.client.get(f"/api/leads/{lead_id}", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["lead"]["email"], "alice@example.com")

        # 5. Caregiver updates lead status and notes
        res = self.client.patch(f"/api/leads/{lead_id}", headers=headers, json={
            "status": "contacted",
            "notes": "Called Alice, scheduled demo for Thursday."
        })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["lead"]["status"], "contacted")
        self.assertIn("scheduled demo", res.get_json()["lead"]["notes"])

        # 6. Caregiver deletes lead
        res = self.client.delete(f"/api/leads/{lead_id}", headers=headers)
        self.assertEqual(res.status_code, 200)

    def test_newsletter_subscription(self):
        # 1. Invalid email
        res = self.client.post("/api/newsletter/subscribe", json={"email": "bademail"})
        self.assertEqual(res.status_code, 400)

        # 2. Subscribe new email
        res = self.client.post("/api/newsletter/subscribe", json={"email": "updates@example.com", "name": "Bob"})
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.get_json()["subscriber"]["email"], "updates@example.com")

        # 3. Duplicate subscription
        res = self.client.post("/api/newsletter/subscribe", json={"email": "updates@example.com"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("already subscribed", res.get_json()["message"])

        # 4. Caregiver lists subscribers
        token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {token}"}
        res = self.client.get("/api/newsletter/subscribers", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(res.get_json()["total"], 1)

    def test_analytics_overview_and_export(self):
        token = self.get_token("caregiver")
        headers = {"Authorization": f"Bearer {token}"}

        # Make some sample hits
        self.client.get("/api/health")
        self.client.post("/api/analytics/track", json={"eventName": "page_view", "pageUrl": "/demo"})

        # Overview
        res = self.client.get("/api/analytics/overview", headers=headers)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("metrics", data)
        self.assertIn("topPaths", data)
        self.assertIn("deviceBreakdown", data)
        self.assertIn("recentVisitors", data)

        # Paginated visitors
        res = self.client.get("/api/analytics/visitors?limit=10", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("visitors", res.get_json())

        # Paginated events
        res = self.client.get("/api/analytics/events?limit=10", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("events", res.get_json())

        # Export CSV
        res = self.client.get("/api/analytics/export?type=visitors&format=csv", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("text/csv", res.content_type)

        # Export JSON
        res = self.client.get("/api/analytics/export?type=visitors&format=json", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("data", res.get_json())


if __name__ == "__main__":
    unittest.main()

