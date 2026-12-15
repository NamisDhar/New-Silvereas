import unittest
from werkzeug.security import generate_password_hash
from app import create_app
from models import db, Patient, FamilyMember, Medication, DoseLog, PhotoProof, OtpCode, SosEvent
from auth import create_token


class SilverEaseTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "ADMIN_API_KEY": "test-admin-key-secret",
            "ENABLE_VISITOR_TRACKING": True,
        })
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        self._seed_test_fixtures()

    def _seed_test_fixtures(self):
        # Two completely separate caregivers/households
        c1 = FamilyMember(
            id="c1",
            owner_caregiver_id="c1",
            name="Caregiver One",
            role="Primary Caregiver",
            phone="+1 555-1001",
            email="c1@example.com",
            pin=generate_password_hash("4321"),
            duty="Primary household care",
            alerts=True,
            is_primary=True,
        )
        c2 = FamilyMember(
            id="c2",
            owner_caregiver_id="c2",
            name="Caregiver Two",
            role="Primary Caregiver",
            phone="+1 555-2001",
            email="c2@example.com",
            pin=generate_password_hash("8765"),
            duty="Other household care",
            alerts=True,
            is_primary=True,
        )
        f1_extra = FamilyMember(
            id="f1_extra",
            owner_caregiver_id="c1",
            name="Family Contact One",
            role="Son",
            phone="+1 555-1002",
            duty="Evening check-ins",
            alerts=True,
            is_primary=False,
        )
        f2_extra = FamilyMember(
            id="f2_extra",
            owner_caregiver_id="c2",
            name="Family Contact Two",
            role="Daughter",
            phone="+1 555-2002",
            duty="Morning check-ins",
            alerts=True,
            is_primary=False,
        )
        db.session.add_all([c1, c2, f1_extra, f2_extra])

        p1 = Patient(
            id="p1",
            caregiver_id="c1",
            name="Patient One",
            phone="+1 555-0144",
            age=78,
            passcode=generate_password_hash("1122"),
            caretaker_phone="+1 555-1001",
        )
        p2 = Patient(
            id="p2",
            caregiver_id="c2",
            name="Patient Two",
            phone="+1 555-0188",
            age=82,
            passcode=generate_password_hash("3344"),
            caretaker_phone="+1 555-2001",
        )
        db.session.add_all([p1, p2])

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
                id="m201",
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
        ])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def get_token(self, role="caregiver", sub="c1", name="Caregiver One", email="c1@example.com"):
        return create_token({"sub": sub, "role": role, "name": name, "email": email})

    def test_health(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertIn("time", data)

    def test_caregiver_registration_prevents_takeover_and_logs_in(self):
        # Register new caregiver
        res = self.client.post("/api/auth/caregiver/register", json={
            "name": "Caregiver Three",
            "email": "c3@example.com",
            "phone": "+1 202-555-0188",
            "role": "Daughter",
            "pin": "5678",
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("token", data)
        self.assertEqual(data["user"]["role"], "caregiver")

        # Duplicate email must fail with 409 (never overwrite existing user!)
        res = self.client.post("/api/auth/caregiver/register", json={
            "name": "Attacker",
            "email": "c1@example.com",
            "pin": "9999",
        })
        self.assertEqual(res.status_code, 409)

        # Duplicate phone must fail with 409
        res = self.client.post("/api/auth/caregiver/register", json={
            "name": "Attacker",
            "phone": "+1 555-1001",
            "pin": "9999",
        })
        self.assertEqual(res.status_code, 409)

        # Login with email + PIN
        res = self.client.post("/api/auth/caregiver", json={
            "email": "c3@example.com",
            "pin": "5678",
        })
        self.assertEqual(res.status_code, 200)

        # Login with phone + PIN
        res = self.client.post("/api/auth/caregiver", json={
            "email": "+1 202-555-0188",
            "pin": "5678",
        })
        self.assertEqual(res.status_code, 200)

        # Login without email/phone must fail
        res = self.client.post("/api/auth/caregiver", json={"pin": "4321"})
        self.assertEqual(res.status_code, 400)

        # Login with wrong PIN fails
        res = self.client.post("/api/auth/caregiver", json={
            "email": "c3@example.com",
            "pin": "0000",
        })
        self.assertEqual(res.status_code, 401)

    def test_nurse_login_disabled(self):
        res = self.client.post("/api/auth/nurse", json={"pin": "1234"})
        self.assertEqual(res.status_code, 410)

    def test_patient_passcode_requires_phone_and_passcode(self):
        # Passcode-only without phone must be rejected
        res = self.client.post("/api/auth/passcode", json={"passcode": "1122"})
        self.assertEqual(res.status_code, 400)

        # Valid phone + passcode
        res = self.client.post("/api/auth/passcode", json={"phone": "+1 555-0144", "passcode": "1122"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["user"]["id"], "p1")
        self.assertNotIn("passcode", data["patient"])

        # Wrong passcode for phone
        res = self.client.post("/api/auth/passcode", json={"phone": "+1 555-0144", "passcode": "3344"})
        self.assertEqual(res.status_code, 401)

    def test_otp_no_auto_register_and_no_simulated_otp(self):
        # Unknown phone is not auto-registered
        res = self.client.post("/api/auth/otp/send", json={"phone": "+1 999-9999"})
        self.assertEqual(res.status_code, 404)

        # Existing phone without Twilio configured returns 503 and never exposes simulatedOtp
        res = self.client.post("/api/auth/otp/send", json={"phone": "+1 555-0144"})
        self.assertEqual(res.status_code, 503)
        self.assertNotIn("simulatedOtp", res.get_json())

    def test_strict_caregiver_isolation_on_patients_and_medical_data(self):
        c1_headers = {"Authorization": f"Bearer {self.get_token('caregiver', sub='c1')}"}
        c2_headers = {"Authorization": f"Bearer {self.get_token('caregiver', sub='c2', name='Caregiver Two', email='c2@example.com')}"}
        p2_headers = {"Authorization": f"Bearer {self.get_token('patient', sub='p2', name='Patient Two')}"}

        # c1 lists only p1; c2 lists only p2
        res1 = self.client.get("/api/patients", headers=c1_headers)
        self.assertEqual(res1.status_code, 200)
        ids1 = [p["id"] for p in res1.get_json()["patients"]]
        self.assertEqual(ids1, ["p1"])
        self.assertNotIn("passcode", res1.get_json()["patients"][0])

        res2 = self.client.get("/api/patients", headers=c2_headers)
        self.assertEqual(res2.status_code, 200)
        ids2 = [p["id"] for p in res2.get_json()["patients"]]
        self.assertEqual(ids2, ["p2"])

        # p2 uploads a photo proof
        res = self.client.post("/api/medications/m201/verify", headers=p2_headers, json={
            "method": "Photo Verification",
            "photo": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
        })
        self.assertEqual(res.status_code, 200)
        p2_photo_id = res.get_json()["photoProof"]["id"]

        # c1 cannot access ANY of p2's endpoints
        for method, path, body in [
            ("get", "/api/patients/p2", None),
            ("put", "/api/patients/p2", {"name": "Hacked"}),
            ("delete", "/api/patients/p2", None),
            ("get", "/api/patients/p2/medications", None),
            ("post", "/api/patients/p2/medications", {"name": "Fake", "dosage": "1mg", "time": "09:00 AM"}),
            ("delete", "/api/medications/m201", None),
            ("post", "/api/medications/m201/verify", {"method": "Manual"}),
            ("post", "/api/medications/m201/miss", None),
            ("get", "/api/patients/p2/logs", None),
            ("get", "/api/patients/p2/photos", None),
            ("get", f"/api/photos/{p2_photo_id}", None),
            ("get", "/api/patients/p2/adherence", None),
            ("post", "/api/sos", {"patientId": "p2", "note": "Fake SOS"}),
        ]:
            fn = getattr(self.client, method)
            r = fn(path, headers=c1_headers, json=body) if body is not None else fn(path, headers=c1_headers)
            self.assertEqual(r.status_code, 403, f"Expected 403 for {method.upper()} {path}, got {r.status_code}")

    def test_strict_family_circle_isolation(self):
        c1_headers = {"Authorization": f"Bearer {self.get_token('caregiver', sub='c1')}"}
        p1_headers = {"Authorization": f"Bearer {self.get_token('patient', sub='p1', name='Patient One')}"}

        # c1 sees only c1 and f1_extra
        res = self.client.get("/api/family", headers=c1_headers)
        self.assertEqual(res.status_code, 200)
        f_ids = {m["id"] for m in res.get_json()["familyMembers"]}
        self.assertEqual(f_ids, {"c1", "f1_extra"})

        # p1 sees only c1's circle without email/pin
        res = self.client.get("/api/family", headers=p1_headers)
        self.assertEqual(res.status_code, 200)
        p_family = res.get_json()["familyMembers"]
        self.assertEqual({m["id"] for m in p_family}, {"c1", "f1_extra"})
        for m in p_family:
            self.assertNotIn("email", m)
            self.assertNotIn("pin", m)

        # c1 cannot modify or delete c2's family member
        res = self.client.put("/api/family/f2_extra", headers=c1_headers, json={"duty": "Tampered"})
        self.assertEqual(res.status_code, 403)
        res = self.client.delete("/api/family/f2_extra", headers=c1_headers)
        self.assertEqual(res.status_code, 403)

    def test_patients_crud_and_medication_flow(self):
        c1_headers = {"Authorization": f"Bearer {self.get_token('caregiver', sub='c1')}"}
        res = self.client.post("/api/patients", headers=c1_headers, json={
            "name": "New Elder",
            "phone": "+1 555-9999",
            "age": 75,
            "passcode": "5566",
        })
        self.assertEqual(res.status_code, 201)
        p_id = res.get_json()["patient"]["id"]
        self.assertEqual(res.get_json()["patient"]["caregiverId"], "c1")

        # Patient can log in with phone + passcode
        login_res = self.client.post("/api/auth/passcode", json={
            "phone": "+1 555-9999",
            "passcode": "5566",
        })
        self.assertEqual(login_res.status_code, 200)
        p_headers = {"Authorization": f"Bearer {login_res.get_json()['token']}"}

        # Add & verify medication
        med_res = self.client.post(f"/api/patients/{p_id}/medications", headers=p_headers, json={
            "name": "Vitamin D3",
            "dosage": "1000 IU",
            "time": "12:00 PM",
        })
        self.assertEqual(med_res.status_code, 201)
        med_id = med_res.get_json()["medication"]["id"]

        ver_res = self.client.post(f"/api/medications/{med_id}/verify", headers=p_headers, json={
            "method": "Manual Button Tap",
        })
        self.assertEqual(ver_res.status_code, 200)
        self.assertEqual(ver_res.get_json()["medication"]["status"], "verified")

        # Delete patient
        del_res = self.client.delete(f"/api/patients/{p_id}", headers=c1_headers)
        self.assertEqual(del_res.status_code, 200)

    def test_ocr_disabled_without_canned_demo(self):
        p1_headers = {"Authorization": f"Bearer {self.get_token('patient', sub='p1')}"}
        res = self.client.post("/api/ocr/scan", headers=p1_headers)
        self.assertEqual(res.status_code, 501)

    def test_analytics_and_leads_require_admin_key(self):
        c1_headers = {"Authorization": f"Bearer {self.get_token('caregiver', sub='c1')}"}
        admin_headers = {"X-Admin-Key": "test-admin-key-secret"}

        # Caregivers must NOT see global visitors, leads, or subscribers
        for path in [
            "/api/analytics/overview",
            "/api/analytics/visitors",
            "/api/analytics/events",
            "/api/analytics/export",
            "/api/leads",
            "/api/newsletter/subscribers",
        ]:
            res = self.client.get(path, headers=c1_headers)
            self.assertEqual(res.status_code, 403, f"Expected 403 for caregiver on {path}")

        # Admin key can access
        res = self.client.get("/api/analytics/overview", headers=admin_headers)
        self.assertEqual(res.status_code, 200)


if __name__ == "__main__":
    unittest.main()
