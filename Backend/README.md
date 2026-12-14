# SilverEase Backend (Python / Flask)

A REST API backend for the **SilverEase — Senior Medication Guardian & Care
Companion** frontend. It replaces the frontend's in-memory demo `state`
object with a real Flask + SQLAlchemy (SQLite by default) service, covering:

- **Visitor & Telemetry Capture**: Automatically logs site visits, real client IP, browser/OS/device details, UTM campaign parameters, and page durations.
- **Client-Side Event Beacon**: In-depth interaction tracking for page views, button clicks, demo runs, and emergency triggers.
- **Lead & Inquiry Storage**: Captures visitor consultation requests, contact form submissions, and demo bookings with status tracking.
- **Newsletter & Waitlist Subscriptions**: Stores subscriber emails with duplicate prevention and activation state.
- **Analytics & Intelligence API**: Aggregated overview metrics (unique visitors, top pages, traffic referrers, device breakdown) and CSV/JSON data export.
- **Authentication**: Patient login (Caretaker-OTP & 4-digit passcode), Caregiver login (email + PIN), Nurse login (PIN).
- **Patient & Family Management**: Seniors profiles and family care teams.
- **Medication Schedules**: Add/remove/list personalized doses.
- **Dose Verification**: Manual tap, voice confirmation, photo proof storage.
- **Adherence Metrics & Activity Logs**: Adherence percentage calculations and dose history.
- **Prescription OCR Simulation**: Simulated prescription label analysis.
- **Emergency SOS Events**: Emergency alert logging and notification tracking.

## 1. Setup

```bash
cd silverease-backend
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # then edit SECRET_KEY etc.
python app.py
```

The API starts on `http://localhost:5000`. A SQLite database file (`silverease.db`) is initialized automatically.

---

## 2. Auth Model

Stateless **JWT bearer tokens** (`Authorization: Bearer <token>`):

| Role        | How it's obtained                                   |
|-------------|------------------------------------------------------|
| `patient`   | `/api/auth/otp/verify` or `/api/auth/passcode`        |
| `caregiver` | `/api/auth/caregiver` (Registered account PIN or `CAREGIVER_PIN` in `.env`) |
| `nurse`     | `/api/auth/nurse` (Configured `NURSE_PIN` in `.env`) |

Production-ready security:
- OTP verification requires active 6-digit codes generated during login/registration.
- Caregivers register their individual accounts and custom security PINs.
- Nurse access requires setting `NURSE_PIN` in `.env`.

---

## 3. Endpoint Reference

### Site Visitor Telemetry & Leads
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/api/analytics/track` | Public | Client event beacon (pageviews, clicks, device size, durations) |
| GET | `/api/analytics/overview` | Caregiver, Nurse | Dashboard overview: total/unique visits, device breakdown, top paths, leads |
| GET | `/api/analytics/visitors` | Caregiver, Nurse | Paginated list of visitor traffic logs with search/filters |
| GET | `/api/analytics/events` | Caregiver, Nurse | Paginated list of custom interaction events |
| GET | `/api/analytics/export` | Caregiver, Nurse | Export data (`?type=visitors|leads|events|subscribers&format=json|csv`) |
| POST | `/api/leads` | Public | Capture visitor contact inquiries, consultations, demo requests |
| GET | `/api/leads` | Caregiver, Nurse | List and search all captured visitor leads |
| GET | `/api/leads/<id>` | Caregiver, Nurse | Get individual lead details |
| PATCH | `/api/leads/<id>` | Caregiver, Nurse | Update lead status (`new`, `contacted`, `qualified`, `closed`) and notes |
| DELETE | `/api/leads/<id>` | Caregiver, Nurse | Delete a lead |
| POST | `/api/newsletter/subscribe` | Public | Subscribe visitor to updates / newsletter |
| GET | `/api/newsletter/subscribers` | Caregiver, Nurse | List all newsletter subscribers |

### Auth
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/api/auth/otp/send` | Public | `{ phone }` → simulates SMS-to-caretaker OTP |
| POST | `/api/auth/otp/verify` | Public | `{ code, patientId? }` → `{ token, user }` |
| POST | `/api/auth/passcode` | Public | `{ phone?, passcode }` → `{ token, user }` |
| POST | `/api/auth/caregiver` | Public | `{ email, pin }` → `{ token, user }` |
| POST | `/api/auth/nurse` | Public | `{ pin }` → `{ token, user }` |
| GET | `/api/auth/me` | Any | Current token's claims |
| POST | `/api/auth/logout` | Any | Client discards token |

### Patient Registration (Caregiver onboarding a new senior)
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/api/patients/register/otp/send` | Caregiver | Sends OTP to caretaker phone |
| POST | `/api/patients/register/otp/verify` | Caregiver | Verifies code and creates senior record |

### Patients & Family
| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/patients` | Caregiver, Nurse | List all patients |
| GET | `/api/patients/<id>` | Self / Caregiver / Nurse | Get patient profile |
| POST | `/api/patients` | Caregiver | Add patient directly |
| PUT | `/api/patients/<id>` | Caregiver | Update patient profile |
| DELETE | `/api/patients/<id>` | Caregiver | Remove patient |
| GET | `/api/family` | Any | List family care team |
| POST | `/api/family` | Caregiver | Add family member |
| PUT | `/api/family/<id>` | Caregiver | Update family member |
| DELETE | `/api/family/<id>` | Caregiver | Remove family member |

### Medication Schedules & Dose Verification
| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/patients/<id>/medications` | Self / Caregiver / Nurse | Get today's medication list |
| POST | `/api/patients/<id>/medications` | Self / Caregiver | Add medication to schedule |
| DELETE | `/api/medications/<id>` | Self / Caregiver | Remove medication from schedule |
| POST | `/api/medications/<id>/verify` | Self / Caregiver | Verify taken dose (`method`, `photo?`) |
| POST | `/api/medications/<id>/miss` | Caregiver, Nurse | Mark dose as missed |
| GET | `/api/patients/<id>/logs` | Self / Caregiver / Nurse | Adherence dose log history |
| GET | `/api/patients/<id>/photos` | Self / Caregiver / Nurse | Photo proof gallery |
| GET | `/api/photos/<id>` | Self / Caregiver / Nurse | Specific photo proof |
| GET | `/api/patients/<id>/adherence` | Self / Caregiver / Nurse | Adherence metrics & stats |

### Simulation & Emergency
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/api/ocr/scan` | Any | Multipart prescription image scan simulation |
| POST | `/api/sos` | Any | Trigger and log emergency SOS alert |
| GET | `/api/health` | Public | Service health & timestamp |

---

## 4. Visitor Tracking & Lead Capture Examples

### A. Submitting a Contact / Consultation Lead (Public)
```bash
curl -X POST http://localhost:5000/api/leads \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Jane Miller",
    "email": "jane@example.com",
    "phone": "+1 555-0199",
    "roleInterest": "Family Caregiver",
    "subject": "Care Consultation",
    "message": "Looking for automatic medication reminders for my father."
  }'
```

### B. Tracking a Custom UI Event (Public)
```bash
curl -X POST http://localhost:5000/api/analytics/track \
  -H "Content-Type: application/json" \
  -d '{
    "eventName": "view_features_modal",
    "category": "engagement",
    "pageUrl": "/#features",
    "metaData": { "source": "hero_cta", "screen": "1920x1080" }
  }'
```

### C. Viewing Visitor Analytics Overview (Caregiver / Nurse)
```bash
# Obtain token via Caregiver login
TOKEN=$(curl -s -X POST http://localhost:5000/api/auth/caregiver \
  -H "Content-Type: application/json" \
  -d '{"email":"caregiver@example.com","pin":"<YOUR_CAREGIVER_PIN>"}' | jq -r .token)

# Get analytics metrics
curl -X GET http://localhost:5000/api/analytics/overview \
  -H "Authorization: Bearer $TOKEN"
```

### D. Exporting Visitor Data to CSV
```bash
curl -X GET "http://localhost:5000/api/analytics/export?type=visitors&format=csv" \
  -H "Authorization: Bearer $TOKEN" \
  -o visitors_export.csv
```

---

## 5. Running Automated Tests

Run the test suite using Python:
```powershell
python -m unittest test_api.py
```
