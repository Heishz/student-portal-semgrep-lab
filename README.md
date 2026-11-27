# UniPortal — STRIDE Lab Student Portal

A small Flask + SQLite web application based on **Lab 2 – Threat Modeling with STRIDE**. This is a teaching demo, not a production university system.

## Features
- Student and lecturer authentication, session handling, role-based access
- Student grades and attendance (read-only); lecturer can select a student
- Assignment submission (students) and authorized download (student owner/lecturer)
- Direct messages between students and lecturers
- Profile update (own name/email only; role and username cannot be changed)
- Lecturer view of recent audit events

## Kali Linux quick start

Install Python venv if necessary:

```bash
sudo apt update
sudo apt install -y python3 python3-venv
```

From this extracted project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 app.py
```

Open **http://127.0.0.1:5000**.

**Demo logins** (created only when database is empty):

| Role | Username | Password |
|---|---|---|
| Student | `student1` | `Student123!` |
| Lecturer | `lecturer1` | `Lecturer123!` |

SQLite database `portal.db` is created on the first run. Uploaded files are stored under `uploads/`. Keep both out of any public static directory.

## Access from another machine on your lab network

Use a production WSGI server instead of Flask's built-in dev server:

```bash
source .venv/bin/activate
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
waitress-serve --host=0.0.0.0 --port=5000 app:app
```

Browse `http://KALI_IP:5000` from another machine **only on a trusted isolated lab network**. This is HTTP; credentials and session cookies are not encrypted in transit. For anything internet-facing, place it behind an HTTPS reverse proxy, set `HTTPS_ONLY=1`, remove/change seeded demo accounts, use a persistent secret key from a protected environment file, and configure firewall rules. Do not expose the app and demo credentials to the internet.

## Lab STRIDE mapping

| Boundary | Implemented demonstration controls |
|---|---|
| TB01 Login | Password hashing, sessions, simple login throttling, role-based authorization, CSRF token |
| TB02 Upload | Student-only upload, 5 MB limit, extension/file-header check, random server filenames, authorized downloads, audit log |
| TB03 Messaging | Identity from authenticated session, recipient-role checks, escaping by Jinja, size/rate limits, logged sends, private message queries |
| TB04 Profile | Own-record-only updates, server-side checks, role not user editable, update log |
| TB05 Database | SQLite parameterized queries, foreign keys, constrained roles, access via app; audit event records |

**Not implemented:** MFA, CAPTCHA, external email service, cloud storage, identity-provider integration, immutable centralized logs, antivirus/content scanning, distributed rate limiting, complete OWASP ASVS compliance, full database-role segregation or automatic HTTPS. The lab document suggests these controls, but this minimal demo does not claim to satisfy them all. File-header checking is not a substitute for malware scanning. Lecturer audit-log access is a simplified lab choice, not a suitable production audit policy.

**Limitations:** Demo grades/attendance and assignment definitions are seeded sample data and read-only; no course enrollment or lecturer-to-course scope is modeled. A lecturer can view all students and submissions. The login throttle is per process and resets on restart. Multiple WSGI worker processes would not share this throttle. Timestamps are stored as UTC text. Sessions are signed Flask cookies and expire after one hour of inactivity.

## Reset demo data

Stop the server, then delete `portal.db` and any uploaded files under `uploads/` (not the directory itself), and restart the app. **This removes all changes.**
