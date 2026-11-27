"""Small STRIDE student portal lab. Flask + SQLite; not a production identity system."""
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)

BASE = Path(__file__).resolve().parent
DB = Path(os.environ.get('PORTAL_DB', str(BASE / 'portal.db')))
UPLOADS = Path(os.environ.get('PORTAL_UPLOADS', str(BASE / 'uploads')))
UPLOADS.mkdir(parents=True, exist_ok=True)
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY', '0') == '1',
    PERMANENT_SESSION_LIFETIME=3600,
)
# Process-local limit is suitable for a single-instance teaching lab, not distributed deployment.
FAILED = {}
ALLOWED = {'pdf', 'txt', 'png', 'jpg', 'jpeg', 'docx'}


def conn():
    if 'db' not in g:
        g.db = sqlite3.connect(str(DB), timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def utcnow():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def log(action, subject=''):
    conn().execute('INSERT INTO audit_logs(user_id, action, subject, created_at) VALUES (?,?,?,?)',
                   (session.get('uid'), action, subject[:160], utcnow()))
    conn().commit()


def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB))
    db.executescript('''
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','lecturer')),
      name TEXT NOT NULL, email TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS grades (
      id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES users(id),
      course TEXT NOT NULL, grade TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS attendance (
      id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES users(id),
      course TEXT NOT NULL, sessions_attended INTEGER NOT NULL, total_sessions INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS assignments (
      id INTEGER PRIMARY KEY, title TEXT NOT NULL, course TEXT NOT NULL, due_date TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS submissions (
      id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL REFERENCES assignments(id),
      student_id INTEGER NOT NULL REFERENCES users(id),
      original_name TEXT NOT NULL, stored_name TEXT NOT NULL UNIQUE,
      size INTEGER NOT NULL, uploaded_at TEXT NOT NULL,
      UNIQUE(assignment_id, student_id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id),
      recipient_id INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL, sent_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id),
      action TEXT NOT NULL, subject TEXT NOT NULL, created_at TEXT NOT NULL
    );
    ''')
    if not db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
        db.executemany('INSERT INTO users(username,password_hash,role,name,email) VALUES(?,?,?,?,?)', [
          ('student1', generate_password_hash('Student123!'), 'student', 'Alex Student', 'alex@university.test'),
          ('lecturer1', generate_password_hash('Lecturer123!'), 'lecturer', 'Dr. Taylor', 'taylor@university.test')
        ])
        sid = db.execute("SELECT id FROM users WHERE username='student1'").fetchone()[0]
        db.executemany('INSERT INTO grades(student_id,course,grade) VALUES(?,?,?)',
                       [(sid, 'Network Security', 'A-'), (sid, 'Database Systems', 'B+')])
        db.executemany('INSERT INTO attendance(student_id,course,sessions_attended,total_sessions) VALUES(?,?,?,?)',
                       [(sid, 'Network Security', 11, 12), (sid, 'Database Systems', 10, 12)])
        db.executemany('INSERT INTO assignments(title,course,due_date) VALUES(?,?,?)', [
          ('STRIDE Threat Model', 'Network Security', '2026-12-15'),
          ('SQL Query Exercises', 'Database Systems', '2026-12-20')
        ])
    db.commit()
    db.close()


@app.before_request
def security_and_user():
    g.user = None
    if session.get('uid'):
        g.user = conn().execute('SELECT id,username,role,name,email FROM users WHERE id=?',
                                (session['uid'],)).fetchone()
        if g.user is None:
            session.clear()
    if request.method == 'POST':
        sent = request.form.get('_csrf', '')
        if not sent or not secrets.compare_digest(sent, session.get('csrf', '')):
            abort(400, description='Invalid form token. Refresh the page and try again.')


@app.after_request
def response_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.context_processor
def inject_csrf():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return {'csrf': session['csrf'], 'current_user': g.get('user')}


def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not g.user:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorator(f):
        @wraps(f)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user['role'] != role:
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


@app.route('/')
def index():
    return redirect(url_for('dashboard') if g.user else url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if g.user:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        name = request.form.get('username', '').strip().lower()[:80]
        password = request.form.get('password', '')
        key = (request.remote_addr or 'unknown', name)
        history = [t for t in FAILED.get(key, []) if time.monotonic() - t < 300]
        if len(history) >= 5:
            flash('Too many attempts. Try again in five minutes.', 'error')
            return render_template('login.html'), 429
        user = conn().execute('SELECT * FROM users WHERE username=?', (name,)).fetchone()
        if not user or not check_password_hash(user['password_hash'], password):
            FAILED[key] = history + [time.monotonic()]
            flash('Invalid username or password.', 'error')
            return render_template('login.html'), 401
        FAILED.pop(key, None)
        session.clear()
        session['uid'] = user['id']
        session['csrf'] = secrets.token_urlsafe(32)
        session.permanent = True
        log('login', name)
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.post('/logout')
@login_required
def logout():
    log('logout')
    session.clear()
    flash('Signed out successfully.', 'success')
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    db = conn()
    students = db.execute("SELECT id,name FROM users WHERE role='student' ORDER BY name").fetchall() if g.user['role'] == 'lecturer' else []
    return render_template('dashboard.html', students=students,
                           assignment_count=db.execute('SELECT COUNT(*) FROM assignments').fetchone()[0],
                           message_count=db.execute('SELECT COUNT(*) FROM messages WHERE recipient_id=?', (g.user['id'],)).fetchone()[0])


@app.route('/academics')
@login_required
def academics():
    if g.user['role'] == 'student':
        student_id = g.user['id']
    else:
        try:
            student_id = int(request.args.get('student', '0'))
        except ValueError:
            abort(400)
        if not conn().execute("SELECT 1 FROM users WHERE id=? AND role='student'", (student_id,)).fetchone():
            student_id = None
    grades = conn().execute('SELECT course,grade FROM grades WHERE student_id=?', (student_id,)).fetchall()
    attendance = conn().execute('SELECT course,sessions_attended,total_sessions FROM attendance WHERE student_id=?', (student_id,)).fetchall()
    students = conn().execute("SELECT id,name FROM users WHERE role='student' ORDER BY name").fetchall() if g.user['role'] == 'lecturer' else []
    return render_template('academics.html', grades=grades, attendance=attendance, students=students, student_id=student_id)


def valid_file(file):
    name = secure_filename(file.filename or '')
    ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
    if not name or ext not in ALLOWED:
        return False, name
    head = file.stream.read(8)
    file.stream.seek(0)
    valid = (ext == 'pdf' and head.startswith(b'%PDF-') or
             ext == 'png' and head.startswith(b'\x89PNG\r\n\x1a\n') or
             ext in {'jpg', 'jpeg'} and head.startswith(b'\xff\xd8\xff') or
             ext == 'docx' and head.startswith(b'PK\x03\x04') or
             ext == 'txt' and b'\x00' not in head)
    return valid, name


@app.route('/assignments')
@login_required
def assignments():
    items = conn().execute('SELECT * FROM assignments ORDER BY due_date,id').fetchall()
    submissions = conn().execute('''SELECT s.*, a.title, u.name AS student_name FROM submissions s
      JOIN assignments a ON a.id=s.assignment_id JOIN users u ON u.id=s.student_id
      WHERE (?='lecturer' OR s.student_id=?) ORDER BY s.uploaded_at DESC''',
      (g.user['role'], g.user['id'])).fetchall()
    return render_template('assignments.html', items=items, submissions=submissions)


@app.post('/assignments/<int:assignment_id>/submit')
@role_required('student')
def submit_assignment(assignment_id):
    if not conn().execute('SELECT 1 FROM assignments WHERE id=?', (assignment_id,)).fetchone():
        abort(404)
    file = request.files.get('file')
    if not file:
        flash('Choose a file to submit.', 'error')
        return redirect(url_for('assignments'))
    ok, name = valid_file(file)
    if not ok:
        flash('Only valid PDF, TXT, DOCX, PNG or JPG files are accepted.', 'error')
        return redirect(url_for('assignments'))
    old = conn().execute('SELECT stored_name FROM submissions WHERE assignment_id=? AND student_id=?',
                         (assignment_id, g.user['id'])).fetchone()
    stored = secrets.token_hex(20) + '.' + name.rsplit('.', 1)[-1].lower()
    path = UPLOADS / stored
    file.save(str(path))
    size = path.stat().st_size
    if size == 0:
        path.unlink(missing_ok=True)
        flash('The file is empty.', 'error')
        return redirect(url_for('assignments'))
    try:
        conn().execute('''INSERT INTO submissions(assignment_id,student_id,original_name,stored_name,size,uploaded_at)
          VALUES(?,?,?,?,?,?) ON CONFLICT(assignment_id,student_id) DO UPDATE SET
          original_name=excluded.original_name,stored_name=excluded.stored_name,size=excluded.size,uploaded_at=excluded.uploaded_at''',
          (assignment_id, g.user['id'], name, stored, size, utcnow()))
        conn().commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if old:
        (UPLOADS / old['stored_name']).unlink(missing_ok=True)
    log('assignment_submit', f'assignment={assignment_id} file={name}')
    flash('Assignment submitted.', 'success')
    return redirect(url_for('assignments'))


@app.route('/submissions/<int:submission_id>/download')
@login_required
def download(submission_id):
    row = conn().execute('SELECT * FROM submissions WHERE id=?', (submission_id,)).fetchone()
    if not row:
        abort(404)
    if g.user['role'] != 'lecturer' and row['student_id'] != g.user['id']:
        abort(403)
    log('assignment_download', f'submission={submission_id}')
    return send_from_directory(UPLOADS, row['stored_name'], as_attachment=True,
                               download_name=row['original_name'])


@app.route('/messages', methods=['GET', 'POST'])
@login_required
def messages():
    if request.method == 'POST':
        try:
            recipient_id = int(request.form.get('recipient', '0'))
        except ValueError:
            abort(400)
        body = request.form.get('body', '').strip()
        recipient = conn().execute('SELECT id,role FROM users WHERE id=?', (recipient_id,)).fetchone()
        if not recipient or recipient['id'] == g.user['id'] or recipient['role'] == g.user['role']:
            flash('Choose a valid recipient with the other role.', 'error')
        elif not 1 <= len(body) <= 2000:
            flash('Message must contain 1–2000 characters.', 'error')
        else:
            recent = conn().execute('SELECT COUNT(*) FROM messages WHERE sender_id=? AND sent_at>=?',
                (g.user['id'], datetime.fromtimestamp(time.time()-60, timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))).fetchone()[0]
            if recent >= 5:
                flash('Message limit reached. Try again shortly.', 'error')
            else:
                conn().execute('INSERT INTO messages(sender_id,recipient_id,body,sent_at) VALUES(?,?,?,?)',
                               (g.user['id'], recipient_id, body, utcnow()))
                conn().commit()
                log('message_send', f'recipient={recipient_id}')
                flash('Message sent.', 'success')
                return redirect(url_for('messages'))
    peers = conn().execute('SELECT id,name FROM users WHERE role!=? ORDER BY name', (g.user['role'],)).fetchall()
    rows = conn().execute('''SELECT m.*, s.name AS sender_name, r.name AS recipient_name FROM messages m
      JOIN users s ON m.sender_id=s.id JOIN users r ON m.recipient_id=r.id
      WHERE m.sender_id=? OR m.recipient_id=? ORDER BY m.id DESC''', (g.user['id'],g.user['id'])).fetchall()
    return render_template('messages.html', peers=peers, messages=rows)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        if not 2 <= len(name) <= 100 or not 5 <= len(email) <= 150 or '@' not in email:
            flash('Enter a valid name and email address.', 'error')
        else:
            conn().execute('UPDATE users SET name=?,email=? WHERE id=?', (name,email,g.user['id']))
            conn().commit()
            log('profile_update', 'name,email')
            flash('Profile updated.', 'success')
            return redirect(url_for('profile'))
    return render_template('profile.html')


@app.route('/audit')
@role_required('lecturer')
def audit():
    rows = conn().execute('''SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id
      ORDER BY a.id DESC LIMIT 100''').fetchall()
    return render_template('audit.html', rows=rows)


@app.errorhandler(403)
def denied(error):
    return render_template('error.html', message='Access denied.'), 403


@app.errorhandler(404)
def missing(error):
    return render_template('error.html', message='Page not found.'), 404


@app.errorhandler(413)
def too_large(error):
    return render_template('error.html', message='File too large. The limit is 5 MB.'), 413


@app.errorhandler(400)
def bad_request(error):
    return render_template('error.html', message='Invalid request or form token.'), 400


init_db()
if __name__ == '__main__':
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5000')),
            debug=False)
