from __future__ import annotations

import os
import secrets
import sqlite3
import sys
from datetime import date
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("ATTENDANCE_DB", APP_DIR / "attendance.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("ATTENDANCE_SECRET", "local-development-key-change-me")

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title>
<style>body{font:16px system-ui;max-width:980px;margin:2rem auto;padding:0 1rem;color:#17202a;background:#f6f8fb}header,.card{background:white;padding:1rem 1.25rem;border-radius:12px;margin:1rem 0;box-shadow:0 1px 5px #ccd2da}nav a{margin-right:1rem}input,select,button{font:inherit;padding:.5rem;margin:.2rem}button{cursor:pointer}table{border-collapse:collapse;width:100%}td,th{padding:.55rem;border-bottom:1px solid #ddd;text-align:left}.flash{color:#8a3500}.muted{color:#586575}</style></head><body>
<header><h1>Attendance Manager</h1>{% if user %}<nav><a href="{{ url_for('home') }}">Home</a>{% if user['role']=='instructor' %}<a href="{{ url_for('new_course') }}">Add course</a><a href="{{ url_for('new_student') }}">Add student</a>{% endif %}<a href="{{ url_for('logout') }}">Sign out ({{ user['name'] }})</a></nav>{% endif %}</header>
{% for message in get_flashed_messages() %}<p class="flash">{{ message }}</p>{% endfor %}<main>{{ body|safe }}</main></body></html>"""

def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con

def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('instructor','student')));
        CREATE TABLE IF NOT EXISTS courses(id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, instructor_id INTEGER NOT NULL REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS enrollments(course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE, student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(course_id,student_id));
        CREATE TABLE IF NOT EXISTS attendance(course_id INTEGER NOT NULL, student_id INTEGER NOT NULL, class_date TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('present','absent')), updated_by INTEGER NOT NULL REFERENCES users(id), PRIMARY KEY(course_id,student_id,class_date), FOREIGN KEY(course_id,student_id) REFERENCES enrollments(course_id,student_id));
        CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL REFERENCES users(id), action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        """)

def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

@app.before_request
def protect_forms():
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf", "")):
            abort(400, "Invalid form token. Reload and try again.")

def page(title: str, body: str, **context):
    return render_template_string(PAGE, title=title, body=render_template_string(body, **context), user=current_user())

def current_user():
    user_id = session.get("user_id")
    if user_id is None: return None
    with db() as con: return con.execute("SELECT id,name,email,role FROM users WHERE id=?", (user_id,)).fetchone()

def login_required(role: str | None = None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user: return redirect(url_for("login"))
            if role and user["role"] != role: abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate

@app.context_processor
def inject_form_helpers(): return {"csrf_token": csrf_token}

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        with db() as con: user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear(); session["user_id"] = user["id"]; csrf_token()
            return redirect(url_for("home"))
        flash("Email or password was incorrect.")
    return page("Sign in", """<section class="card"><h2>Sign in</h2><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><p><label>Email <input type="email" name="email" required></label></p><p><label>Password <input type="password" name="password" required></label></p><button>Sign in</button></form><p class="muted">Instructor account is created from the terminal. Ask your project administrator to create a student account.</p></section>""")

@app.get("/logout")
def logout(): session.clear(); return redirect(url_for("login"))

@app.get("/")
@login_required()
def home():
    user = current_user()
    with db() as con:
        if user["role"] == "instructor":
            courses = con.execute("SELECT c.*, COUNT(e.student_id) AS students FROM courses c LEFT JOIN enrollments e ON e.course_id=c.id WHERE instructor_id=? GROUP BY c.id ORDER BY code", (user["id"],)).fetchall()
        else:
            courses = con.execute("SELECT c.* FROM courses c JOIN enrollments e ON e.course_id=c.id WHERE e.student_id=? ORDER BY c.code", (user["id"],)).fetchall()
    return page("Home", """<section class="card"><h2>Your courses</h2>{% if courses %}<ul>{% for c in courses %}<li><a href="{{ url_for('course', course_id=c['id']) }}">{{ c['code'] }} — {{ c['title'] }}</a>{% if user['role']=='instructor' %} ({{ c['students'] }} students){% endif %}</li>{% endfor %}</ul>{% else %}<p>No courses yet. Instructors can add a course and student accounts.</p>{% endif %}</section>""", courses=courses, user=user)

@app.route("/courses/new", methods=["GET", "POST"])
@login_required("instructor")
def new_course():
    if request.method == "POST":
        code, title = request.form.get("code", "").strip().upper(), request.form.get("title", "").strip()
        if not code or not title: flash("Enter a course code and title.")
        else:
            try:
                with db() as con: con.execute("INSERT INTO courses(code,title,instructor_id) VALUES(?,?,?)", (code,title,session["user_id"]))
                flash("Course created."); return redirect(url_for("home"))
            except sqlite3.IntegrityError: flash("That course code already exists.")
    return page("Add course", """<section class="card"><h2>Add a course</h2><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><p><input name="code" placeholder="CSE204" required></p><p><input name="title" placeholder="Course title" required></p><button>Create course</button></form></section>""")

@app.route("/students/new", methods=["GET", "POST"])
@login_required("instructor")
def new_student():
    with db() as con: courses = con.execute("SELECT * FROM courses WHERE instructor_id=? ORDER BY code", (session["user_id"],)).fetchall()
    if request.method == "POST":
        name, email, password = request.form.get("name", "").strip(), request.form.get("email", "").strip().lower(), request.form.get("password", "")
        course_id = request.form.get("course_id", type=int)
        if len(password) < 10: flash("Use a temporary password with at least 10 characters.")
        else:
            try:
                with db() as con:
                    c = con.execute("SELECT id FROM courses WHERE id=? AND instructor_id=?", (course_id,session["user_id"])).fetchone()
                    if not c: flash("Choose one of your courses.")
                    else:
                        cur = con.execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'student')", (name,email,generate_password_hash(password)))
                        con.execute("INSERT INTO enrollments(course_id,student_id) VALUES(?,?)", (course_id,cur.lastrowid))
                        con.execute("INSERT INTO audit_log(actor_id,action,detail) VALUES(?,'student_created',?)", (session["user_id"],email))
                        flash("Student account created and enrolled."); return redirect(url_for("course", course_id=course_id))
            except sqlite3.IntegrityError: flash("An account with that email already exists.")
    return page("Add student", """<section class="card"><h2>Create student account</h2>{% if not courses %}<p>Create a course first.</p>{% else %}<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><p><input name="name" placeholder="Student name" required></p><p><input type="email" name="email" placeholder="Student email" required></p><p><input type="password" name="password" minlength="10" placeholder="Temporary password" required></p><p><select name="course_id" required>{% for c in courses %}<option value="{{ c['id'] }}">{{ c['code'] }} — {{ c['title'] }}</option>{% endfor %}</select></p><button>Create account</button></form>{% endif %}</section>""", courses=courses)

@app.route("/courses/<int:course_id>", methods=["GET", "POST"])
@login_required()
def course(course_id: int):
    user = current_user()
    with db() as con:
        c = con.execute("SELECT * FROM courses WHERE id=?", (course_id,)).fetchone()
        if not c: abort(404)
        if user["role"] == "instructor" and c["instructor_id"] != user["id"]: abort(403)
        if user["role"] == "student" and not con.execute("SELECT 1 FROM enrollments WHERE course_id=? AND student_id=?", (course_id,user["id"])).fetchone(): abort(403)
        students = con.execute("SELECT u.id,u.name,u.email,a.status FROM enrollments e JOIN users u ON u.id=e.student_id LEFT JOIN attendance a ON a.student_id=u.id AND a.course_id=e.course_id AND a.class_date=? WHERE e.course_id=? ORDER BY u.name", (date.today().isoformat(),course_id)).fetchall()
        if request.method == "POST":
            if user["role"] != "instructor": abort(403)
            for student in students:
                status = request.form.get(f"student_{student['id']}")
                if status in ("present", "absent"):
                    con.execute("INSERT INTO attendance(course_id,student_id,class_date,status,updated_by) VALUES(?,?,?,?,?) ON CONFLICT(course_id,student_id,class_date) DO UPDATE SET status=excluded.status,updated_by=excluded.updated_by", (course_id,student["id"],date.today().isoformat(),status,user["id"]))
            con.execute("INSERT INTO audit_log(actor_id,action,detail) VALUES(?,'attendance_updated',?)", (user["id"], f"{c['code']} {date.today().isoformat()}"))
            flash("Attendance saved."); return redirect(url_for("course",course_id=course_id))
    if user["role"] == "student":
        body = """<section class="card"><h2>{{ c['code'] }} — {{ c['title'] }}</h2><h3>Today's attendance</h3><p>{{ students[0]['status'] or 'Not recorded yet' }}</p></section>"""
    else:
        body = """<section class="card"><h2>{{ c['code'] }} — {{ c['title'] }}</h2><p>Mark attendance for {{ today }}.</p><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><table><tr><th>Student</th><th>Present</th><th>Absent</th></tr>{% for s in students %}<tr><td>{{ s['name'] }} <span class="muted">{{ s['email'] }}</span></td><td><input type="radio" name="student_{{ s['id'] }}" value="present" {% if s['status']=='present' %}checked{% endif %}></td><td><input type="radio" name="student_{{ s['id'] }}" value="absent" {% if s['status']=='absent' %}checked{% endif %}></td></tr>{% endfor %}</table><p><button>Save attendance</button></p></form></section>"""
    return page(c["code"], body, c=c, students=students, today=date.today().isoformat())

def create_instructor() -> None:
    name = input("Instructor name: ").strip()
    email = input("Instructor email: ").strip().lower()
    password = __import__("getpass").getpass("Password (at least 12 characters): ")
    if len(password) < 12: raise SystemExit("Password must be at least 12 characters.")
    init_db()
    try:
        with db() as con: con.execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'instructor')", (name,email,generate_password_hash(password)))
    except sqlite3.IntegrityError: raise SystemExit("That email already has an account.")
    print("Instructor created. Start the app with: python attendance_app.py")

def reset_password(email: str) -> None:
    password = __import__("getpass").getpass("New password (at least 12 characters): ")
    if len(password) < 12: raise SystemExit("Password must be at least 12 characters.")
    init_db()
    with db() as con:
        cur = con.execute("UPDATE users SET password_hash=? WHERE email=?", (generate_password_hash(password), email.strip().lower()))
        if cur.rowcount == 0: raise SystemExit("No account found with that email.")
    print("Password updated. Sign in with the new password.")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "create-instructor": create_instructor()
    elif len(sys.argv) == 3 and sys.argv[1] == "reset-password": reset_password(sys.argv[2])
    else:
        init_db()
        app.run(debug=os.environ.get("ATTENDANCE_DEBUG") == "1")
