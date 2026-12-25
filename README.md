# Secure Attendance Manager

A local learning project built with Python, Flask, and SQLite. Instructors can create courses and student accounts, enroll students, and record daily attendance. Students can sign in and view their attendance for the current day.

## Features

- Instructor and student roles
- Course creation and student enrollment
- Daily present/absent marking
- Password hashing, role checks, and CSRF-protected forms
- Attendance edit audit records

## Run locally

Requires Python 3.10 or newer. On Windows PowerShell, from this project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create the first instructor account:

```powershell
.\.venv\Scripts\python.exe .\attendance_app.py create-instructor
```

Start the app:

```powershell
.\.venv\Scripts\python.exe .\attendance_app.py
```

Open http://127.0.0.1:5000. Sign in, create a course, add student accounts, then mark attendance. Keep the terminal window open while using the app.

## Project status

This is an educational prototype intended for local use. It is not ready for handling real student records or public deployment. It currently records attendance for the current date, and account creation is performed by the instructor from the local app.

## Security notes

- Passwords are stored using Werkzeug password hashes.
- Forms use CSRF tokens, database queries use parameters, and instructor/student routes check roles.
- The app uses a development secret key by default. Before any deployment, set a private random `ATTENDANCE_SECRET` environment variable, use HTTPS, and review authentication, privacy, and deployment security.
- Do not commit `attendance.db`, real student details, passwords, or secret keys. The `.gitignore` excludes the local database and virtual environment.

## Next improvements

- Attendance reports by date range and student
- Instructor-managed enrollment and account password changes
- Login throttling and automated tests
- Deployment configuration with secure secrets and HTTPS
