# Flask Authenticated To-Do List

A full-stack task manager built with Python, Flask, Flask-Login, and SQLite featuring user registration, login, logout, password hashing, and user-isolated to-do lists.

## Routes
- `GET, POST /register` — Create a new user account with hashed passwords
- `GET, POST /login` — Authenticate and start a user session
- `GET, POST /logout` — End the active user session (`@login_required`)
- `GET, POST /` — View and add tasks restricted to the logged-in user (`@login_required`)
- `POST /delete/<task_id>` — Delete a task owned by the logged-in user

## How to Run Locally
1. Install dependencies: `pip install -r requirements.txt`
2. Run the server: `python app.py`
3. Open `http://localhost:5000/` in your browser.
