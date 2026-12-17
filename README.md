# Secure Flask Authenticated To-Do App

A refactored Flask + Flask-Login task manager enforcing multi-criteria password strength checks and salted PBKDF2-SHA256 password hashing (`salt_length=16`), storing only cryptographic hashes in SQLite.

## Security Architecture
- **`security.py`**: Enforces password strength (8+ chars, uppercase, lowercase, digit, special character) and generates salted hashes via `werkzeug.security.generate_password_hash(..., method='pbkdf2:sha256', salt_length=16)`.
- **`models.py`**: Stores only `password_hash`—plaintext passwords are never persisted.
- **`app.py`**: Validates password strength during `/register`, verifies salted hashes during `/login`, and protects `/` and `/delete/<id>` with `@login_required`.
