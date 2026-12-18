# Flask Authenticated To-Do App (CSRF & Secure Cookies)

A secure Flask + Flask-Login task manager featuring global CSRF protection across all forms (`register`, `login`, `task creation`, and `task deletion`) and hardened session cookie flags (`HttpOnly`, `Secure`, `SameSite`).

## Security Features
- **CSRF Protection (`Flask-WTF`)**: `CSRFProtect(app)` validates `{{ csrf_token() }}` on every POST request (`register`, `login`, `todos`, and `delete_task`).
- **Secure Session Cookies**: Configured with `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_SAMESITE = 'Lax'`, and `REMEMBER_COOKIE_HTTPONLY = True` / `REMEMBER_COOKIE_SECURE = True`.
- **Salted Password Hashing & Strength Validation**: Enforces strong passwords and stores only PBKDF2-SHA256 salted hashes.
