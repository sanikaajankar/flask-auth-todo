import re
from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD_LENGTH = 8
UPPERCASE_RE = re.compile(r'[A-Z]')
LOWERCASE_RE = re.compile(r'[a-z]')
DIGIT_RE = re.compile(r'\d')
SPECIAL_RE = re.compile(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;/~`]')

def validate_password_strength(password: str) -> list[str]:
    """Validate password complexity rules and return a list of unmet requirements."""
    errors = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if not UPPERCASE_RE.search(password):
        errors.append("Password must include at least one uppercase letter.")
    if not LOWERCASE_RE.search(password):
        errors.append("Password must include at least one lowercase letter.")
    if not DIGIT_RE.search(password):
        errors.append("Password must include at least one number.")
    if not SPECIAL_RE.search(password):
        errors.append("Password must include at least one special character.")
    return errors

def hash_password_salted(password: str) -> str:
    """Generate a salted PBKDF2-SHA256 password hash (never store plaintext)."""
    return generate_password_hash(password, method='pbkdf2:sha256', salt_length=16)

def verify_salted_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against a stored salted hash."""
    return check_password_hash(password_hash, password)
