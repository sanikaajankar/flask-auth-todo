from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from security import hash_password_salted, verify_salted_password

db = SQLAlchemy()

class User(UserMixin, db.Model):
    """User account model storing only usernames and salted password hashes."""
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    tasks = db.relationship('Task', backref='owner', lazy=True)

    def set_password(self, raw_password: str) -> None:
        """Hash raw password with a cryptographic salt; discard plaintext immediately."""
        self.password_hash = hash_password_salted(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify candidate password against the stored salted hash."""
        return verify_salted_password(self.password_hash, raw_password)

class Task(db.Model):
    """To-do item restricted to a specific authenticated user."""
    __tablename__ = 'tasks'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    completed = db.Column(db.Boolean, default=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
