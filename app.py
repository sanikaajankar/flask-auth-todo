import os
import re
import secrets
from flask import Flask, flash, redirect, render_template, request, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy.exc import SQLAlchemyError
from models import Task, User, db
from security import validate_password_strength

USERNAME_RE = re.compile(r'^[A-Za-z0-9_]{3,30}$')

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY') or secrets.token_hex(32)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///auth_todo.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Secure Session & Remember Cookie Configuration (HttpOnly, Secure, SameSite)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SECURE'] = True

csrf = CSRFProtect(app)
db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'error'

@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    """Handle missing or invalid CSRF tokens cleanly."""
    flash(f'CSRF validation failed: {error.description}', 'error')
    return redirect(request.referrer or url_for('login')), 400

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

with app.app_context():
    db.create_all()

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Register a user with CSRF protection, password strength checks, and salted hashing."""
    if current_user.is_authenticated:
        return redirect(url_for('todos'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not USERNAME_RE.match(username):
            flash('Username must be 3-30 alphanumeric or underscore characters.', 'error')
            return render_template('register.html'), 400
        strength_errors = validate_password_strength(password)
        if strength_errors:
            for err in strength_errors:
                flash(err, 'error')
            return render_template('register.html'), 400
        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'error')
            return render_template('register.html'), 409
        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Authenticate user with CSRF protection and secure HttpOnly session cookies."""
    if current_user.is_authenticated:
        return redirect(url_for('todos'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('todos'))
        flash('Invalid username or password.', 'error')
        return render_template('login.html'), 401
    return render_template('login.html')

@app.route('/logout', methods=['GET', 'POST'])
@login_required
def logout():
    """End the active user session."""
    logout_user()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

@app.route('/', methods=['GET', 'POST'])
@login_required
def todos():
    """Protected to-do list with CSRF-protected task creation."""
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        if title and len(title) <= 200:
            try:
                db.session.add(Task(title=title, user_id=current_user.id))
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
        return redirect(url_for('todos'))
    user_tasks = Task.query.filter_by(user_id=current_user.id).order_by(Task.id.desc()).all()
    return render_template('todos.html', tasks=user_tasks)

@app.route('/delete/<int:task_id>', methods=['POST'])
@login_required
def delete_task(task_id):
    """Delete a task owned by the current user (CSRF-protected)."""
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()
    db.session.delete(task)
    db.session.commit()
    return redirect(url_for('todos'))

if __name__ == '__main__':
    app.run(debug=os.getenv('FLASK_DEBUG', '0') == '1')
