"""
app.py — Main Flask application
Wires together all extensions, registers routes, and runs the app.
"""

import os
import uuid
import bleach
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, redirect, url_for,
    flash, request, session, jsonify, abort
)
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user
)
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename

from config import Config
from models import db, User, Submission, ContactMessage
from forms import RegistrationForm, LoginForm, SubmissionForm, ContactForm, ScoreForm

# ── App Factory ───────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config.from_object(Config)

# ── Extensions ────────────────────────────────────────────────────────────────
db.init_app(app)          # SQLAlchemy ORM
bcrypt = Bcrypt(app)      # Password hashing
jwt = JWTManager(app)     # JWT for API authentication

# Rate limiter: prevents brute-force attacks by limiting requests per IP
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# Flask-Login setup
login_manager = LoginManager(app)
login_manager.login_view = "login"          # Redirect unauthenticated users here
login_manager.login_message_category = "warning"
login_manager.login_message = "Please log in to access this page."


@login_manager.user_loader
def load_user(user_id):
    """
    Flask-Login callback: loads a user from the database by their ID.
    Called on every request to restore the current_user object.
    """
    return User.query.get(int(user_id))


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def allowed_file(filename):
    """Check if uploaded file has a whitelisted extension."""
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in app.config["ALLOWED_EXTENSIONS"]
    )


def sanitize_input(text):
    """
    Part C — Data Sanitization.
    Uses bleach to strip ALL HTML tags and attributes from user input.
    Prevents XSS: <script>alert('xss')</script> → plain text
    strip=True removes tags rather than escaping them.
    """
    return bleach.clean(text, tags=[], attributes={}, strip=True)


def lecturer_required(f):
    """
    Custom decorator: restricts a route to lecturer role only.
    Applied on top of @login_required.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != "lecturer":
            abort(403)  # Forbidden
        return f(*args, **kwargs)
    return decorated_function


def refresh_session():
    """
    Part D — Session regeneration.
    Updates session timestamp on every request to implement inactivity timeout.
    """
    session.modified = True  # Resets the session cookie expiry timer


# ══════════════════════════════════════════════════════════════════════════════
#  BEFORE EACH REQUEST — Session Management
# ══════════════════════════════════════════════════════════════════════════════

@app.before_request
def manage_session():
    """
    Part D — Runs before every route handler.
    Makes sessions permanent (respects PERMANENT_SESSION_LIFETIME = 30 min).
    Refreshes the inactivity timer on every request.
    """
    session.permanent = True   # Enable permanent sessions with timeout
    refresh_session()          # Reset inactivity timer


# ══════════════════════════════════════════════════════════════════════════════
#  PART A — AUTHENTICATION ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    User registration.
    - Validates form input via WTForms (CSRF included automatically)
    - Hashes password with bcrypt before storing
    - Never stores plain-text password
    """
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = RegistrationForm()

    if form.validate_on_submit():  # True only on POST with valid CSRF + all validators pass
        # Hash the password — bcrypt generates a random salt automatically
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode("utf-8")

        user = User(
            username=sanitize_input(form.username.data),
            email=sanitize_input(form.email.data),
            password_hash=hashed_pw,
            role=form.role.data
        )
        db.session.add(user)
        db.session.commit()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("auth/register.html", form=form, title="Register")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")   # Brute-force protection: max 10 login attempts/min per IP
def login():
    """
    User login.
    - Verifies password against bcrypt hash
    - Regenerates session after successful login (Part D — session fixation prevention)
    - Sets secure session
    """
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        # bcrypt.check_password_hash compares plain input against stored hash
        if user and bcrypt.check_password_hash(user.password_hash, form.password.data):
            # Session regeneration: clear old session data before creating new one
            # Prevents session fixation attacks
            session.clear()

            login_user(user)   # Flask-Login: stores user_id in session cookie

            flash(f"Welcome back, {user.username}!", "success")

            # Redirect to originally requested page if available
            next_page = request.args.get("next")
            return redirect(next_page or url_for("dashboard"))
        else:
            # Generic error: don't reveal whether email or password was wrong
            flash("Invalid email or password.", "danger")

    return render_template("auth/login.html", form=form, title="Login")


@app.route("/logout")
@login_required
def logout():
    """
    Part A + D — Logout.
    - Calls Flask-Login logout (removes user_id from session)
    - Clears the entire session (invalidates session token)
    - Prevents session reuse after logout
    """
    logout_user()
    session.clear()  # Invalidate all session data
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
@app.route("/dashboard")
@login_required
def dashboard():
    """
    Role-based dashboard.
    Students see their own submissions.
    Lecturers see all submissions across all students.
    """
    if current_user.role == "lecturer":
        # Lecturers see everything
        submissions = Submission.query.order_by(Submission.submitted_at.desc()).all()
        return render_template("dashboard/lecturer.html", submissions=submissions, title="Lecturer Dashboard")
    else:
        # Students see only their own submissions
        submissions = Submission.query.filter_by(user_id=current_user.id)\
                                      .order_by(Submission.submitted_at.desc()).all()
        return render_template("dashboard/student.html", submissions=submissions, title="My Submissions")


# ══════════════════════════════════════════════════════════════════════════════
#  PART B — FILE UPLOAD + SUBMISSION
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/submit", methods=["GET", "POST"])
@login_required
def submit():
    """
    Part B — File upload with validation.
    - File type restricted to PDF, DOCX, TXT (whitelist approach)
    - File size limited by MAX_CONTENT_LENGTH in config (5MB)
    - Filename sanitized with secure_filename() to prevent path traversal
    - UUID prepended to filename to prevent overwrite attacks
    """
    form = SubmissionForm()

    if form.validate_on_submit():
        file = form.document.data

        # Double-check extension server-side (never trust client-side alone)
        if not allowed_file(file.filename):
            flash("Invalid file type. Only PDF, DOCX, TXT allowed.", "danger")
            return redirect(url_for("submit"))

        # secure_filename() strips path separators and dangerous characters
        # e.g. "../../etc/passwd" → "etc_passwd"
        safe_name = secure_filename(file.filename)

        # Prepend UUID to guarantee unique filename — prevents overwrite
        unique_filename = f"{uuid.uuid4().hex}_{safe_name}"

        save_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_filename)
        file.save(save_path)

        # Part C — sanitize text fields before storing
        clean_title       = sanitize_input(form.title.data)
        clean_description = sanitize_input(form.description.data or "")

        submission = Submission(
            title=clean_title,
            description=clean_description,
            filename=unique_filename,
            original_name=safe_name,
            user_id=current_user.id
        )
        db.session.add(submission)
        db.session.commit()

        flash("Submission uploaded successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("submission/submit.html", form=form, title="New Submission")


@app.route("/submission/<int:sub_id>")
@login_required
def view_submission(sub_id):
    """
    View a single submission.
    Students can only view their own. Lecturers can view all.
    """
    submission = Submission.query.get_or_404(sub_id)

    # Access control: students cannot view others' submissions
    if current_user.role == "student" and submission.user_id != current_user.id:
        abort(403)

    return render_template("submission/view.html", submission=submission, title="Submission Details")


@app.route("/submission/<int:sub_id>/score", methods=["GET", "POST"])
@login_required
@lecturer_required   # Only lecturers can assign scores
def score_submission(sub_id):
    """Lecturer assigns a plagiarism score to a submission."""
    submission = Submission.query.get_or_404(sub_id)
    form = ScoreForm()

    if form.validate_on_submit():
        score = float(form.plagiarism_score.data)

        # Validate score range server-side
        if not (0 <= score <= 100):
            flash("Score must be between 0 and 100.", "danger")
            return redirect(url_for("score_submission", sub_id=sub_id))

        submission.plagiarism_score = score
        submission.status = "reviewed"
        submission.reviewed_at = datetime.utcnow()
        db.session.commit()

        flash(f"Score of {score}% saved.", "success")
        return redirect(url_for("view_submission", sub_id=sub_id))

    return render_template("submission/score.html", form=form, submission=submission, title="Assign Score")


# ══════════════════════════════════════════════════════════════════════════════
#  PART B + C — CONTACT FORM
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/contact", methods=["GET", "POST"])
def contact():
    """
    Part B — Validates contact form input.
    Part C — Sanitizes all fields with bleach before saving to DB.
    Demonstrates XSS prevention on text inputs.
    """
    form = ContactForm()

    if form.validate_on_submit():
        # Sanitize every field — strip any HTML or script injection attempts
        clean_name    = sanitize_input(form.name.data)
        clean_email   = sanitize_input(form.email.data)
        clean_message = sanitize_input(form.message.data)

        msg = ContactMessage(
            name=clean_name,
            email=clean_email,
            message=clean_message
        )
        db.session.add(msg)
        db.session.commit()

        flash("Message sent successfully!", "success")
        return redirect(url_for("contact"))

    return render_template("contact.html", form=form, title="Contact Us")


# ══════════════════════════════════════════════════════════════════════════════
#  PART E — API ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/token", methods=["POST"])
@limiter.limit("5 per minute")   # Limit token requests to prevent abuse
def api_token():
    """
    API login endpoint — returns a JWT access token.
    Clients send: { "email": "...", "password": "..." }
    Response: { "access_token": "..." }
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400

    email    = data.get("email", "")
    password = data.get("password", "")

    user = User.query.filter_by(email=email).first()

    if user and bcrypt.check_password_hash(user.password_hash, password):
        # Create JWT token with user ID as identity
        token = create_access_token(identity=str(user.id))
        return jsonify({"access_token": token}), 200

    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/api/profile", methods=["GET"])
@jwt_required()   # Requires valid Bearer token in Authorization header
def api_profile():
    """
    Part E — Protected API endpoint.
    Returns current user's profile as JSON.
    Authorization: Bearer <token>
    """
    user_id = get_jwt_identity()  # Extracts user ID from the JWT payload
    user = User.query.get(int(user_id))

    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "id":         user.id,
        "username":   user.username,
        "email":      user.email,
        "role":       user.role,
        "created_at": user.created_at.isoformat()
    }), 200


@app.route("/api/submissions", methods=["GET"])
@jwt_required()   # Protected — must be authenticated
def api_submissions():
    """
    Part E — Returns plagiarism scores as JSON.
    Students see only their own. Lecturers see all.
    """
    user_id = get_jwt_identity()
    user = User.query.get(int(user_id))

    if not user:
        return jsonify({"error": "User not found"}), 404

    if user.role == "lecturer":
        subs = Submission.query.all()
    else:
        subs = Submission.query.filter_by(user_id=user.id).all()

    result = [{
        "id":               s.id,
        "title":            s.title,
        "status":           s.status,
        "plagiarism_score": s.plagiarism_score,
        "submitted_at":     s.submitted_at.isoformat()
    } for s in subs]

    return jsonify({"submissions": result, "count": len(result)}), 200


# ══════════════════════════════════════════════════════════════════════════════
#  ERROR HANDLERS
# ══════════════════════════════════════════════════════════════════════════════

@app.errorhandler(403)
def forbidden(e):
    return render_template("errors/403.html"), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("errors/404.html"), 404


@app.errorhandler(413)
def file_too_large(e):
    """Triggered when uploaded file exceeds MAX_CONTENT_LENGTH (5MB)."""
    flash("File too large. Maximum size is 5MB.", "danger")
    return redirect(url_for("submit"))


# ══════════════════════════════════════════════════════════════════════════════
#  STARTUP
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    with app.app_context():
        db.create_all()   # Create all tables if they don't exist
        os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # debug=False in production — never expose debug mode publicly
    app.run(debug=False, host="0.0.0.0", port=5000)
