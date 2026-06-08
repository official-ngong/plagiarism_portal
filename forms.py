"""
forms.py — WTForms form definitions
Each form includes built-in validation rules.
FlaskForm automatically adds CSRF protection to every form.
"""

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired, FileAllowed
from wtforms import (
    StringField, PasswordField, SelectField,
    TextAreaField, SubmitField, EmailField
)
from wtforms.validators import (
    DataRequired, Email, Length,
    EqualTo, Regexp, ValidationError, Optional
)
from models import User


# ══════════════════════════════════════════════════════════════════════════════
#  AUTHENTICATION FORMS
# ══════════════════════════════════════════════════════════════════════════════

class RegistrationForm(FlaskForm):
    """Part A + B: User registration with full validation."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            # Length: between 3 and 30 characters
            Length(min=3, max=30, message="Username must be 3–30 characters."),
            # Regexp: only letters, numbers, underscores — no special chars
            Regexp(
                r"^[A-Za-z0-9_]+$",
                message="Username can only contain letters, numbers, and underscores."
            )
        ]
    )

    email = EmailField(
        "Email",
        validators=[
            DataRequired(message="Email is required."),
            # Email validator checks format: user@domain.tld
            Email(message="Enter a valid email address."),
            Length(max=120)
        ]
    )

    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, message="Password must be at least 8 characters."),
            # Regexp enforces strong password: uppercase + lowercase + digit + special char
            Regexp(
                r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&_\-])[A-Za-z\d@$!%*?&_\-]{8,}$",
                message="Password must contain uppercase, lowercase, number, and special character."
            )
        ]
    )

    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(),
            # EqualTo: checks that this field matches the 'password' field
            EqualTo("password", message="Passwords must match.")
        ]
    )

    role = SelectField(
        "Role",
        choices=[("student", "Student"), ("lecturer", "Lecturer")],
        validators=[DataRequired()]
    )

    submit = SubmitField("Register")

    # Custom validator: checks DB to prevent duplicate usernames
    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError("Username already taken. Choose another.")

    # Custom validator: checks DB to prevent duplicate emails
    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError("Email already registered.")


class LoginForm(FlaskForm):
    """Part A: User login form."""

    email = EmailField(
        "Email",
        validators=[
            DataRequired(message="Email is required."),
            Email(message="Enter a valid email address.")
        ]
    )

    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")]
    )

    submit = SubmitField("Login")


# ══════════════════════════════════════════════════════════════════════════════
#  SUBMISSION FORM
# ══════════════════════════════════════════════════════════════════════════════

class SubmissionForm(FlaskForm):
    """Part B: File upload form with type and description validation."""

    title = StringField(
        "Submission Title",
        validators=[
            DataRequired(message="Title is required."),
            Length(min=5, max=200, message="Title must be 5–200 characters.")
        ]
    )

    description = TextAreaField(
        "Description",
        validators=[
            Optional(),
            Length(max=1000, message="Description must be under 1000 characters.")
        ]
    )

    # FileAllowed: whitelist of permitted extensions (Part B — file type restriction)
    # FileRequired: ensures a file was actually selected
    document = FileField(
        "Upload Document",
        validators=[
            FileRequired(message="Please select a file to upload."),
            FileAllowed(
                ["pdf", "docx", "txt"],
                message="Only PDF, DOCX, and TXT files are allowed."
            )
        ]
    )

    submit = SubmitField("Submit for Review")


# ══════════════════════════════════════════════════════════════════════════════
#  CONTACT FORM
# ══════════════════════════════════════════════════════════════════════════════

class ContactForm(FlaskForm):
    """Part B + C: Contact form with sanitization applied on submission."""

    name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Name is required."),
            Length(min=2, max=100, message="Name must be 2–100 characters."),
            # No numbers or special chars allowed in names
            Regexp(r"^[A-Za-z\s\-']+$", message="Name can only contain letters and spaces.")
        ]
    )

    email = EmailField(
        "Email",
        validators=[
            DataRequired(message="Email is required."),
            Email(message="Enter a valid email address.")
        ]
    )

    message = TextAreaField(
        "Message",
        validators=[
            DataRequired(message="Message is required."),
            Length(min=10, max=2000, message="Message must be 10–2000 characters.")
        ]
    )

    submit = SubmitField("Send Message")


# ══════════════════════════════════════════════════════════════════════════════
#  PLAGIARISM SCORE FORM (Lecturer only)
# ══════════════════════════════════════════════════════════════════════════════

class ScoreForm(FlaskForm):
    """Allows lecturers to assign a plagiarism score to a submission."""

    plagiarism_score = StringField(
        "Plagiarism Score (0–100)",
        validators=[
            DataRequired(),
            Regexp(r"^\d{1,3}(\.\d{1,2})?$", message="Enter a valid score between 0 and 100.")
        ]
    )

    submit = SubmitField("Save Score")
