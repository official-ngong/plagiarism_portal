"""
models.py — SQLAlchemy database models
Defines the structure of all database tables.
"""

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

# db instance — imported by app.py and used across the project
db = SQLAlchemy()


class User(UserMixin, db.Model):
    """
    Represents a registered user (student or lecturer).
    UserMixin adds: is_authenticated, is_active, is_anonymous, get_id()
    """
    __tablename__ = "users"

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(50), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    # password_hash: NEVER store plain text — store bcrypt hash only
    password_hash = db.Column(db.String(255), nullable=False)
    # role: "student" or "lecturer" — controls what they can see/do
    role          = db.Column(db.String(20), nullable=False, default="student")
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationship: one user → many submissions
    submissions = db.relationship("Submission", backref="author", lazy=True)

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"


class Submission(db.Model):
    """
    Represents a student document submission for plagiarism checking.
    """
    __tablename__ = "submissions"

    id              = db.Column(db.Integer, primary_key=True)
    title           = db.Column(db.String(200), nullable=False)
    # description: sanitized before storage (bleach strips HTML/XSS)
    description     = db.Column(db.Text, nullable=True)
    filename        = db.Column(db.String(255), nullable=False)   # Stored filename on disk
    original_name   = db.Column(db.String(255), nullable=False)   # Original uploaded name
    # plagiarism_score: percentage 0-100, set by lecturer after review
    plagiarism_score = db.Column(db.Float, nullable=True)
    # status: pending → reviewed
    status          = db.Column(db.String(20), default="pending")
    submitted_at    = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at     = db.Column(db.DateTime, nullable=True)

    # Foreign key linking submission to the student who uploaded it
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    def __repr__(self):
        return f"<Submission {self.title} by user_id={self.user_id}>"


class ContactMessage(db.Model):
    """
    Stores messages submitted via the contact form.
    All input is sanitized before storage.
    """
    __tablename__ = "contact_messages"

    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(100), nullable=False)
    email      = db.Column(db.String(120), nullable=False)
    # message: sanitized with bleach to strip any HTML/script tags
    message    = db.Column(db.Text, nullable=False)
    submitted_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<ContactMessage from {self.email}>"
