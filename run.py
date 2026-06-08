"""
run.py — Development startup script
Creates all database tables then starts the Flask dev server.
In production: use gunicorn instead of app.run()
  gunicorn -w 4 -b 0.0.0.0:5000 run:app
"""

import os
from app import app, db

# Ensure upload directory exists
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Create all database tables defined in models.py
with app.app_context():
    db.create_all()
    print("[*] Database tables created.")

if __name__ == "__main__":
    print("[*] Starting PlagCheck Portal on http://127.0.0.1:5000")
    # debug=True for development only — NEVER in production
    app.run(debug=True, host="127.0.0.1", port=5000)
