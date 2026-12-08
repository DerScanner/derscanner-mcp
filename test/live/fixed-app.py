"""Demo service after the fixes an agent applies in the live scenario."""
import hashlib
import os
import sqlite3
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("users.db")
    rows = conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not all(c.isalnum() or c in ".-" for c in host):
        abort(400)
    out = subprocess.check_output(["ping", "-c", "1", host])
    return out


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000).hex()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
