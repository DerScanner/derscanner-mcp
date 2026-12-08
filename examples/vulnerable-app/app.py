"""Tiny demo service with deliberate security flaws. Use it to try derscanner-mcp.
Do not deploy this code."""
import hashlib
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "SuperSecret123!"  # deliberate: hardcoded credential


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("users.db")
    # deliberate: SQL injection
    rows = conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # deliberate: OS command injection
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


def hash_password(password: str) -> str:
    # deliberate: weak hash
    return hashlib.md5(password.encode()).hexdigest()


if __name__ == "__main__":
    app.run(debug=True)
