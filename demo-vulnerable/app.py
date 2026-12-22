import os
import sqlite3
import subprocess
import pickle
import hashlib
import yaml
from flask import Flask, request

app = Flask(__name__)

# Hardcoded credentials
ADMIN_USER = "admin"
ADMIN_PASSWORD = "admin12345"
API_TOKEN = "token_ABCDEF1234567890"

@app.route("/run")
def run_cmd():
    cmd = request.args.get("cmd", "echo hi")
    return subprocess.check_output(cmd, shell=True)  # command injection

@app.route("/user")
def get_user():
    username = request.args.get("name", "")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    q = "SELECT * FROM users WHERE username = '" + username + "';"  # SQL injection
    cur.execute(q)
    return str(cur.fetchall())

@app.route("/login")
def login():
    user = request.args.get("user")
    pw = request.args.get("pw")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    # SQL injection via f-string
    cur.execute(f"SELECT * FROM users WHERE username='{user}' AND password='{pw}'")
    return str(cur.fetchone())

@app.route("/load")
def load_data():
    data = request.args.get("data", "")
    return pickle.loads(bytes.fromhex(data))  # insecure deserialization

@app.route("/hash")
def hash_pw():
    pw = request.args.get("pw", "")
    return hashlib.md5(pw.encode()).hexdigest()  # weak crypto

@app.route("/yaml")
def load_yaml():
    body = request.args.get("y", "{}")
    return str(yaml.load(body, Loader=yaml.Loader))  # unsafe yaml load

@app.route("/eval")
def eval_code():
    code = request.args.get("code", "1+1")
    return str(eval(code))  # code injection
