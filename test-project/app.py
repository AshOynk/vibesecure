import os
import pickle
import yaml
import hashlib
import subprocess
from flask import Flask, request, render_template_string, jsonify

app = Flask(__name__)

# VS-001: Hardcoded secret
app.secret_key = 'my-super-secret-flask-key-2024'
DATABASE_URL = 'postgresql://admin:password123@db.example.com:5432/myapp'

# VS-007: Debug mode
app.run(debug=True)

# VS-002: SQL injection (Python f-string)
@app.route('/search')
def search():
    query = request.args.get('q')
    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{query}%'")

# VS-003: XSS via |safe filter
@app.route('/profile/<username>')
def profile(username):
    bio = request.args.get('bio', '')
    return render_template_string(f"<div>{bio}</div>")

# VS-004: Command injection
@app.route('/lookup')
def lookup():
    domain = request.args.get('domain')
    result = os.system(f'nslookup {domain}')
    subprocess.call(request.args.get('cmd'), shell=True)

# VS-012: Insecure deserialization
@app.route('/load')
def load_data():
    data = pickle.loads(request.data)
    config = yaml.load(request.data)

# VS-009: Weak hash
@app.route('/hash')
def hash_password():
    password = request.form.get('password')
    return hashlib.md5(password.encode()).hexdigest()

# VS-016: Logging password
@app.route('/login', methods=['POST'])
def login():
    password = request.form.get('password')
    print(f"Login attempt with password: {password}")

# VS-015: SSL disabled
import requests
resp = requests.get('https://api.example.com', verify=False)
