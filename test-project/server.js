const express = require('express');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const { exec } = require('child_process');
const fs = require('fs');

const app = express();

// VS-006: Open CORS
app.use(cors());

// VS-001: Hardcoded secret
const JWT_SECRET = 'super-secret-key-do-not-share-12345';
const API_KEY = 'sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234';
const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';

// VS-005: JWT without expiry
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // VS-005: Hardcoded password comparison
  if (password === 'admin123') {
    const token = jwt.sign({ user: username }, JWT_SECRET);
    res.json({ token });
  }
});

// VS-002: SQL injection
app.get('/users', (req, res) => {
  const query = `SELECT * FROM users WHERE name = '${req.query.name}'`;
  db.query(query);
});

// VS-003: XSS
app.get('/profile', (req, res) => {
  const html = `<div>${req.query.bio}</div>`;
  document.getElementById('content').innerHTML = req.query.bio;
});

// VS-004: Command injection
app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => {
    res.send(stdout);
  });
});

// VS-013: Path traversal
app.get('/file', (req, res) => {
  const filePath = __dirname + '/' + req.query.path;
  fs.readFile(filePath, 'utf-8', (err, data) => {
    res.send(data);
  });
});

// VS-007: Debug/error leak
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

// VS-009: Weak crypto for tokens
const crypto = require('crypto');
function generateToken() {
  return Math.random().toString(36).substring(2);
}

// VS-016: Logging sensitive data
app.post('/auth', (req, res) => {
  console.log('Login attempt:', req.body.password);
  console.log('Token:', req.headers.authorization);
});

// VS-019: Permissive file permissions
fs.writeFileSync('/tmp/data.json', data, { mode: 0o777 });

app.listen(3000);
