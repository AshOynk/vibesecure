// VS-017: Security TODOs
// TODO: add authentication to this endpoint
// FIXME: validate user input before database query
// HACK: temporary bypass for CSRF check

const express = require('express');
const router = express.Router();

// VS-014: Missing input validation
router.post('/update-profile', (req, res) => {
  const { name, email, role } = req.body;
  db.collection('users').updateOne({ _id: req.params.id }, { $set: { name, email, role } });
});

// VS-012: eval with user input
router.get('/calc', (req, res) => {
  const result = eval(req.query.expression);
  res.json({ result });
});

// VS-015: Insecure HTTP
router.get('/external', async (req, res) => {
  const data = await fetch('http://api.example-service.com/data');
  res.json(data);
});

module.exports = router;
