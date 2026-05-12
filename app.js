const express    = require("express");
const cors       = require("cors");
const bodyParser = require("body-parser");
const mysql      = require("mysql2");
const bcrypt     = require("bcrypt");

const SALT_ROUNDS = 10;

const app = express();
app.use(cors());
app.use(bodyParser.json());

/* ── DB connection ─────────────────────────────────── */
const db = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT
});

db.connect((err) => {
  if (err) {
    console.error("❌ DB Connection Failed:", err);
    return;
  }
  console.log("✅ Connected to MariaDB");
});

/* ── SIGNUP ────────────────────────────────────────── */
app.post("/signup", async (req, res) => {
  const { first, last, email, password } = req.body;

  if (!first || !last || !email || !password) {
    return res.status(400).json({ message: "All fields required" });
  }

  try {
    // 1. Check if user already exists
    const checkUser = "SELECT * FROM users WHERE email = ?";
    db.query(checkUser, [email], async (err, result) => {
      if (err) return res.status(500).json({ message: "DB error", error: err });

      if (result.length > 0) {
        return res.status(400).json({ message: "User already exists" });
      }

      // 2. Hash the password
      const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

      // 3. Insert user with hashed password
      const insertUser = `
        INSERT INTO users (first_name, last_name, email, password)
        VALUES (?, ?, ?, ?)
      `;
      db.query(insertUser, [first, last, email, hashedPassword], (err) => {
        if (err) return res.status(500).json({ message: "DB error", error: err });
        res.json({ message: "Signup successful ✅" });
      });
    });

  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
});

/* ── LOGIN ─────────────────────────────────────────── */
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "All fields required" });
  }

  // 1. Find user by email only (never compare plain password in SQL)
  const sql = "SELECT * FROM users WHERE email = ?";
  db.query(sql, [email], async (err, result) => {
    if (err) return res.status(500).json({ message: "DB error", error: err });

    if (result.length === 0) {
      return res.status(401).json({ message: "Invalid credentials ❌" });
    }

    const user = result[0];

    // 2. Compare entered password with stored hash
    const match = await bcrypt.compare(password, user.password);

    if (!match) {
      return res.status(401).json({ message: "Invalid credentials ❌" });
    }

    // 3. Never send password hash back to client
    const { password: _pw, ...safeUser } = user;
    res.json({ message: "Login successful ✅", user: safeUser });
  });
});

/* ── SERVER ────────────────────────────────────────── */
const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`🔥 Server running on port ${PORT}`);
});