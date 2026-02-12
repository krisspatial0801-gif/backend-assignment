require("dotenv").config();
const express = require("express");
const app = express();

const connection = require("./config/mysql");
const authRoutes = require("./routes/authroutes");
const { verifyToken } = require("./middleware/authmiddleware");

app.use(express.json());

// Root route
app.get("/", (req, res) => {
  res.send("API Running Successfully 🚀");
});

// Auth routes
app.use("/api/auth", authRoutes);

// Protected profile
app.get("/api/profile", verifyToken, (req, res) => {
  const sql =
    "SELECT id, name, email, role, created_at FROM users WHERE id = ?";

  connection.query(sql, [req.user.id], (err, results) => {
    if (err) return res.status(500).json({ error: err.message });

    if (results.length === 0)
      return res.status(404).json({ error: "User not found" });

    res.json(results[0]);
  });
});

// Get all users (Admin only)
app.get("/api/users", verifyToken, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access only" });
  }

  const sql =
    "SELECT id, name, email, role, created_at FROM users";

  connection.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });

    res.json(results);
  });
});

// Update profile
app.put("/api/profile", verifyToken, (req, res) => {
  const { name } = req.body;

  const sql = "UPDATE users SET name = ? WHERE id = ?";

  connection.query(sql, [name, req.user.id], (err) => {
    if (err) return res.status(500).json({ error: err.message });

    res.json({ message: "Profile updated successfully" });
  });
});

// Delete account
app.delete("/api/profile", verifyToken, (req, res) => {
  const sql = "DELETE FROM users WHERE id = ?";

  connection.query(sql, [req.user.id], (err) => {
    if (err) return res.status(500).json({ error: err.message });

    res.json({ message: "Account deleted successfully" });
  });
});

app.listen(process.env.PORT, () => {
  console.log(`Server running on port ${process.env.PORT}`);
});
