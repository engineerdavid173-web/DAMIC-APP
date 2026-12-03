const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const app = express();

app.use(cors());
app.use(express.json());

// Connect to Neon PostgreSQL
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  }
});

// Home route
app.get("/", (req, res) => {
  res.json({
    message: "DAMIC APP API is running successfully!"
  });
});

// Backend health check
app.get("/api/health", (req, res) => {
  res.json({
    status: "OK",
    service: "DAMIC APP Backend"
  });
});

// Database connection test
app.get("/api/db-health", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT NOW() AS database_time"
    );

    res.json({
      status: "OK",
      database: "Connected",
      time: result.rows[0].database_time
    });
  } catch (error) {
    console.error("Database connection error:", error.message);

    res.status(500).json({
      status: "ERROR",
      database: "Not connected"
    });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`DAMIC APP API running on port ${PORT}`);
});
