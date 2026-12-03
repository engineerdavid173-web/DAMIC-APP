const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

const app = express();

app.use(cors());
app.use(express.json({ limit: "20kb" }));

// Neon PostgreSQL connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Authentication token helpers
function createToken(customerId) {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error("JWT_SECRET is not configured.");
  }

  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");

  const payload = Buffer.from(
    JSON.stringify({
      sub: String(customerId),
      exp: Math.floor(Date.now() / 1000) + 86400
    })
  ).toString("base64url");

  const unsigned = `${header}.${payload}`;

  const signature = crypto
    .createHmac("sha256", secret)
    .update(unsigned)
    .digest("base64url");

  return `${unsigned}.${signature}`;
}

function authenticate(req, res, next) {
  try {
    const secret = process.env.JWT_SECRET;
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (!secret || parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Please log in."
      });
    }

    const tokenParts = parts[1].split(".");

    if (tokenParts.length !== 3) {
      throw new Error("Invalid token.");
    }

    const unsigned = `${tokenParts[0]}.${tokenParts[1]}`;

    const expected = crypto
      .createHmac("sha256", secret)
      .update(unsigned)
      .digest();

    const received = Buffer.from(tokenParts[2], "base64url");

    if (
      expected.length !== received.length ||
      !crypto.timingSafeEqual(expected, received)
    ) {
      throw new Error("Invalid signature.");
    }

    const payload = JSON.parse(
      Buffer.from(tokenParts[1], "base64url").toString()
    );

    if (
      !payload.sub ||
      !Number.isSafeInteger(payload.exp) ||
      payload.exp <= Math.floor(Date.now() / 1000)
    ) {
      throw new Error("Expired token.");
    }

    req.customerId = payload.sub;
    next();

  } catch (error) {
    return res.status(401).json({
      message: "Your session is invalid or expired. Please log in again."
    });
  }
}

// Home route
app.get("/", (req, res) => {
  res.json({
    message: "DAMIC APP API is running successfully!"
  });
});

// Health check
app.get("/api/health", (req, res) => {
  res.json({
    status: "OK",
    service: "DAMIC APP Backend"
  });
});

// Database health check
app.get("/api/db-health", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW() AS database_time");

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

// Customer registration
app.post("/api/register", async (req, res) => {
  try {
    const { full_name, email, phone, password } = req.body;

    if (
      typeof full_name !== "string" ||
      typeof email !== "string" ||
      typeof phone !== "string" ||
      typeof password !== "string" ||
      !full_name.trim() ||
      !email.trim() ||
      !phone.trim() ||
      !password
    ) {
      return res.status(400).json({
        message: "Please fill in all fields."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        message: "Password must be at least 8 characters."
      });
    }

    if (
      full_name.trim().length > 150 ||
      email.trim().length > 255 ||
      phone.trim().length > 30
    ) {
      return res.status(400).json({
        message: "One or more fields are too long."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO customers
       (full_name, email, phone, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, full_name, email, phone, created_at`,
      [
        full_name.trim(),
        normalizedEmail,
        phone.trim(),
        passwordHash
      ]
    );

    res.status(201).json({
      message: "Customer account created successfully.",
      customer: result.rows[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "This email address is already registered."
      });
    }

    console.error("Registration error:", error.message);

    res.status(500).json({
      message: "Registration failed. Please try again."
    });
  }
});

// Customer login
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({
        message: "Please enter your email and password."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const result = await pool.query(
      `SELECT id, full_name, email, phone, password_hash
       FROM customers
       WHERE email = $1`,
      [normalizedEmail]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    const customer = result.rows[0];

    const validPassword = await bcrypt.compare(
      password,
      customer.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    const token = createToken(customer.id);

    res.json({
      message: "Login successful.",
      token,
      customer: {
        id: customer.id,
        full_name: customer.full_name,
        email: customer.email,
        phone: customer.phone
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      message: "Login failed. Please try again."
    });
  }
});

// Get logged-in customer profile
app.get("/api/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, full_name, email, phone, created_at
       FROM customers
       WHERE id = $1`,
      [req.customerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Customer account not found."
      });
    }

    res.json({
      customer: result.rows[0]
    });

  } catch (error) {
    console.error("Profile error:", error.message);

    res.status(500).json({
      message: "Could not load customer profile."
    });
  }
});

// Seller application registration
app.post("/api/seller/apply", async (req, res) => {
  try {
    const {
      business_name,
      contact_person,
      email,
      phone,
      business_location,
      category,
      description
    } = req.body;

    const fields = [
      business_name,
      contact_person,
      email,
      phone,
      business_location,
      category,
      description
    ];

    if (
      fields.some(value =>
        typeof value !== "string" || !value.trim()
      )
    ) {
      return res.status(400).json({
        message: "Please complete all seller application fields."
      });
    }

    if (
      business_name.length > 150 ||
      contact_person.length > 150 ||
      email.length > 255 ||
      phone.length > 30 ||
      business_location.length > 255 ||
      category.length > 100 ||
      description.length > 5000
    ) {
      return res.status(400).json({
        message: "One or more fields are too long."
      });
    }

    const result = await pool.query(
      `INSERT INTO seller_applications
       (business_name, contact_person, email, phone,
        business_location, category, description)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id, business_name, email, status, created_at`,
      [
        business_name.trim(),
        contact_person.trim(),
        email.trim().toLowerCase(),
        phone.trim(),
        business_location.trim(),
        category.trim(),
        description.trim()
      ]
    );

    res.status(201).json({
      message: "Seller application submitted successfully. Await administrator approval.",
      application: result.rows[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        message: "This email already has a seller application."
      });
    }

    console.error("Seller application error:", error.message);

    res.status(500).json({
      message: "Seller application failed. Please try again."
    });
  }
});

// ADMINISTRATOR TOKEN
function createAdminToken() {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error("JWT_SECRET is not configured.");
  }

  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");

  const payload = Buffer.from(
    JSON.stringify({
      sub: "admin",
      role: "admin",
      exp: Math.floor(Date.now() / 1000) + 86400
    })
  ).toString("base64url");

  const unsigned = `${header}.${payload}`;

  const signature = crypto
    .createHmac("sha256", secret)
    .update(unsigned)
    .digest("base64url");

  return `${unsigned}.${signature}`;
}

// VERIFY ADMINISTRATOR TOKEN
function authenticateAdmin(req, res, next) {
  try {
    const secret = process.env.JWT_SECRET;
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (!secret || parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({ message: "Administrator login required." });
    }

    const tokenParts = parts[1].split(".");

    if (tokenParts.length !== 3) {
      throw new Error("Invalid token.");
    }

    const unsigned = `${tokenParts[0]}.${tokenParts[1]}`;

    const expected = crypto
      .createHmac("sha256", secret)
      .update(unsigned)
      .digest();

    const received = Buffer.from(tokenParts[2], "base64url");

    if (
      expected.length !== received.length ||
      !crypto.timingSafeEqual(expected, received)
    ) {
      throw new Error("Invalid signature.");
    }

    const payload = JSON.parse(
      Buffer.from(tokenParts[1], "base64url").toString()
    );

    if (
      payload.role !== "admin" ||
      payload.sub !== "admin" ||
      !Number.isSafeInteger(payload.exp) ||
      payload.exp <= Math.floor(Date.now() / 1000)
    ) {
      throw new Error("Invalid administrator session.");
    }

    next();

  } catch (error) {
    return res.status(401).json({
      message: "Administrator session invalid or expired. Please log in again."
    });
  }
}

// ADMINISTRATOR LOGIN
app.post("/api/admin/login", (req, res) => {
  try {
    const { email, password } = req.body;

    const adminEmail = process.env.ADMIN_EMAIL || "";
    const adminPassword = process.env.ADMIN_PASSWORD || "";

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      !adminEmail ||
      !adminPassword
    ) {
      return res.status(401).json({
        message: "Invalid administrator email or password."
      });
    }

    const suppliedEmail = email.trim().toLowerCase();
    const configuredEmail = adminEmail.trim().toLowerCase();

    const suppliedPassword = Buffer.from(password);
    const configuredPassword = Buffer.from(adminPassword);

    const validPassword =
      suppliedPassword.length === configuredPassword.length &&
      crypto.timingSafeEqual(suppliedPassword, configuredPassword);

    if (suppliedEmail !== configuredEmail || !validPassword) {
      return res.status(401).json({
        message: "Invalid administrator email or password."
      });
    }

    res.json({
      message: "Administrator login successful.",
      token: createAdminToken()
    });

  } catch (error) {
    console.error("Admin login error:", error.message);

    res.status(500).json({
      message: "Administrator login failed."
    });
  }
});

// VIEW SELLER APPLICATIONS
app.get(
  "/api/admin/seller-applications",
  authenticateAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, business_name, contact_person, email,
                phone, business_location, category,
                description, status, created_at
         FROM seller_applications
         ORDER BY created_at DESC`
      );

      res.json({ applications: result.rows });

    } catch (error) {
      console.error("Admin applications error:", error.message);

      res.status(500).json({
        message: "Could not load seller applications."
      });
    }
  }
);

// APPROVE OR REJECT SELLER APPLICATION
app.patch(
  "/api/admin/seller-applications/:id/status",
  authenticateAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const { status } = req.body;

      if (!/^[0-9]+$/.test(id) ||
          !["approved", "rejected"].includes(status)) {
        return res.status(400).json({
          message: "Invalid application ID or status."
        });
      }

      const result = await pool.query(
        `UPDATE seller_applications
         SET status = $1
         WHERE id = $2
         RETURNING id, business_name, email, status`,
        [status, id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          message: "Seller application not found."
        });
      }

      res.json({
        message: `Seller application ${status} successfully.`,
        application: result.rows[0]
      });

    } catch (error) {
      console.error("Admin status update error:", error.message);

      res.status(500).json({
        message: "Could not update seller application."
      });
    }
  }
);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`DAMIC APP API running on port ${PORT}`);
});

