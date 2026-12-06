
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();

app.use(cors());
app.use(express.json({ limit: "20kb" }));

// =====================================
// DATABASE CONNECTION
// =====================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// =====================================
// GMAIL CONFIGURATION
// =====================================

const mailer = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  }
});

const WEBSITE_URL = "https://damic-app.onrender.com";
const API_URL = "https://damic-app-backend-api.onrender.com";

// =====================================
// GENERAL SECURITY HELPERS
// =====================================

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function createRandomToken() {
  return crypto.randomBytes(32).toString("hex");
}

function validEmail(email) {
  return typeof email === "string" &&
    email.length <= 255 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function safeEqual(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

async function sendEmail(to, subject, html) {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    throw new Error("Gmail email service is not configured.");
  }

  await mailer.sendMail({
    from: `"DAMIC APP" <${process.env.GMAIL_USER}>`,
    to,
    subject,
    html
  });
}

// =====================================
// CUSTOMER JWT
// =====================================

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

function verifyJwt(token, expectedRole) {
  const secret = process.env.JWT_SECRET;

  if (!secret || typeof token !== "string") {
    throw new Error("Invalid token.");
  }

  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid token.");
  }

  const unsigned = `${parts[0]}.${parts[1]}`;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(unsigned)
    .digest();

  const received = Buffer.from(parts[2], "base64url");

  if (
    expected.length !== received.length ||
    !crypto.timingSafeEqual(expected, received)
  ) {
    throw new Error("Invalid signature.");
  }

  const payload = JSON.parse(
    Buffer.from(parts[1], "base64url").toString()
  );

  if (
    !payload.sub ||
    !Number.isSafeInteger(payload.exp) ||
    payload.exp <= Math.floor(Date.now() / 1000)
  ) {
    throw new Error("Expired token.");
  }

  if (expectedRole && payload.role !== expectedRole) {
    throw new Error("Incorrect account role.");
  }

  return payload;
}

// =====================================
// CUSTOMER AUTHENTICATION MIDDLEWARE
// =====================================

function authenticate(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Please log in."
      });
    }

    const payload = verifyJwt(parts[1]);

    if (payload.role === "admin") {
      return res.status(403).json({
        message: "Customer account required."
      });
    }

    req.customerId = payload.sub;
    next();

  } catch (error) {
    return res.status(401).json({
      message: "Your session is invalid or expired. Please log in again."
    });
  }
}

// =====================================
// ADMINISTRATOR AUTHENTICATION
// =====================================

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

function authenticateAdmin(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Administrator login required."
      });
    }

    verifyJwt(parts[1], "admin");
    next();

  } catch (error) {
    return res.status(401).json({
      message: "Administrator session invalid or expired. Please log in again."
    });
  }
}

// =====================================
// DATABASE TABLES FOR ACCOUNT SECURITY
// =====================================

async function createAccountSecurityTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      id BIGSERIAL PRIMARY KEY,
      account_type VARCHAR(20) NOT NULL,
      account_id TEXT NOT NULL,
      token_hash VARCHAR(64) NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_password_reset_lookup
    ON password_reset_tokens(account_type, account_id)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS email_change_tokens (
      id BIGSERIAL PRIMARY KEY,
      account_type VARCHAR(20) NOT NULL,
      account_id TEXT NOT NULL,
      new_email VARCHAR(255) NOT NULL,
      token_hash VARCHAR(64) NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_accounts (
      id BIGSERIAL PRIMARY KEY,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  // Add administrator account from Render environment
  // ONLY when no administrator account exists.
  // Later password and email changes will be preserved.

  const adminCount = await pool.query(
    "SELECT id FROM admin_accounts LIMIT 1"
  );

  if (adminCount.rows.length === 0) {
    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;

    if (!email || !password || !validEmail(email)) {
      throw new Error(
        "Configure valid ADMIN_EMAIL and ADMIN_PASSWORD in Render."
      );
    }

    const passwordHash = await bcrypt.hash(password, 12);

    await pool.query(
      `INSERT INTO admin_accounts (email, password_hash)
       VALUES ($1, $2)
       ON CONFLICT (email) DO NOTHING`,
      [email.trim().toLowerCase(), passwordHash]
    );
  }
}

// =====================================
// BASIC HEALTH CHECKS
// =====================================

app.get("/", (req, res) => {
  res.json({
    message: "DAMIC APP API is running successfully!"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "OK",
    service: "DAMIC APP Backend"
  });
});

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

// ==========================================
// PART 2 OF 5 — CUSTOMER ACCOUNTS & RECOVERY
// ==========================================

// CUSTOMER REGISTRATION
app.post("/api/register", async (req, res) => {
  try {
    const { full_name, email, phone, password } = req.body;

    if (
      typeof full_name !== "string" ||
      typeof email !== "string" ||
      typeof phone !== "string" ||
      typeof password !== "string" ||
      !full_name.trim() ||
      !validEmail(email) ||
      password.length < 8 ||
      password.length > 200
    ) {
      return res.status(400).json({
        message: "Enter valid registration details. Password must be at least 8 characters."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO customers
       (full_name, email, phone, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, full_name, email, phone`,
      [full_name.trim(), normalizedEmail, phone.trim(), passwordHash]
    );

    const customer = result.rows[0];

    return res.status(201).json({
      message: "Account created successfully.",
      token: createToken(customer.id),
      customer
    });
  } catch (error) {
    console.error("Customer registration error:", error.message);

    if (error.code === "23505") {
      return res.status(409).json({
        message: "An account with this email already exists."
      });
    }

    return res.status(500).json({
      message: "Unable to create your account."
    });
  }
});

// CUSTOMER LOGIN
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        message: "Enter your email and password."
      });
    }

    const result = await pool.query(
      `SELECT id, full_name, email, phone, password_hash
       FROM customers
       WHERE LOWER(email) = LOWER($1)
       LIMIT 1`,
      [email.trim()]
    );

    if (
      result.rows.length === 0 ||
      !(await bcrypt.compare(password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    const customer = result.rows[0];
    delete customer.password_hash;

    return res.json({
      message: "Login successful.",
      token: createToken(customer.id),
      customer
    });
  } catch (error) {
    console.error("Customer login error:", error.message);
    return res.status(500).json({
      message: "Unable to log in."
    });
  }
});

// GET CUSTOMER PROFILE
app.get("/api/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, full_name, email, phone
       FROM customers
       WHERE id = $1
       LIMIT 1`,
      [req.customerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Customer account not found."
      });
    }

    return res.json({ customer: result.rows[0] });
  } catch (error) {
    console.error("Customer profile error:", error.message);
    return res.status(500).json({
      message: "Unable to load account details."
    });
  }
});

// REQUEST CUSTOMER PASSWORD RESET
app.post("/api/forgot-password", async (req, res) => {
  const genericMessage =
    "If an account exists for that email, a password reset link will be sent.";

  try {
    const { email } = req.body;

    if (!validEmail(email)) {
      return res.json({ message: genericMessage });
    }

    const result = await pool.query(
      `SELECT id, email FROM customers
       WHERE LOWER(email) = LOWER($1)
       LIMIT 1`,
      [email.trim()]
    );

    if (result.rows.length === 0) {
      return res.json({ message: genericMessage });
    }

    const customer = result.rows[0];
    const token = createRandomToken();

    await pool.query(
      `UPDATE password_reset_tokens
       SET used_at = NOW()
       WHERE account_type = 'customer'
       AND account_id = $1
       AND used_at IS NULL`,
      [String(customer.id)]
    );

    await pool.query(
      `INSERT INTO password_reset_tokens
       (account_type, account_id, token_hash, expires_at)
       VALUES ('customer', $1, $2, NOW() + INTERVAL '30 minutes')`,
      [String(customer.id), hashToken(token)]
    );

    const resetLink =
      `${WEBSITE_URL}/reset-password.html?token=${encodeURIComponent(token)}`;

    await sendEmail(
      customer.email,
      "DAMIC APP — Password Reset",
      `<p>We received a request to reset your DAMIC APP password.</p>
       <p><a href="${resetLink}">Reset your password</a></p>
       <p>This link expires in 30 minutes and can only be used once.</p>
       <p>If you did not request this, you can ignore this email.</p>`
    );

    return res.json({ message: genericMessage });
  } catch (error) {
    console.error("Customer password reset request error:", error.message);
    return res.json({ message: genericMessage });
  }
});

// RESET CUSTOMER PASSWORD USING EMAIL TOKEN
app.post("/api/reset-password", async (req, res) => {
  const client = await pool.connect();

  try {
    const { token, new_password } = req.body;

    if (
      typeof token !== "string" ||
      typeof new_password !== "string" ||
      new_password.length < 8 ||
      new_password.length > 200
    ) {
      return res.status(400).json({
        message: "Enter a valid reset link and a password of at least 8 characters."
      });
    }

    await client.query("BEGIN");

    const result = await client.query(
      `SELECT id, account_id
       FROM password_reset_tokens
       WHERE account_type = 'customer'
       AND token_hash = $1
       AND used_at IS NULL
       AND expires_at > NOW()
       FOR UPDATE`,
      [hashToken(token)]
    );

    if (result.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        message: "This reset link is invalid, expired, or already used."
      });
    }

    const resetRecord = result.rows[0];
    const passwordHash = await bcrypt.hash(new_password, 12);

    await client.query(
      `UPDATE customers
       SET password_hash = $1
       WHERE id = $2`,
      [passwordHash, resetRecord.account_id]
    );

    await client.query(
      `UPDATE password_reset_tokens
       SET used_at = NOW()
       WHERE account_type = 'customer'
       AND account_id = $1
       AND used_at IS NULL`,
      [resetRecord.account_id]
    );

    await client.query("COMMIT");

    return res.json({
      message: "Password reset successful. You can now log in."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Customer password reset error:", error.message);
    return res.status(500).json({
      message: "Unable to reset your password."
    });
  } finally {
    client.release();
  }
});

// CHANGE CUSTOMER PASSWORD WHILE LOGGED IN
app.post("/api/account/change-password", authenticate, async (req, res) => {
  try {
    const { current_password, new_password } = req.body;

    if (
      typeof current_password !== "string" ||
      typeof new_password !== "string" ||
      new_password.length < 8 ||
      new_password.length > 200
    ) {
      return res.status(400).json({
        message: "Enter your current password and a new password of at least 8 characters."
      });
    }

    const result = await pool.query(
      `SELECT password_hash FROM customers WHERE id = $1`,
      [req.customerId]
    );

    if (
      result.rows.length === 0 ||
      !(await bcrypt.compare(current_password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({
        message: "Your current password is incorrect."
      });
    }

    const passwordHash = await bcrypt.hash(new_password, 12);

    await pool.query(
      `UPDATE customers SET password_hash = $1 WHERE id = $2`,
      [passwordHash, req.customerId]
    );

    return res.json({
      message: "Password changed successfully. Please log in again."
    });
  } catch (error) {
    console.error("Customer password change error:", error.message);
    return res.status(500).json({
      message: "Unable to change your password."
    });
  }
});

// REQUEST CUSTOMER EMAIL CHANGE
app.post("/api/account/request-email-change", authenticate, async (req, res) => {
  try {
    const { new_email, current_password } = req.body;

    if (
      !validEmail(new_email) ||
      typeof current_password !== "string"
    ) {
      return res.status(400).json({
        message: "Enter a valid new email and your current password."
      });
    }

    const normalizedEmail = new_email.trim().toLowerCase();

    const customerResult = await pool.query(
      `SELECT email, password_hash FROM customers WHERE id = $1`,
      [req.customerId]
    );

    if (
      customerResult.rows.length === 0 ||
      !(await bcrypt.compare(current_password, customerResult.rows[0].password_hash))
    ) {
      return res.status(401).json({
        message: "Your current password is incorrect."
      });
    }

    if (normalizedEmail === customerResult.rows[0].email.toLowerCase()) {
      return res.status(400).json({
        message: "That is already your registered email."
      });
    }

    const existing = await pool.query(
      `SELECT id FROM customers WHERE LOWER(email) = LOWER($1)`,
      [normalizedEmail]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({
        message: "That email is already registered."
      });
    }

    const token = createRandomToken();

    await pool.query(
      `UPDATE email_change_tokens
       SET used_at = NOW()
       WHERE account_type = 'customer'
       AND account_id = $1
       AND used_at IS NULL`,
      [String(req.customerId)]
    );

    await pool.query(
      `INSERT INTO email_change_tokens
       (account_type, account_id, new_email, token_hash, expires_at)
       VALUES ('customer', $1, $2, $3, NOW() + INTERVAL '30 minutes')`,
      [String(req.customerId), normalizedEmail, hashToken(token)]
    );

    const verificationLink =
      `${WEBSITE_URL}/account-settings.html?verify_email=${encodeURIComponent(token)}`;

    await sendEmail(
      normalizedEmail,
      "DAMIC APP — Verify Your New Email",
      `<p>You requested to change the email address on your DAMIC APP account.</p>
       <p><a href="${verificationLink}">Verify this email address</a></p>
       <p>This link expires in 30 minutes. Your email will not change until you verify it.</p>
       <p>If you did not request this, ignore this message.</p>`
    );

    return res.json({
      message: "A verification link has been sent to your new email address."
    });
  } catch (error) {
    console.error("Customer email change request error:", error.message);
    return res.status(500).json({
      message: "Unable to request an email change."
    });
  }
});

// VERIFY CUSTOMER NEW EMAIL
app.post("/api/account/verify-email-change", authenticate, async (req, res) => {
  const client = await pool.connect();

  try {
    const { token } = req.body;

    if (typeof token !== "string") {
      return res.status(400).json({
        message: "Invalid verification link."
      });
    }

    await client.query("BEGIN");

    const result = await client.query(
      `SELECT id, new_email
       FROM email_change_tokens
       WHERE account_type = 'customer'
       AND account_id = $1
       AND token_hash = $2
       AND used_at IS NULL
       AND expires_at > NOW()
       FOR UPDATE`,
      [String(req.customerId), hashToken(token)]
    );

    if (result.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        message: "This verification link is invalid, expired, or already used."
      });
    }

    await client.query(
      `UPDATE customers SET email = $1 WHERE id = $2`,
      [result.rows[0].new_email, req.customerId]
    );

    await client.query(
      `UPDATE email_change_tokens SET used_at = NOW() WHERE id = $1`,
      [result.rows[0].id]
    );

    await client.query("COMMIT");

    return res.json({
      message: "Your email address has been updated successfully."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Customer email verification error:", error.message);

    if (error.code === "23505") {
      return res.status(409).json({
        message: "That email address is already in use."
      });
    }

    return res.status(500).json({
      message: "Unable to verify your new email."
    });
  } finally {
    client.release();
  }
});

// ==========================================
// PART 3 OF 5 — SELLER ACCOUNTS
// ==========================================

// LINK SELLER APPLICATIONS TO CUSTOMER ACCOUNTS
async function addSellerCustomerLink() {
  await pool.query(`
    ALTER TABLE seller_applications
    ADD COLUMN IF NOT EXISTS customer_id BIGINT
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    idx_seller_applications_customer
    ON seller_applications(customer_id)
    WHERE customer_id IS NOT NULL
  `);
}

// CUSTOMER SELLER APPLICATION
app.post("/api/seller/apply", authenticate, async (req, res) => {
  try {
    const {
      business_name,
      business_type,
      phone,
      location,
      description
    } = req.body;

    if (
      typeof business_name !== "string" ||
      typeof business_type !== "string" ||
      typeof phone !== "string" ||
      typeof location !== "string" ||
      !business_name.trim() ||
      !business_type.trim() ||
      !phone.trim() ||
      !location.trim()
    ) {
      return res.status(400).json({
        message: "Complete all required seller application details."
      });
    }

    const customer = await pool.query(
      `SELECT id, full_name, email, phone
       FROM customers
       WHERE id = $1`,
      [req.customerId]
    );

    if (customer.rows.length === 0) {
      return res.status(404).json({
        message: "Customer account not found."
      });
    }

    const existing = await pool.query(
      `SELECT id, status
       FROM seller_applications
       WHERE customer_id = $1
       LIMIT 1`,
      [req.customerId]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({
        message: "You have already submitted a seller application.",
        application: existing.rows[0]
      });
    }

    const result = await pool.query(
      `INSERT INTO seller_applications
       (customer_id, full_name, email, phone, business_name,
        business_type, location, description, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')
       RETURNING *`,
      [
        req.customerId,
        customer.rows[0].full_name,
        customer.rows[0].email,
        phone.trim(),
        business_name.trim(),
        business_type.trim(),
        location.trim(),
        typeof description === "string" ? description.trim() : ""
      ]
    );

    return res.status(201).json({
      message: "Seller application submitted successfully.",
      application: result.rows[0]
    });
  } catch (error) {
    console.error("Seller application error:", error.message);
    return res.status(500).json({
      message: "Unable to submit seller application."
    });
  }
});

// GET CUSTOMER'S SELLER APPLICATION
app.get("/api/seller/my-application", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM seller_applications
       WHERE customer_id = $1
       ORDER BY id DESC
       LIMIT 1`,
      [req.customerId]
    );

    return res.json({
      application: result.rows[0] || null
    });
  } catch (error) {
    console.error("Seller application lookup error:", error.message);
    return res.status(500).json({
      message: "Unable to load seller application."
    });
  }
});

// SELLER AUTHENTICATION
async function authenticateSeller(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {

// ==========================================
// PART 3 OF 5 — SELLER ACCOUNTS
// Compatible with original seller_applications columns
// ==========================================

// LINK SELLER APPLICATIONS TO CUSTOMER ACCOUNTS
async function addSellerCustomerLink() {
  await pool.query(`
    ALTER TABLE seller_applications
    ADD COLUMN IF NOT EXISTS customer_id BIGINT
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    idx_seller_applications_customer
    ON seller_applications(customer_id)
    WHERE customer_id IS NOT NULL
  `);
}

// CUSTOMER SUBMITS SELLER APPLICATION
app.post("/api/seller/apply", authenticate, async (req, res) => {
  try {
    const {
      business_name,
      contact_person,
      phone,
      business_location,
      category,
      description
    } = req.body;

    if (
      typeof business_name !== "string" ||
      typeof contact_person !== "string" ||
      typeof phone !== "string" ||
      typeof business_location !== "string" ||
      typeof category !== "string" ||
      !business_name.trim() ||
      !contact_person.trim() ||
      !phone.trim() ||
      !business_location.trim() ||
      !category.trim()
    ) {
      return res.status(400).json({
        message: "Complete all required seller application details."
      });
    }

    const customerResult = await pool.query(
      `SELECT id, full_name, email
       FROM customers
       WHERE id = $1
       LIMIT 1`,
      [req.customerId]
    );

    if (customerResult.rows.length === 0) {
      return res.status(404).json({
        message: "Customer account not found."
      });
    }

    const existing = await pool.query(
      `SELECT id, status
       FROM seller_applications
       WHERE customer_id = $1
       LIMIT 1`,
      [req.customerId]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({
        message: "You already have a seller application.",
        application: existing.rows[0]
      });
    }

    const customer = customerResult.rows[0];

    const result = await pool.query(
      `INSERT INTO seller_applications
       (customer_id, business_name, contact_person, email,
        phone, business_location, category, description, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')
       RETURNING *`,
      [
        req.customerId,
        business_name.trim(),
        contact_person.trim(),
        customer.email,
        phone.trim(),
        business_location.trim(),
        category.trim(),
        typeof description === "string" ? description.trim() : ""
      ]
    );

    return res.status(201).json({
      message: "Seller application submitted successfully.",
      application: result.rows[0]
    });
  } catch (error) {
    console.error("Seller application error:", error.message);
    return res.status(500).json({
      message: "Unable to submit seller application."
    });
  }
});

// CUSTOMER CHECKS OWN SELLER APPLICATION
app.get("/api/seller/my-application", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM seller_applications
       WHERE customer_id = $1
       ORDER BY id DESC
       LIMIT 1`,
      [req.customerId]
    );

    return res.json({
      application: result.rows[0] || null
    });
  } catch (error) {
    console.error("Seller application lookup error:", error.message);
    return res.status(500).json({
      message: "Unable to load seller application."
    });
  }
});

// SELLER AUTHENTICATION
async function authenticateSeller(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Please log in to your seller account."
      });
    }

    const payload = verifyJwt(parts[1]);

    if (payload.role === "admin") {
      return res.status(403).json({
        message: "Seller account required."
      });
    }

    const result = await pool.query(
      `SELECT id, customer_id, status
       FROM seller_applications
       WHERE customer_id = $1
       LIMIT 1`,
      [payload.sub]
    );

    if (
      result.rows.length === 0 ||
      result.rows[0].status !== "approved"
    ) {
      return res.status(403).json({
        message: "Your seller application is not approved."
      });
    }

    req.customerId = payload.sub;
    req.sellerApplicationId = result.rows[0].id;

    next();
  } catch (error) {
    return res.status(401).json({
      message: "Seller session is invalid or expired. Please log in again."
    });
  }
}

// SELLER PROFILE
app.get("/api/seller/profile", authenticateSeller, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, business_name, contact_person, email, phone,
              business_location, category, description, status
       FROM seller_applications
       WHERE id = $1 AND customer_id = $2
       LIMIT 1`,
      [req.sellerApplicationId, req.customerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Seller profile not found."
      });
    }

    return res.json({
      seller: result.rows[0]
    });
  } catch (error) {
    console.error("Seller profile error:", error.message);
    return res.status(500).json({
      message: "Unable to load seller profile."
    });
  }
});


// ==========================================
// PART 4 OF 5 — PRODUCTS AND ADMIN MANAGEMENT
// ==========================================

// PRODUCT TABLE
async function createProductsTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY,
      seller_id TEXT NOT NULL,
      name VARCHAR(200) NOT NULL,
      description TEXT DEFAULT '',
      category VARCHAR(100) NOT NULL,
      subcategory VARCHAR(100) DEFAULT '',
      price NUMERIC(14,2) NOT NULL,
      stock INTEGER NOT NULL DEFAULT 0,
      image_url TEXT DEFAULT '',
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_products_status
    ON products(status)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_products_seller
    ON products(seller_id)
  `);
}

// VALIDATE PRODUCT IMAGE URL
function validProductImage(url) {
  if (typeof url !== "string" || url.trim() === "") {
    return true;
  }

  try {
    const parsed = new URL(url);

    return (
      parsed.protocol === "https:" &&
      parsed.hostname === "res.cloudinary.com"
    );
  } catch {
    return false;
  }
}

// VALIDATE PRODUCT INPUT
function validateProduct(body) {
  const {
    name,
    description,
    category,
    subcategory,
    price,
    stock,
    image_url
  } = body;

  if (
    typeof name !== "string" ||
    !name.trim() ||
    name.trim().length > 200 ||
    typeof category !== "string" ||
    !category.trim() ||
    category.trim().length > 100 ||
    (description !== undefined &&
      (typeof description !== "string" || description.length > 10000)) ||
    (subcategory !== undefined &&
      (typeof subcategory !== "string" || subcategory.length > 100)) ||
    !Number.isFinite(Number(price)) ||
    Number(price) <= 0 ||
    !Number.isSafeInteger(Number(stock)) ||
    Number(stock) < 0 ||
    !validProductImage(image_url || "")
  ) {
    return false;
  }

  return true;
}

// SELLER DASHBOARD PROFILE
app.get("/api/seller/me", authenticateSeller, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, full_name, email, phone, business_name,
              business_type, location, description, status
       FROM seller_applications
       WHERE id = $1 AND customer_id = $2`,
      [req.sellerApplicationId, req.customerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Seller profile not found."
      });
    }

    return res.json({ seller: result.rows[0] });
  } catch (error) {
    console.error("Seller dashboard profile error:", error.message);
    return res.status(500).json({
      message: "Unable to load seller profile."
    });
  }
});

// SELLER: GET OWN PRODUCTS
app.get("/api/seller/products", authenticateSeller, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM products
       WHERE seller_id = $1
       ORDER BY created_at DESC`,
      [String(req.customerId)]
    );

    return res.json({ products: result.rows });
  } catch (error) {
    console.error("Seller products error:", error.message);
    return res.status(500).json({
      message: "Unable to load your products."
    });
  }
});

// SELLER: ADD PRODUCT
app.post("/api/seller/products", authenticateSeller, async (req, res) => {
  try {
    if (!validateProduct(req.body)) {
      return res.status(400).json({
        message: "Enter valid product details, price, stock and Cloudinary image URL."
      });
    }

    const {
      name,
      description = "",
      category,
      subcategory = "",
      price,
      stock,
      image_url = ""
    } = req.body;

    const result = await pool.query(
      `INSERT INTO products
       (seller_id, name, description, category, subcategory,
        price, stock, image_url, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')
       RETURNING *`,
      [
        String(req.customerId),
        name.trim(),
        description.trim(),
        category.trim(),
        subcategory.trim(),
        Number(price),
        Number(stock),
        image_url.trim()
      ]
    );

    return res.status(201).json({
      message: "Product submitted for administrator approval.",
      product: result.rows[0]
    });
  } catch (error) {
    console.error("Seller add product error:", error.message);
    return res.status(500).json({
      message: "Unable to add product."
    });
  }
});

// SELLER: UPDATE OWN PRODUCT
app.patch("/api/seller/products/:id", authenticateSeller, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        message: "Invalid product ID."
      });
    }

    if (!validateProduct(req.body)) {
      return res.status(400).json({
        message: "Enter valid product details."
      });
    }

    const {
      name,
      description = "",
      category,
      subcategory = "",
      price,
      stock,
      image_url = ""
    } = req.body;

    const result = await pool.query(
      `UPDATE products
       SET name = $1,
           description = $2,
           category = $3,
           subcategory = $4,
           price = $5,
           stock = $6,
           image_url = $7,
           status = 'pending',
           updated_at = NOW()
       WHERE id = $8 AND seller_id = $9
       RETURNING *`,
      [
        name.trim(),
        description.trim(),
        category.trim(),
        subcategory.trim(),
        Number(price),
        Number(stock),
        image_url.trim(),
        req.params.id,
        String(req.customerId)
      ]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found or you do not own it."
      });
    }

    return res.json({
      message: "Product updated and submitted for approval.",
      product: result.rows[0]
    });
  } catch (error) {
    console.error("Seller update product error:", error.message);
    return res.status(500).json({
      message: "Unable to update product."
    });
  }
});

// SELLER: DELETE OWN PRODUCT
app.delete("/api/seller/products/:id", authenticateSeller, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        message: "Invalid product ID."
      });
    }

    const result = await pool.query(
      `DELETE FROM products
       WHERE id = $1 AND seller_id = $2
       RETURNING id`,
      [req.params.id, String(req.customerId)]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found or you do not own it."
      });
    }

    return res.json({
      message: "Product deleted successfully."
    });
  } catch (error) {
    console.error("Seller delete product error:", error.message);
    return res.status(500).json({
      message: "Unable to delete product."
    });
  }
});

// PUBLIC: GET APPROVED PRODUCTS
app.get("/api/products", async (req, res) => {
  try {
    const { category, search } = req.query;

    let query = `
      SELECT id, name, description, category, subcategory,
             price, stock, image_url, created_at
      FROM products
      WHERE status = 'approved'
    `;

    const values = [];

    if (typeof category === "string" && category.trim()) {
      values.push(category.trim());
      query += ` AND LOWER(category) = LOWER($${values.length})`;
    }

    if (typeof search === "string" && search.trim()) {
      values.push(`%${search.trim()}%`);
      query += ` AND (
        name ILIKE $${values.length}
        OR description ILIKE $${values.length}
        OR category ILIKE $${values.length}
      )`;
    }

    query += " ORDER BY created_at DESC";

    const result = await pool.query(query, values);

    return res.json({
      products: result.rows
    });
  } catch (error) {
    console.error("Public products error:", error.message);
    return res.status(500).json({
      message: "Unable to load products."
    });
  }
});

// PUBLIC: GET ONE APPROVED PRODUCT
app.get("/api/products/:id", async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        message: "Invalid product ID."
      });
    }

    const result = await pool.query(
      `SELECT id, name, description, category, subcategory,
              price, stock, image_url, created_at
       FROM products
       WHERE id = $1 AND status = 'approved'
       LIMIT 1`,
      [req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found."
      });
    }

    return res.json({ product: result.rows[0] });
  } catch (error) {
    console.error("Public product details error:", error.message);
    return res.status(500).json({
      message: "Unable to load product details."
    });
  }
});

// ADMIN: GET ALL PRODUCTS
app.get("/api/admin/products", authenticateAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM products
       ORDER BY created_at DESC`
    );

    return res.json({
      products: result.rows
    });
  } catch (error) {
    console.error("Admin products error:", error.message);
    return res.status(500).json({
      message: "Unable to load administrator products."
    });
  }
});

// ADMIN: ADD PRODUCT
app.post("/api/admin/products", authenticateAdmin, async (req, res) => {
  try {
    if (!validateProduct(req.body)) {
      return res.status(400).json({
        message: "Enter valid product details."
      });
    }

    const {
      seller_id,
      name,
      description = "",
      category,
      subcategory = "",
      price,
      stock,
      image_url = ""
    } = req.body;

    const result = await pool.query(
      `INSERT INTO products
       (seller_id, name, description, category, subcategory,
        price, stock, image_url, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'approved')
       RETURNING *`,
      [
        typeof seller_id === "string" ? seller_id : "admin",
        name.trim(),
        description.trim(),
        category.trim(),
        subcategory.trim(),
        Number(price),
        Number(stock),
        image_url.trim()
      ]
    );

    return res.status(201).json({
      message: "Product added successfully.",
      product: result.rows[0]
    });
  } catch (error) {
    console.error("Admin add product error:", error.message);
    return res.status(500).json({
      message: "Unable to add product."
    });
  }
});

// ADMIN: UPDATE PRODUCT DETAILS
app.patch("/api/admin/products/:id", authenticateAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id) || !validateProduct(req.body)) {
      return res.status(400).json({
        message: "Invalid product ID or product details."
      });
    }

    const {
      name,
      description = "",
      category,
      subcategory = "",
      price,
      stock,
      image_url = ""
    } = req.body;

    const result = await pool.query(
      `UPDATE products
       SET name = $1,
           description = $2,
           category = $3,
           subcategory = $4,
           price = $5,
           stock = $6,
           image_url = $7,
           updated_at = NOW()
       WHERE id = $8
       RETURNING *`,
      [
        name.trim(),
        description.trim(),
        category.trim(),
        subcategory.trim(),
        Number(price),
        Number(stock),
        image_url.trim(),
        req.params.id
      ]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found."
      });
    }

    return res.json({
      message: "Product updated successfully.",
      product: result.rows[0]
    });
  } catch (error) {
    console.error("Admin update product error:", error.message);
    return res.status(500).json({
      message: "Unable to update product."
    });
  }
});

// ADMIN: APPROVE OR REJECT PRODUCT
app.patch("/api/admin/products/:id/status", authenticateAdmin, async (req, res) => {
  try {
    const { status } = req.body;

    if (
      !/^\d+$/.test(req.params.id) ||
      !["approved", "rejected", "pending"].includes(status)
    ) {
      return res.status(400).json({
        message: "Invalid product ID or status."
      });
    }

    const result = await pool.query(
      `UPDATE products
       SET status = $1, updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [status, req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found."
      });
    }

    return res.json({
      message: `Product status changed to ${status}.`,
      product: result.rows[0]
    });
  } catch (error) {
    console.error("Admin product status error:", error.message);
    return res.status(500).json({
      message: "Unable to update product status."
    });
  }
});

// ADMIN: DELETE PRODUCT
app.delete("/api/admin/products/:id", authenticateAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        message: "Invalid product ID."
      });
    }

    const result = await pool.query(
      `DELETE FROM products WHERE id = $1 RETURNING id`,
      [req.params.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Product not found."
      });
    }

    return res.json({
      message: "Product deleted successfully."
    });
  } catch (error) {
    console.error("Admin delete product error:", error.message);
    return res.status(500).json({
      message: "Unable to delete product."
    });
  }
});

