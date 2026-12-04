

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

const app = express();

app.use(cors());
app.use(express.json({ limit: "20kb" }));

// DATABASE CONNECTION
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// =====================================
// CUSTOMER AUTHENTICATION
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

// =====================================
// HOME AND HEALTH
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

// =====================================
// CUSTOMER REGISTRATION
// =====================================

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

// =====================================
// CUSTOMER LOGIN
// =====================================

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

// =====================================
// CUSTOMER PROFILE
// =====================================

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

// =====================================
// SELLER APPLICATION
// CUSTOMER MUST BE LOGGED IN
// =====================================

app.post("/api/seller/apply", authenticate, async (req, res) => {
  try {
    const {
      business_name,
      business_location,
      category,
      description
    } = req.body;

    if (
      typeof business_name !== "string" ||
      typeof business_location !== "string" ||
      typeof category !== "string" ||
      typeof description !== "string" ||
      !business_name.trim() ||
      !business_location.trim() ||
      !category.trim() ||
      !description.trim()
    ) {
      return res.status(400).json({
        message: "Please complete all business application fields."
      });
    }

    if (
      business_name.trim().length > 150 ||
      business_location.trim().length > 255 ||
      category.trim().length > 100 ||
      description.trim().length > 5000
    ) {
      return res.status(400).json({
        message: "One or more fields are too long."
      });
    }

    const customerResult = await pool.query(
      `SELECT id, full_name, email, phone
       FROM customers
       WHERE id = $1`,
      [req.customerId]
    );

    if (customerResult.rows.length === 0) {
      return res.status(404).json({
        message: "Customer account not found. Please log in again."
      });
    }

    const customer = customerResult.rows[0];

    const existing = await pool.query(
      `SELECT id, status
       FROM seller_applications
       WHERE customer_id = $1 OR email = $2
       LIMIT 1`,
      [String(customer.id), customer.email]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({
        message: "You already have a seller application.",
        application: existing.rows[0]
      });
    }

    const result = await pool.query(
      `INSERT INTO seller_applications
       (customer_id, business_name, contact_person, email,
        phone, business_location, category, description)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, business_name, email, status, created_at`,
      [
        String(customer.id),
        business_name.trim(),
        customer.full_name,
        customer.email,
        customer.phone,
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
    console.error("Seller application error:", error.message);

    res.status(500).json({
      message: "Seller application failed. Please try again."
    });
  }
});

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
    const secret = process.env.JWT_SECRET;
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (!secret || parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Administrator login required."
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

// =====================================
// ADMINISTRATOR LOGIN
// =====================================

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

// =====================================
// ADMIN VIEW SELLER APPLICATIONS
// =====================================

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

      res.json({
        applications: result.rows
      });

    } catch (error) {
      console.error("Admin applications error:", error.message);

      res.status(500).json({
        message: "Could not load seller applications."
      });
    }
  }
);

// =====================================
// ADMIN APPROVE OR REJECT APPLICATION
// =====================================

app.patch(
  "/api/admin/seller-applications/:id/status",
  authenticateAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;
      const { status } = req.body;

      if (
        !/^[0-9]+$/.test(id) ||
        !["approved", "rejected"].includes(status)
      ) {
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

// =====================================
// SELLER TOKEN AND AUTHENTICATION
// =====================================

function createSellerToken(sellerId) {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error("JWT_SECRET is not configured.");
  }

  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");

  const payload = Buffer.from(
    JSON.stringify({
      sub: String(sellerId),
      role: "seller",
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

function authenticateSeller(req, res, next) {
  try {
    const secret = process.env.JWT_SECRET;
    const auth = req.headers.authorization || "";
    const parts = auth.split(" ");

    if (!secret || parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "Seller login required."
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
      payload.role !== "seller" ||
      !payload.sub ||
      !Number.isSafeInteger(payload.exp) ||
      payload.exp <= Math.floor(Date.now() / 1000)
    ) {
      throw new Error("Invalid seller session.");
    }

    req.sellerId = payload.sub;
    next();

  } catch (error) {
    return res.status(401).json({
      message: "Seller session invalid or expired. Please log in again."
    });
  }
}

// =====================================
// ADMIN GENERATES SELLER ACTIVATION CODE
// =====================================

app.post(
  "/api/admin/seller-applications/:id/activation-code",
  authenticateAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid seller application ID."
        });
      }

      const code = crypto.randomBytes(16).toString("hex").toUpperCase();

      const codeHash = crypto
        .createHash("sha256")
        .update(code)
        .digest("hex");

      const result = await pool.query(
        `UPDATE seller_applications
         SET activation_code_hash = $1,
             activation_expires_at = NOW() + INTERVAL '30 minutes'
         WHERE id = $2
           AND status = 'approved'
         RETURNING id, business_name, email`,
        [codeHash, id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({
          message: "Approved seller application not found."
        });
      }

      res.json({
        message: "Seller activation code generated. Share it securely with the seller.",
        activation_code: code,
        expires_in_minutes: 30,
        seller: result.rows[0]
      });

    } catch (error) {
      console.error("Activation code error:", error.message);

      res.status(500).json({
        message: "Could not generate activation code."
      });
    }
  }
);

// =====================================
// SELLER ACCOUNT ACTIVATION
// =====================================

app.post("/api/seller/activate", async (req, res) => {
  try {
    const { email, activation_code, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof activation_code !== "string" ||
      typeof password !== "string" ||
      !email.trim() ||
      !activation_code.trim() ||
      !password
    ) {
      return res.status(400).json({
        message: "Please enter your email, activation code and password."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        message: "Password must be at least 8 characters."
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const codeHash = crypto
      .createHash("sha256")
      .update(activation_code.trim().toUpperCase())
      .digest("hex");

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `UPDATE seller_applications
       SET password_hash = $1,
           activation_code_hash = NULL,
           activation_expires_at = NULL
       WHERE email = $2
         AND activation_code_hash = $3
         AND activation_expires_at > NOW()
         AND status = 'approved'
         AND password_hash IS NULL
       RETURNING id, business_name, email, status`,
      [passwordHash, normalizedEmail, codeHash]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({
        message: "Invalid, expired or already-used activation code, or seller is not approved."
      });
    }

    res.json({
      message: "Seller account activated successfully. You can now log in.",
      seller: result.rows[0]
    });

  } catch (error) {
    console.error("Seller activation error:", error.message);

    res.status(500).json({
      message: "Seller account activation failed."
    });
  }
});

// =====================================
// SELLER LOGIN
// =====================================

app.post("/api/seller/login", async (req, res) => {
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

    const result = await pool.query(
      `SELECT id, business_name, contact_person, email,
              phone, business_location, category, status,
              password_hash
       FROM seller_applications
       WHERE email = $1 AND status = 'approved'`,
      [email.trim().toLowerCase()]
    );

    if (
      result.rows.length === 0 ||
      !result.rows[0].password_hash
    ) {
      return res.status(401).json({
        message: "Invalid seller email or password, or account not activated."
      });
    }

    const seller = result.rows[0];

    const validPassword = await bcrypt.compare(
      password,
      seller.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({
        message: "Invalid seller email or password."
      });
    }

    res.json({
      message: "Seller login successful.",
      token: createSellerToken(seller.id),
      seller: {
        id: seller.id,
        business_name: seller.business_name,
        contact_person: seller.contact_person,
        email: seller.email,
        phone: seller.phone,
        business_location: seller.business_location,
        category: seller.category
      }
    });

  } catch (error) {
    console.error("Seller login error:", error.message);

    res.status(500).json({
      message: "Seller login failed."
    });
  }
});

// =====================================
// SELLER PROFILE
// =====================================

app.get("/api/seller/me", authenticateSeller, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, business_name, contact_person, email,
              phone, business_location, category,
              description, status, created_at
       FROM seller_applications
       WHERE id = $1
         AND status = 'approved'
         AND password_hash IS NOT NULL`,
      [req.sellerId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        message: "Approved seller account not found."
      });
    }

    res.json({
      seller: result.rows[0]
    });

  } catch (error) {
    console.error("Seller profile error:", error.message);

    res.status(500).json({
      message: "Could not load seller profile."
    });
  }
});

// =====================================
// SELLER PRODUCT MANAGEMENT
// =====================================

async function createProductsTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY,
      seller_id TEXT NOT NULL,
      name VARCHAR(200) NOT NULL,
      description TEXT NOT NULL,
      category VARCHAR(100) NOT NULL,
      subcategory VARCHAR(100),
      price NUMERIC(14,2) NOT NULL CHECK (price > 0),
      stock INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
      image_url TEXT,
      status VARCHAR(20) NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
}

// GET SELLER PRODUCTS
app.get(
  "/api/seller/products",
  authenticateSeller,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT * FROM products
         WHERE seller_id = $1
         ORDER BY created_at DESC`,
        [req.sellerId]
      );

      res.json({
        products: result.rows
      });

    } catch (error) {
      console.error("Seller products error:", error.message);

      res.status(500).json({
        message: "Could not load your products."
      });
    }
  }
);

// ADD PRODUCT
app.post(
  "/api/seller/products",
  authenticateSeller,
  async (req, res) => {
    try {
      const {
        name,
        description,
        category,
        subcategory,
        price,
        stock,
        image_url
      } = req.body;

      const productPrice = Number(price);
      const productStock = Number(stock);

      if (
        typeof name !== "string" ||
        typeof description !== "string" ||
        typeof category !== "string" ||
        !name.trim() ||
        !description.trim() ||
        !category.trim() ||
        !Number.isFinite(productPrice) ||
        productPrice <= 0 ||
        !Number.isSafeInteger(productStock) ||
        productStock < 0
      ) {
        return res.status(400).json({
          message: "Enter valid product details, price and stock."
        });
      }

      if (
        name.length > 200 ||
        description.length > 5000 ||
        category.length > 100
      ) {
        return res.status(400).json({
          message: "Some product details are too long."
        });
      }

      if (
        image_url &&
        (typeof image_url !== "string" ||
         image_url.length > 2048 ||
         !/^https?:\/\//i.test(image_url))
      ) {
        return res.status(400).json({
          message: "Enter a valid product image URL."
        });
      }

      const result = await pool.query(
        `INSERT INTO products
         (seller_id, name, description, category,
          subcategory, price, stock, image_url)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         RETURNING *`,
        [
          req.sellerId,
          name.trim(),
          description.trim(),
          category.trim(),
          typeof subcategory === "string"
            ? subcategory.trim()
            : null,
          productPrice,
          productStock,
          image_url || null
        ]
      );

      res.status(201).json({
        message: "Product added successfully.",
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Add product error:", error.message);

      res.status(500).json({
        message: "Could not add product."
      });
    }
  }
);

// EDIT PRODUCT
app.patch(
  "/api/seller/products/:id",
  authenticateSeller,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid product ID."
        });
      }

      const {
        name,
        description,
        category,
        subcategory,
        price,
        stock,
        image_url
      } = req.body;

      const result = await pool.query(
        `UPDATE products
         SET name = COALESCE($1, name),
             description = COALESCE($2, description),
             category = COALESCE($3, category),
             subcategory = COALESCE($4, subcategory),
             price = COALESCE($5, price),
             stock = COALESCE($6, stock),
             image_url = COALESCE($7, image_url),
             updated_at = NOW()
         WHERE id = $8 AND seller_id = $9
         RETURNING *`,
        [
          name ?? null,
          description ?? null,
          category ?? null,
          subcategory ?? null,
          price ?? null,
          stock ?? null,
          image_url ?? null,
          id,
          req.sellerId
        ]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Product not found."
        });
      }

      res.json({
        message: "Product updated successfully.",
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Update product error:", error.message);

      res.status(500).json({
        message: "Could not update product."
      });
    }
  }
);

// DELETE PRODUCT
app.delete(
  "/api/seller/products/:id",
  authenticateSeller,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid product ID."
        });
      }

      const result = await pool.query(
        `DELETE FROM products
         WHERE id = $1 AND seller_id = $2
         RETURNING id`,
        [id, req.sellerId]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Product not found."
        });
      }

      res.json({
        message: "Product deleted successfully."
      });

    } catch (error) {
      console.error("Delete product error:", error.message);

      res.status(500).json({
        message: "Could not delete product."
      });
    }
  }
);

// =====================================
// DATABASE MIGRATION
// =====================================

async function addSellerCustomerLink() {
  await pool.query(`
    ALTER TABLE seller_applications
    ADD COLUMN IF NOT EXISTS customer_id TEXT
  `);
}

// =====================================
// START SERVER
// =====================================

const PORT = process.env.PORT || 3000;

addSellerCustomerLink()
  .then(() => createProductsTable())
  .then(() => {
    app.listen(PORT, () => {
      console.log(`DAMIC APP API running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
