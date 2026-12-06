

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const app = express();

app.use(cors());
app.use(express.json({ limit: "20kb" }));

// DATABASE CONNECTION
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});
// =====================================
// GMAIL EMAIL CONFIGURATION
// =====================================

const mailer = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  }
});

const WEBSITE_URL = "https://damic-app.onrender.com";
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
// SELLER ACCESS USING CUSTOMER LOGIN
// =====================================

// A seller uses the same customer login token.
// Access is granted only after administrator approval.

async function authenticateSeller(req, res, next) {
  authenticate(req, res, async () => {
    try {
      const result = await pool.query(
        `SELECT id, customer_id, business_name,
                contact_person, email, phone,
                business_location, category,
                description, status, created_at
         FROM seller_applications
         WHERE customer_id = $1
           AND status = 'approved'
         ORDER BY created_at DESC
         LIMIT 1`,
        [String(req.customerId)]
      );

      if (result.rows.length === 0) {
        return res.status(403).json({
          message: "Seller access is not yet approved for your customer account."
        });
      }

      req.sellerId = String(result.rows[0].id);
      req.seller = result.rows[0];

      next();

    } catch (error) {
      console.error("Seller authentication error:", error.message);

      res.status(500).json({
        message: "Could not verify seller access."
      });
    }
  });
}

// =====================================
// SELLER PROFILE
// USES THE CUSTOMER LOGIN TOKEN
// =====================================

app.get("/api/seller/me", authenticateSeller, async (req, res) => {
  res.json({
    message: "Seller access verified.",
    seller: req.seller
  });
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
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE products
    ALTER COLUMN status SET DEFAULT 'pending'
  `);
}


// =====================================
// PUBLIC MARKETPLACE PRODUCTS
// CUSTOMERS CAN VIEW APPROVED SELLERS' PRODUCTS
// =====================================

app.get("/api/products", async (req, res) => {
  try {
    const { category, subcategory } = req.query;

    let query = `
      SELECT
        p.id,
        p.name,
        p.description,
        p.category,
        p.subcategory,
        p.price,
        p.stock,
        p.image_url,
        p.created_at,
        COALESCE(s.business_name, 'DAMIC APP') AS seller_name
      FROM products p
      LEFT JOIN seller_applications s
  ON s.id::text = p.seller_id
WHERE p.status = 'active'
  AND p.stock > 0
    AND (
    s.status = 'approved'
    OR p.seller_id = 'admin'
  )
`;

    const values = [];

    if (category) {
      values.push(category);
      query += ` AND LOWER(p.category) = LOWER($${values.length})`;
    }

    if (subcategory) {
      values.push(subcategory);
      query += ` AND LOWER(p.subcategory) = LOWER($${values.length})`;
    }

    query += " ORDER BY p.created_at DESC";

    const result = await pool.query(query, values);

    res.json({
      message: "Marketplace products loaded successfully.",
      products: result.rows
    });

  } catch (error) {
    console.error("Marketplace products error:", error.message);

    res.status(500).json({
      message: "Could not load marketplace products."
    });
  }
});

// =====================================
// SELLER PRODUCT DIAGNOSTICS
// =====================================

app.get(
  "/api/seller/products/diagnostics",
  authenticateSeller,
  async (req, res) => {
    try {
      
const result = await pool.query(
  `SELECT
     p.id,
     p.name,
     p.seller_id,
     p.category,
     p.subcategory,
     p.status,
     p.stock,
     s.id AS matched_seller_id,
     s.status AS matched_seller_status
   FROM products p
   LEFT JOIN seller_applications s
     ON s.id::text = p.seller_id
   WHERE p.seller_id = $1
   ORDER BY p.created_at DESC`,
  [req.sellerId]
);
res.json({
  message: "Seller product diagnostics loaded.",
  seller_status: req.seller.status,
  products: result.rows
});

    } catch (error) {
      console.error("Product diagnostics error:", error.message);

     res.status(500).json({
        message: "Could not check product details."
      });
    }
  }
);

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
// SELLERS CAN EDIT DETAILS, BUT NOT PRODUCT PHOTOS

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
        stock
      } = req.body;

      const result = await pool.query(
        `UPDATE products
         SET name = COALESCE($1, name),
             description = COALESCE($2, description),
             category = COALESCE($3, category),
             subcategory = COALESCE($4, subcategory),
             price = COALESCE($5, price),
             stock = COALESCE($6, stock),
             updated_at = NOW()
         WHERE id = $7 AND seller_id = $8
         RETURNING *`,
        [
          name ?? null,
          description ?? null,
          category ?? null,
          subcategory ?? null,
          price ?? null,
          stock ?? null,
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
// ADMINISTRATOR ONLY: REPLACE PRODUCT PHOTO
// =====================================

app.patch(
  "/api/admin/products/:id/image",
  authenticateAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { image_url } = req.body;

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid product ID."
        });
      }

      if (
        typeof image_url !== "string" ||
        image_url.length > 2048
      ) {
        return res.status(400).json({
          message: "A valid product image URL is required."
        });
      }

      let parsedUrl;

      try {
        parsedUrl = new URL(image_url);
      } catch {
        return res.status(400).json({
          message: "Invalid image URL."
        });
      }

      if (
        parsedUrl.protocol !== "https:" ||
        parsedUrl.hostname !== "res.cloudinary.com"
      ) {
        return res.status(400).json({
          message: "Please upload a valid Cloudinary image."
        });
      }

      const result = await pool.query(
        `UPDATE products
         SET image_url = $1,
             updated_at = NOW()
         WHERE id = $2
         RETURNING id, name, image_url`,
        [image_url, id]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Product not found."
        });
      }

      res.json({
        message: "Product photo replaced successfully.",
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Admin photo update error:", error.message);

      res.status(500).json({
        message: "Could not replace product photo."
      });
    }
  }
);

// =====================================
// ADMINISTRATOR: ADD MARKETPLACE PRODUCT
// PRODUCTS ADDED BY ADMIN ARE ACTIVE IMMEDIATELY
// =====================================

app.post(
  "/api/admin/products",
  authenticateAdmin,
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
        name.trim().length > 200 ||
        description.trim().length > 5000 ||
        category.trim().length > 100 ||
        (typeof subcategory === "string" &&
         subcategory.trim().length > 100)
      ) {
        return res.status(400).json({
          message: "Some product details are too long."
        });
      }

      if (image_url) {
        let parsedUrl;

        try {
          parsedUrl = new URL(image_url);
        } catch {
          return res.status(400).json({
            message: "Invalid product image URL."
          });
        }

        if (
          typeof image_url !== "string" ||
          image_url.length > 2048 ||
          parsedUrl.protocol !== "https:" ||
          parsedUrl.hostname !== "res.cloudinary.com"
        ) {
          return res.status(400).json({
            message: "Please use a valid Cloudinary image."
          });
        }
      }

      const result = await pool.query(
        `INSERT INTO products
         (seller_id, name, description, category,
          subcategory, price, stock, image_url, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active')
         RETURNING *`,
        [
          "admin",
          name.trim(),
          description.trim(),
          category.trim(),
          typeof subcategory === "string"
            ? subcategory.trim() || null
            : null,
          productPrice,
          productStock,
          image_url || null
        ]
      );

      res.status(201).json({
        message: "Product added and published successfully.",
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Admin add product error:", error.message);

      res.status(500).json({
        message: "Could not add product."
      });
    }
  }
);

 // =====================================
 // ADMINISTRATOR: CHANGE ANY PRODUCT PRICE
 // =====================================

app.patch(
  "/api/admin/products/:id/price",
  authenticateAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { price } = req.body;
      const productPrice = Number(price);

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid product ID."
        });
      }

      if (
        price === undefined ||
        price === null ||
        price === "" ||
        !Number.isFinite(productPrice) ||
        productPrice <= 0
      ) {
        return res.status(400).json({
          message: "Enter a valid price greater than zero."
        });
      }

      const result = await pool.query(
        `UPDATE products
         SET price = $1,
             updated_at = NOW()
         WHERE id = $2
         RETURNING id, name, price, updated_at`,
        [productPrice, id]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Product not found."
        });
      }

      res.json({
        message: "Product price updated successfully.",
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Admin price update error:", error.message);

      res.status(500).json({
        message: "Could not update product price."
      });
    }
  }
);

// =====================================
// ADMIN PRODUCT APPROVAL
// =====================================

app.get(
  "/api/admin/products",
  authenticateAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(`
        SELECT
          p.*,
          sa.business_name,
          sa.customer_id
        FROM products p
        LEFT JOIN seller_applications sa
          ON sa.id::TEXT = p.seller_id
        ORDER BY
          CASE WHEN p.status = 'pending' THEN 0 ELSE 1 END,
          p.created_at DESC
      `);

      res.json({ products: result.rows });

    } catch (error) {
      console.error("Admin products error:", error.message);
      res.status(500).json({
        message: "Could not load products."
      });
    }
  }
);

app.patch(
  "/api/admin/products/:id/status",
  authenticateAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;

      if (!/^[0-9]+$/.test(id)) {
        return res.status(400).json({
          message: "Invalid product ID."
        });
      }

      if (!["approved", "rejected"].includes(status)) {
        return res.status(400).json({
          message: "Status must be approved or rejected."
        });
      }

      const databaseStatus =
        status === "approved" ? "active" : "rejected";

      const result = await pool.query(
        `UPDATE products
         SET status = $1, updated_at = NOW()
         WHERE id = $2
         RETURNING *`,
        [databaseStatus, id]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Product not found."
        });
      }

      res.json({
        message: `Product ${status} successfully.`,
        product: result.rows[0]
      });

    } catch (error) {
      console.error("Product approval error:", error.message);
      res.status(500).json({
        message: "Could not update product status."
      });
    }
  }
);

// =====================================
// DAMIC APP ORDER SYSTEM
// =====================================

async function createOrdersTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      order_number VARCHAR(40) UNIQUE NOT NULL,
      customer_id TEXT NOT NULL,
      full_name VARCHAR(150) NOT NULL,
      phone VARCHAR(30) NOT NULL,
      delivery_address TEXT NOT NULL,
      total NUMERIC(14,2) NOT NULL CHECK (total > 0),
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      payment_method VARCHAR(50) NOT NULL DEFAULT 'Pay later',
      payment_status VARCHAR(30) NOT NULL DEFAULT 'unpaid',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS order_items (
      id BIGSERIAL PRIMARY KEY,
      order_id BIGINT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      product_id BIGINT NOT NULL,
      seller_id TEXT NOT NULL,
      product_name VARCHAR(200) NOT NULL,
      unit_price NUMERIC(14,2) NOT NULL,
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      line_total NUMERIC(14,2) NOT NULL,
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_orders_customer
    ON orders(customer_id, created_at DESC)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_order_items_seller
    ON order_items(seller_id, order_id)
  `);
}

// CREATE A CUSTOMER ORDER
app.post("/api/orders", authenticate, async (req, res) => {
  const client = await pool.connect();
  let transactionStarted = false;

  try {
    const {
      full_name,
      phone,
      delivery_address,
      items
    } = req.body;

    if (
      typeof full_name !== "string" ||
      typeof phone !== "string" ||
      typeof delivery_address !== "string" ||
      !full_name.trim() ||
      !phone.trim() ||
      !delivery_address.trim()
    ) {
      return res.status(400).json({
        message: "Please enter your name, phone number and delivery address."
      });
    }

    if (
      full_name.trim().length > 150 ||
      phone.trim().length > 30 ||
      delivery_address.trim().length > 2000
    ) {
      return res.status(400).json({
        message: "One or more delivery details are too long."
      });
    }

    if (!Array.isArray(items) || items.length === 0 || items.length > 50) {
      return res.status(400).json({
        message: "Your cart is empty or contains too many items."
      });
    }

    // Combine repeated product IDs.
    const quantities = new Map();

    for (const item of items) {
      const productId = String(item.product_id || "");
      const quantity = Number(item.quantity);

      if (
        !/^[0-9]+$/.test(productId) ||
        !Number.isSafeInteger(quantity) ||
        quantity < 1 ||
        quantity > 100
      ) {
        return res.status(400).json({
          message: "Your cart contains an invalid product or quantity."
        });
      }

      const previous = quantities.get(productId) || 0;
      const combined = previous + quantity;

      if (combined > 100) {
        return res.status(400).json({
          message: "The quantity for a product is too large."
        });
      }

      quantities.set(productId, combined);
    }

    await client.query("BEGIN");
    transactionStarted = true;

    const productIds = [...quantities.keys()];

    // Lock products so simultaneous orders cannot oversell stock.
    const productResult = await client.query(
      `SELECT
         p.id,
         p.seller_id,
         p.name,
         p.price,
         p.stock,
         p.status,
         s.status AS seller_status
       FROM products p
       LEFT JOIN seller_applications s
         ON s.id::text = p.seller_id
       WHERE p.id = ANY($1::bigint[])
       ORDER BY p.id
       FOR UPDATE OF p`,
      [productIds]
    );

    if (productResult.rows.length !== productIds.length) {
      await client.query("ROLLBACK");
      transactionStarted = false;

      return res.status(400).json({
        message: "One or more products are no longer available."
      });
    }

    const orderLines = [];
    let totalCents = 0;

    for (const product of productResult.rows) {
      const quantity = quantities.get(String(product.id));

      const sellerApproved =
        product.seller_id === "admin" ||
        product.seller_status === "approved";

      if (product.status !== "active" || !sellerApproved) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(400).json({
          message: `${product.name} is no longer available.`
        });
      }

      if (Number(product.stock) < quantity) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(400).json({
          message: `Not enough stock available for ${product.name}.`
        });
      }

      const unitPrice = Number(product.price);
      const unitCents = Math.round(unitPrice * 100);
      const lineCents = unitCents * quantity;

      if (
        !Number.isSafeInteger(unitCents) ||
        !Number.isSafeInteger(lineCents) ||
        !Number.isSafeInteger(totalCents + lineCents)
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(400).json({
          message: "The order total is too large."
        });
      }

      totalCents += lineCents;

      orderLines.push({
        product_id: product.id,
        seller_id: product.seller_id,
        product_name: product.name,
        unit_price: (unitCents / 100).toFixed(2),
        quantity,
        line_total: (lineCents / 100).toFixed(2)
      });
    }

    const total = (totalCents / 100).toFixed(2);

    const orderNumber =
      "DAM-" + Date.now() + "-" +
      crypto.randomBytes(3).toString("hex").toUpperCase();

    const orderResult = await client.query(
      `INSERT INTO orders
       (order_number, customer_id, full_name, phone,
        delivery_address, total, payment_method, payment_status)
       VALUES ($1,$2,$3,$4,$5,$6,'Pay later','unpaid')
       RETURNING *`,
      [
        orderNumber,
        String(req.customerId),
        full_name.trim(),
        phone.trim(),
        delivery_address.trim(),
        total
      ]
    );

    const order = orderResult.rows[0];

    for (const line of orderLines) {
      await client.query(
        `INSERT INTO order_items
         (order_id, product_id, seller_id, product_name,
          unit_price, quantity, line_total)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [
          order.id,
          line.product_id,
          line.seller_id,
          line.product_name,
          line.unit_price,
          line.quantity,
          line.line_total
        ]
      );

      const stockUpdate = await client.query(
        `UPDATE products
         SET stock = stock - $1,
             updated_at = NOW()
         WHERE id = $2 AND stock >= $1`,
        [line.quantity, line.product_id]
      );

      if (stockUpdate.rowCount !== 1) {
        throw new Error("Stock changed while placing the order.");
      }
    }

    await client.query("COMMIT");
    transactionStarted = false;

    res.status(201).json({
      message: "Your order has been placed successfully.",
      order: {
        id: order.id,
        order_number: order.order_number,
        total: order.total,
        status: order.status,
        payment_status: order.payment_status,
        items: orderLines
      }
    });

  } catch (error) {
    if (transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error("Place order error:", error.message);

    res.status(500).json({
      message: "Could not place your order. Please try again."
    });

  } finally {
    client.release();
  }
});

// CUSTOMER ORDER HISTORY
app.get("/api/orders", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         o.*,
         COALESCE(
           json_agg(
             json_build_object(
               'id', oi.id,
               'product_id', oi.product_id,
               'product_name', oi.product_name,
               'unit_price', oi.unit_price,
               'quantity', oi.quantity,
               'line_total', oi.line_total,
               'status', oi.status
             )
           ) FILTER (WHERE oi.id IS NOT NULL),
           '[]'::json
         ) AS items
       FROM orders o
       LEFT JOIN order_items oi ON oi.order_id = o.id
       WHERE o.customer_id = $1
       GROUP BY o.id
       ORDER BY o.created_at DESC`,
      [String(req.customerId)]
    );

    res.json({ orders: result.rows });

  } catch (error) {
    console.error("Customer orders error:", error.message);

    res.status(500).json({
      message: "Could not load your orders."
    });
  }
});

// CUSTOMER VIEW ONE ORDER
app.get("/api/orders/:id", authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    if (!/^[0-9]+$/.test(id)) {
      return res.status(400).json({
        message: "Invalid order ID."
      });
    }

    const result = await pool.query(
      `SELECT
         o.*,
         COALESCE(
           json_agg(
             json_build_object(
               'id', oi.id,
               'product_id', oi.product_id,
               'product_name', oi.product_name,
               'unit_price', oi.unit_price,
               'quantity', oi.quantity,
               'line_total', oi.line_total,
               'status', oi.status
             )
           ) FILTER (WHERE oi.id IS NOT NULL),
           '[]'::json
         ) AS items
       FROM orders o
       LEFT JOIN order_items oi ON oi.order_id = o.id
       WHERE o.id = $1 AND o.customer_id = $2
       GROUP BY o.id`,
      [id, String(req.customerId)]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        message: "Order not found."
      });
    }

    res.json({ order: result.rows[0] });

  } catch (error) {
    console.error("Order details error:", error.message);

    res.status(500).json({
      message: "Could not load order details."
    });
  }
});

// SELLER VIEW ORDERS CONTAINING THEIR PRODUCTS
app.get(
  "/api/seller/orders",
  authenticateSeller,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           oi.id AS order_item_id,
           oi.product_id,
           oi.product_name,
           oi.unit_price,
           oi.quantity,
           oi.line_total,
           oi.status AS item_status,
           o.id AS order_id,
           o.order_number,
           o.full_name,
           o.phone,
           o.delivery_address,
           o.status AS order_status,
           o.payment_status,
           o.created_at
         FROM order_items oi
         JOIN orders o ON o.id = oi.order_id
         WHERE oi.seller_id = $1
         ORDER BY o.created_at DESC`,
        [req.sellerId]
      );

      res.json({ orders: result.rows });

    } catch (error) {
      console.error("Seller orders error:", error.message);

      res.status(500).json({
        message: "Could not load seller orders."
      });
    }
  }
);

// SELLER UPDATE THE STATUS OF THEIR OWN ORDER ITEMS
app.patch(
  "/api/seller/orders/items/:itemId/status",
  authenticateSeller,
  async (req, res) => {
    try {
      const { itemId } = req.params;
      const { status } = req.body;

      if (!/^[0-9]+$/.test(itemId)) {
        return res.status(400).json({
          message: "Invalid order item ID."
        });
      }

      if (!["processing", "dispatched"].includes(status)) {
        return res.status(400).json({
          message: "Invalid seller order status."
        });
      }

      const result = await pool.query(
        `UPDATE order_items
         SET status = $1
         WHERE id = $2 AND seller_id = $3
         RETURNING id, status`,
        [status, itemId, req.sellerId]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          message: "Order item not found."
        });
      }

      res.json({
        message: "Order item status updated.",
        item: result.rows[0]
      });

    } catch (error) {
      console.error("Seller order update error:", error.message);

      res.status(500).json({
        message: "Could not update order item."
      });
    }
  }
);

// ADMIN VIEW ALL ORDERS
app.get(
  "/api/admin/orders",
  authenticateAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           o.*,
           COALESCE(
             json_agg(
               json_build_object(
                 'id', oi.id,
                 'product_id', oi.product_id,
                 'seller_id', oi.seller_id,
                 'product_name', oi.product_name,
                 'unit_price', oi.unit_price,
                 'quantity', oi.quantity,
                 'line_total', oi.line_total,
                 'status', oi.status
               )
             ) FILTER (WHERE oi.id IS NOT NULL),
             '[]'::json
           ) AS items
         FROM orders o
         LEFT JOIN order_items oi ON oi.order_id = o.id
         GROUP BY o.id
         ORDER BY o.created_at DESC`
      );

      res.json({ orders: result.rows });

    } catch (error) {
      console.error("Admin orders error:", error.message);

      res.status(500).json({
        message: "Could not load marketplace orders."
      });
    }
  }
);

// ADMIN UPDATE ORDER STATUS
app.patch(
  "/api/admin/orders/:id/status",
  authenticateAdmin,
  async (req, res) => {
    const client = await pool.connect();
    let transactionStarted = false;

    try {
      const { id } = req.params;
      const { status } = req.body;

      const allowedStatuses = [
        "pending",
        "confirmed",
        "processing",
        "dispatched",
        "delivered",
        "cancelled"
      ];

      if (!/^[0-9]+$/.test(id) || !allowedStatuses.includes(status)) {
        return res.status(400).json({
          message: "Invalid order ID or status."
        });
      }

      await client.query("BEGIN");
      transactionStarted = true;

      const orderResult = await client.query(
        `SELECT * FROM orders WHERE id = $1 FOR UPDATE`,
        [id]
      );

      if (!orderResult.rows.length) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(404).json({
          message: "Order not found."
        });
      }

      const currentOrder = orderResult.rows[0];

      if (currentOrder.status === "cancelled") {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          message: "This order has already been cancelled."
        });
      }

      if (
        status === "cancelled" &&
        ["dispatched", "delivered"].includes(currentOrder.status)
      ) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return res.status(409).json({
          message: "A dispatched or delivered order cannot be cancelled here."
        });
      }

      if (status === "cancelled") {
        const itemResult = await client.query(
          `SELECT product_id, quantity
           FROM order_items
           WHERE order_id = $1`,
          [id]
        );

        for (const item of itemResult.rows) {
          await client.query(
            `UPDATE products
             SET stock = stock + $1,
                 updated_at = NOW()
             WHERE id = $2`,
            [item.quantity, item.product_id]
          );
        }
      }

      const updated = await client.query(
        `UPDATE orders
         SET status = $1, updated_at = NOW()
         WHERE id = $2
         RETURNING *`,
        [status, id]
      );

      if (status === "cancelled") {
        await client.query(
          `UPDATE order_items
           SET status = 'cancelled'
           WHERE order_id = $1`,
          [id]
        );
      }

      await client.query("COMMIT");
      transactionStarted = false;

      res.json({
        message: "Order status updated successfully.",
        order: updated.rows[0]
      });

    } catch (error) {
      if (transactionStarted) {
        await client.query("ROLLBACK").catch(() => {});
      }

      console.error("Admin order update error:", error.message);

      res.status(500).json({
        message: "Could not update order status."
      });

    } finally {
      client.release();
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
  .then(() => createOrdersTables())
  .then(() => {
    app.listen(PORT, () => {
      console.log(`DAMIC APP API running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
 
