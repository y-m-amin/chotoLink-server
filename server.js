import express from 'express';
import cors from 'cors';
import { nanoid } from 'nanoid';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import dotenv from 'dotenv';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import pg from 'pg';

dotenv.config();

const { Pool } = pg;
const app = express();

app.set('trust proxy', 1);

// --- Configuration ---
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET;
const FRONTEND_ORIGIN = 'https://elab-choto-link.netlify.app';

// Supabase Connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false } // Required for Render/Supabase connection
});

if (!JWT_SECRET || !process.env.DATABASE_URL) {
  console.error('Missing required Environment Variables (JWT_SECRET or DATABASE_URL).');
  process.exit(1);
}

// --------------------
// Security & Validation Helpers
// --------------------

function isValidHttpUrl(input) {
  try {
    const parsed = new URL(input);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch { return false; }
}

function normalizeSlug(input) {
  return String(input).trim().toLowerCase()
    .replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, '')
    .replace(/-+/g, '-').replace(/^-|-$/g, '');
}

function isValidSlug(slug) {
  return /^[a-z0-9-]{3,50}$/.test(slug);
}

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;

  if (!token) return res.status(401).json({ error: 'Authentication required' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
};

// --------------------
// Middleware
// --------------------

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '10kb' }));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Too many login attempts.' }
});

// --------------------
// Routes
// --------------------

// 1. Root / Health Check
app.get('/', (req, res) => {
  res.send('<h1 style="font-family:sans-serif; text-align:center; margin-top:15%;">?? E-Lab chotoLink Cloud API</h1>');
});

// 2. Auth: Login
app.post('/api/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body ?? {};

  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username?.trim()]);
    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '8h' });
    res.json({ token });
  } catch (err) {
    console.error(err);
    console.error(err);
  res.status(500).json({ 
    error: 'Server error', 
    details: err.message // This will tell you exactly what Postgres didn't like
  });
  }
});

// 3. Shortener: Create Link
app.post('/api/shorten', authenticateToken, async (req, res) => {
  const { url, customName } = req.body ?? {};

  if (!url || !isValidHttpUrl(url)) {
    return res.status(400).json({ error: 'Invalid URL format.' });
  }

  const slug = customName ? normalizeSlug(customName) : nanoid(6).toLowerCase();

  if (!isValidSlug(slug)) {
    return res.status(400).json({ error: 'Invalid slug format.' });
  }

  try {
    await pool.query(
      `INSERT INTO urls (original_url, slug, created_by_user_id, created_by_username) 
       VALUES ($1, $2, $3, $4)`,
      [url, slug, req.user.id, req.user.username]
    );
    res.status(201).json({ slug });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Slug already exists.' });
    console.error(err);
  res.status(500).json({ 
    error: 'Server error', 
    details: err.message // This will tell you exactly what Postgres didn't like
  });
  }
});

// 4. History: Get All Links
app.get('/api/history', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM urls ORDER BY created_at DESC');
    res.json(result.rows);
  } catch (err) {
    console.error(err);
  console.error("DATABASE ERROR:", err); // Look for this in Render Logs
    res.status(500).json({ 
      error: 'Database query failed', 
      message: err.message, 
      code: err.code 
    });
  }
});

// 5. Delete Link
app.delete('/api/links/:id', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM urls WHERE id = $1 RETURNING slug', [req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: 'Link not found' });
    res.json({ success: true, deletedSlug: result.rows[0].slug });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// 6. Public Redirect with Animation
app.get('/:slug', async (req, res) => {
  const slug = req.params.slug.toLowerCase();
  try {
    const result = await pool.query(
      'SELECT original_url, is_active FROM urls WHERE slug = $1', 
      [slug]
    );
    const row = result.rows[0];

    if (!row || !row.is_active) {
      return res.status(404).send('<h1>404 - Link not found or inactive</h1>');
    }

    // Increment clicks in the background
    pool.query('UPDATE urls SET clicks = clicks + 1 WHERE slug = $1', [slug]);

    // Send the Animation Page
    res.send(`
      <!DOCTYPE html>
      <html lang="en">
      <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Redirecting | E-Lab chotoLink</title>
          <style>
              body {
                  margin: 0;
                  padding: 0;
                  display: flex;
                  flex-direction: column;
                  align-items: center;
                  justify-content: center;
                  height: 100vh;
                  background-color: #f8fafc;
                  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                  color: #1e293b;
              }
              .loader {
                  border: 4px solid #e2e8f0;
                  border-top: 4px solid #2563eb;
                  border-radius: 50%;
                  width: 40px;
                  height: 40px;
                  animation: spin 1s linear infinite;
                  margin-bottom: 20px;
              }
              .brand {
                  font-size: 24px;
                  font-weight: bold;
                  color: #2563eb;
                  margin-bottom: 8px;
              }
              .message {
                  font-size: 14px;
                  color: #64748b;
              }
              @keyframes spin {
                  0% { transform: rotate(0deg); }
                  100% { transform: rotate(360deg); }
              }
          </style>
          <script>
              // Redirect after 1.5 seconds
              setTimeout(() => {
                  window.location.href = "${row.original_url}";
              }, 1500);
          </script>
      </head>
      <body>
          <div class="loader"></div>
          <div class="brand">E-Lab chotoLink</div>
          <div class="message">Taking you to your destination...</div>
      </body>
      </html>
    `);
  } catch (err) {
    console.error(err);
    res.status(500).send('Server error.');
  }
});

app.listen(PORT, '0.0.0.0', () => console.log(`Server live on port ${PORT}`));