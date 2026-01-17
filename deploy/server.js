const express = require('express');
const initSqlJs = require('sql.js');
const { authenticator } = require('otplib');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Multer for file uploads
const upload = multer({ dest: 'uploads/' });

// Database setup
let db;
const DB_PATH = 'database.sqlite';

async function initDatabase() {
  const SQL = await initSqlJs();

  // Load existing database or create new one
  if (fs.existsSync(DB_PATH)) {
    const buffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  // Create tables
  db.run(`
    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      secret TEXT NOT NULL,
      note TEXT DEFAULT '',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL,
      ip TEXT NOT NULL,
      success INTEGER NOT NULL,
      accessed_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      price TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  saveDatabase();
  console.log('Database initialized');
}

function saveDatabase() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(DB_PATH, buffer);
}

// ==================== CUSTOMER API ====================

// Get 2FA code by email
app.post('/api/get-code', (req, res) => {
  const { email } = req.body;
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  if (!email) {
    return res.status(400).json({ error: 'Email is required' });
  }

  const stmt = db.prepare('SELECT * FROM accounts WHERE email = ?');
  stmt.bind([email.toLowerCase().trim()]);

  let account = null;
  if (stmt.step()) {
    account = stmt.getAsObject();
  }
  stmt.free();

  if (!account) {
    // Log failed attempt
    db.run('INSERT INTO logs (email, ip, success) VALUES (?, ?, 0)', [email, ip]);
    saveDatabase();
    return res.status(404).json({ error: 'Email không tồn tại trong hệ thống' });
  }

  try {
    const code = authenticator.generate(account.secret);
    const timeRemaining = 30 - Math.floor((Date.now() / 1000) % 30);

    // Log successful access
    db.run('INSERT INTO logs (email, ip, success) VALUES (?, ?, 1)', [email, ip]);
    saveDatabase();

    res.json({
      code,
      timeRemaining,
      email: account.email
    });
  } catch (error) {
    res.status(500).json({ error: 'Không thể tạo mã 2FA. Secret key không hợp lệ.' });
  }
});

// ==================== ADMIN API ====================

// Get all accounts
app.get('/api/accounts', (req, res) => {
  const results = [];
  const stmt = db.prepare('SELECT id, email, secret, note, created_at FROM accounts ORDER BY created_at DESC');
  while (stmt.step()) {
    results.push(stmt.getAsObject());
  }
  stmt.free();
  res.json(results);
});

// Add new account
app.post('/api/accounts', (req, res) => {
  const { email, secret, note } = req.body;

  if (!email || !secret) {
    return res.status(400).json({ error: 'Email và Secret là bắt buộc' });
  }

  // Validate secret
  try {
    authenticator.generate(secret.replace(/\s/g, ''));
  } catch (e) {
    return res.status(400).json({ error: 'Secret key không hợp lệ' });
  }

  try {
    db.run('INSERT INTO accounts (email, secret, note) VALUES (?, ?, ?)',
      [email.toLowerCase().trim(), secret.replace(/\s/g, ''), note || '']);
    saveDatabase();

    // Get the last inserted id
    const result = db.exec('SELECT last_insert_rowid() as id');
    const id = result[0]?.values[0]?.[0];

    res.json({ id, message: 'Thêm tài khoản thành công' });
  } catch (error) {
    if (error.message.includes('UNIQUE constraint failed')) {
      return res.status(400).json({ error: 'Email đã tồn tại' });
    }
    res.status(500).json({ error: 'Lỗi khi thêm tài khoản: ' + error.message });
  }
});

// Update account
app.put('/api/accounts/:id', (req, res) => {
  const { id } = req.params;
  const { email, secret, note } = req.body;

  if (!email || !secret) {
    return res.status(400).json({ error: 'Email và Secret là bắt buộc' });
  }

  // Validate secret
  try {
    authenticator.generate(secret.replace(/\s/g, ''));
  } catch (e) {
    return res.status(400).json({ error: 'Secret key không hợp lệ' });
  }

  try {
    db.run('UPDATE accounts SET email = ?, secret = ?, note = ? WHERE id = ?',
      [email.toLowerCase().trim(), secret.replace(/\s/g, ''), note || '', parseInt(id)]);
    saveDatabase();
    res.json({ message: 'Cập nhật thành công' });
  } catch (error) {
    if (error.message.includes('UNIQUE constraint failed')) {
      return res.status(400).json({ error: 'Email đã tồn tại' });
    }
    res.status(500).json({ error: 'Lỗi khi cập nhật: ' + error.message });
  }
});

// Delete account
app.delete('/api/accounts/:id', (req, res) => {
  const { id } = req.params;
  db.run('DELETE FROM accounts WHERE id = ?', [parseInt(id)]);
  saveDatabase();
  res.json({ message: 'Xóa thành công' });
});

// Import CSV
app.post('/api/import', upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No file uploaded' });
  }

  try {
    const content = fs.readFileSync(req.file.path, 'utf-8');
    const lines = content.split('\n').filter(line => line.trim());

    let imported = 0;
    let skipped = 0;

    for (const line of lines) {
      // Skip header if present
      if (line.toLowerCase().includes('email') && line.toLowerCase().includes('secret')) {
        continue;
      }

      const parts = line.split(',').map(p => p.trim().replace(/"/g, ''));
      if (parts.length >= 2) {
        const [email, secret, note = ''] = parts;
        try {
          authenticator.generate(secret.replace(/\s/g, ''));
          try {
            db.run('INSERT INTO accounts (email, secret, note) VALUES (?, ?, ?)',
              [email.toLowerCase(), secret.replace(/\s/g, ''), note]);
            imported++;
          } catch (e) {
            skipped++;
          }
        } catch (e) {
          skipped++;
        }
      }
    }

    saveDatabase();

    // Clean up uploaded file
    fs.unlinkSync(req.file.path);

    res.json({ message: `Import thành công: ${imported} tài khoản, bỏ qua: ${skipped}` });
  } catch (error) {
    res.status(500).json({ error: 'Lỗi khi import file: ' + error.message });
  }
});

// Export CSV
app.get('/api/export', (req, res) => {
  const results = [];
  const stmt = db.prepare('SELECT email, secret, note FROM accounts');
  while (stmt.step()) {
    results.push(stmt.getAsObject());
  }
  stmt.free();

  let csv = 'email,secret,note\n';
  for (const acc of results) {
    csv += `"${acc.email}","${acc.secret}","${acc.note || ''}"\n`;
  }

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename=accounts.csv');
  res.send(csv);
});

// Get logs
app.get('/api/logs', (req, res) => {
  const results = [];
  const stmt = db.prepare('SELECT * FROM logs ORDER BY accessed_at DESC LIMIT 500');
  while (stmt.step()) {
    results.push(stmt.getAsObject());
  }
  stmt.free();
  res.json(results);
});

// Clear logs
app.delete('/api/logs', (req, res) => {
  db.run('DELETE FROM logs');
  saveDatabase();
  res.json({ message: 'Đã xóa tất cả log' });
});

// ==================== PRODUCTS API ====================

// Get all products
app.get('/api/products', (req, res) => {
  const results = [];
  const stmt = db.prepare('SELECT * FROM products ORDER BY created_at DESC');
  while (stmt.step()) {
    results.push(stmt.getAsObject());
  }
  stmt.free();
  res.json(results);
});

// Add product
app.post('/api/products', (req, res) => {
  const { name, price } = req.body;

  if (!name || !price) {
    return res.status(400).json({ error: 'Tên và giá là bắt buộc' });
  }

  try {
    db.run('INSERT INTO products (name, price) VALUES (?, ?)', [name, price]);
    saveDatabase();

    const result = db.exec('SELECT last_insert_rowid() as id');
    const id = result[0]?.values[0]?.[0];

    res.json({ id, message: 'Thêm sản phẩm thành công' });
  } catch (error) {
    res.status(500).json({ error: 'Lỗi khi thêm sản phẩm: ' + error.message });
  }
});

// Update product
app.put('/api/products/:id', (req, res) => {
  const { id } = req.params;
  const { name, price } = req.body;

  if (!name || !price) {
    return res.status(400).json({ error: 'Tên và giá là bắt buộc' });
  }

  try {
    db.run('UPDATE products SET name = ?, price = ? WHERE id = ?', [name, price, parseInt(id)]);
    saveDatabase();
    res.json({ message: 'Cập nhật thành công' });
  } catch (error) {
    res.status(500).json({ error: 'Lỗi khi cập nhật: ' + error.message });
  }
});

// Delete product
app.delete('/api/products/:id', (req, res) => {
  const { id } = req.params;
  db.run('DELETE FROM products WHERE id = ?', [parseInt(id)]);
  saveDatabase();
  res.json({ message: 'Xóa thành công' });
});

// Start server
initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
    console.log(`Admin page: http://localhost:${PORT}/admin.html`);
  });
});
