import express from 'express';
import { createServer as createViteServer } from 'vite';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import cors from 'cors';
import { initDb } from './server/db.js';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key-for-dev';

app.use(cors());
app.use(express.json());

// Setup uploads directory
const uploadsDir = path.resolve(process.cwd(), 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Serve uploaded files
app.use('/uploads', express.static(uploadsDir));

// Configure multer for file uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadsDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  }
});
const upload = multer({ storage });

// Auth Middleware
const authenticateToken = (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (token == null) return res.status(401).json({ error: 'Unauthorized' });

  jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
    if (err) return res.status(403).json({ error: 'Forbidden' });
    req.user = user;
    next();
  });
};

async function startServer() {
  const db = await initDb();

  // --- AUTH ROUTES ---

  app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, phone, store_name, store_description, store_address } = req.body;
    try {
      const existing = await db.get('SELECT * FROM sellers WHERE email = $1', [email]);
      if (existing) {
        return res.status(400).json({ error: 'Email already registered' });
      }

      const hashedPassword = await bcrypt.hash(password, 10);
      const id = 'seller-' + Date.now();

      await db.run(`
        INSERT INTO sellers (id, name, email, password, phone, store_name, store_description, store_address)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      `, [id, name, email, hashedPassword, phone, store_name, store_description || '', store_address || '']);

      const token = jwt.sign({ id, email, role: 'seller' }, JWT_SECRET, { expiresIn: '7d' });
      res.status(201).json({ token, user: { id, name, email, store_name, payment_status: 'pending', role: 'seller' } });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Registration failed' });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    try {
      const seller = await db.get('SELECT * FROM sellers WHERE email = $1', [email]);
      if (!seller) {
        return res.status(400).json({ error: 'Invalid credentials' });
      }

      const validPassword = await bcrypt.compare(password, seller.password);
      if (!validPassword) {
        return res.status(400).json({ error: 'Invalid credentials' });
      }

      const token = jwt.sign({ id: seller.id, email: seller.email, role: seller.role }, JWT_SECRET, { expiresIn: '7d' });
      res.json({ token, user: { id: seller.id, name: seller.name, email: seller.email, store_name: seller.store_name, payment_status: seller.payment_status, role: seller.role } });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Login failed' });
    }
  });

  app.get('/api/auth/me', authenticateToken, async (req: any, res: any) => {
    try {
      const seller = await db.get('SELECT id, name, email, phone, store_name, store_description, store_address, payment_status, role FROM sellers WHERE id = $1', [req.user.id]);
      if (!seller) return res.status(404).json({ error: 'User not found' });
      res.json(seller);
    } catch (error) {
      res.status(500).json({ error: 'Server error' });
    }
  });

  // --- ADMIN ROUTES ---
  const authenticateAdmin = (req: any, res: any, next: any) => {
    authenticateToken(req, res, () => {
      if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Forbidden: Admins only' });
      }
      next();
    });
  };

  app.get('/api/admin/sellers', authenticateAdmin, async (req: any, res: any) => {
    try {
      const sellers = await db.all('SELECT id, name, email, store_name, payment_status, role FROM sellers');
      res.json(sellers);
    } catch (error) {
      res.status(500).json({ error: 'Failed to fetch sellers' });
    }
  });

  app.put('/api/admin/sellers/:id/payment', authenticateAdmin, async (req: any, res: any) => {
    const { status } = req.body;
    try {
      await db.run('UPDATE sellers SET payment_status = $1 WHERE id = $2', [status, req.params.id]);
      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: 'Failed to update payment status' });
    }
  });

  // --- SELLER ROUTES ---

  // Simulate payment endpoint
  app.post('/api/auth/pay', authenticateToken, async (req: any, res: any) => {
    try {
      await db.run('UPDATE sellers SET payment_status = $1 WHERE id = $2', ['paid', req.user.id]);
      res.json({ success: true, payment_status: 'paid' });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Payment failed' });
    }
  });

  // Get all sellers (for marketplace/admin)
  app.get('/api/sellers', async (req, res) => {
    try {
      const sellers = await db.all('SELECT id, name, store_name, store_description, store_address, phone FROM sellers');
      res.json(sellers);
    } catch (error) {
      res.status(500).json({ error: 'Failed to fetch sellers' });
    }
  });

  // Get specific seller store info
  app.get('/api/sellers/:id', async (req, res) => {
    try {
      const seller = await db.get('SELECT id, name, store_name, store_description, store_address, phone FROM sellers WHERE id = $1', [req.params.id]);
      if (!seller) return res.status(404).json({ error: 'Seller not found' });
      res.json(seller);
    } catch (error) {
      res.status(500).json({ error: 'Failed to fetch seller' });
    }
  });

  // Update own store settings
  app.put('/api/sellers/me', authenticateToken, async (req: any, res: any) => {
    const { store_name, store_description, store_address, phone } = req.body;
    try {
      await db.run(
        'UPDATE sellers SET store_name = $1, store_description = $2, store_address = $3, phone = $4 WHERE id = $5',
        [store_name, store_description, store_address, phone, req.user.id]
      );
      res.json({ success: true });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Failed to update store settings' });
    }
  });

  // --- PRODUCT ROUTES ---

  // Get all products (marketplace) or filter by seller_id
  app.get('/api/products', async (req, res) => {
    try {
      const { seller_id } = req.query;
      let query = 'SELECT p.*, s.store_name, s.phone as store_phone FROM products p JOIN sellers s ON p.seller_id = s.id';
      const params: any[] = [];

      if (seller_id) {
        query += ' WHERE p.seller_id = $1';
        params.push(seller_id);
      }

      const products = await db.all(query, params);
      
      const result = await Promise.all(products.map(async (p) => {
        const images = await db.all('SELECT url FROM product_images WHERE product_id = $1', [p.id]);
        const variations = await db.all('SELECT * FROM variations WHERE product_id = $1', [p.id]);
        
        const variationsWithOptions = await Promise.all(variations.map(async (v) => {
          const options = await db.all('SELECT name, "priceModifier", image FROM variation_options WHERE variation_id = $1', [v.id]);
          return { ...v, options };
        }));

        return {
          ...p,
          images: images.map(img => img.url),
          variations: variationsWithOptions
        };
      }));

      res.json(result);
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // Create or Update product (Must be authenticated)
  app.post('/api/products', authenticateToken, async (req: any, res: any) => {
    const { id, name, description, basePrice, images, variations } = req.body;
    const seller_id = req.user.id;
    
    try {
      await db.run('BEGIN TRANSACTION');
      
      // Delete existing to handle updates cleanly (only if it belongs to the seller)
      const existing = await db.get('SELECT * FROM products WHERE id = $1', [id]);
      if (existing && existing.seller_id !== seller_id) {
        await db.run('ROLLBACK');
        return res.status(403).json({ error: 'Forbidden: Not your product' });
      }

      await db.run('DELETE FROM products WHERE id = $1', [id]);
      
      await db.run(
        'INSERT INTO products (id, seller_id, name, description, "basePrice") VALUES ($1, $2, $3, $4, $5)',
        [id, seller_id, name, description, basePrice]
      );

      for (const url of images) {
        await db.run('INSERT INTO product_images (product_id, url) VALUES ($1, $2)', [id, url]);
      }

      for (const v of variations) {
        await db.run('INSERT INTO variations (id, product_id, name) VALUES ($1, $2, $3)', [v.id, id, v.name]);
        for (const opt of v.options) {
          await db.run(
            'INSERT INTO variation_options (variation_id, name, "priceModifier", image) VALUES ($1, $2, $3, $4)',
            [v.id, opt.name, opt.priceModifier || 0, opt.image || null]
          );
        }
      }

      await db.run('COMMIT');
      res.status(201).json({ success: true });
    } catch (error) {
      await db.run('ROLLBACK');
      console.error(error);
      res.status(500).json({ error: 'Failed to create product' });
    }
  });

  // Delete product (Must be authenticated)
  app.delete('/api/products/:id', authenticateToken, async (req: any, res: any) => {
    try {
      const existing = await db.get('SELECT * FROM products WHERE id = $1', [req.params.id]);
      if (!existing) return res.status(404).json({ error: 'Not found' });
      if (existing.seller_id !== req.user.id) return res.status(403).json({ error: 'Forbidden' });

      await db.run('DELETE FROM products WHERE id = $1', [req.params.id]);
      res.json({ success: true });
    } catch (error) {
      console.error(error);
      res.status(500).json({ error: 'Failed to delete product' });
    }
  });

  // Upload endpoint
  app.post('/api/upload', authenticateToken, upload.single('image'), (req: any, res: any) => {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }
    const url = `/uploads/${req.file.filename}`;
    res.json({ url });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
