import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { getDb } from './server/db.js';
import { createRateLimiter } from './server/middleware/rateLimit.js';
import adminRouter from './server/routes/admin.js';
import authRouter from './server/routes/auth.js';
import { alertsRouter, dashboardRouter, privacyRouter } from './server/routes/dashboard.js';
import { branchRouter, databaseRouter } from './server/routes/database.js';
import queriesRouter from './server/routes/queries.js';
import { reportsRouter } from './server/routes/reports.js';

function resolvePort() {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--port' && args[i + 1]) {
      const parsed = Number(args[i + 1]);
      if (Number.isInteger(parsed) && parsed > 0) return parsed;
    } else if (args[i].startsWith('--port=')) {
      const parsed = Number(args[i].slice('--port='.length));
      if (Number.isInteger(parsed) && parsed > 0) return parsed;
    }
  }
  const envPort = Number(process.env.PORT);
  const nginxPort = Number(process.env.NGINX_PORT);
  if (Number.isInteger(envPort) && envPort > 0 && envPort !== nginxPort) {
    return envPort;
  }
  const defaultAppPort = Number(process.env.DEFAULT_APP_PORT);
  if (Number.isInteger(defaultAppPort) && defaultAppPort > 0) {
    return defaultAppPort;
  }
  return 3000;
}

const PORT = resolvePort();
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
  getDb();

  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '2mb' }));

  app.use((req, res, next) => {
    const allowedOrigins = (process.env.CORS_ALLOWED_ORIGINS || '')
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean);
    for (const origin of [
      'http://127.0.0.1:3000',
      'http://localhost:3000',
      'http://127.0.0.1:8000',
      'http://localhost:8000',
      'https://vishnuvallepu378-cpu.github.io',
    ]) {
      if (!allowedOrigins.includes(origin)) allowedOrigins.push(origin);
    }
    const origin = req.headers.origin;
    if (origin && allowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Private-Network', 'true');
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-LeakLock-Branch-Id');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') {
      res.sendStatus(204);
      return;
    }
    next();
  });

  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    if (
      ['POST', 'PATCH', 'PUT'].includes(req.method) &&
      req.body &&
      typeof req.body === 'object' &&
      typeof req.body.encodedPayload === 'string'
    ) {
      try {
        const decoded = Buffer.from(req.body.encodedPayload, 'base64').toString('utf8');
        req.body = JSON.parse(decoded);
      } catch {
        res.status(400).json({ error: 'Malformed encoded request payload.' });
        return;
      }
    }
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'Leak Lock' });
  });

  const authRateLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    message: 'Authentication rate limit exceeded. Wait 60 seconds and try again.',
  });
  const queryRateLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    message: 'Query execution rate limit exceeded. Slow down automated probing.',
  });

  app.use('/api/auth', authRateLimiter, authRouter);
  app.use('/api/queries', queryRateLimiter, queriesRouter);
  app.use('/api/dashboard', dashboardRouter);
  app.use('/api/privacy', privacyRouter);
  app.use('/api/alerts', alertsRouter);
  app.use('/api/admin', adminRouter);
  app.use('/admin', adminRouter);
  app.use('/api/branch', branchRouter);
  app.use('/api/database', databaseRouter);
  app.use('/api/reports', reportsRouter);

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir, { index: false }));
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        next();
        return;
      }
      const requested = req.path === '/' ? 'index.html' : req.path.replace(/^\/+/, '');
      const candidate = path.resolve(distDir, requested);
      if (candidate.startsWith(distDir + path.sep) && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        res.sendFile(candidate);
        return;
      }
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
        return;
      }
      res.status(404).send('Frontend build not found.');
    });
  }

  app.use((err, _req, res, _next) => {
    console.error('Unhandled server error:', err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error.' });
    }
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Leak Lock server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Leak Lock server:', err);
  process.exit(1);
});
