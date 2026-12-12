import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { getDb } from './server/db.ts';
import authRouter from './server/routes/auth.ts';
import queriesRouter from './server/routes/queries.ts';
import dashboardRouter from './server/routes/dashboard.ts';
import privacyRouter from './server/routes/privacy.ts';
import alertsRouter from './server/routes/alerts.ts';
import adminRouter from './server/routes/admin.ts';

export async function createServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '1mb' }));

  getDb();

  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.body && typeof req.body === 'object' && typeof req.body.encodedPayload === 'string') {
      try {
        const decoded = Buffer.from(req.body.encodedPayload, 'base64').toString('utf8');
        const parsed = JSON.parse(decoded);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          req.body = parsed;
        }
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

  app.use('/api/auth', authRouter);
  app.use('/api/queries', queriesRouter);
  app.use('/api/dashboard', dashboardRouter);
  app.use('/api/privacy', privacyRouter);
  app.use('/api/alerts', alertsRouter);
  app.use('/api/admin', adminRouter);

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.js'));

if (isDirectRun) {
  const PORT = Number(process.env.PORT || 3000);
  createServer()
    .then((app) => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`Leak Lock server listening on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start Leak Lock server:', err);
      process.exit(1);
    });
}
