import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const BLOCKED_PATHS = new Set([
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/metadata.json',
  '/firestore.rules',
  '/DRAFT_firestore.rules',
  '/firebase-blueprint.json',
  '/security_spec.md',
  '/firestore.rules.test.ts',
  '/eslint.config.mjs',
]);

app.use((req, res, next) => {
  const normalized = path.posix.normalize(req.path);
  if (
    BLOCKED_PATHS.has(normalized) ||
    normalized === '/node_modules' ||
    normalized.startsWith('/node_modules/')
  ) {
    return res.status(404).end();
  }
  next();
});

app.use(
  express.static(__dirname, {
    index: 'index.html',
    dotfiles: 'deny',
    setHeaders(res, filePath) {
      if (filePath.endsWith('.webmanifest')) {
        res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
      }
    },
  })
);

app.listen(PORT, HOST, () => {
  console.log(`AMRAP static server running at http://${HOST}:${PORT}`);
});
