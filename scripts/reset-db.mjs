#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

const dbFiles = [
  'aegisveto_audit.db',
  'aegisveto_audit.db-wal',
  'aegisveto_audit.db-shm',
];

let removedCount = 0;

for (const file of dbFiles) {
  const fullPath = path.join(rootDir, file);
  if (!fs.existsSync(fullPath)) {
    continue;
  }

  try {
    fs.unlinkSync(fullPath);
    console.log(`[reset-db] Removed ${file}`);
    removedCount++;
  } catch (err) {
    console.error(
      `[reset-db] Failed to remove ${file} (ensure core server is stopped):`,
      err instanceof Error ? err.message : err
    );
    process.exitCode = 1;
  }
}

if (removedCount === 0 && !process.exitCode) {
  console.log('[reset-db] Database is already clean (no aegisveto_audit.db files found).');
} else if (!process.exitCode) {
  console.log('[reset-db] Clean slate ready. Next server boot will initialize a fresh database.');
}
