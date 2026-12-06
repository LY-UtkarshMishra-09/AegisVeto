import dotenv from 'dotenv';
import path from 'node:path';
import fs from 'node:fs';

function findRepoRoot(): string {
  let curr = process.cwd();
  while (curr !== path.dirname(curr)) {
    if (fs.existsSync(path.join(curr, 'policy.yaml'))) return curr;
    curr = path.dirname(curr);
  }
  return process.cwd();
}

dotenv.config({ path: path.join(findRepoRoot(), '.env') });
dotenv.config();

/**
 * Resolves an upstream secret strictly from process.env using the prefix AEGIS_VAULT_<REF>.
 * Ref names are sanitized to uppercase alphanumeric + underscores. Returns null if unset.
 */
export function resolveUpstreamSecret(vaultSecretRef?: string | null): string | null {
  if (!vaultSecretRef || !vaultSecretRef.trim()) {
    return null;
  }

  const sanitizedRef = vaultSecretRef
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_');

  const envKey = `AEGIS_VAULT_${sanitizedRef}`;
  const value = process.env[envKey];
  return value && value.length > 0 ? value : null;
}

export function resolveVaultInjection(vaultSecretRef?: string | null): {
  env: Record<string, string>;
  headers: Record<string, string>;
  secret: string | null;
} {
  const secret = resolveUpstreamSecret(vaultSecretRef);
  if (!secret || !vaultSecretRef) {
    return { env: {}, headers: {}, secret: null };
  }

  const sanitizedRef = vaultSecretRef
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_');

  return {
    env: {
      [`AEGIS_VAULT_${sanitizedRef}`]: secret,
      [sanitizedRef]: secret,
    },
    headers: {
      Authorization: secret.startsWith('Bearer ') ? secret : `Bearer ${secret}`,
    },
    secret,
  };
}
