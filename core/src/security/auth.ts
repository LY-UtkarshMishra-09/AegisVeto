import crypto from 'node:crypto';
import * as jose from 'jose';
import { getDb, AgentRecord, SessionRecord } from '../db/schema.js';

const ISSUER = 'aegisveto.security.local';
const DEFAULT_TTL_SEC = 3600; // 1h
export const MAX_DELEGATION_DEPTH = 3;

export interface AgentKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyFingerprint: string;
}

export interface AgentTokenClaims {
  sub: string;
  agent_id: string;
  session_id?: string;
  parentSessionId?: string;
  delegationChain: string[];
  allowedUpstreams: string[];
  allowed_scopes: string[];
  max_calls?: number;
  iat: number;
  exp: number;
}

export interface MintTokenOptions {
  allowedUpstreams?: string[];
  allowedScopes?: string[];
  sessionId?: string;
  parentSessionId?: string;
  delegationChain?: string[];
  maxCalls?: number;
  ttlSec?: number;
  expiresIn?: string | number;
}

export interface DelegateTokenParams {
  parentAgentId: string;
  targetAgentId: string;
  parentSessionId: string;
  requestedUpstreams?: string[];
  ttlSeconds?: number;
}

export function intersectUpstreams(a: string[], b: string[]): string[] {
  if (a.includes('*')) return [...b];
  if (b.includes('*')) return [...a];
  return a.filter((item) => b.includes(item));
}

export function generateAgentKeyPair(): AgentKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const keyFingerprint = crypto
    .createHash('sha256')
    .update(publicKeyPem)
    .digest('hex')
    .slice(0, 16);

  return { publicKeyPem, privateKeyPem, keyFingerprint };
}

export function ensureAgentKeyPair(agentId: string): AgentRecord {
  const db = getDb();
  const agent = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) as AgentRecord | undefined;
  if (!agent) {
    throw new Error(`Agent '${agentId}' not found`);
  }

  if (!agent.public_key_pem || !agent.private_key_pem) {
    const kp = generateAgentKeyPair();
    db.prepare(`
      UPDATE agents
      SET public_key_pem = ?, private_key_pem = ?, key_fingerprint = ?
      WHERE id = ?
    `).run(kp.publicKeyPem, kp.privateKeyPem, kp.keyFingerprint, agentId);

    return {
      ...agent,
      public_key_pem: kp.publicKeyPem,
      private_key_pem: kp.privateKeyPem,
      key_fingerprint: kp.keyFingerprint,
    };
  }

  return agent;
}

export async function mintAgentToken(
  agentId: string,
  options: MintTokenOptions = {}
): Promise<{
  token: string;
  session_id: string;
  agent_id: string;
  allowedUpstreams: string[];
  delegationChain: string[];
  parentSessionId?: string;
  expires_at: string;
  key_fingerprint: string;
}> {
  const agent = ensureAgentKeyPair(agentId);
  if (agent.status === 'revoked') {
    throw new Error(`Agent '${agentId}' is revoked`);
  }

  const allowedUpstreams =
    options.allowedUpstreams ?? (JSON.parse(agent.allowed_upstreams_json || '["*"]') as string[]);
  const allowedScopes = options.allowedScopes ?? ['*'];
  const sessionId = options.sessionId ?? `sess_${crypto.randomBytes(6).toString('hex')}`;
  const delegationChain = options.delegationChain ?? [agentId];
  const ttlSec = options.ttlSec ?? DEFAULT_TTL_SEC;
  const expiresAtDate = new Date(Date.now() + ttlSec * 1000);

  const privateKeyObj = crypto.createPrivateKey(agent.private_key_pem!);

  const jwtBuilder = new jose.SignJWT({
    allowedUpstreams,
    agent_id: agentId,
    session_id: sessionId,
    parentSessionId: options.parentSessionId,
    delegationChain,
    allowed_scopes: allowedScopes,
    max_calls: options.maxCalls ?? 100,
  })
    .setProtectedHeader({ alg: 'EdDSA' })
    .setIssuedAt()
    .setIssuer(ISSUER)
    .setSubject(agentId);

  if (options.expiresIn !== undefined) {
    jwtBuilder.setExpirationTime(options.expiresIn);
  } else {
    jwtBuilder.setExpirationTime(expiresAtDate);
  }

  const token = await jwtBuilder.sign(privateKeyObj);

  return {
    token,
    session_id: sessionId,
    agent_id: agentId,
    allowedUpstreams,
    delegationChain,
    parentSessionId: options.parentSessionId,
    expires_at: expiresAtDate.toISOString(),
    key_fingerprint: agent.key_fingerprint || '',
  };
}

export async function mintDelegatedToken(params: DelegateTokenParams): Promise<{
  token: string;
  session_id: string;
  parentSessionId: string;
  agent_id: string;
  delegationChain: string[];
  allowedUpstreams: string[];
  inheritedTaint: 'CLEAN' | 'TAINTED' | 'TERMINATED';
  expires_at: string;
  key_fingerprint: string;
}> {
  const db = getDb();
  const parentAgent = ensureAgentKeyPair(params.parentAgentId);
  if (parentAgent.status === 'revoked') {
    throw new Error(`Parent agent '${params.parentAgentId}' is revoked`);
  }

  const targetAgent = ensureAgentKeyPair(params.targetAgentId);
  if (targetAgent.status === 'revoked') {
    throw new Error(`Target agent '${params.targetAgentId}' is revoked`);
  }

  const parentSession = db
    .prepare('SELECT * FROM sessions WHERE session_id = ?')
    .get(params.parentSessionId) as SessionRecord | undefined;

  let parentChain: string[] = [params.parentAgentId];
  let parentTaint: 'CLEAN' | 'TAINTED' | 'TERMINATED' = 'CLEAN';
  let parentSourceTool: string | null = null;

  if (parentSession) {
    parentTaint = parentSession.taint_state;
    parentSourceTool = parentSession.taint_source_tool;
    try {
      const parsed = JSON.parse(parentSession.delegation_chain_json || '[]');
      if (Array.isArray(parsed) && parsed.length > 0) {
        parentChain = parsed;
      }
    } catch {}
  }

  if (parentChain.length >= MAX_DELEGATION_DEPTH) {
    throw new Error(
      `MAX_DELEGATION_DEPTH (${MAX_DELEGATION_DEPTH}) exceeded: chain [${parentChain.join(' -> ')}]`
    );
  }

  if (parentTaint === 'TERMINATED') {
    throw new Error(`Parent session '${params.parentSessionId}' is TERMINATED; delegation denied`);
  }

  const parentUpstreams = JSON.parse(parentAgent.allowed_upstreams_json || '["*"]') as string[];
  const targetUpstreams = JSON.parse(targetAgent.allowed_upstreams_json || '["*"]') as string[];
  let effectiveUpstreams = intersectUpstreams(parentUpstreams, targetUpstreams);

  if (Array.isArray(params.requestedUpstreams) && params.requestedUpstreams.length > 0) {
    effectiveUpstreams = intersectUpstreams(effectiveUpstreams, params.requestedUpstreams);
  }

  const delegationChain = [...parentChain, params.targetAgentId];
  const childSessionId = `sess_del_${crypto.randomBytes(6).toString('hex')}`;
  const ttlSec = params.ttlSeconds ?? 900;
  const now = new Date().toISOString();
  const expiresAtIso = new Date(Date.now() + ttlSec * 1000).toISOString();

  // Persist isolated child session carrying parent_session_id, delegation_chain_json, and inherited taint
  db.prepare(`
    INSERT INTO sessions (session_id, agent_id, taint_state, taint_source_tool, parent_session_id, delegation_chain_json, updated_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    childSessionId,
    params.targetAgentId,
    parentTaint,
    parentTaint === 'TAINTED' ? parentSourceTool || `inherited:${params.parentSessionId}` : null,
    params.parentSessionId,
    JSON.stringify(delegationChain),
    now,
    expiresAtIso
  );

  const minted = await mintAgentToken(params.targetAgentId, {
    sessionId: childSessionId,
    parentSessionId: params.parentSessionId,
    delegationChain,
    allowedUpstreams: effectiveUpstreams,
    ttlSec,
  });

  return {
    ...minted,
    parentSessionId: params.parentSessionId,
    inheritedTaint: parentTaint,
  };
}

export async function verifyAgentToken(token: string): Promise<AgentTokenClaims> {
  const decoded = jose.decodeJwt(token);
  const agentId = (decoded.sub || decoded.agent_id) as string | undefined;
  if (!agentId) {
    throw new Error('Token missing subject (sub)');
  }

  const db = getDb();
  const agent = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) as AgentRecord | undefined;
  if (!agent) {
    throw new Error(`Agent '${agentId}' not found`);
  }
  if (agent.status === 'revoked') {
    throw new Error(`Agent '${agentId}' is revoked`);
  }
  if (!agent.public_key_pem) {
    throw new Error(`Agent '${agentId}' has no public key registered`);
  }

  const publicKeyObj = crypto.createPublicKey(agent.public_key_pem);
  const { payload } = await jose.jwtVerify(token, publicKeyObj, {
    algorithms: ['EdDSA'],
    issuer: ISSUER,
  });

  return {
    sub: payload.sub || agentId,
    agent_id: (payload.agent_id as string) || payload.sub || agentId,
    session_id: payload.session_id as string | undefined,
    parentSessionId: payload.parentSessionId as string | undefined,
    delegationChain: Array.isArray(payload.delegationChain)
      ? (payload.delegationChain as string[])
      : [agentId],
    allowedUpstreams: (payload.allowedUpstreams as string[]) || ['*'],
    allowed_scopes: (payload.allowed_scopes as string[]) || ['*'],
    max_calls: payload.max_calls as number | undefined,
    iat: Number(payload.iat || 0),
    exp: Number(payload.exp || 0),
  };
}

export function verifyAgentTokenSync(token: string): AgentTokenClaims {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT');
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8'));
  if (header.alg !== 'EdDSA') {
    throw new Error(`Unsupported JWT algorithm: ${header.alg}`);
  }

  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));
  if (payload.iss !== ISSUER) {
    throw new Error('Invalid token issuer');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === 'number' && payload.exp <= nowSec) {
    throw new Error('Token expired');
  }

  const agentId = (payload.sub || payload.agent_id) as string | undefined;
  if (!agentId) {
    throw new Error('Token missing subject (sub)');
  }

  const db = getDb();
  const agent = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) as AgentRecord | undefined;
  if (!agent) {
    throw new Error(`Agent '${agentId}' not found`);
  }
  if (agent.status === 'revoked') {
    throw new Error(`Agent '${agentId}' is revoked`);
  }
  if (!agent.public_key_pem) {
    throw new Error(`Agent '${agentId}' has no public key registered`);
  }

  const publicKeyObj = crypto.createPublicKey(agent.public_key_pem);
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf-8');
  const signature = Buffer.from(sigB64, 'base64url');

  const isValid = crypto.verify(null, signingInput, publicKeyObj, signature);
  if (!isValid) {
    throw new Error('Ed25519 signature verification failed');
  }

  return {
    sub: payload.sub || agentId,
    agent_id: payload.agent_id || payload.sub || agentId,
    session_id: payload.session_id,
    parentSessionId: payload.parentSessionId,
    delegationChain: Array.isArray(payload.delegationChain) ? payload.delegationChain : [agentId],
    allowedUpstreams: Array.isArray(payload.allowedUpstreams) ? payload.allowedUpstreams : ['*'],
    allowed_scopes: Array.isArray(payload.allowed_scopes) ? payload.allowed_scopes : ['*'],
    max_calls: payload.max_calls,
    iat: Number(payload.iat || 0),
    exp: Number(payload.exp || 0),
  };
}
