import OpenAI from 'openai';
import path from 'node:path';
import fs from 'node:fs';
import dotenv from 'dotenv';
import { getDb } from '../db/schema.js';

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

export type LLMProvider = 'ollama' | 'groq';

export interface Layer2Config {
  provider: LLMProvider;
  baseURL: string;
  apiKey: string;
  model: string;
}

export function getLayer2Config(overrideProvider?: LLMProvider): Layer2Config {
  let provider: LLMProvider = overrideProvider || (process.env.LLM_PROVIDER as LLMProvider) || 'ollama';
  let baseURL = 'http://localhost:11434/v1';
  let apiKey = 'ollama';
  let model = process.env.OLLAMA_MODEL || 'qwen2.5:7b';

  const normalizeOllamaUrl = (raw: string) =>
    raw.endsWith('/v1') ? raw : `${raw.replace(/\/+$/, '')}/v1`;

  if (provider === 'groq') {
    baseURL = 'https://api.groq.com/openai/v1';
    apiKey = process.env.GROQ_API_KEY || 'dummy_groq_key';
    model = process.env.GROQ_FAST_MODEL || process.env.GROQ_MODEL || 'openai/gpt-oss-20b';
  } else {
    baseURL = normalizeOllamaUrl(process.env.OLLAMA_BASE_URL || 'http://localhost:11434');
    apiKey = 'ollama';
    model = process.env.OLLAMA_MODEL || 'qwen2.5:7b';
  }

  try {
    const db = getDb();
    const row = db
      .prepare("SELECT value_json FROM service_settings WHERE key = 'layer2_provider'")
      .get() as { value_json: string } | undefined;

    if (row?.value_json) {
      const parsed = JSON.parse(row.value_json);
      const selected = overrideProvider || parsed.provider || provider;
      if (selected === 'ollama') {
        provider = 'ollama';
        const url = parsed.ollamaBaseUrl || parsed.ollamaUrl || process.env.OLLAMA_BASE_URL || 'http://localhost:11434';
        baseURL = normalizeOllamaUrl(url);
        apiKey = 'ollama';
        model = parsed.ollamaModel || process.env.OLLAMA_MODEL || 'qwen2.5:7b';
      } else if (selected === 'groq') {
        provider = 'groq';
        baseURL = 'https://api.groq.com/openai/v1';
        apiKey = parsed.apiKey || process.env.GROQ_API_KEY || 'dummy_groq_key';
        model =
          parsed.groqModel ||
          process.env.GROQ_FAST_MODEL ||
          process.env.GROQ_MODEL ||
          'openai/gpt-oss-20b';
      }
    }
  } catch {
    // Non-blocking fallback to env
  }

  return { provider, baseURL, apiKey, model };
}

export function getLayer2Client(overrideProvider?: LLMProvider): {
  client: OpenAI;
  model: string;
  provider: LLMProvider;
} {
  const cfg = getLayer2Config(overrideProvider);
  const client = new OpenAI({
    baseURL: cfg.baseURL,
    apiKey: cfg.apiKey,
    timeout: 4500, // Fast timeout so background agents never block or crash Layer 1
  });

  return {
    client,
    model: cfg.model,
    provider: cfg.provider,
  };
}
