import { existsSync, readFileSync, writeFileSync, statSync } from 'fs';
import { join } from 'path';
import { getCacheDir } from './db.js';
import type { StixBundle } from './types.js';

const STIX_URLS: Record<string, string> = {
  'enterprise-attack': 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
  'mobile-attack': 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json',
  'ics-attack': 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json',
};

// Cache for 7 days (ATT&CK updates roughly quarterly)
const CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

function getStixCachePath(domain: string): string {
  return join(getCacheDir(), `${domain}.json`);
}

function isCacheValid(cachePath: string): boolean {
  if (!existsSync(cachePath)) return false;
  
  try {
    const stat = statSync(cachePath);
    const age = Date.now() - stat.mtimeMs;
    return age < CACHE_MAX_AGE_MS;
  } catch {
    return false;
  }
}

export async function downloadStixBundle(domain: string): Promise<StixBundle> {
  const url = STIX_URLS[domain];
  if (!url) {
    throw new Error(`Unknown ATT&CK domain: ${domain}. Valid domains: ${Object.keys(STIX_URLS).join(', ')}`);
  }
  
  console.error(`[mitre-attack-mcp] Downloading ${domain} from MITRE...`);
  
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`Failed to download ATT&CK data: ${response.status} ${response.statusText}`);
  }
  
  const data = await response.json() as StixBundle;
  
  // Cache it
  const cachePath = getStixCachePath(domain);
  writeFileSync(cachePath, JSON.stringify(data));
  console.error(`[mitre-attack-mcp] Cached ${domain} data`);
  
  return data;
}

export function loadCachedStixBundle(domain: string): StixBundle | null {
  const cachePath = getStixCachePath(domain);
  
  if (!existsSync(cachePath)) {
    return null;
  }
  
  try {
    const content = readFileSync(cachePath, 'utf-8');
    return JSON.parse(content) as StixBundle;
  } catch {
    return null;
  }
}

export async function getStixBundle(domain: string, forceRefresh: boolean = false): Promise<StixBundle> {
  const cachePath = getStixCachePath(domain);
  
  // Check for custom local path override
  const customPath = process.env.CUSTOM_ATTACK_PATH;
  if (customPath && existsSync(customPath)) {
    console.error(`[mitre-attack-mcp] Loading ATT&CK data from custom path: ${customPath}`);
    const content = readFileSync(customPath, 'utf-8');
    return JSON.parse(content) as StixBundle;
  }
  
  // Use cache if valid and not forcing refresh
  if (!forceRefresh && isCacheValid(cachePath)) {
    console.error(`[mitre-attack-mcp] Using cached ${domain} data`);
    const cached = loadCachedStixBundle(domain);
    if (cached) return cached;
  }
  
  // Download fresh copy
  return downloadStixBundle(domain);
}

export function getAttackVersion(bundle: StixBundle): string {
  // Find the x-mitre-collection object which contains version info
  const collection = bundle.objects.find(o => o.type === 'x-mitre-collection');
  if (collection) {
    if (collection.external_references) {
      const ref = collection.external_references.find(r => r.source_name === 'mitre-attack');
      if (ref?.external_id) {
        return ref.external_id;
      }
    }
    // v19+ collection objects expose x_mitre_version (e.g. "19.0") directly
    if (collection.x_mitre_version) {
      const v = String(collection.x_mitre_version);
      return v.endsWith('.0') ? v.slice(0, -2) : v;
    }
  }
  return 'unknown';
}
