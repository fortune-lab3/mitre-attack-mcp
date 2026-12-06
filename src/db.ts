import Database from 'better-sqlite3';
import { homedir } from 'os';
import { join } from 'path';
import { mkdirSync, existsSync, unlinkSync } from 'fs';
import type { Technique, Tactic, Group, Software, Mitigation, DataSource, DataComponent, AttackStats } from './types.js';

const CACHE_DIR = join(homedir(), '.cache', 'mitre-attack-mcp');
const DB_PATH = join(CACHE_DIR, 'attack.sqlite');

let db: Database.Database | null = null;

export function getCacheDir(): string {
  return CACHE_DIR;
}

export function getDbPath(): string {
  return DB_PATH;
}

export function initDb(): Database.Database {
  if (db) return db;
  
  if (!existsSync(CACHE_DIR)) {
    mkdirSync(CACHE_DIR, { recursive: true });
  }
  
  db = new Database(DB_PATH);
  
  // Techniques table
  db.exec(`
    CREATE TABLE IF NOT EXISTS techniques (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      description TEXT,
      detection TEXT,
      platforms TEXT,
      is_subtechnique INTEGER,
      parent_id TEXT,
      data_sources TEXT,
      permissions_required TEXT,
      url TEXT,
      created TEXT,
      modified TEXT,
      deprecated INTEGER DEFAULT 0,
      revoked INTEGER DEFAULT 0
    )
  `);
  
  // Tactics table
  db.exec(`
    CREATE TABLE IF NOT EXISTS tactics (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      shortname TEXT,
      description TEXT,
      url TEXT,
      technique_order INTEGER
    )
  `);
  
  // Groups table
  db.exec(`
    CREATE TABLE IF NOT EXISTS groups (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      aliases TEXT,
      description TEXT,
      url TEXT,
      created TEXT,
      modified TEXT,
      deprecated INTEGER DEFAULT 0,
      revoked INTEGER DEFAULT 0
    )
  `);
  
  // Software table
  db.exec(`
    CREATE TABLE IF NOT EXISTS software (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      type TEXT,
      aliases TEXT,
      description TEXT,
      platforms TEXT,
      url TEXT,
      created TEXT,
      modified TEXT,
      deprecated INTEGER DEFAULT 0,
      revoked INTEGER DEFAULT 0
    )
  `);
  
  // Mitigations table
  db.exec(`
    CREATE TABLE IF NOT EXISTS mitigations (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      description TEXT,
      url TEXT,
      deprecated INTEGER DEFAULT 0
    )
  `);
  
  // Data sources table
  db.exec(`
    CREATE TABLE IF NOT EXISTS data_sources (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      description TEXT,
      platforms TEXT,
      url TEXT
    )
  `);
  
  // Data components table (no FK - some components may not resolve to a parent)
  db.exec(`
    CREATE TABLE IF NOT EXISTS data_components (
      id TEXT PRIMARY KEY,
      stix_id TEXT UNIQUE,
      name TEXT NOT NULL,
      description TEXT,
      data_source_id TEXT
    )
  `);
  
  // Relationship tables
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_tactics (
      technique_id TEXT,
      tactic_id TEXT,
      PRIMARY KEY (technique_id, tactic_id)
    )
  `);
  
  db.exec(`
    CREATE TABLE IF NOT EXISTS group_techniques (
      group_id TEXT,
      technique_id TEXT,
      PRIMARY KEY (group_id, technique_id)
    )
  `);
  
  db.exec(`
    CREATE TABLE IF NOT EXISTS software_techniques (
      software_id TEXT,
      technique_id TEXT,
      PRIMARY KEY (software_id, technique_id)
    )
  `);
  
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_mitigations (
      technique_id TEXT,
      mitigation_id TEXT,
      PRIMARY KEY (technique_id, mitigation_id)
    )
  `);
  
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_data_components (
      technique_id TEXT,
      data_component_id TEXT,
      PRIMARY KEY (technique_id, data_component_id)
    )
  `);
  
  // Metadata table for version info
  db.exec(`
    CREATE TABLE IF NOT EXISTS metadata (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `);
  
  // FTS5 for techniques search
  db.exec(`
    CREATE VIRTUAL TABLE IF NOT EXISTS techniques_fts USING fts5(
      id,
      name,
      description,
      detection,
      content='techniques',
      content_rowid='rowid'
    )
  `);
  
  // FTS triggers
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS techniques_ai AFTER INSERT ON techniques BEGIN
      INSERT INTO techniques_fts(rowid, id, name, description, detection)
      VALUES (NEW.rowid, NEW.id, NEW.name, NEW.description, NEW.detection);
    END
  `);
  
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS techniques_ad AFTER DELETE ON techniques BEGIN
      INSERT INTO techniques_fts(techniques_fts, rowid, id, name, description, detection)
      VALUES ('delete', OLD.rowid, OLD.id, OLD.name, OLD.description, OLD.detection);
    END
  `);
  
  // Indexes
  db.exec(`CREATE INDEX IF NOT EXISTS idx_techniques_parent ON techniques(parent_id)`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_techniques_stix ON techniques(stix_id)`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_groups_stix ON groups(stix_id)`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_software_stix ON software(stix_id)`);
  
  // ============================================
  // DENORMALIZED TABLES FOR FAST LOOKUPS
  // ============================================
  
  // Technique-to-tactic mapping (denormalized for instant lookups)
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_tactic_map (
      technique_id TEXT,
      tactic_shortname TEXT,
      PRIMARY KEY (technique_id, tactic_shortname)
    )
  `);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_ttm_tactic ON technique_tactic_map(tactic_shortname)`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_ttm_technique ON technique_tactic_map(technique_id)`);
  
  // Technique-to-platform mapping (denormalized - no JSON parsing)
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_platform_map (
      technique_id TEXT,
      platform TEXT,
      PRIMARY KEY (technique_id, platform)
    )
  `);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_tpm_platform ON technique_platform_map(platform)`);
  
  // Pre-computed tactic stats
  db.exec(`
    CREATE TABLE IF NOT EXISTS tactic_stats (
      tactic_shortname TEXT PRIMARY KEY,
      technique_count INTEGER,
      subtechnique_count INTEGER
    )
  `);
  
  // Pre-computed group stats
  db.exec(`
    CREATE TABLE IF NOT EXISTS group_stats (
      group_id TEXT PRIMARY KEY,
      group_name TEXT,
      technique_count INTEGER
    )
  `);
  
  // Lightweight technique summary (for list operations)
  db.exec(`
    CREATE TABLE IF NOT EXISTS technique_summary (
      id TEXT PRIMARY KEY,
      name TEXT,
      is_subtechnique INTEGER,
      parent_id TEXT,
      tactic_list TEXT
    )
  `);
  
  return db;
}

export function recreateDb(): void {
  if (db) {
    db.close();
    db = null;
  }
  if (existsSync(DB_PATH)) {
    unlinkSync(DB_PATH);
  }
}

export function setMetadata(key: string, value: string): void {
  const database = initDb();
  database.prepare('INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)').run(key, value);
}

export function getMetadata(key: string): string | null {
  const database = initDb();
  const row = database.prepare('SELECT value FROM metadata WHERE key = ?').get(key) as { value: string } | undefined;
  return row?.value || null;
}

// Insert functions
export function insertTechnique(t: Technique): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO techniques 
    (id, stix_id, name, description, detection, platforms, is_subtechnique, parent_id, 
     data_sources, permissions_required, url, created, modified, deprecated, revoked)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    t.id, t.stix_id, t.name, t.description, t.detection,
    JSON.stringify(t.platforms), t.is_subtechnique ? 1 : 0, t.parent_id,
    JSON.stringify(t.data_sources), JSON.stringify(t.permissions_required),
    t.url, t.created, t.modified, t.deprecated ? 1 : 0, t.revoked ? 1 : 0
  );
}

export function insertTactic(t: Tactic): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO tactics (id, stix_id, name, shortname, description, url, technique_order)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(t.id, t.stix_id, t.name, t.shortname, t.description, t.url, t.order);
}

export function insertGroup(g: Group): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO groups 
    (id, stix_id, name, aliases, description, url, created, modified, deprecated, revoked)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    g.id, g.stix_id, g.name, JSON.stringify(g.aliases), g.description,
    g.url, g.created, g.modified, g.deprecated ? 1 : 0, g.revoked ? 1 : 0
  );
}

export function insertSoftware(s: Software): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO software 
    (id, stix_id, name, type, aliases, description, platforms, url, created, modified, deprecated, revoked)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    s.id, s.stix_id, s.name, s.type, JSON.stringify(s.aliases), s.description,
    JSON.stringify(s.platforms), s.url, s.created, s.modified, s.deprecated ? 1 : 0, s.revoked ? 1 : 0
  );
}

export function insertMitigation(m: Mitigation): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO mitigations (id, stix_id, name, description, url, deprecated)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(m.id, m.stix_id, m.name, m.description, m.url, m.deprecated ? 1 : 0);
}

export function insertDataSource(ds: DataSource): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO data_sources (id, stix_id, name, description, platforms, url)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(ds.id, ds.stix_id, ds.name, ds.description, JSON.stringify(ds.platforms), ds.url);
}

export function insertDataComponent(dc: DataComponent): void {
  const database = initDb();
  database.prepare(`
    INSERT OR REPLACE INTO data_components (id, stix_id, name, description, data_source_id)
    VALUES (?, ?, ?, ?, ?)
  `).run(dc.id, dc.stix_id, dc.name, dc.description, dc.data_source_id);
}

// Relationship inserts
export function insertTechniqueTactic(techniqueId: string, tacticId: string): void {
  const database = initDb();
  database.prepare('INSERT OR IGNORE INTO technique_tactics (technique_id, tactic_id) VALUES (?, ?)')
    .run(techniqueId, tacticId);
}

export function insertGroupTechnique(groupId: string, techniqueId: string): void {
  const database = initDb();
  database.prepare('INSERT OR IGNORE INTO group_techniques (group_id, technique_id) VALUES (?, ?)')
    .run(groupId, techniqueId);
}

export function insertSoftwareTechnique(softwareId: string, techniqueId: string): void {
  const database = initDb();
  database.prepare('INSERT OR IGNORE INTO software_techniques (software_id, technique_id) VALUES (?, ?)')
    .run(softwareId, techniqueId);
}

export function insertTechniqueMitigation(techniqueId: string, mitigationId: string): void {
  const database = initDb();
  database.prepare('INSERT OR IGNORE INTO technique_mitigations (technique_id, mitigation_id) VALUES (?, ?)')
    .run(techniqueId, mitigationId);
}

export function appendTechniqueDetection(techniqueId: string, detectionText: string): void {
  const database = initDb();
  const row = database.prepare('SELECT rowid, id, name, description, detection FROM techniques WHERE id = ?')
    .get(techniqueId) as { rowid: number; id: string; name: string; description: string; detection: string | null } | undefined;
  if (!row || !detectionText) return;
  const existing = row.detection || '';
  if (existing.includes(detectionText)) return;
  const updated = existing ? `${existing}\n\n${detectionText}` : detectionText;
  // Keep the external-content FTS5 index synchronized with the updated row.
  database.prepare(`INSERT INTO techniques_fts(techniques_fts, rowid, id, name, description, detection) VALUES ('delete', ?, ?, ?, ?, ?)` )
    .run(row.rowid, row.id, row.name, row.description, existing);
  database.prepare('UPDATE techniques SET detection = ? WHERE id = ?').run(updated, techniqueId);
  database.prepare('INSERT INTO techniques_fts(rowid, id, name, description, detection) VALUES (?, ?, ?, ?, ?)')
    .run(row.rowid, row.id, row.name, row.description, updated);
}

export function insertTechniqueDataComponent(techniqueId: string, componentId: string): void {
  const database = initDb();
  database.prepare('INSERT OR IGNORE INTO technique_data_components (technique_id, data_component_id) VALUES (?, ?)')
    .run(techniqueId, componentId);
}

// Row to object converters
function rowToTechnique(row: Record<string, unknown>): Technique {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    description: row.description as string || '',
    detection: row.detection as string | null,
    platforms: JSON.parse(row.platforms as string || '[]'),
    tactics: [], // filled by query
    is_subtechnique: row.is_subtechnique === 1,
    parent_id: row.parent_id as string | null,
    data_sources: JSON.parse(row.data_sources as string || '[]'),
    permissions_required: JSON.parse(row.permissions_required as string || '[]'),
    mitigations: [], // filled by query
    url: row.url as string,
    created: row.created as string,
    modified: row.modified as string,
    deprecated: row.deprecated === 1,
    revoked: row.revoked === 1,
  };
}

function rowToTactic(row: Record<string, unknown>): Tactic {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    shortname: row.shortname as string,
    description: row.description as string || '',
    url: row.url as string,
    order: row.technique_order as number,
  };
}

function rowToGroup(row: Record<string, unknown>): Group {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    aliases: JSON.parse(row.aliases as string || '[]'),
    description: row.description as string || '',
    techniques: [], // filled by query
    software: [], // filled by query
    url: row.url as string,
    created: row.created as string,
    modified: row.modified as string,
    deprecated: row.deprecated === 1,
    revoked: row.revoked === 1,
  };
}

function rowToSoftware(row: Record<string, unknown>): Software {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    type: row.type as 'malware' | 'tool',
    aliases: JSON.parse(row.aliases as string || '[]'),
    description: row.description as string || '',
    platforms: JSON.parse(row.platforms as string || '[]'),
    techniques: [], // filled by query
    url: row.url as string,
    created: row.created as string,
    modified: row.modified as string,
    deprecated: row.deprecated === 1,
    revoked: row.revoked === 1,
  };
}

function rowToMitigation(row: Record<string, unknown>): Mitigation {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    description: row.description as string || '',
    techniques: [], // filled by query
    url: row.url as string,
    deprecated: row.deprecated === 1,
  };
}

function rowToDataSource(row: Record<string, unknown>): DataSource {
  return {
    id: row.id as string,
    stix_id: row.stix_id as string,
    name: row.name as string,
    description: row.description as string || '',
    platforms: JSON.parse(row.platforms as string || '[]'),
    components: [], // filled by query
    url: row.url as string,
  };
}

// Query functions
export function getTechniqueById(id: string): Technique | null {
  const database = initDb();
  const row = database.prepare('SELECT * FROM techniques WHERE id = ? OR stix_id = ?').get(id, id) as Record<string, unknown> | undefined;
  if (!row) return null;
  
  const technique = rowToTechnique(row);
  
  // Get tactics
  const tactics = database.prepare(`
    SELECT t.shortname FROM tactics t
    JOIN technique_tactics tt ON t.id = tt.tactic_id
    WHERE tt.technique_id = ?
  `).all(technique.id) as { shortname: string }[];
  technique.tactics = tactics.map(t => t.shortname);
  
  // Get mitigations
  const mitigations = database.prepare(`
    SELECT m.id FROM mitigations m
    JOIN technique_mitigations tm ON m.id = tm.mitigation_id
    WHERE tm.technique_id = ?
  `).all(technique.id) as { id: string }[];
  technique.mitigations = mitigations.map(m => m.id);

  // v19+: expose linked Data Components through the legacy technique field too.
  const dataComponents = database.prepare(`
    SELECT DISTINCT dc.name FROM data_components dc
    JOIN technique_data_components tdc ON dc.id = tdc.data_component_id
    WHERE tdc.technique_id = ? ORDER BY dc.name
  `).all(technique.id) as { name: string }[];
  technique.data_sources = dataComponents.map(component => component.name);

  return technique;
}

export function searchTechniques(query: string, limit: number = 50): Technique[] {
  const database = initDb();
  const words = query.trim()
    .replace(/["\-\(\)]/g, '')
    .split(/\s+/)
    .filter(w => w.length > 0);
  if (words.length === 0) return [];

  const ftsQuery = words.join(' OR ');
  
  const rows = database.prepare(`
    SELECT t.*, bm25(techniques_fts) AS score FROM techniques t
    JOIN techniques_fts fts ON t.rowid = fts.rowid
    WHERE techniques_fts MATCH ?
    ORDER BY score
    LIMIT ?
  `).all(ftsQuery, limit * 3) as Record<string, unknown>[];
  
  return rows.slice(0, limit).map(rowToTechnique);
}

export function listTechniques(limit: number = 100, offset: number = 0): Technique[] {
  const database = initDb();
  const rows = database.prepare('SELECT * FROM techniques WHERE deprecated = 0 AND revoked = 0 ORDER BY id LIMIT ? OFFSET ?')
    .all(limit, offset) as Record<string, unknown>[];
  return rows.map(rowToTechnique);
}

export function listTechniquesByTactic(tacticShortname: string, limit: number = 100): Technique[] {
  const database = initDb();
  const rows = database.prepare(`
    SELECT t.* FROM techniques t
    JOIN technique_tactics tt ON t.id = tt.technique_id
    JOIN tactics tac ON tac.id = tt.tactic_id
    WHERE lower(tac.shortname) = lower(?) AND t.deprecated = 0 AND t.revoked = 0
    ORDER BY t.id
    LIMIT ?
  `).all(tacticShortname, limit) as Record<string, unknown>[];
  return rows.map(rowToTechnique);
}

export function listTechniquesByPlatform(platform: string, limit: number = 100): Technique[] {
  const database = initDb();
  const rows = database.prepare(`
    SELECT * FROM techniques 
    WHERE platforms LIKE ? AND deprecated = 0 AND revoked = 0
    ORDER BY id LIMIT ?
  `).all(`%"${platform}"%`, limit) as Record<string, unknown>[];
  return rows.map(rowToTechnique);
}

export function getTacticById(id: string): Tactic | null {
  const database = initDb();
  const row = database.prepare('SELECT * FROM tactics WHERE id = ? OR shortname = ?').get(id, id) as Record<string, unknown> | undefined;
  return row ? rowToTactic(row) : null;
}

export function listTactics(): Tactic[] {
  const database = initDb();
  const rows = database.prepare('SELECT * FROM tactics ORDER BY technique_order').all() as Record<string, unknown>[];
  return rows.map(rowToTactic);
}

export function getGroupById(id: string): Group | null {
  const database = initDb();
  const row = database.prepare('SELECT * FROM groups WHERE id = ? OR stix_id = ?').get(id, id) as Record<string, unknown> | undefined;
  if (!row) return null;
  
  const group = rowToGroup(row);
  
  // Get techniques
  const techniques = database.prepare(`
    SELECT technique_id FROM group_techniques WHERE group_id = ?
  `).all(group.id) as { technique_id: string }[];
  group.techniques = techniques.map(t => t.technique_id);
  
  return group;
}

export function searchGroups(query: string, limit: number = 50): Group[] {
  const database = initDb();
  const words = query.trim().split(/\s+/).filter(w => w.length > 0);
  if (words.length === 0) return [];

  const scoreParts = words.map(() =>
    `(CASE WHEN name LIKE ? THEN 2 ELSE 0 END +
      CASE WHEN aliases LIKE ? THEN 1 ELSE 0 END +
      CASE WHEN description LIKE ? THEN 1 ELSE 0 END)`
  ).join(' + ');
  
  const params = words.flatMap(w => [`%${w}%`, `%${w}%`, `%${w}%`]);
  const minScore = words.length >= 3 ? Math.ceil(words.length / 2) : 1;

  const rows = database.prepare(`
    SELECT *, (${scoreParts}) AS match_score
    FROM groups
    WHERE deprecated = 0 AND revoked = 0
      AND (${scoreParts}) >= ?
    ORDER BY match_score DESC, name ASC
    LIMIT ?
  `).all(...params, ...params, minScore, limit) as Record<string, unknown>[];
  
  return rows.map(rowToGroup);
}

export function listGroups(limit: number = 100, offset: number = 0): Group[] {
  const database = initDb();
  const rows = database.prepare('SELECT * FROM groups WHERE deprecated = 0 AND revoked = 0 ORDER BY name LIMIT ? OFFSET ?')
    .all(limit, offset) as Record<string, unknown>[];
  return rows.map(rowToGroup);
}

export function getGroupTechniques(groupId: string): string[] {
  const database = initDb();
  const rows = database.prepare('SELECT technique_id FROM group_techniques WHERE group_id = ?')
    .all(groupId) as { technique_id: string }[];
  return rows.map(r => r.technique_id);
}

export function getSoftwareById(id: string): Software | null {
  const database = initDb();
  const row = database.prepare('SELECT * FROM software WHERE id = ? OR stix_id = ?').get(id, id) as Record<string, unknown> | undefined;
  if (!row) return null;
  
  const software = rowToSoftware(row);
  
  // Get techniques
  const techniques = database.prepare(`
    SELECT technique_id FROM software_techniques WHERE software_id = ?
  `).all(software.id) as { technique_id: string }[];
  software.techniques = techniques.map(t => t.technique_id);
  
  return software;
}

export function searchSoftware(query: string, limit: number = 50): Software[] {
  const database = initDb();
  const words = query.trim().split(/\s+/).filter(w => w.length > 0);
  if (words.length === 0) return [];

  const scoreParts = words.map(() =>
    `(CASE WHEN name LIKE ? THEN 2 ELSE 0 END +
      CASE WHEN aliases LIKE ? THEN 1 ELSE 0 END +
      CASE WHEN description LIKE ? THEN 1 ELSE 0 END)`
  ).join(' + ');

  const params = words.flatMap(w => [`%${w}%`, `%${w}%`, `%${w}%`]);
  const minScore = words.length >= 3 ? Math.ceil(words.length / 2) : 1;

  const rows = database.prepare(`
    SELECT *, (${scoreParts}) AS match_score
    FROM software
    WHERE deprecated = 0 AND revoked = 0
      AND (${scoreParts}) >= ?
    ORDER BY match_score DESC, name ASC
    LIMIT ?
  `).all(...params, ...params, minScore, limit) as Record<string, unknown>[];

  return rows.map(rowToSoftware);
}

export function getMitigationsForTechnique(techniqueId: string): Mitigation[] {
  const database = initDb();
  const rows = database.prepare(`
    SELECT m.*,
      (SELECT json_group_array(DISTINCT tm2.technique_id)
       FROM technique_mitigations tm2
       WHERE tm2.mitigation_id = m.id) AS techniques_json
    FROM mitigations m
    JOIN technique_mitigations tm ON m.id = tm.mitigation_id
    WHERE tm.technique_id = ?
  `).all(techniqueId) as Record<string, unknown>[];
  return rows.map(row => ({
    ...rowToMitigation(row),
    techniques: row.techniques_json ? JSON.parse(row.techniques_json as string) as string[] : [],
  }));
}

export function getDataSourcesForTechnique(techniqueId: string): DataSource[] {
  const database = initDb();
  // v19 made data components top-level (DCxxxx external IDs) and dropped the
  // component -> data-source linkage in STIX. Surface the data component itself
  // as the "data source" answer.
  const rows = database.prepare(`
    SELECT DISTINCT dc.id, dc.stix_id, dc.name, dc.description,
                    '[]' AS platforms,
                    ''   AS url
    FROM data_components dc
    JOIN technique_data_components tdc ON dc.id = tdc.data_component_id
    WHERE tdc.technique_id = ?
  `).all(techniqueId) as Record<string, unknown>[];
  return rows.map(rowToDataSource);
}

export function getAllTechniqueIds(): string[] {
  const database = initDb();
  const rows = database.prepare('SELECT id FROM techniques WHERE deprecated = 0 AND revoked = 0')
    .all() as { id: string }[];
  return rows.map(r => r.id);
}

export function getStats(): AttackStats {
  const database = initDb();
  
  const version = getMetadata('attack_version') || 'unknown';
  const domain = getMetadata('attack_domain') || 'enterprise-attack';
  
  const techniques = (database.prepare('SELECT COUNT(*) as count FROM techniques WHERE deprecated = 0 AND revoked = 0 AND is_subtechnique = 0').get() as { count: number }).count;
  const subtechniques = (database.prepare('SELECT COUNT(*) as count FROM techniques WHERE deprecated = 0 AND revoked = 0 AND is_subtechnique = 1').get() as { count: number }).count;
  const tactics = (database.prepare('SELECT COUNT(*) as count FROM tactics').get() as { count: number }).count;
  const groups = (database.prepare('SELECT COUNT(*) as count FROM groups WHERE deprecated = 0 AND revoked = 0').get() as { count: number }).count;
  const software = (database.prepare('SELECT COUNT(*) as count FROM software WHERE deprecated = 0 AND revoked = 0').get() as { count: number }).count;
  const mitigations = (database.prepare('SELECT COUNT(*) as count FROM mitigations WHERE deprecated = 0').get() as { count: number }).count;
  const data_components = (database.prepare('SELECT COUNT(*) as count FROM data_components').get() as { count: number }).count;
  
  // By tactic
  const tacticRows = database.prepare(`
    SELECT tac.shortname, COUNT(DISTINCT tt.technique_id) as count
    FROM tactics tac
    JOIN technique_tactics tt ON tac.id = tt.tactic_id
    JOIN techniques t ON t.id = tt.technique_id
    WHERE t.deprecated = 0 AND t.revoked = 0
    GROUP BY tac.shortname
  `).all() as { shortname: string; count: number }[];
  
  const by_tactic: Record<string, number> = {};
  for (const row of tacticRows) {
    by_tactic[row.shortname] = row.count;
  }
  
  // By platform
  const platformRows = database.prepare(`
    SELECT platforms FROM techniques WHERE deprecated = 0 AND revoked = 0
  `).all() as { platforms: string }[];
  
  const by_platform: Record<string, number> = {};
  for (const row of platformRows) {
    const platforms = JSON.parse(row.platforms || '[]') as string[];
    for (const p of platforms) {
      by_platform[p] = (by_platform[p] || 0) + 1;
    }
  }
  
  return {
    version,
    domain,
    techniques,
    subtechniques,
    tactics,
    groups,
    software,
    mitigations,
    data_components,
    data_sources: data_components,
    by_tactic,
    by_platform,
  };
}

export function getTechniqueCount(): number {
  const database = initDb();
  return (database.prepare('SELECT COUNT(*) as count FROM techniques').get() as { count: number }).count;
}

// ============================================
// LIGHTWEIGHT / EFFICIENT QUERY FUNCTIONS
// ============================================

// Get technique IDs by tactic (instant - uses denormalized table)
export function getTechniqueIdsByTactic(tactic: string): string[] {
  return fastGetTechniqueIdsByTactic(tactic);
}

// Get technique IDs by platform (instant - uses denormalized table)
export function getTechniqueIdsByPlatform(platform: string): string[] {
  return fastGetTechniqueIdsByPlatform(platform);
}

// Quick coverage check - returns minimal stats
export interface QuickCoverageResult {
  group_id: string;
  group_name: string;
  group_techniques: number;
  covered: number;
  gaps: number;
  coverage_percent: number;
  top_gaps: string[];
}

export function quickCoverageCheck(groupId: string, coveredIds: string[]): QuickCoverageResult {
  const database = initDb();
  
  // Get group info
  const group = database.prepare('SELECT name FROM groups WHERE id = ?').get(groupId) as { name: string } | undefined;
  const groupName = group?.name || groupId;
  
  // Get group techniques
  const groupTechs = database.prepare('SELECT technique_id FROM group_techniques WHERE group_id = ?')
    .all(groupId) as { technique_id: string }[];
  const groupTechIds = groupTechs.map(r => r.technique_id);
  
  // Calculate coverage
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  const gaps = groupTechIds.filter(id => !coveredSet.has(id.toUpperCase()));
  const covered = groupTechIds.length - gaps.length;
  
  return {
    group_id: groupId,
    group_name: groupName,
    group_techniques: groupTechIds.length,
    covered,
    gaps: gaps.length,
    coverage_percent: groupTechIds.length > 0 ? Math.round((covered / groupTechIds.length) * 100) : 0,
    top_gaps: gaps.slice(0, 10),
  };
}

// Batch coverage check for multiple groups
export function batchCoverageCheck(groupIds: string[], coveredIds: string[]): QuickCoverageResult[] {
  return groupIds.map(gid => quickCoverageCheck(gid, coveredIds));
}

// Get common threat groups (for quick selection)
export function getCommonGroups(): Array<{ id: string; name: string; technique_count: number }> {
  const database = initDb();
  // Use pre-computed stats if available
  const hasStats = database.prepare('SELECT COUNT(*) as c FROM group_stats').get() as { c: number };
  if (hasStats.c > 0) {
    return database.prepare(`
      SELECT group_id as id, group_name as name, technique_count
      FROM group_stats
      ORDER BY technique_count DESC
      LIMIT 20
    `).all() as { id: string; name: string; technique_count: number }[];
  }
  // Fallback to computed
  const rows = database.prepare(`
    SELECT g.id, g.name, COUNT(gt.technique_id) as technique_count
    FROM groups g
    JOIN group_techniques gt ON g.id = gt.group_id
    WHERE g.deprecated = 0 AND g.revoked = 0
    GROUP BY g.id
    ORDER BY technique_count DESC
    LIMIT 20
  `).all() as { id: string; name: string; technique_count: number }[];
  return rows;
}

// ============================================
// DENORMALIZED TABLE POPULATION
// ============================================

export function populateDenormalizedTables(): void {
  const database = initDb();
  
  console.error('[mitre-attack-mcp] Building denormalized lookup tables...');
  
  // Clear existing
  database.exec('DELETE FROM technique_tactic_map');
  database.exec('DELETE FROM technique_platform_map');
  database.exec('DELETE FROM tactic_stats');
  database.exec('DELETE FROM group_stats');
  database.exec('DELETE FROM technique_summary');
  
  // Populate technique_tactic_map
  const ttInsert = database.prepare('INSERT OR IGNORE INTO technique_tactic_map (technique_id, tactic_shortname) VALUES (?, ?)');
  const ttRows = database.prepare(`
    SELECT tt.technique_id, tac.shortname 
    FROM technique_tactics tt
    JOIN tactics tac ON tac.id = tt.tactic_id
    JOIN techniques t ON t.id = tt.technique_id
    WHERE t.deprecated = 0 AND t.revoked = 0
  `).all() as { technique_id: string; shortname: string }[];
  
  for (const row of ttRows) {
    ttInsert.run(row.technique_id, row.shortname);
  }
  
  // Populate technique_platform_map
  const tpInsert = database.prepare('INSERT OR IGNORE INTO technique_platform_map (technique_id, platform) VALUES (?, ?)');
  const techRows = database.prepare('SELECT id, platforms FROM techniques WHERE deprecated = 0 AND revoked = 0').all() as { id: string; platforms: string }[];
  
  for (const row of techRows) {
    const platforms = JSON.parse(row.platforms || '[]') as string[];
    for (const p of platforms) {
      tpInsert.run(row.id, p);
    }
  }
  
  // Populate tactic_stats
  const tacticStatsInsert = database.prepare('INSERT INTO tactic_stats (tactic_shortname, technique_count, subtechnique_count) VALUES (?, ?, ?)');
  const tacticStats = database.prepare(`
    SELECT tac.shortname, 
           COUNT(DISTINCT CASE WHEN t.is_subtechnique = 0 THEN t.id END) as tech_count,
           COUNT(DISTINCT CASE WHEN t.is_subtechnique = 1 THEN t.id END) as subtech_count
    FROM tactics tac
    JOIN technique_tactics tt ON tac.id = tt.tactic_id
    JOIN techniques t ON t.id = tt.technique_id
    WHERE t.deprecated = 0 AND t.revoked = 0
    GROUP BY tac.shortname
  `).all() as { shortname: string; tech_count: number; subtech_count: number }[];
  
  for (const row of tacticStats) {
    tacticStatsInsert.run(row.shortname, row.tech_count, row.subtech_count);
  }
  
  // Populate group_stats
  const groupStatsInsert = database.prepare('INSERT INTO group_stats (group_id, group_name, technique_count) VALUES (?, ?, ?)');
  const groupStats = database.prepare(`
    SELECT g.id, g.name, COUNT(gt.technique_id) as tech_count
    FROM groups g
    JOIN group_techniques gt ON g.id = gt.group_id
    WHERE g.deprecated = 0 AND g.revoked = 0
    GROUP BY g.id
  `).all() as { id: string; name: string; tech_count: number }[];
  
  for (const row of groupStats) {
    groupStatsInsert.run(row.id, row.name, row.tech_count);
  }
  
  // Populate technique_summary
  const summaryInsert = database.prepare('INSERT INTO technique_summary (id, name, is_subtechnique, parent_id, tactic_list) VALUES (?, ?, ?, ?, ?)');
  const summaryRows = database.prepare(`
    SELECT t.id, t.name, t.is_subtechnique, t.parent_id,
           GROUP_CONCAT(tac.shortname, ',') as tactics
    FROM techniques t
    LEFT JOIN technique_tactics tt ON t.id = tt.technique_id
    LEFT JOIN tactics tac ON tac.id = tt.tactic_id
    WHERE t.deprecated = 0 AND t.revoked = 0
    GROUP BY t.id
  `).all() as { id: string; name: string; is_subtechnique: number; parent_id: string | null; tactics: string }[];
  
  for (const row of summaryRows) {
    summaryInsert.run(row.id, row.name, row.is_subtechnique, row.parent_id, row.tactics || '');
  }
  
  console.error('[mitre-attack-mcp] Denormalized tables built');
}

// ============================================
// ULTRA-FAST QUERIES USING DENORMALIZED DATA
// ============================================

// Get technique IDs by tactic (instant - uses index)
export function fastGetTechniqueIdsByTactic(tactic: string): string[] {
  const database = initDb();
  const rows = database.prepare('SELECT technique_id FROM technique_tactic_map WHERE lower(tactic_shortname) = lower(?)')
    .all(tactic) as { technique_id: string }[];
  return rows.map(r => r.technique_id);
}

// Get technique IDs by platform (instant - uses index)
export function fastGetTechniqueIdsByPlatform(platform: string): string[] {
  const database = initDb();
  const rows = database.prepare('SELECT technique_id FROM technique_platform_map WHERE platform = ?')
    .all(platform) as { technique_id: string }[];
  return rows.map(r => r.technique_id);
}

// Get tactic stats (instant - pre-computed)
export function getTacticStats(): Array<{ tactic: string; techniques: number; subtechniques: number }> {
  const database = initDb();
  const rows = database.prepare('SELECT tactic_shortname as tactic, technique_count as techniques, subtechnique_count as subtechniques FROM tactic_stats ORDER BY techniques DESC')
    .all() as { tactic: string; techniques: number; subtechniques: number }[];
  return rows;
}

// Get group stats (instant - pre-computed)
export function getGroupStats(): Array<{ id: string; name: string; techniques: number }> {
  const database = initDb();
  const rows = database.prepare('SELECT group_id as id, group_name as name, technique_count as techniques FROM group_stats ORDER BY techniques DESC')
    .all() as { id: string; name: string; techniques: number }[];
  return rows;
}

// Lightweight technique list (minimal data)
export interface TechniqueSummary {
  id: string;
  name: string;
  is_subtechnique: boolean;
  parent_id: string | null;
  tactics: string[];
}

export function listTechniqueSummaries(limit: number = 1000): TechniqueSummary[] {
  const database = initDb();
  const rows = database.prepare('SELECT * FROM technique_summary LIMIT ?').all(limit) as {
    id: string; name: string; is_subtechnique: number; parent_id: string | null; tactic_list: string;
  }[];
  return rows.map(r => ({
    id: r.id,
    name: r.name,
    is_subtechnique: r.is_subtechnique === 1,
    parent_id: r.parent_id,
    tactics: r.tactic_list ? r.tactic_list.split(',') : [],
  }));
}

// Ultra-fast coverage analysis (uses denormalized data)
export interface FastCoverageResult {
  total_techniques: number;
  covered: number;
  gaps: number;
  coverage_percent: number;
  by_tactic: Array<{ tactic: string; total: number; covered: number; percent: number }>;
  top_gaps: string[];
}

export function fastAnalyzeCoverage(coveredIds: string[]): FastCoverageResult {
  const database = initDb();
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  
  // Get all technique IDs
  const allIds = database.prepare('SELECT id FROM technique_summary').all() as { id: string }[];
  const total = allIds.length;
  const covered = allIds.filter(r => coveredSet.has(r.id.toUpperCase())).length;
  const gaps = allIds.filter(r => !coveredSet.has(r.id.toUpperCase())).map(r => r.id);
  
  // Get tactic breakdown from pre-computed stats
  const tacticStats = database.prepare('SELECT tactic_shortname as tactic, technique_count as total FROM tactic_stats').all() as { tactic: string; total: number }[];
  
  const by_tactic = tacticStats.map(ts => {
    const tacticTechs = database.prepare('SELECT technique_id FROM technique_tactic_map WHERE lower(tactic_shortname) = lower(?)')
      .all(ts.tactic) as { technique_id: string }[];
    const tacticCovered = tacticTechs.filter(t => coveredSet.has(t.technique_id.toUpperCase())).length;
    return {
      tactic: ts.tactic,
      total: ts.total,
      covered: tacticCovered,
      percent: ts.total > 0 ? Math.round((tacticCovered / ts.total) * 100) : 0,
    };
  });
  
  return {
    total_techniques: total,
    covered,
    gaps: gaps.length,
    coverage_percent: total > 0 ? Math.round((covered / total) * 100) : 0,
    by_tactic,
    top_gaps: gaps.slice(0, 15),
  };
}

// Ultra-fast group gap check
export interface FastGroupGapResult {
  group_id: string;
  group_name: string;
  group_techniques: number;
  covered: number;
  gaps: number;
  coverage_percent: number;
  gap_list: string[];
}

export function fastGroupGapCheck(groupId: string, coveredIds: string[]): FastGroupGapResult {
  const database = initDb();
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  
  // Get group info from pre-computed stats
  const groupInfo = database.prepare('SELECT group_name as name, technique_count FROM group_stats WHERE group_id = ?')
    .get(groupId) as { name: string; technique_count: number } | undefined;
  
  if (!groupInfo) {
    return {
      group_id: groupId,
      group_name: 'Unknown',
      group_techniques: 0,
      covered: 0,
      gaps: 0,
      coverage_percent: 0,
      gap_list: [],
    };
  }
  
  // Get group techniques
  const groupTechs = database.prepare('SELECT technique_id FROM group_techniques WHERE group_id = ?')
    .all(groupId) as { technique_id: string }[];
  
  const gapList = groupTechs.filter(t => !coveredSet.has(t.technique_id.toUpperCase())).map(t => t.technique_id);
  const covered = groupTechs.length - gapList.length;
  
  return {
    group_id: groupId,
    group_name: groupInfo.name,
    group_techniques: groupTechs.length,
    covered,
    gaps: gapList.length,
    coverage_percent: groupTechs.length > 0 ? Math.round((covered / groupTechs.length) * 100) : 0,
    gap_list: gapList,
  };
}
