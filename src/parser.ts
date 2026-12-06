import type { StixBundle, StixObject, Technique, Tactic, Group, Software, Mitigation, DataSource, DataComponent } from './types.js';
import {
  recreateDb,
  initDb,
  setMetadata,
  insertTechnique,
  insertTactic,
  insertGroup,
  insertSoftware,
  insertMitigation,
  insertDataSource,
  insertDataComponent,
  insertTechniqueTactic,
  insertGroupTechnique,
  insertSoftwareTechnique,
  insertTechniqueMitigation,
  insertTechniqueDataComponent,
  appendTechniqueDetection,
  getTechniqueCount,
  getMetadata,
  populateDenormalizedTables,
} from './db.js';
import { getStixBundle, getAttackVersion } from './loader.js';

// Extract ATT&CK ID from external references
function getAttackId(obj: StixObject): string | null {
  if (!obj.external_references) return null;
  const ref = obj.external_references.find(r => r.source_name === 'mitre-attack');
  return ref?.external_id || null;
}

// Extract URL from external references
function getAttackUrl(obj: StixObject): string {
  if (!obj.external_references) return '';
  const ref = obj.external_references.find(r => r.source_name === 'mitre-attack');
  return ref?.url || '';
}

// Get parent technique ID from subtechnique ID (T1059.001 -> T1059)
function getParentId(id: string): string | null {
  if (!id.includes('.')) return null;
  return id.split('.')[0];
}

// Tactic shortname order in the matrix (ATT&CK v19 - Defense Evasion split into Stealth + Defense Impairment)
const TACTIC_ORDER: Record<string, number> = {
  'reconnaissance': 1,
  'resource-development': 2,
  'initial-access': 3,
  'execution': 4,
  'persistence': 5,
  'privilege-escalation': 6,
  'stealth': 7,
  'defense-impairment': 8,
  'credential-access': 9,
  'discovery': 10,
  'lateral-movement': 11,
  'collection': 12,
  'command-and-control': 13,
  'exfiltration': 14,
  'impact': 15,
};

function getTacticOrder(bundle: StixBundle): Map<string, number> {
  const order = new Map<string, number>();

  for (const matrix of bundle.objects) {
    if (matrix.type !== 'x-mitre-matrix' || !matrix.tactic_refs?.length) continue;

    matrix.tactic_refs.forEach((tacticRef, index) => {
      if (!order.has(tacticRef)) {
        order.set(tacticRef, index + 1);
      }
    });
  }

  return order;
}

function getMajorVersion(version: string | null): number | null {
  if (!version) return null;

  const matches = version.match(/\d+(?:\.\d+)?/g);
  const lastVersionNumber = matches?.[matches.length - 1];
  if (!lastVersionNumber) return null;

  const major = Number.parseInt(lastVersionNumber.split('.')[0], 10);
  return Number.isNaN(major) ? null : major;
}

export interface ParseResult {
  techniques: number;
  tactics: number;
  groups: number;
  software: number;
  mitigations: number;
  data_components: number;
  data_sources: number;
  relationships: number;
}

export async function parseAndIndexBundle(domain: string = 'enterprise-attack', forceRefresh: boolean = false): Promise<ParseResult> {
  const bundle = await getStixBundle(domain, forceRefresh);
  const version = getAttackVersion(bundle);
  const tacticOrder = getTacticOrder(bundle);
  
  // Clear and reinitialize DB
  recreateDb();
  initDb();
  
  // Store metadata
  setMetadata('attack_version', version);
  setMetadata('attack_domain', domain);
  setMetadata('indexed_at', new Date().toISOString());
  
  // Maps for relationship resolution
  const stixIdToAttackId = new Map<string, string>();
  const stixIdToType = new Map<string, string>();
  const tacticShortnameToId = new Map<string, string>();
  const pendingTechniqueTactics: Array<{ techniqueId: string; tacticShortname: string }> = [];
  const dataComponentStixToId = new Map<string, string>();
  // v19+ detection model chain: strategy --analytic_refs--> analytic --log_source_refs--> data component
  const detectionStrategyAnalytics = new Map<string, string[]>();
  const analyticDataComponents = new Map<string, string[]>();
  const analyticDescriptions = new Map<string, string>();
  const detectionStrategyDescriptions = new Map<string, string>();
  
  let techniques = 0;
  let tactics = 0;
  let groups = 0;
  let software = 0;
  let mitigations = 0;
  let data_components = 0;
  let data_sources = 0;
  let relationships = 0;
  
  // First pass: index all objects and build maps
  for (const obj of bundle.objects) {
    const attackId = getAttackId(obj);
    stixIdToType.set(obj.id, obj.type);
    if (attackId) {
      stixIdToAttackId.set(obj.id, attackId);
    }
    
    switch (obj.type) {
      case 'attack-pattern': {
        if (!attackId) continue;
        
        const technique: Technique = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          description: obj.description || '',
          detection: obj.x_mitre_detection || null,
          platforms: obj.x_mitre_platforms || [],
          tactics: [],
          is_subtechnique: obj.x_mitre_is_subtechnique || false,
          parent_id: getParentId(attackId),
          data_sources: obj.x_mitre_data_sources || [],
          permissions_required: obj.x_mitre_permissions_required || [],
          mitigations: [],
          url: getAttackUrl(obj),
          created: obj.created,
          modified: obj.modified,
          deprecated: obj.x_mitre_deprecated || false,
          revoked: obj.revoked || false,
        };
        
        insertTechnique(technique);
        techniques++;
        
        // Handle technique-tactic mappings from kill chain phases
        if (obj.kill_chain_phases) {
          for (const phase of obj.kill_chain_phases) {
            // ATT&CK domains use names such as mitre-attack, mitre-mobile-attack,
            // and mitre-ics-attack. Do not require one exact domain spelling.
            const chain = (phase.kill_chain_name || '').toLowerCase();
            if (chain === 'mitre-attack' || /^mitre-.+-attack$/.test(chain)) {
              const tacticShortname = (phase.phase_name || '').trim().toLowerCase();
              if (tacticShortname) pendingTechniqueTactics.push({ techniqueId: attackId, tacticShortname });
            }
          }
        }
        break;
      }
      
      case 'x-mitre-tactic': {
        if (!attackId) continue;
        
        const shortname = obj.x_mitre_shortname || '';
        const tactic: Tactic = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          shortname,
          description: obj.description || '',
          url: getAttackUrl(obj),
          order: tacticOrder.get(obj.id) ?? TACTIC_ORDER[shortname] ?? 99,
        };
        
        insertTactic(tactic);
        tactics++;
        
        // Store for relationship resolution
        if (shortname) tacticShortnameToId.set(shortname.trim().toLowerCase(), attackId);
        break;
      }
      
      case 'intrusion-set': {
        if (!attackId) continue;
        
        const group: Group = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          aliases: obj.aliases || [],
          description: obj.description || '',
          techniques: [],
          software: [],
          url: getAttackUrl(obj),
          created: obj.created,
          modified: obj.modified,
          deprecated: obj.x_mitre_deprecated || false,
          revoked: obj.revoked || false,
        };
        
        insertGroup(group);
        groups++;
        break;
      }
      
      case 'malware':
      case 'tool': {
        if (!attackId) continue;
        
        const sw: Software = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          type: obj.type as 'malware' | 'tool',
          aliases: obj.x_mitre_aliases || [],
          description: obj.description || '',
          platforms: obj.x_mitre_platforms || [],
          techniques: [],
          url: getAttackUrl(obj),
          created: obj.created,
          modified: obj.modified,
          deprecated: obj.x_mitre_deprecated || false,
          revoked: obj.revoked || false,
        };
        
        insertSoftware(sw);
        software++;
        break;
      }
      
      case 'course-of-action': {
        if (!attackId) continue;
        
        const mitigation: Mitigation = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          description: obj.description || '',
          techniques: [],
          url: getAttackUrl(obj),
          deprecated: obj.x_mitre_deprecated || false,
        };
        
        insertMitigation(mitigation);
        mitigations++;
        break;
      }
      
      case 'x-mitre-data-source': {
        if (!attackId) continue;
        
        const ds: DataSource = {
          id: attackId,
          stix_id: obj.id,
          name: obj.name || '',
          description: obj.description || '',
          platforms: obj.x_mitre_platforms || obj.x_mitre_collection_layers || [],
          components: [],
          url: getAttackUrl(obj),
        };
        
        insertDataSource(ds);
        data_sources++;
        break;
      }
      
      case 'x-mitre-data-component': {
        // Data components reference their parent data source
        const dcId = getAttackId(obj) || obj.id;
        dataComponentStixToId.set(obj.id, dcId);
        // Inserted in the resolution pass below (parent data source resolved there)
        break;
      }

      case 'x-mitre-detection-strategy': {
        // v19+: Detection Strategy -> Analytics -> Data Components.
        if (obj.x_mitre_analytic_refs?.length) detectionStrategyAnalytics.set(obj.id, obj.x_mitre_analytic_refs);
        if (obj.description || obj.name) detectionStrategyDescriptions.set(obj.id, obj.description || obj.name || '');
        break;
      }

      case 'x-mitre-analytic': {
        // v19: analytics expose the data components they consume
        if (obj.x_mitre_log_source_references?.length) {
          const dcRefs = obj.x_mitre_log_source_references
            .map(ref => ref.x_mitre_data_component_ref)
            .filter((r): r is string => !!r);
          if (dcRefs.length) analyticDataComponents.set(obj.id, dcRefs);
        }
        if (obj.description || obj.name) analyticDescriptions.set(obj.id, obj.description || obj.name || '');
        break;
      }
    }
  }
  
  // Second pass: process relationships
  for (const obj of bundle.objects) {
    if (obj.type !== 'relationship') continue;
    
    const sourceId = stixIdToAttackId.get(obj.source_ref || '') || obj.source_ref;
    const targetId = stixIdToAttackId.get(obj.target_ref || '') || obj.target_ref;
    
    if (!sourceId || !targetId) continue;
    
    switch (obj.relationship_type) {
      case 'uses':
        // Group/Software uses Technique
        if (sourceId?.startsWith('G') && targetId?.startsWith('T')) {
          insertGroupTechnique(sourceId, targetId);
          relationships++;
        } else if (sourceId?.startsWith('S') && targetId?.startsWith('T')) {
          insertSoftwareTechnique(sourceId, targetId);
          relationships++;
        }
        break;
        
      case 'mitigates':
        // Mitigation mitigates Technique
        // Resolve by STIX object types, not external-ID prefixes alone. This
        // also tolerates relationship direction differences in source bundles.
        if (stixIdToType.get(obj.source_ref || '') === 'course-of-action' && stixIdToType.get(obj.target_ref || '') === 'attack-pattern') {
          insertTechniqueMitigation(targetId, sourceId);
          relationships++;
        } else if (stixIdToType.get(obj.target_ref || '') === 'course-of-action' && stixIdToType.get(obj.source_ref || '') === 'attack-pattern') {
          insertTechniqueMitigation(sourceId, targetId);
          relationships++;
        }
        break;
        
      case 'detects': {
        // v19: detection-strategy --detects--> technique
        // Walk strategy -> analytic_refs -> data_component_refs to attribute components
        const sourceRef = obj.source_ref || '';
        if (!targetId?.startsWith('T')) break;
        if (!sourceRef.startsWith('x-mitre-detection-strategy--')) break;

        const analyticRefs = detectionStrategyAnalytics.get(sourceRef) || [];
        const detectionText: string[] = [];
        const strategyText = detectionStrategyDescriptions.get(sourceRef);
        if (strategyText) detectionText.push(strategyText);
        for (const analyticStixId of analyticRefs) {
          const analyticText = analyticDescriptions.get(analyticStixId);
          if (analyticText) detectionText.push(analyticText);
          const dcRefs = analyticDataComponents.get(analyticStixId) || [];
          for (const dcStixId of dcRefs) {
            const componentId = dataComponentStixToId.get(dcStixId);
            if (componentId) {
              insertTechniqueDataComponent(targetId, componentId);
              relationships++;
            }
          }
        }
        if (detectionText.length) appendTechniqueDetection(targetId, [...new Set(detectionText)].join('\n\n'));
        break;
      }
    }
  }
  
  // Third pass: resolve technique-tactic relationships
  for (const { techniqueId, tacticShortname } of pendingTechniqueTactics) {
    const tacticId = tacticShortnameToId.get(tacticShortname);
    if (tacticId) insertTechniqueTactic(techniqueId, tacticId);
  }
  
  // Insert data components. v19 makes them top-level (no parent data-source link),
  // so we just persist their identifying fields and reuse them via the strategy/analytic chain.
  for (const obj of bundle.objects) {
    if (obj.type !== 'x-mitre-data-component') continue;

    const dcId = getAttackId(obj) || obj.id;
    const dc: DataComponent = {
      id: dcId,
      stix_id: obj.id,
      name: obj.name || '',
      description: obj.description || '',
      data_source_id: '',
    };
    insertDataComponent(dc);
    data_components++;
  }
  
  // Build denormalized lookup tables for fast queries
  populateDenormalizedTables();
  
  return {
    techniques,
    tactics,
    groups,
    software,
    mitigations,
    data_components,
    data_sources,
    relationships,
  };
}

export function needsIndexing(): boolean {
  return getTechniqueCount() === 0;
}

// v19 split Enterprise Defense Evasion into Stealth + Defense Impairment.
// Prefer version metadata; fall back to that enterprise split only for older/unknown indexes.
export function needsUpgrade(domain: string = 'enterprise-attack'): boolean {
  const db = initDb();
  const tacticCount = (db.prepare('SELECT COUNT(*) as c FROM tactics').get() as { c: number }).c;
  if (tacticCount === 0) return false; // empty DB — handled by needsIndexing()

  const majorVersion = getMajorVersion(getMetadata('attack_version'));
  if (majorVersion !== null) {
    return majorVersion < 19;
  }

  if (domain !== 'enterprise-attack') {
    return false;
  }

  const v19Tactics = db.prepare(
    "SELECT COUNT(*) as c FROM tactics WHERE shortname IN ('stealth', 'defense-impairment')"
  ).get() as { c: number };
  return v19Tactics.c === 0;
}
