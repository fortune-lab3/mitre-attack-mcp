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
  getTechniqueCount,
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

// Tactic shortname order in the matrix (ATT&CK v19+ - Defense Evasion split into Stealth + Defense Impairment)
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
  // Pre-v19 fallback (kept so old cached bundles still order correctly)
  'defense-evasion': 7,
};

export interface ParseResult {
  techniques: number;
  tactics: number;
  groups: number;
  software: number;
  mitigations: number;
  data_sources: number;
  relationships: number;
}

export async function parseAndIndexBundle(domain: string = 'enterprise-attack', forceRefresh: boolean = false): Promise<ParseResult> {
  const bundle = await getStixBundle(domain, forceRefresh);
  const version = getAttackVersion(bundle);
  
  // Clear and reinitialize DB
  recreateDb();
  initDb();
  
  // Store metadata
  setMetadata('attack_version', version);
  setMetadata('attack_domain', domain);
  setMetadata('indexed_at', new Date().toISOString());
  
  // Maps for relationship resolution
  const stixIdToAttackId = new Map<string, string>();
  const tacticNameToId = new Map<string, string>();
  const dataSourceStixToId = new Map<string, string>();
  const dataComponentStixToId = new Map<string, string>();
  // v19+ detection model chain: strategy --analytic_refs--> analytic --log_source_refs--> data component
  const detectionStrategyAnalytics = new Map<string, string[]>();
  const analyticDataComponents = new Map<string, string[]>();
  
  let techniques = 0;
  let tactics = 0;
  let groups = 0;
  let software = 0;
  let mitigations = 0;
  let data_sources = 0;
  let relationships = 0;
  
  // First pass: index all objects and build maps
  for (const obj of bundle.objects) {
    const attackId = getAttackId(obj);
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
            if (phase.kill_chain_name === 'mitre-attack') {
              // We'll resolve this after tactics are indexed
              const tacticShortname = phase.phase_name;
              tacticNameToId.set(`${attackId}:${tacticShortname}`, tacticShortname);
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
          order: TACTIC_ORDER[shortname] || 99,
        };
        
        insertTactic(tactic);
        tactics++;
        
        // Store for relationship resolution
        tacticNameToId.set(shortname, attackId);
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
        dataSourceStixToId.set(obj.id, attackId);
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
        // v19: detection strategies bridge techniques to analytics
        if (obj.x_mitre_analytic_refs?.length) {
          detectionStrategyAnalytics.set(obj.id, obj.x_mitre_analytic_refs);
        }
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
        if (sourceId?.startsWith('M') && targetId?.startsWith('T')) {
          insertTechniqueMitigation(targetId, sourceId);
          relationships++;
        }
        break;
        
      case 'detects': {
        const sourceRef = obj.source_ref || '';
        if (!targetId?.startsWith('T')) break;

        // v19+: detection-strategy --detects--> technique
        // Walk strategy -> analytic_refs -> data_component_refs to attribute components
        if (sourceRef.startsWith('x-mitre-detection-strategy--')) {
          const analyticRefs = detectionStrategyAnalytics.get(sourceRef) || [];
          for (const analyticStixId of analyticRefs) {
            const dcRefs = analyticDataComponents.get(analyticStixId) || [];
            for (const dcStixId of dcRefs) {
              const componentId = dataComponentStixToId.get(dcStixId);
              if (componentId) {
                insertTechniqueDataComponent(targetId, componentId);
                relationships++;
              }
            }
          }
        } else {
          // Pre-v19: data-component --detects--> technique (kept for older bundles)
          const componentId = dataComponentStixToId.get(sourceRef);
          if (componentId) {
            insertTechniqueDataComponent(targetId, componentId);
            relationships++;
          }
        }
        break;
      }
    }
  }
  
  // Third pass: resolve technique-tactic relationships
  for (const [key, tacticShortname] of tacticNameToId.entries()) {
    if (!key.includes(':')) continue;
    
    const [techniqueId] = key.split(':');
    const tacticId = tacticNameToId.get(tacticShortname);
    
    if (tacticId && techniqueId) {
      insertTechniqueTactic(techniqueId, tacticId);
    }
  }
  
  // Insert data components with resolved parent IDs
  for (const obj of bundle.objects) {
    if (obj.type !== 'x-mitre-data-component') continue;
    
    const dcId = getAttackId(obj) || obj.id;
    let parentDsId = '';
    
    // Try x_mitre_data_source_ref property first (direct STIX reference)
    if (obj.x_mitre_data_source_ref) {
      parentDsId = dataSourceStixToId.get(obj.x_mitre_data_source_ref) || '';
    }
    
    // Fallback: try to match by name pattern "DataSource: Component"
    if (!parentDsId && obj.name?.includes(':')) {
      const dsName = obj.name.split(':')[0].trim();
      for (const dsObj of bundle.objects) {
        if (dsObj.type === 'x-mitre-data-source' && dsObj.name === dsName) {
          parentDsId = dataSourceStixToId.get(dsObj.id) || '';
          break;
        }
      }
    }
    
    const dc: DataComponent = {
      id: dcId,
      stix_id: obj.id,
      name: obj.name || '',
      description: obj.description || '',
      data_source_id: parentDsId,
    };
    
    insertDataComponent(dc);
  }
  
  // Build denormalized lookup tables for fast queries
  populateDenormalizedTables();
  
  return {
    techniques,
    tactics,
    groups,
    software,
    mitigations,
    data_sources,
    relationships,
  };
}

export function needsIndexing(): boolean {
  return getTechniqueCount() === 0;
}

// v19 split Defense Evasion into Stealth + Defense Impairment.
// If a previously-indexed DB lacks those tactic shortnames, force a rebuild.
export function needsUpgrade(): boolean {
  const db = initDb();
  const tacticCount = (db.prepare('SELECT COUNT(*) as c FROM tactics').get() as { c: number }).c;
  if (tacticCount === 0) return false; // empty DB — handled by needsIndexing()
  const v19Tactics = db.prepare(
    "SELECT COUNT(*) as c FROM tactics WHERE shortname IN ('stealth', 'defense-impairment')"
  ).get() as { c: number };
  return v19Tactics.c === 0;
}
