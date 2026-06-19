// ATT&CK framework types - normalized from STIX format

export interface Technique {
  id: string;                    // T1059.001
  stix_id: string;               // attack-pattern--xxxxx
  name: string;
  description: string;
  detection: string | null;      // detection guidance
  platforms: string[];           // Windows, Linux, macOS, etc.
  tactics: string[];             // execution, persistence, etc.
  is_subtechnique: boolean;
  parent_id: string | null;      // T1059 for T1059.001
  data_sources: string[];
  permissions_required: string[];
  mitigations: string[];         // mitigation IDs
  url: string;
  created: string;
  modified: string;
  deprecated: boolean;
  revoked: boolean;
}

export interface Tactic {
  id: string;                    // TA0001
  stix_id: string;
  name: string;
  shortname: string;             // initial-access, execution, etc.
  description: string;
  url: string;
  order: number;                 // display order in matrix
}

export interface Group {
  id: string;                    // G0016
  stix_id: string;
  name: string;
  aliases: string[];
  description: string;
  techniques: string[];          // technique IDs used by this group
  software: string[];            // software IDs used by this group
  url: string;
  created: string;
  modified: string;
  deprecated: boolean;
  revoked: boolean;
}

export interface Software {
  id: string;                    // S0154
  stix_id: string;
  name: string;
  type: 'malware' | 'tool';
  aliases: string[];
  description: string;
  platforms: string[];
  techniques: string[];          // technique IDs this software uses
  url: string;
  created: string;
  modified: string;
  deprecated: boolean;
  revoked: boolean;
}

export interface Mitigation {
  id: string;                    // M1036
  stix_id: string;
  name: string;
  description: string;
  techniques: string[];          // technique IDs this mitigates
  url: string;
  deprecated: boolean;
}

export interface DataSource {
  id: string;                    // DS0001
  stix_id: string;
  name: string;
  description: string;
  platforms: string[];
  components: DataComponent[];
  url: string;
}

export interface DataComponent {
  id: string;
  stix_id: string;
  name: string;
  description: string;
  data_source_id: string;
}

// STIX bundle types (for parsing)
export interface StixBundle {
  type: 'bundle';
  id: string;
  spec_version: string;
  objects: StixObject[];
}

export interface StixObject {
  type: string;
  id: string;
  created: string;
  modified: string;
  name?: string;
  description?: string;
  external_references?: ExternalReference[];
  kill_chain_phases?: KillChainPhase[];
  x_mitre_platforms?: string[];
  x_mitre_detection?: string;
  x_mitre_is_subtechnique?: boolean;
  x_mitre_deprecated?: boolean;
  revoked?: boolean;
  x_mitre_data_sources?: string[];
  x_mitre_permissions_required?: string[];
  x_mitre_shortname?: string;
  aliases?: string[];
  x_mitre_aliases?: string[];
  source_ref?: string;
  target_ref?: string;
  relationship_type?: string;
  x_mitre_domains?: string[];
  x_mitre_collection_layers?: string[];
  x_mitre_data_source_ref?: string;
  tactic_refs?: string[];
  x_mitre_version?: string;
  // v19+ detection model
  x_mitre_analytic_refs?: string[];
  x_mitre_log_source_references?: Array<{ x_mitre_data_component_ref?: string; name?: string; channel?: string }>;
}

export interface ExternalReference {
  source_name: string;
  external_id?: string;
  url?: string;
  description?: string;
}

export interface KillChainPhase {
  kill_chain_name: string;
  phase_name: string;
}

// Navigator layer types
export interface NavigatorLayer {
  name: string;
  versions: {
    attack: string;
    navigator: string;
    layer: string;
  };
  domain: string;
  description: string;
  filters: {
    platforms: string[];
  };
  sorting: number;
  layout: {
    layout: string;
    aggregateFunction: string;
    showID: boolean;
    showName: boolean;
    showAggregateScores: boolean;
    countUnscored: boolean;
  };
  hideDisabled: boolean;
  techniques: NavigatorTechnique[];
  gradient: {
    colors: string[];
    minValue: number;
    maxValue: number;
  };
  legendItems: LegendItem[];
  metadata: NavigatorMetadata[];
  links: string[];
  showTacticRowBackground: boolean;
  tacticRowBackground: string;
  selectTechniquesAcrossTactics: boolean;
  selectSubtechniquesWithParent: boolean;
  selectVisibleTechniques: boolean;
}

export interface NavigatorTechnique {
  techniqueID: string;
  tactic?: string;
  color?: string;
  comment?: string;
  enabled?: boolean;
  metadata?: NavigatorMetadata[];
  links?: string[];
  showSubtechniques?: boolean;
  score?: number;
}

export interface LegendItem {
  label: string;
  color: string;
}

export interface NavigatorMetadata {
  name: string;
  value: string;
}

// Stats response
export interface AttackStats {
  version: string;
  domain: string;
  techniques: number;
  subtechniques: number;
  tactics: number;
  groups: number;
  software: number;
  mitigations: number;
  data_components: number;
  data_sources: number;
  by_tactic: Record<string, number>;
  by_platform: Record<string, number>;
}

// Layer generation options
export interface LayerOptions {
  name: string;
  description?: string;
  domain?: string;
  showSubtechniques?: boolean;
  colors?: {
    covered?: string;
    partial?: string;
    uncovered?: string;
  };
}

export interface CoverageInput {
  technique_id: string;
  score?: number;        // 0-100
  comment?: string;
  color?: string;
}
