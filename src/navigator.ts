import type { NavigatorLayer, NavigatorTechnique, CoverageInput, LayerOptions } from './types.js';
import { getMetadata, getAllTechniqueIds, getTechniqueById, listTactics, getGroupTechniques, getStats } from './db.js';

// Default colors
const COLORS = {
  covered: '#31a354',      // green
  partial: '#fdae6b',      // orange
  uncovered: '#ff6666',    // red
  highlight: '#6baed6',    // blue
};

const PLATFORM_ORDER = [
  'Windows',
  'Linux',
  'macOS',
  'PRE',
  'SaaS',
  'IaaS',
  'Containers',
  'ESXi',
  'Identity Provider',
  'Network Devices',
  'Office Suite',
  'Android',
  'iOS',
  'Control Server',
  'Data Historian',
  'Engineering Workstation',
  'Field Controller/RTU/PLC/IED',
  'Human-Machine Interface',
  'Input/Output Server',
  'Safety Instrumented System/Protection Relay',
];

const DEFAULT_PLATFORMS_BY_DOMAIN: Record<string, string[]> = {
  'enterprise-attack': [
    'Windows',
    'Linux',
    'macOS',
    'PRE',
    'SaaS',
    'IaaS',
    'Containers',
    'ESXi',
    'Identity Provider',
    'Network Devices',
    'Office Suite',
  ],
  'mobile-attack': ['Android', 'iOS'],
  'ics-attack': [
    'Control Server',
    'Data Historian',
    'Engineering Workstation',
    'Field Controller/RTU/PLC/IED',
    'Human-Machine Interface',
    'Input/Output Server',
    'Safety Instrumented System/Protection Relay',
  ],
};

function uniqueTechniqueIds(ids: string[]): string[] {
  const seen = new Set<string>();
  const unique: string[] = [];

  for (const id of ids) {
    const normalized = String(id).trim().toUpperCase();
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    unique.push(normalized);
  }

  return unique;
}

function validCoveredSet(coveredIds: string[], allTechniqueIds: string[]): Set<string> {
  const validIds = new Set(allTechniqueIds.map(id => id.toUpperCase()));
  return new Set(uniqueTechniqueIds(coveredIds).filter(id => validIds.has(id)));
}

function orderPlatforms(platforms: string[]): string[] {
  const order = new Map(PLATFORM_ORDER.map((platform, index) => [platform, index]));

  return [...platforms].sort((a, b) => {
    const aOrder = order.get(a) ?? Number.MAX_SAFE_INTEGER;
    const bOrder = order.get(b) ?? Number.MAX_SAFE_INTEGER;
    return aOrder - bOrder || a.localeCompare(b);
  });
}

function getLayerPlatforms(domain: string): string[] {
  const indexedDomain = getMetadata('attack_domain') || 'enterprise-attack';

  if (domain === indexedDomain) {
    const byPlatform = getStats().by_platform;
    const indexedPlatforms = Object.keys(byPlatform).filter(platform => byPlatform[platform] > 0);
    if (indexedPlatforms.length > 0) return orderPlatforms(indexedPlatforms);
  }

  return orderPlatforms(DEFAULT_PLATFORMS_BY_DOMAIN[domain] || DEFAULT_PLATFORMS_BY_DOMAIN['enterprise-attack']);
}

// Create base layer structure
function createBaseLayer(options: LayerOptions): NavigatorLayer {
  const domain = options.domain || getMetadata('attack_domain') || 'enterprise-attack';
  const version = getMetadata('attack_version') || '19';
  
  return {
    name: options.name,
    versions: {
      attack: version,
      navigator: '5.1.0',
      layer: '4.5',
    },
    domain,
    description: options.description || '',
    filters: {
      platforms: getLayerPlatforms(domain),
    },
    sorting: 0,
    layout: {
      layout: 'side',
      aggregateFunction: 'average',
      showID: true,
      showName: true,
      showAggregateScores: false,
      countUnscored: false,
    },
    hideDisabled: false,
    techniques: [],
    gradient: {
      colors: [COLORS.uncovered, COLORS.partial, COLORS.covered],
      minValue: 0,
      maxValue: 100,
    },
    legendItems: [],
    metadata: [],
    links: [],
    showTacticRowBackground: false,
    tacticRowBackground: '#dddddd',
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false,
    selectVisibleTechniques: false,
  };
}

// Generate a layer from a list of technique IDs with optional scores
export function generateLayer(
  coverage: CoverageInput[],
  options: LayerOptions
): NavigatorLayer {
  const layer = createBaseLayer(options);
  const colors = options.colors || COLORS;
  
  const techniques: NavigatorTechnique[] = [];
  
  for (const item of coverage) {
    const technique: NavigatorTechnique = {
      techniqueID: item.technique_id,
      score: item.score ?? 100,
      comment: item.comment || '',
      enabled: true,
      showSubtechniques: options.showSubtechniques ?? false,
    };
    
    // Set color based on score or explicit color
    if (item.color) {
      technique.color = item.color;
    } else if (item.score !== undefined) {
      if (item.score >= 75) {
        technique.color = colors.covered || COLORS.covered;
      } else if (item.score >= 25) {
        technique.color = colors.partial || COLORS.partial;
      } else {
        technique.color = colors.uncovered || COLORS.uncovered;
      }
    } else {
      technique.color = colors.covered || COLORS.covered;
    }
    
    techniques.push(technique);
  }
  
  layer.techniques = techniques;
  
  // Add legend
  layer.legendItems = [
    { label: 'Full Coverage (75-100%)', color: colors.covered || COLORS.covered },
    { label: 'Partial Coverage (25-74%)', color: colors.partial || COLORS.partial },
    { label: 'No Coverage (0-24%)', color: colors.uncovered || COLORS.uncovered },
  ];
  
  return layer;
}

// Generate a coverage layer showing what's covered vs not covered
export function generateCoverageLayer(
  coveredIds: string[],
  options: LayerOptions
): NavigatorLayer {
  const layer = createBaseLayer(options);
  const colors = options.colors || COLORS;
  
  const allTechniqueIds = getAllTechniqueIds();
  const coveredSet = validCoveredSet(coveredIds, allTechniqueIds);
  
  const techniques: NavigatorTechnique[] = [];
  
  for (const id of allTechniqueIds) {
    const isCovered = coveredSet.has(id.toUpperCase());
    
    techniques.push({
      techniqueID: id,
      score: isCovered ? 100 : 0,
      color: isCovered ? (colors.covered || COLORS.covered) : (colors.uncovered || COLORS.uncovered),
      comment: isCovered ? 'Covered' : 'Gap',
      enabled: true,
      showSubtechniques: options.showSubtechniques ?? false,
    });
  }
  
  layer.techniques = techniques;
  
  // Add legend
  layer.legendItems = [
    { label: 'Covered', color: colors.covered || COLORS.covered },
    { label: 'Not Covered', color: colors.uncovered || COLORS.uncovered },
  ];
  
  // Add coverage stats to description
  const coverageCount = coveredSet.size;
  const totalCount = allTechniqueIds.length;
  const percentage = totalCount > 0 ? Math.round((coverageCount / totalCount) * 100) : 0;
  layer.description = options.description || `Coverage: ${coverageCount}/${totalCount} techniques (${percentage}%)`;
  
  return layer;
}

// Generate a layer highlighting a specific threat group's techniques
export function generateGroupLayer(
  groupId: string,
  options: LayerOptions
): NavigatorLayer {
  const layer = createBaseLayer(options);
  
  const groupTechniques = getGroupTechniques(groupId);
  
  if (groupTechniques.length === 0) {
    layer.description = `No techniques found for group ${groupId}`;
    return layer;
  }
  
  const techniques: NavigatorTechnique[] = groupTechniques.map(id => ({
    techniqueID: id,
    score: 100,
    color: COLORS.highlight,
    comment: `Used by ${groupId}`,
    enabled: true,
    showSubtechniques: options.showSubtechniques ?? true,
  }));
  
  layer.techniques = techniques;
  layer.legendItems = [
    { label: `Techniques used by ${groupId}`, color: COLORS.highlight },
  ];
  
  return layer;
}

// Generate a gap analysis layer - shows what you're missing against a target set
export function generateGapLayer(
  coveredIds: string[],
  targetIds: string[],
  options: LayerOptions
): NavigatorLayer {
  const layer = createBaseLayer(options);
  const colors = options.colors || COLORS;
  
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  const normalizedTargetIds = uniqueTechniqueIds(targetIds);
  
  const techniques: NavigatorTechnique[] = [];
  
  for (const id of normalizedTargetIds) {
    const isCovered = coveredSet.has(id);
    
    techniques.push({
      techniqueID: id,
      score: isCovered ? 100 : 0,
      color: isCovered ? (colors.covered || COLORS.covered) : (colors.uncovered || COLORS.uncovered),
      comment: isCovered ? 'Covered' : 'GAP - Missing coverage',
      enabled: true,
      showSubtechniques: options.showSubtechniques ?? true,
    });
  }
  
  layer.techniques = techniques;
  
  // Calculate gap stats
  const coveredInTarget = normalizedTargetIds.filter(id => coveredSet.has(id)).length;
  const gapCount = normalizedTargetIds.length - coveredInTarget;
  
  layer.description = options.description || `Gap Analysis: ${coveredInTarget}/${normalizedTargetIds.length} covered (${gapCount} gaps)`;
  
  layer.legendItems = [
    { label: 'Covered', color: colors.covered || COLORS.covered },
    { label: 'Gap', color: colors.uncovered || COLORS.uncovered },
  ];
  
  return layer;
}

// Analyze coverage and return stats
export interface CoverageStats {
  total_techniques: number;
  covered_techniques: number;
  coverage_percentage: number;
  by_tactic: Record<string, { total: number; covered: number; percentage: number }>;
  gaps: string[];
}

export function analyzeCoverage(coveredIds: string[]): CoverageStats {
  const allIds = getAllTechniqueIds();
  const coveredSet = validCoveredSet(coveredIds, allIds);
  
  const gaps = allIds.filter(id => !coveredSet.has(id.toUpperCase()));
  
  // Get tactic breakdown
  const tactics = listTactics();
  const by_tactic: Record<string, { total: number; covered: number; percentage: number }> = {};
  
  for (const tactic of tactics) {
    const tacticTechniques = allIds.filter(id => {
      const tech = getTechniqueById(id);
      return tech?.tactics.includes(tactic.shortname);
    });
    
    const tacticCovered = tacticTechniques.filter(id => coveredSet.has(id.toUpperCase()));
    const percentage = tacticTechniques.length > 0 
      ? Math.round((tacticCovered.length / tacticTechniques.length) * 100)
      : 0;
    
    by_tactic[tactic.shortname] = {
      total: tacticTechniques.length,
      covered: tacticCovered.length,
      percentage,
    };
  }
  
  return {
    total_techniques: allIds.length,
    covered_techniques: coveredSet.size,
    coverage_percentage: allIds.length > 0 ? Math.round((coveredSet.size / allIds.length) * 100) : 0,
    by_tactic,
    gaps,
  };
}

// Find gaps against a threat group
export function findGroupGaps(groupId: string, coveredIds: string[]): string[] {
  const groupTechniques = getGroupTechniques(groupId);
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  
  return groupTechniques.filter(id => !coveredSet.has(id.toUpperCase()));
}
