import type { NavigatorLayer, NavigatorTechnique, CoverageInput, LayerOptions } from './types.js';
import { getMetadata, getAllTechniqueIds, getTechniqueById, listTactics, getGroupTechniques } from './db.js';

// Default colors
const COLORS = {
  covered: '#31a354',      // green
  partial: '#fdae6b',      // orange
  uncovered: '#ff6666',    // red
  highlight: '#6baed6',    // blue
};

// Create base layer structure
function createBaseLayer(options: LayerOptions): NavigatorLayer {
  const domain = options.domain || getMetadata('attack_domain') || 'enterprise-attack';
  const version = getMetadata('attack_version') || '16';
  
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
      platforms: ['Windows', 'Linux', 'macOS', 'PRE', 'Azure AD', 'Office 365', 'Google Workspace', 'SaaS', 'IaaS', 'Network', 'Containers'],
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
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  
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
  const coverageCount = coveredIds.length;
  const totalCount = allTechniqueIds.length;
  const percentage = Math.round((coverageCount / totalCount) * 100);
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
  const targetSet = new Set(targetIds.map(id => id.toUpperCase()));
  
  const techniques: NavigatorTechnique[] = [];
  
  for (const id of targetIds) {
    const normalizedId = id.toUpperCase();
    const isCovered = coveredSet.has(normalizedId);
    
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
  const coveredInTarget = coveredIds.filter(id => targetSet.has(id.toUpperCase())).length;
  const gapCount = targetIds.length - coveredInTarget;
  const percentage = Math.round((coveredInTarget / targetIds.length) * 100);
  
  layer.description = options.description || `Gap Analysis: ${coveredInTarget}/${targetIds.length} covered (${gapCount} gaps)`;
  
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
  const coveredSet = new Set(coveredIds.map(id => id.toUpperCase()));
  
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
    covered_techniques: coveredIds.length,
    coverage_percentage: Math.round((coveredIds.length / allIds.length) * 100),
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
