#!/usr/bin/env node

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

import {
  initDb,
  getTechniqueById,
  searchTechniques,
  listTechniques,
  listTechniquesByTactic,
  listTechniquesByPlatform,
  getTacticById,
  listTactics,
  getGroupById,
  searchGroups,
  listGroups,
  getGroupTechniques,
  getSoftwareById,
  searchSoftware,
  getMitigationsForTechnique,
  getDataSourcesForTechnique,
  getAllTechniqueIds,
  getStats,
  getDbPath,
  getMetadata,
  fastGetTechniqueIdsByTactic,
  fastGetTechniqueIdsByPlatform,
  quickCoverageCheck,
  batchCoverageCheck,
  getCommonGroups,
} from './db.js';

import { parseAndIndexBundle, needsIndexing, needsUpgrade } from './parser.js';

import {
  generateLayer,
  generateCoverageLayer,
  generateGroupLayer,
  generateGapLayer,
  analyzeCoverage,
  findGroupGaps,
} from './navigator.js';

import type { CoverageInput, LayerOptions } from './types.js';

// Get domain from env (default: enterprise)
const ATTACK_DOMAIN = process.env.ATTACK_DOMAIN || 'enterprise-attack';

// Auto-index on startup
async function autoIndex(): Promise<void> {
  initDb();

  const empty = needsIndexing();
  const stale = !empty && needsUpgrade(ATTACK_DOMAIN);
  const indexedDomain = empty ? null : getMetadata('attack_domain');
  const wrongDomain = !empty && indexedDomain !== ATTACK_DOMAIN;

  if (empty || stale || wrongDomain) {
    if (stale) {
      console.error('[mitre-attack-mcp] Pre-v19 index detected — rebuilding for ATT&CK v19 data...');
    } else if (wrongDomain) {
      console.error(`[mitre-attack-mcp] Indexed domain is ${indexedDomain || 'unknown'}; rebuilding for ${ATTACK_DOMAIN}...`);
    } else {
      console.error(`[mitre-attack-mcp] Auto-indexing ${ATTACK_DOMAIN}...`);
    }
    const result = await parseAndIndexBundle(ATTACK_DOMAIN, stale);
    console.error(`[mitre-attack-mcp] Indexed ${result.techniques} techniques, ${result.groups} groups, ${result.software} software`);
  }
}

// Create MCP server
const server = new Server(
  {
    name: 'mitre-attack-mcp',
    version: '1.0.1',
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

// Define available tools
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      // Technique tools
      {
        name: 'get_technique',
        description: 'Get a MITRE ATT&CK technique by ID (e.g., T1059.001)',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description: 'Technique ID (e.g., T1059.001, T1059)',
            },
          },
          required: ['id'],
        },
      },
      {
        name: 'search_techniques',
        description: 'Search ATT&CK techniques by name, description, or detection guidance',
        inputSchema: {
          type: 'object',
          properties: {
            query: {
              type: 'string',
              description: 'Search query (e.g., "powershell", "credential dumping", "registry")',
            },
            limit: {
              type: 'number',
              description: 'Max results (default 50)',
            },
          },
          required: ['query'],
        },
      },
      {
        name: 'list_techniques',
        description: 'List all ATT&CK techniques with pagination',
        inputSchema: {
          type: 'object',
          properties: {
            limit: { type: 'number', description: 'Max results (default 100)' },
            offset: { type: 'number', description: 'Offset for pagination' },
          },
        },
      },
      {
        name: 'list_techniques_by_tactic',
        description: 'List all techniques for a specific tactic (e.g., execution, persistence)',
        inputSchema: {
          type: 'object',
          properties: {
            tactic: {
              type: 'string',
              description: 'Tactic shortname (e.g., execution, persistence, credential-access)',
            },
            limit: { type: 'number', description: 'Max results (default 100)' },
          },
          required: ['tactic'],
        },
      },
      {
        name: 'list_techniques_by_platform',
        description: 'List techniques for a specific platform',
        inputSchema: {
          type: 'object',
          properties: {
            platform: {
              type: 'string',
              description: 'Platform (e.g., Windows, Linux, macOS, Azure AD, Office 365)',
            },
            limit: { type: 'number', description: 'Max results (default 100)' },
          },
          required: ['platform'],
        },
      },
      
      // Tactic tools
      {
        name: 'get_tactic',
        description: 'Get a MITRE ATT&CK tactic by ID or shortname',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description: 'Tactic ID (e.g., TA0002) or shortname (e.g., execution)',
            },
          },
          required: ['id'],
        },
      },
      {
        name: 'list_tactics',
        description: 'List all ATT&CK tactics in matrix order',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
      
      // Group tools
      {
        name: 'get_group',
        description: 'Get a threat group by ID (e.g., G0016 for APT29)',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description: 'Group ID (e.g., G0016)',
            },
          },
          required: ['id'],
        },
      },
      {
        name: 'search_groups',
        description: 'Search threat groups by name, alias, or description',
        inputSchema: {
          type: 'object',
          properties: {
            query: {
              type: 'string',
              description: 'Search query (e.g., "APT29", "Cozy Bear", "Russia")',
            },
            limit: { type: 'number', description: 'Max results (default 50)' },
          },
          required: ['query'],
        },
      },
      {
        name: 'list_groups',
        description: 'List all threat groups',
        inputSchema: {
          type: 'object',
          properties: {
            limit: { type: 'number', description: 'Max results (default 100)' },
            offset: { type: 'number', description: 'Offset for pagination' },
          },
        },
      },
      {
        name: 'get_group_techniques',
        description: 'Get all technique IDs used by a specific threat group',
        inputSchema: {
          type: 'object',
          properties: {
            group_id: {
              type: 'string',
              description: 'Group ID (e.g., G0016)',
            },
          },
          required: ['group_id'],
        },
      },
      
      // Software tools
      {
        name: 'get_software',
        description: 'Get malware or tool by ID (e.g., S0154 for Cobalt Strike)',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description: 'Software ID (e.g., S0154)',
            },
          },
          required: ['id'],
        },
      },
      {
        name: 'search_software',
        description: 'Search malware and tools by name or description',
        inputSchema: {
          type: 'object',
          properties: {
            query: {
              type: 'string',
              description: 'Search query (e.g., "Cobalt Strike", "Mimikatz", "ransomware")',
            },
            limit: { type: 'number', description: 'Max results (default 50)' },
          },
          required: ['query'],
        },
      },
      
      // Mitigation and data source tools
      {
        name: 'get_mitigations',
        description: 'Get mitigations for a specific technique',
        inputSchema: {
          type: 'object',
          properties: {
            technique_id: {
              type: 'string',
              description: 'Technique ID (e.g., T1059.001)',
            },
          },
          required: ['technique_id'],
        },
      },
      {
        name: 'get_data_sources',
        description: 'Get data sources that can detect a specific technique',
        inputSchema: {
          type: 'object',
          properties: {
            technique_id: {
              type: 'string',
              description: 'Technique ID (e.g., T1059.001)',
            },
          },
          required: ['technique_id'],
        },
      },
      
      // Navigator layer generation (THE MAIN EVENT)
      {
        name: 'generate_layer',
        description: 'Generate an ATT&CK Navigator layer from a list of technique IDs with optional scores',
        inputSchema: {
          type: 'object',
          properties: {
            techniques: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  technique_id: { type: 'string' },
                  score: { type: 'number', description: '0-100 coverage score' },
                  comment: { type: 'string' },
                },
                required: ['technique_id'],
              },
              description: 'List of techniques with optional scores and comments',
            },
            name: {
              type: 'string',
              description: 'Layer name',
            },
            description: {
              type: 'string',
              description: 'Layer description',
            },
          },
          required: ['techniques', 'name'],
        },
      },
      {
        name: 'generate_coverage_layer',
        description: 'Generate a Navigator layer showing covered vs uncovered techniques (green=covered, red=gap)',
        inputSchema: {
          type: 'object',
          properties: {
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
            name: {
              type: 'string',
              description: 'Layer name',
            },
            description: {
              type: 'string',
              description: 'Layer description',
            },
          },
          required: ['covered_ids', 'name'],
        },
      },
      {
        name: 'generate_group_layer',
        description: 'Generate a Navigator layer highlighting all techniques used by a threat group',
        inputSchema: {
          type: 'object',
          properties: {
            group_id: {
              type: 'string',
              description: 'Group ID (e.g., G0016 for APT29)',
            },
            name: {
              type: 'string',
              description: 'Layer name',
            },
          },
          required: ['group_id', 'name'],
        },
      },
      {
        name: 'generate_gap_layer',
        description: 'Generate a gap analysis layer comparing your coverage against a target set of techniques',
        inputSchema: {
          type: 'object',
          properties: {
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
            target_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'Target technique IDs to compare against (e.g., techniques used by a threat group)',
            },
            name: {
              type: 'string',
              description: 'Layer name',
            },
          },
          required: ['covered_ids', 'target_ids', 'name'],
        },
      },
      
      // Analysis tools
      {
        name: 'analyze_coverage',
        description: 'Analyze coverage statistics including breakdown by tactic and list of gaps',
        inputSchema: {
          type: 'object',
          properties: {
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
          },
          required: ['covered_ids'],
        },
      },
      {
        name: 'find_group_gaps',
        description: 'Find techniques used by a threat group that you do NOT have coverage for',
        inputSchema: {
          type: 'object',
          properties: {
            group_id: {
              type: 'string',
              description: 'Group ID (e.g., G0016)',
            },
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
          },
          required: ['group_id', 'covered_ids'],
        },
      },
      {
        name: 'get_all_technique_ids',
        description: 'Get a list of all valid technique IDs in the framework',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
      
      // Admin tools
      {
        name: 'get_stats',
        description: 'Get ATT&CK framework statistics (version, counts by type, etc.)',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
      {
        name: 'rebuild_index',
        description: 'Force re-download and re-index the ATT&CK framework data',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
      
      // ============================================
      // EFFICIENT / LIGHTWEIGHT TOOLS
      // ============================================
      {
        name: 'get_technique_ids_by_tactic',
        description: 'Get ONLY technique IDs for a tactic (lightweight - no full objects). Use this instead of list_techniques_by_tactic when you just need IDs.',
        inputSchema: {
          type: 'object',
          properties: {
            tactic: {
              type: 'string',
              description: 'Tactic shortname (e.g., execution, persistence, initial-access)',
            },
          },
          required: ['tactic'],
        },
      },
      {
        name: 'get_technique_ids_by_platform',
        description: 'Get ONLY technique IDs for a platform (lightweight - no full objects). Use this instead of list_techniques_by_platform when you just need IDs.',
        inputSchema: {
          type: 'object',
          properties: {
            platform: {
              type: 'string',
              description: 'Platform (e.g., Windows, Linux, macOS)',
            },
          },
          required: ['platform'],
        },
      },
      {
        name: 'quick_coverage_check',
        description: 'Quick coverage check against a threat group. Returns minimal stats (~200 bytes) instead of full gap analysis. Perfect for fast comparisons.',
        inputSchema: {
          type: 'object',
          properties: {
            group_id: {
              type: 'string',
              description: 'Group ID (e.g., G0016 for APT29)',
            },
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
          },
          required: ['group_id', 'covered_ids'],
        },
      },
      {
        name: 'batch_coverage_check',
        description: 'Check coverage against multiple threat groups in one call. Returns compact stats for each group.',
        inputSchema: {
          type: 'object',
          properties: {
            group_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of group IDs to check (e.g., ["G0016", "G0032", "G0045"])',
            },
            covered_ids: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of technique IDs you have coverage for',
            },
          },
          required: ['group_ids', 'covered_ids'],
        },
      },
      {
        name: 'get_common_groups',
        description: 'Get top 20 threat groups by technique count. Useful for quick selection without searching.',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
    ],
  };
});

// Handle tool calls
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  
  try {
    switch (name) {
      // Technique tools
      case 'get_technique': {
        const id = args?.id as string;
        if (!id) return { content: [{ type: 'text', text: 'Error: id is required' }] };
        
        const technique = getTechniqueById(id);
        if (!technique) return { content: [{ type: 'text', text: `Technique not found: ${id}` }] };
        
        return { content: [{ type: 'text', text: JSON.stringify(technique, null, 2) }] };
      }
      
      case 'search_techniques': {
        const query = args?.query as string;
        const limit = (args?.limit as number) || 50;
        if (!query) return { content: [{ type: 'text', text: 'Error: query is required' }] };
        
        const results = searchTechniques(query, limit);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      case 'list_techniques': {
        const limit = (args?.limit as number) || 100;
        const offset = (args?.offset as number) || 0;
        
        const results = listTechniques(limit, offset);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      case 'list_techniques_by_tactic': {
        const tactic = args?.tactic as string;
        const limit = (args?.limit as number) || 100;
        if (!tactic) return { content: [{ type: 'text', text: 'Error: tactic is required' }] };
        
        const results = listTechniquesByTactic(tactic, limit);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      case 'list_techniques_by_platform': {
        const platform = args?.platform as string;
        const limit = (args?.limit as number) || 100;
        if (!platform) return { content: [{ type: 'text', text: 'Error: platform is required' }] };
        
        const results = listTechniquesByPlatform(platform, limit);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      // Tactic tools
      case 'get_tactic': {
        const id = args?.id as string;
        if (!id) return { content: [{ type: 'text', text: 'Error: id is required' }] };
        
        const tactic = getTacticById(id);
        if (!tactic) return { content: [{ type: 'text', text: `Tactic not found: ${id}` }] };
        
        return { content: [{ type: 'text', text: JSON.stringify(tactic, null, 2) }] };
      }
      
      case 'list_tactics': {
        const tactics = listTactics();
        return { content: [{ type: 'text', text: JSON.stringify(tactics, null, 2) }] };
      }
      
      // Group tools
      case 'get_group': {
        const id = args?.id as string;
        if (!id) return { content: [{ type: 'text', text: 'Error: id is required' }] };
        
        const group = getGroupById(id);
        if (!group) return { content: [{ type: 'text', text: `Group not found: ${id}` }] };
        
        return { content: [{ type: 'text', text: JSON.stringify(group, null, 2) }] };
      }
      
      case 'search_groups': {
        const query = args?.query as string;
        const limit = (args?.limit as number) || 50;
        if (!query) return { content: [{ type: 'text', text: 'Error: query is required' }] };
        
        const results = searchGroups(query, limit);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      case 'list_groups': {
        const limit = (args?.limit as number) || 100;
        const offset = (args?.offset as number) || 0;
        
        const results = listGroups(limit, offset);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      case 'get_group_techniques': {
        const groupId = args?.group_id as string;
        if (!groupId) return { content: [{ type: 'text', text: 'Error: group_id is required' }] };
        
        const techniques = getGroupTechniques(groupId);
        return { content: [{ type: 'text', text: JSON.stringify(techniques, null, 2) }] };
      }
      
      // Software tools
      case 'get_software': {
        const id = args?.id as string;
        if (!id) return { content: [{ type: 'text', text: 'Error: id is required' }] };
        
        const software = getSoftwareById(id);
        if (!software) return { content: [{ type: 'text', text: `Software not found: ${id}` }] };
        
        return { content: [{ type: 'text', text: JSON.stringify(software, null, 2) }] };
      }
      
      case 'search_software': {
        const query = args?.query as string;
        const limit = (args?.limit as number) || 50;
        if (!query) return { content: [{ type: 'text', text: 'Error: query is required' }] };
        
        const results = searchSoftware(query, limit);
        return { content: [{ type: 'text', text: JSON.stringify(results, null, 2) }] };
      }
      
      // Mitigation and data source tools
      case 'get_mitigations': {
        const techniqueId = args?.technique_id as string;
        if (!techniqueId) return { content: [{ type: 'text', text: 'Error: technique_id is required' }] };
        
        const mitigations = getMitigationsForTechnique(techniqueId);
        return { content: [{ type: 'text', text: JSON.stringify(mitigations, null, 2) }] };
      }
      
      case 'get_data_sources': {
        const techniqueId = args?.technique_id as string;
        if (!techniqueId) return { content: [{ type: 'text', text: 'Error: technique_id is required' }] };
        
        const dataSources = getDataSourcesForTechnique(techniqueId);
        return { content: [{ type: 'text', text: JSON.stringify(dataSources, null, 2) }] };
      }
      
      // Navigator layer generation
      case 'generate_layer': {
        const techniques = args?.techniques as CoverageInput[];
        const layerName = args?.name as string;
        const description = args?.description as string | undefined;
        
        if (!techniques || !layerName) {
          return { content: [{ type: 'text', text: 'Error: techniques and name are required' }] };
        }
        
        const options: LayerOptions = { name: layerName, description };
        const layer = generateLayer(techniques, options);
        return { content: [{ type: 'text', text: JSON.stringify(layer, null, 2) }] };
      }
      
      case 'generate_coverage_layer': {
        const coveredIds = args?.covered_ids as string[];
        const layerName = args?.name as string;
        const description = args?.description as string | undefined;
        
        if (!coveredIds || !layerName) {
          return { content: [{ type: 'text', text: 'Error: covered_ids and name are required' }] };
        }
        
        const options: LayerOptions = { name: layerName, description };
        const layer = generateCoverageLayer(coveredIds, options);
        return { content: [{ type: 'text', text: JSON.stringify(layer, null, 2) }] };
      }
      
      case 'generate_group_layer': {
        const groupId = args?.group_id as string;
        const layerName = args?.name as string;
        
        if (!groupId || !layerName) {
          return { content: [{ type: 'text', text: 'Error: group_id and name are required' }] };
        }
        
        const options: LayerOptions = { name: layerName };
        const layer = generateGroupLayer(groupId, options);
        return { content: [{ type: 'text', text: JSON.stringify(layer, null, 2) }] };
      }
      
      case 'generate_gap_layer': {
        const coveredIds = args?.covered_ids as string[];
        const targetIds = args?.target_ids as string[];
        const layerName = args?.name as string;
        
        if (!coveredIds || !targetIds || !layerName) {
          return { content: [{ type: 'text', text: 'Error: covered_ids, target_ids, and name are required' }] };
        }
        
        const options: LayerOptions = { name: layerName };
        const layer = generateGapLayer(coveredIds, targetIds, options);
        return { content: [{ type: 'text', text: JSON.stringify(layer, null, 2) }] };
      }
      
      // Analysis tools
      case 'analyze_coverage': {
        const coveredIds = args?.covered_ids as string[];
        if (!coveredIds) return { content: [{ type: 'text', text: 'Error: covered_ids is required' }] };
        
        const stats = analyzeCoverage(coveredIds);
        return { content: [{ type: 'text', text: JSON.stringify(stats, null, 2) }] };
      }
      
      case 'find_group_gaps': {
        const groupId = args?.group_id as string;
        const coveredIds = args?.covered_ids as string[];
        
        if (!groupId || !coveredIds) {
          return { content: [{ type: 'text', text: 'Error: group_id and covered_ids are required' }] };
        }
        
        const gaps = findGroupGaps(groupId, coveredIds);
        return { content: [{ type: 'text', text: JSON.stringify(gaps, null, 2) }] };
      }
      
      case 'get_all_technique_ids': {
        const ids = getAllTechniqueIds();
        return { content: [{ type: 'text', text: JSON.stringify(ids, null, 2) }] };
      }
      
      // Admin tools
      case 'get_stats': {
        const stats = getStats();
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({ ...stats, db_path: getDbPath() }, null, 2),
          }],
        };
      }
      
      case 'rebuild_index': {
        console.error('[mitre-attack-mcp] Rebuilding index...');
        const result = await parseAndIndexBundle(ATTACK_DOMAIN, true);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({
              message: 'Index rebuilt successfully',
              ...result,
              db_path: getDbPath(),
            }, null, 2),
          }],
        };
      }
      
      // ============================================
      // EFFICIENT / LIGHTWEIGHT TOOL HANDLERS
      // ============================================
      case 'get_technique_ids_by_tactic': {
        const tactic = args?.tactic as string;
        if (!tactic) return { content: [{ type: 'text', text: 'Error: tactic is required' }] };
        
        // Use fast denormalized lookup
        const ids = fastGetTechniqueIdsByTactic(tactic);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({ count: ids.length, technique_ids: ids }),
          }],
        };
      }
      
      case 'get_technique_ids_by_platform': {
        const platform = args?.platform as string;
        if (!platform) return { content: [{ type: 'text', text: 'Error: platform is required' }] };
        
        // Use fast denormalized lookup
        const ids = fastGetTechniqueIdsByPlatform(platform);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({ count: ids.length, technique_ids: ids }),
          }],
        };
      }
      
      case 'quick_coverage_check': {
        const groupId = args?.group_id as string;
        const coveredIds = args?.covered_ids as string[];
        
        if (!groupId || !coveredIds) {
          return { content: [{ type: 'text', text: 'Error: group_id and covered_ids are required' }] };
        }
        
        const result = quickCoverageCheck(groupId, coveredIds);
        return { content: [{ type: 'text', text: JSON.stringify(result) }] };
      }
      
      case 'batch_coverage_check': {
        const groupIds = args?.group_ids as string[];
        const coveredIds = args?.covered_ids as string[];
        
        if (!groupIds || !coveredIds) {
          return { content: [{ type: 'text', text: 'Error: group_ids and covered_ids are required' }] };
        }
        
        const results = batchCoverageCheck(groupIds, coveredIds);
        return { content: [{ type: 'text', text: JSON.stringify(results) }] };
      }
      
      case 'get_common_groups': {
        const groups = getCommonGroups();
        return { content: [{ type: 'text', text: JSON.stringify(groups) }] };
      }
      
      default:
        return { content: [{ type: 'text', text: `Unknown tool: ${name}` }] };
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { content: [{ type: 'text', text: `Error: ${message}` }] };
  }
});

// Main entry point
async function main() {
  await autoIndex();
  
  const transport = new StdioServerTransport();
  await server.connect(transport);
  
  console.error('[mitre-attack-mcp] Server started');
}

main().catch((error) => {
  console.error('[mitre-attack-mcp] Fatal error:', error);
  process.exit(1);
});
