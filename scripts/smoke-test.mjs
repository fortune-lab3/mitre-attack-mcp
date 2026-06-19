#!/usr/bin/env node
// Smoke test: full index + a representative slice of MCP-backed queries.
// Run with: node scripts/smoke-test.mjs

import { parseAndIndexBundle, needsIndexing, needsUpgrade } from '../dist/parser.js';
import {
  initDb, recreateDb, getDbPath, getMetadata,
  getTechniqueById, searchTechniques, listTactics, getTacticById,
  getGroupById, getGroupTechniques, searchGroups, getCommonGroups,
  getSoftwareById, getMitigationsForTechnique, getDataSourcesForTechnique,
  getAllTechniqueIds, getStats,
  fastGetTechniqueIdsByTactic, fastGetTechniqueIdsByPlatform,
  quickCoverageCheck, batchCoverageCheck,
} from '../dist/db.js';
import {
  generateLayer, generateCoverageLayer, generateGroupLayer, generateGapLayer,
  analyzeCoverage, findGroupGaps,
} from '../dist/navigator.js';

const fail = (msg) => { console.error('FAIL:', msg); process.exitCode = 1; };
const pass = (msg) => console.log('  ok  -', msg);

function assert(cond, msg) { cond ? pass(msg) : fail(msg); }
function isV19(version) { return /^19(?:\.\d+)?$/.test(version); }

console.log('--- mitre-attack-mcp smoke test ---');

// Force fresh build using the live/cached v19.x STIX bundle.
recreateDb();
initDb();

console.log('\n[1] Indexing v19.x bundle from cache/network...');
const t0 = Date.now();
const result = await parseAndIndexBundle('enterprise-attack', false);
const elapsed = Date.now() - t0;
console.log(`    indexed in ${elapsed}ms`);
console.log(`    counts:`, result);

console.log('\n[2] Metadata + version detection');
const version = getMetadata('attack_version');
const domain = getMetadata('attack_domain');
console.log(`    version=${version}  domain=${domain}`);
assert(isV19(version), `attack_version metadata is v19.x (got "${version}")`);
assert(domain === 'enterprise-attack', `attack_domain metadata = "enterprise-attack"`);

console.log('\n[3] Stats overview');
const stats = getStats();
console.log(`    techniques=${stats.techniques} subtechniques=${stats.subtechniques} tactics=${stats.tactics} groups=${stats.groups} software=${stats.software} mitigations=${stats.mitigations} data_components=${stats.data_components}`);
assert(stats.tactics === 15, 'tactics count = 15 (v19)');
assert(stats.techniques > 200, 'top-level techniques > 200');
assert(stats.subtechniques > 400, 'sub-techniques > 400');
assert(stats.groups > 100, 'groups > 100');
assert(stats.data_components > 100, 'data_components > 100');
assert(stats.data_sources === stats.data_components, 'data_sources aliases data_components for v19 stats compatibility');

console.log('\n[4] Tactic ordering (Stealth + Defense Impairment in matrix order)');
const tactics = listTactics();
const ordered = tactics.map(t => t.shortname);
console.log('    order:', ordered.join(' -> '));
const expected = [
  'reconnaissance','resource-development','initial-access','execution','persistence',
  'privilege-escalation','stealth','defense-impairment','credential-access','discovery',
  'lateral-movement','collection','command-and-control','exfiltration','impact',
];
const hasAllExpected = expected.every(s => ordered.includes(s));
assert(hasAllExpected, 'all 15 v19 tactic shortnames present');
const stealthIdx = ordered.indexOf('stealth');
const diIdx = ordered.indexOf('defense-impairment');
assert(stealthIdx >= 0 && diIdx === stealthIdx + 1, 'defense-impairment immediately follows stealth in matrix order');
const stealth = getTacticById('stealth');
const di = getTacticById('defense-impairment');
assert(stealth?.id === 'TA0005', 'stealth.id === TA0005');
assert(di?.id === 'TA0112', 'defense-impairment.id === TA0112');

console.log('\n[5] Technique lookup (T1059.001)');
const t = getTechniqueById('T1059.001');
assert(!!t, 'T1059.001 found');
assert(t?.is_subtechnique === true, 'T1059.001 is sub-technique');
assert(t?.parent_id === 'T1059', 'parent_id = T1059');
assert(Array.isArray(t?.tactics) && t.tactics.includes('execution'), 'T1059.001 mapped to execution');

console.log('\n[6] Search (FTS5)');
const matches = searchTechniques('powershell', 5);
assert(matches.length > 0, 'search "powershell" returns results');

console.log('\n[7] Group + relationships (G0016 / APT29)');
const apt29 = getGroupById('G0016');
assert(!!apt29, 'G0016 found');
assert(apt29?.techniques.length > 5, 'APT29 has technique relationships');
const apt29Techs = getGroupTechniques('G0016');
assert(apt29Techs.length === apt29?.techniques.length, 'getGroupTechniques matches group object');

console.log('\n[8] Software (S0154 / Cobalt Strike)');
const sw = getSoftwareById('S0154');
assert(!!sw, 'S0154 found');
assert(sw?.techniques.length > 0, 'Cobalt Strike has technique uses');

console.log('\n[9] Mitigations + data sources for T1059.001');
const mits = getMitigationsForTechnique('T1059.001');
const ds = getDataSourcesForTechnique('T1059.001');
assert(mits.length > 0, 'T1059.001 has mitigations');
assert(ds.length > 0, 'T1059.001 has data sources');

console.log('\n[10] Denormalized fast lookups');
const stealthTechIds = fastGetTechniqueIdsByTactic('stealth');
const diTechIds = fastGetTechniqueIdsByTactic('defense-impairment');
console.log(`    stealth techniques: ${stealthTechIds.length}`);
console.log(`    defense-impairment techniques: ${diTechIds.length}`);
assert(stealthTechIds.length > 0, 'stealth tactic has techniques');
assert(diTechIds.length > 0, 'defense-impairment tactic has techniques');
const winTechIds = fastGetTechniqueIdsByPlatform('Windows');
assert(winTechIds.length > 100, 'Windows platform has > 100 techniques');

console.log('\n[11] Coverage analysis');
const sample = ['T1059.001','T1059.003','T1547.001','T1053.005'];
const cov = analyzeCoverage(sample);
console.log(`    total=${cov.total_techniques} covered=${cov.covered_techniques} pct=${cov.coverage_percentage}%`);
assert(cov.total_techniques > 600, 'analyzeCoverage total_techniques > 600');
assert(cov.by_tactic.stealth !== undefined, 'analyzeCoverage breakdown includes stealth');
assert(cov.by_tactic['defense-impairment'] !== undefined, 'analyzeCoverage breakdown includes defense-impairment');
const normalizedCov = analyzeCoverage(['T1059.001', 't1059.001', 'T9999']);
assert(normalizedCov.covered_techniques === 1, 'analyzeCoverage counts only unique valid covered IDs');

console.log('\n[12] Group gap analysis (APT29)');
const gaps = findGroupGaps('G0016', sample);
const qcc = quickCoverageCheck('G0016', sample);
console.log(`    APT29 gaps: ${gaps.length}, qcc.coverage_percent=${qcc.coverage_percent}%`);
assert(gaps.length > 0, 'APT29 has gaps vs sample coverage');
assert(qcc.group_techniques === apt29Techs.length, 'qcc group_techniques matches');
const batch = batchCoverageCheck(['G0016','G0007'], sample);
assert(batch.length === 2, 'batch coverage returns 2 results');

console.log('\n[13] Navigator layer generation');
const layer = generateLayer(sample.map(id => ({ technique_id: id, score: 100 })), { name: 'smoke layer' });
assert(isV19(layer.versions.attack), `layer.versions.attack is v19.x (got "${layer.versions.attack}")`);
assert(layer.techniques.length === sample.length, 'layer technique count matches input');
assert(layer.filters.platforms.includes('Windows'), 'enterprise layer platform filters include Windows');
assert(!layer.filters.platforms.includes('Android'), 'enterprise layer platform filters exclude Mobile-only platforms');
const covLayer = generateCoverageLayer(sample, { name: 'cov' });
assert(covLayer.techniques.length === getAllTechniqueIds().length, 'coverage layer covers all technique ids');
const normalizedCovLayer = generateCoverageLayer(['T1059.001', 't1059.001', 'T9999'], { name: 'normalized cov' });
assert(normalizedCovLayer.description.startsWith('Coverage: 1/'), 'coverage layer description counts only unique valid covered IDs');
const grpLayer = generateGroupLayer('G0016', { name: 'apt29' });
assert(grpLayer.techniques.length === apt29Techs.length, 'group layer technique count matches APT29');
const gapLayer = generateGapLayer(sample, apt29Techs, { name: 'gap' });
assert(gapLayer.techniques.length === apt29Techs.length, 'gap layer technique count matches target');
const dedupedGapLayer = generateGapLayer(['t1059.001'], ['T1059.001', 't1059.001'], { name: 'deduped gap' });
assert(dedupedGapLayer.techniques.length === 1, 'gap layer deduplicates target technique IDs');

console.log('\n[14] Common groups');
const common = getCommonGroups();
assert(common.length === 20, 'getCommonGroups returns top 20');

console.log('\n[15] Upgrade detection (after fresh v19 index)');
assert(!needsIndexing(), 'needsIndexing() = false after index');
assert(!needsUpgrade('enterprise-attack'), 'needsUpgrade() = false on fresh enterprise v19 index');

console.log('\n[16] Non-enterprise domain sanity (mobile)');
await parseAndIndexBundle('mobile-attack', false);
const mobileStats = getStats();
const mobileTactics = listTactics().map(tactic => tactic.shortname);
console.log(`    mobile version=${mobileStats.version} tactics=${mobileStats.tactics} order=${mobileTactics.join(' -> ')}`);
assert(mobileStats.domain === 'mobile-attack', 'mobile attack_domain metadata = "mobile-attack"');
assert(isV19(mobileStats.version), `mobile attack_version metadata is v19.x (got "${mobileStats.version}")`);
assert(mobileStats.tactics === 14, 'mobile tactics count = 14');
assert(mobileTactics[0] === 'initial-access', 'mobile tactics use STIX matrix order');
assert(mobileTactics.includes('defense-evasion'), 'mobile keeps defense-evasion tactic');
assert(!needsUpgrade('mobile-attack'), 'needsUpgrade() = false on fresh mobile v19 index');
const mobileLayer = generateCoverageLayer([getAllTechniqueIds()[0]], { name: 'mobile cov' });
assert(mobileLayer.domain === 'mobile-attack', 'mobile layer domain = mobile-attack');
assert(mobileLayer.filters.platforms.includes('Android'), 'mobile layer platform filters include Android');
assert(!mobileLayer.filters.platforms.includes('Windows'), 'mobile layer platform filters exclude Enterprise-only platforms');

console.log('\n[17] Restore enterprise index');
await parseAndIndexBundle('enterprise-attack', false);
assert(getMetadata('attack_domain') === 'enterprise-attack', 'restored enterprise index');

if (process.exitCode === 1) {
  console.error('\n*** SMOKE TEST FAILED ***');
} else {
  console.log('\n*** SMOKE TEST PASSED ***');
  console.log(`    db: ${getDbPath()}`);
}
