/**
 * runner.js — APT Framework Test Harness
 *
 * Runs all translation and conflict-detection scenarios against the real
 * TranslationPipeline.translate() method, captures actual outputs, actual
 * latency (via performance.now()), and pass/fail against independently-derived
 * expected outputs.
 *
 * Usage: node test-scenarios/runner.js
 * Output: test-scenarios/results.json
 */

const { performance } = require('perf_hooks');
// Make performance available globally for engine.js
global.performance = performance;

const path = require('path');
const fs = require('fs');
const {
  TranslationPipeline,
  PSLParser,
  PolicyValidator
} = require(path.join(__dirname, '..', 'engine.js'));
const { SCENARIOS } = require('./scenarios.js');
const { CONFLICT_SCENARIOS } = require('./conflict-scenarios.js');

const LATENCY_RUNS = 25;  // Number of runs for latency measurement

// ---- Structural Check Functions ----

function checkAWS(result, expected) {
  if (expected === null) {
    return { pass: result.aws === null, details: result.aws === null ? 'Correctly null' : 'Expected null but got output' };
  }
  const aws = result.aws;
  if (!aws) return { pass: false, details: 'AWS output is null/undefined' };

  const failures = [];

  if (expected.hasVersion2012 && aws.Version !== '2012-10-17') {
    failures.push(`Version: expected '2012-10-17', got '${aws.Version}'`);
  }

  if (expected.statementCount !== undefined) {
    const actual = aws.Statement ? aws.Statement.length : 0;
    if (actual !== expected.statementCount) {
      failures.push(`Statement count: expected ${expected.statementCount}, got ${actual}`);
    }
  }

  if (expected.hasAllowStatement !== undefined) {
    const hasAllow = aws.Statement && aws.Statement.some(s => s.Effect === 'Allow');
    if (hasAllow !== expected.hasAllowStatement) {
      failures.push(`Allow statement: expected ${expected.hasAllowStatement}, got ${hasAllow}`);
    }
  }

  if (expected.hasDenyStatement !== undefined) {
    const hasDeny = aws.Statement && aws.Statement.some(s => s.Effect === 'Deny');
    if (hasDeny !== expected.hasDenyStatement) {
      failures.push(`Deny statement: expected ${expected.hasDenyStatement}, got ${hasDeny}`);
    }
  }

  if (expected.actionsAreArrays) {
    const allArrays = aws.Statement && aws.Statement.every(s => Array.isArray(s.Action));
    if (!allArrays) {
      failures.push('Actions are not all arrays (IAM spec requires Action to be string or array)');
    }
  }

  if (expected.resourcesPresent) {
    const allHaveRes = aws.Statement && aws.Statement.every(s => s.Resource !== undefined && s.Resource !== null);
    if (!allHaveRes) {
      failures.push('Not all statements have Resource field');
    }
  }

  if (expected.hasIpCondition !== undefined) {
    const hasIp = aws.Statement && aws.Statement.some(s =>
      s.Condition && s.Condition.IpAddress
    );
    if (hasIp !== expected.hasIpCondition) {
      failures.push(`IP condition: expected ${expected.hasIpCondition}, got ${hasIp}`);
    }
  }

  if (expected.hasMfaCondition !== undefined) {
    const hasMfa = aws.Statement && aws.Statement.some(s =>
      s.Condition && s.Condition.Bool && s.Condition.Bool['aws:MultiFactorAuthPresent']
    );
    if (hasMfa !== expected.hasMfaCondition) {
      failures.push(`MFA condition: expected ${expected.hasMfaCondition}, got ${hasMfa}`);
    }
  }

  return {
    pass: failures.length === 0,
    details: failures.length === 0 ? 'All AWS checks passed' : failures.join('; ')
  };
}

function checkAzure(result, expected) {
  if (expected === null) {
    return { pass: result.azure === null, details: result.azure === null ? 'Correctly null' : 'Expected null but got output' };
  }
  const az = result.azure;
  if (!az) return { pass: false, details: 'Azure output is null/undefined' };

  const failures = [];

  if (expected.hasDisplayName && !(az.properties && az.properties.displayName)) {
    failures.push('Missing properties.displayName');
  }

  if (expected.hasPolicyRule && !(az.properties && az.properties.policyRule)) {
    failures.push('Missing properties.policyRule');
  }

  if (expected.hasEffect && !(az.properties && az.properties.policyRule && az.properties.policyRule.then && az.properties.policyRule.then.effect)) {
    failures.push('Missing policyRule.then.effect');
  }

  return {
    pass: failures.length === 0,
    details: failures.length === 0 ? 'All Azure checks passed' : failures.join('; ')
  };
}

function checkIptables(result, expected) {
  if (expected === null) {
    return { pass: result.iptables === null, details: result.iptables === null ? 'Correctly null' : 'Expected null but got output' };
  }
  const ipt = result.iptables;
  if (!ipt) return { pass: false, details: 'iptables output is null/undefined' };

  const failures = [];
  const lines = ipt.split('\n');

  if (expected.hasFilterTable && !lines.some(l => l.trim() === '*filter')) {
    failures.push('Missing *filter table declaration');
  }

  if (expected.hasCommit && !lines.some(l => l.trim() === 'COMMIT')) {
    failures.push('Missing COMMIT statement');
  }

  if (expected.hasInputChain && !lines.some(l => l.includes('-A INPUT'))) {
    failures.push('No -A INPUT rules found');
  }

  if (expected.hasSourceIp !== undefined) {
    const hasSrc = lines.some(l => l.includes('-s '));
    if (hasSrc !== expected.hasSourceIp) {
      failures.push(`Source IP (-s): expected ${expected.hasSourceIp}, got ${hasSrc}`);
    }
  }

  if (expected.hasProtocolAndPort) {
    const hasProto = lines.some(l => l.includes('-p '));
    if (!hasProto) {
      failures.push('No protocol specification (-p) found');
    }
  }

  return {
    pass: failures.length === 0,
    details: failures.length === 0 ? 'All iptables checks passed' : failures.join('; ')
  };
}

// ---- Run Translation Scenarios ----

function runTranslationScenarios() {
  console.log('=== TRANSLATION SCENARIOS ===\n');
  const results = [];

  for (const scenario of SCENARIOS) {
    // Reset pipeline state
    TranslationPipeline.auditLog = [];
    TranslationPipeline.translationCount = 0;
    TranslationPipeline.totalConflicts = 0;
    TranslationPipeline.latencies = [];

    console.log(`[${scenario.id}] ${scenario.description}`);

    // --- Correctness run (single execution) ---
    const result = TranslationPipeline.translate(scenario.psl);

    let awsCheck, azureCheck, iptablesCheck;
    let overallPass;

    if (scenario.expectParseFailure) {
      // For scenarios that should fail parsing
      overallPass = !result.success;
      awsCheck = { pass: result.aws === null, details: result.aws === null ? 'Correctly null (parse failure)' : 'Should be null' };
      azureCheck = { pass: result.azure === null, details: result.azure === null ? 'Correctly null (parse failure)' : 'Should be null' };
      iptablesCheck = { pass: result.iptables === null, details: result.iptables === null ? 'Correctly null (parse failure)' : 'Should be null' };
      if (!overallPass) {
        console.log(`  ✗ FAIL — Expected parse failure but got success`);
      } else {
        console.log(`  ✓ PASS — Correctly failed parsing: ${result.errors ? result.errors.join('; ') : 'unknown'}`);
      }
    } else {
      awsCheck = checkAWS(result, scenario.expectedChecks.aws);
      azureCheck = checkAzure(result, scenario.expectedChecks.azure);
      iptablesCheck = checkIptables(result, scenario.expectedChecks.iptables);

      // Check conflict count
      const conflictsMatch = result.conflicts.length >= scenario.expectedConflicts;

      overallPass = result.success && awsCheck.pass && azureCheck.pass && iptablesCheck.pass && conflictsMatch;

      const status = overallPass ? '✓ PASS' : '✗ FAIL';
      console.log(`  ${status}`);
      if (!awsCheck.pass) console.log(`    AWS: ${awsCheck.details}`);
      if (!azureCheck.pass) console.log(`    Azure: ${azureCheck.details}`);
      if (!iptablesCheck.pass) console.log(`    iptables: ${iptablesCheck.details}`);
      if (!conflictsMatch) console.log(`    Conflicts: expected >=${scenario.expectedConflicts}, got ${result.conflicts.length}`);
    }

    // --- Latency runs (multiple executions) ---
    const latencies = [];
    const stageTimesAccum = { parse: [], resolve: [], detect: [], generate: [], validate: [] };

    for (let i = 0; i < LATENCY_RUNS; i++) {
      TranslationPipeline.auditLog = [];
      TranslationPipeline.translationCount = 0;
      TranslationPipeline.totalConflicts = 0;
      TranslationPipeline.latencies = [];

      const lr = TranslationPipeline.translate(scenario.psl);
      latencies.push(lr.latencyMs);
      if (lr.stageTimes) {
        for (const stage of Object.keys(stageTimesAccum)) {
          if (lr.stageTimes[stage] !== undefined) {
            stageTimesAccum[stage].push(lr.stageTimes[stage]);
          }
        }
      }
    }

    const meanLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
    const sdLatency = Math.sqrt(latencies.reduce((a, b) => a + (b - meanLatency) ** 2, 0) / latencies.length);

    const stageMeans = {};
    const stageSDs = {};
    for (const stage of Object.keys(stageTimesAccum)) {
      const vals = stageTimesAccum[stage];
      if (vals.length > 0) {
        const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
        const sd = Math.sqrt(vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length);
        stageMeans[stage] = mean;
        stageSDs[stage] = sd;
      }
    }

    console.log(`  Latency: ${meanLatency.toFixed(3)} ms (SD=${sdLatency.toFixed(3)} ms) over ${LATENCY_RUNS} runs`);

    results.push({
      id: scenario.id,
      category: scenario.category,
      description: scenario.description,
      pass: overallPass,
      awsCheck: awsCheck,
      azureCheck: azureCheck,
      iptablesCheck: iptablesCheck,
      conflictsExpected: scenario.expectedConflicts,
      conflictsActual: result.conflicts.length,
      conflictTypes: result.conflicts.map(c => c.type),
      expectParseFailure: scenario.expectParseFailure || false,
      pipelineSuccess: result.success,
      latency: {
        mean_ms: parseFloat(meanLatency.toFixed(4)),
        sd_ms: parseFloat(sdLatency.toFixed(4)),
        runs: LATENCY_RUNS
      },
      stageLatency: {
        means: Object.fromEntries(Object.entries(stageMeans).map(([k, v]) => [k, parseFloat(v.toFixed(4))])),
        sds: Object.fromEntries(Object.entries(stageSDs).map(([k, v]) => [k, parseFloat(v.toFixed(4))]))
      }
    });
  }

  return results;
}

// ---- Run Conflict Detection Scenarios ----

function runConflictScenarios() {
  console.log('\n=== CONFLICT DETECTION SCENARIOS ===\n');
  const results = [];

  for (const scenario of CONFLICT_SCENARIOS) {
    TranslationPipeline.auditLog = [];
    TranslationPipeline.translationCount = 0;
    TranslationPipeline.totalConflicts = 0;
    TranslationPipeline.latencies = [];

    console.log(`[${scenario.id}] ${scenario.description}`);

    const result = TranslationPipeline.translate(scenario.psl);
    const detectedTypes = result.conflicts.map(c => c.type);
    const expectedTypes = scenario.expectedDetection.types;

    // Check if all expected types are present
    const allExpectedFound = expectedTypes.every(t => detectedTypes.includes(t));
    const countMatch = result.conflicts.length >= scenario.expectedDetection.totalConflicts;
    const detected = allExpectedFound && countMatch;

    const status = detected ? '✓ DETECTED' : '✗ MISSED';
    console.log(`  ${status} — Expected: ${expectedTypes.join(', ')} (${scenario.expectedDetection.totalConflicts}), Got: ${detectedTypes.join(', ') || 'none'} (${result.conflicts.length})`);

    results.push({
      id: scenario.id,
      type: scenario.type,
      description: scenario.description,
      expectedTypes: expectedTypes,
      expectedCount: scenario.expectedDetection.totalConflicts,
      actualTypes: detectedTypes,
      actualCount: result.conflicts.length,
      detected: detected,
      conflictDetails: result.conflicts.map(c => ({ type: c.type, severity: c.severity, message: c.message }))
    });
  }

  return results;
}

// ---- Main ----

function main() {
  console.log('APT SecureCloud — Test Harness');
  console.log('==============================\n');

  const translationResults = runTranslationScenarios();
  const conflictResults = runConflictScenarios();

  // ---- Compute Summary Statistics ----
  const totalScenarios = translationResults.length;
  const passed = translationResults.filter(r => r.pass).length;
  const failed = translationResults.filter(r => !r.pass).length;
  const accuracy = ((passed / totalScenarios) * 100).toFixed(1);

  const allLatencies = translationResults.map(r => r.latency.mean_ms);
  const overallMeanLatency = allLatencies.reduce((a, b) => a + b, 0) / allLatencies.length;
  const overallSdLatency = Math.sqrt(allLatencies.reduce((a, b) => a + (b - overallMeanLatency) ** 2, 0) / allLatencies.length);

  // Aggregate stage latencies
  const stageNames = ['parse', 'resolve', 'detect', 'generate', 'validate'];
  const aggregateStages = {};
  for (const stage of stageNames) {
    const vals = translationResults.map(r => r.stageLatency.means[stage]).filter(v => v !== undefined);
    if (vals.length > 0) {
      const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
      const sd = Math.sqrt(vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length);
      aggregateStages[stage] = { mean: parseFloat(mean.toFixed(4)), sd: parseFloat(sd.toFixed(4)) };
    }
  }

  const totalConflictCases = conflictResults.length;
  const detectedCases = conflictResults.filter(r => r.detected).length;
  const missedCases = conflictResults.filter(r => !r.detected).length;
  const detectionRate = ((detectedCases / totalConflictCases) * 100).toFixed(1);

  // Category breakdown
  const categories = [...new Set(translationResults.map(r => r.category))];
  const categoryBreakdown = categories.map(cat => {
    const catResults = translationResults.filter(r => r.category === cat);
    return {
      category: cat,
      total: catResults.length,
      passed: catResults.filter(r => r.pass).length,
      accuracy: ((catResults.filter(r => r.pass).length / catResults.length) * 100).toFixed(1)
    };
  });

  // Conflict type breakdown
  const conflictTypeBreakdown = {};
  for (const r of conflictResults) {
    if (!conflictTypeBreakdown[r.type]) {
      conflictTypeBreakdown[r.type] = { total: 0, detected: 0 };
    }
    conflictTypeBreakdown[r.type].total++;
    if (r.detected) conflictTypeBreakdown[r.type].detected++;
  }

  console.log('\n==============================');
  console.log('SUMMARY');
  console.log('==============================');
  console.log(`Translation Accuracy: ${passed}/${totalScenarios} = ${accuracy}%`);
  console.log(`Conflict Detection Rate: ${detectedCases}/${totalConflictCases} = ${detectionRate}%`);
  console.log(`Mean Pipeline Latency: ${overallMeanLatency.toFixed(3)} ms (SD=${overallSdLatency.toFixed(3)} ms)`);
  console.log('\nCategory Breakdown:');
  for (const cb of categoryBreakdown) {
    console.log(`  ${cb.category}: ${cb.passed}/${cb.total} (${cb.accuracy}%)`);
  }
  console.log('\nConflict Type Breakdown:');
  for (const [type, data] of Object.entries(conflictTypeBreakdown)) {
    console.log(`  ${type}: ${data.detected}/${data.total} (${((data.detected/data.total)*100).toFixed(0)}%)`);
  }

  // ---- Write results.json ----
  const output = {
    metadata: {
      timestamp: new Date().toISOString(),
      latencyRuns: LATENCY_RUNS,
      correctnessRuns: 1,
      engine: 'TranslationPipeline (engine.js)',
      platform: process.platform,
      nodeVersion: process.version
    },
    summary: {
      translationScenarios: totalScenarios,
      passed: passed,
      failed: failed,
      accuracy: parseFloat(accuracy),
      conflictCases: totalConflictCases,
      conflictsDetected: detectedCases,
      conflictsMissed: missedCases,
      detectionRate: parseFloat(detectionRate),
      latency: {
        mean_ms: parseFloat(overallMeanLatency.toFixed(4)),
        sd_ms: parseFloat(overallSdLatency.toFixed(4))
      },
      stageLatency: aggregateStages,
      categoryBreakdown: categoryBreakdown,
      conflictTypeBreakdown: conflictTypeBreakdown
    },
    translationResults: translationResults,
    conflictResults: conflictResults
  };

  const outPath = path.join(__dirname, 'results.json');
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2));
  console.log(`\nResults written to: ${outPath}`);
}

main();
