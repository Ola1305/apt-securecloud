/**
 * diagnose.js — Debug PSL parser output
 */
const path = require('path');
const { PSLParser, SemanticResolver, ConflictDetector, TranslationPipeline } = require(path.join(__dirname, '..', 'engine.js'));

const { performance } = require('perf_hooks');
global.performance = performance;

const psl = `policy:
  id: pol-test
  name: Test Policy
  version: '1.0'
  subjects:
    - role: admin
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:write
  conditions:
    source_ip:
      - 10.0.0.0/8
    mfa_required: true`;

console.log('=== RAW AST ===');
const ast = PSLParser.parse(psl);
console.log(JSON.stringify(ast, null, 2));

console.log('\n=== VALIDATION ===');
const val = PSLParser.validate(ast);
console.log(JSON.stringify(val, null, 2));

console.log('\n=== RESOLVED ===');
const resolved = SemanticResolver.resolve(ast);
console.log(JSON.stringify(resolved, null, 2));

console.log('\n=== FULL PIPELINE ===');
const result = TranslationPipeline.translate(psl);
console.log('success:', result.success);
console.log('aws:', result.aws ? 'generated' : 'NULL');
console.log('azure:', result.azure ? 'generated' : 'NULL');
console.log('iptables:', result.iptables ? 'generated' : 'NULL');
console.log('conflicts:', result.conflicts.length);
console.log('errors:', result.errors || 'none');
if (result.aws) console.log('\nAWS:\n', JSON.stringify(result.aws, null, 2));
