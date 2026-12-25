/**
 * adversarial-negatives.js — Precision-Testing Negative Cases
 *
 * 15 policies that are structurally near-miss patterns for the three
 * detector categories (shadow, conflict, overpermissive).
 * 
 * EXPECTED OUTCOME FOR EVERY CASE: ZERO conflicts detected.
 * These expected outcomes were written BEFORE running the pipeline.
 *
 * Data provenance: researcher-constructed (same author as implementation).
 * Labeled separately from externally-adapted Table 4.9 scenarios.
 */

const ADVERSARIAL_NEGATIVES = [

  // ============ SHADOW NEAR-MISSES ============

  {
    id: 'NEG-S1',
    category: 'Shadow',
    description: 'Same operation, different effects (allow vs deny) — not a shadow.',
    psl: `policy:
  id: pol-neg-s1
  name: Allow and Deny Read - Not a Shadow
  version: '1.0'
  subjects:
    - role: analyst
  resources:
    - type: database
      name: production-db
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:read
  conditions: {}`,
    detectOptions: { detectShadow: true, detectConflict: false, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-S2',
    category: 'Shadow',
    description: 'Same effect but DIFFERENT operations — not a shadow.',
    psl: `policy:
  id: pol-neg-s2
  name: Allow Read and Write - Different Ops
  version: '1.0'
  subjects:
    - role: analyst
  resources:
    - type: database
      name: production-db
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
  conditions: {}`,
    detectOptions: { detectShadow: true, detectConflict: false, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-S3',
    category: 'Shadow',
    description: 'Three distinct operations all with allow — no duplicates.',
    psl: `policy:
  id: pol-neg-s3
  name: Multiple Distinct Allows
  version: '1.0'
  subjects:
    - role: admin
  resources:
    - type: storage
      name: project-bucket
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
        - data:list
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: true, detectConflict: false, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-S4',
    category: 'Shadow',
    description: 'Allow one op and deny a different op — no shadow possible.',
    psl: `policy:
  id: pol-neg-s4
  name: Allow Read Deny Write - No Shadow
  version: '1.0'
  subjects:
    - role: reader
  resources:
    - type: storage
      name: archive-bucket
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:write
  conditions: {}`,
    detectOptions: { detectShadow: true, detectConflict: false, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-S5',
    category: 'Shadow',
    description: 'Deny two different operations — neither shadows the other.',
    psl: `policy:
  id: pol-neg-s5
  name: Deny Delete and Terminate
  version: '1.0'
  subjects:
    - role: restricted
  resources:
    - type: compute
      name: production-cluster
  actions:
    - effect: deny
      operations:
        - compute:terminate
        - data:delete
  conditions: {}`,
    detectOptions: { detectShadow: true, detectConflict: false, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },


  // ============ CONFLICT NEAR-MISSES ============

  {
    id: 'NEG-C1',
    category: 'Conflict',
    description: 'Allow data:read, deny data:write — different operations, no conflict.',
    psl: `policy:
  id: pol-neg-c1
  name: Read Allowed Write Denied - Different Ops
  version: '1.0'
  subjects:
    - role: viewer
  resources:
    - type: database
      name: reporting-db
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:write
  conditions: {}`,
    detectOptions: { detectShadow: false, detectConflict: true, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-C2',
    category: 'Conflict',
    description: 'Allow compute:start, deny compute:terminate — complementary, not conflicting.',
    psl: `policy:
  id: pol-neg-c2
  name: Start Allowed Terminate Denied
  version: '1.0'
  subjects:
    - role: operator
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:start
    - effect: deny
      operations:
        - compute:terminate
  conditions: {}`,
    detectOptions: { detectShadow: false, detectConflict: true, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-C3',
    category: 'Conflict',
    description: 'Allow data:read and data:list, deny data:delete — all different ops.',
    psl: `policy:
  id: pol-neg-c3
  name: Read-Only with Deny Delete
  version: '1.0'
  subjects:
    - role: auditor
  resources:
    - type: storage
      name: audit-logs
  actions:
    - effect: allow
      operations:
        - data:read
        - data:list
    - effect: deny
      operations:
        - data:delete
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: false, detectConflict: true, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-C4',
    category: 'Conflict',
    description: 'All operations same effect (allow) — cannot conflict with itself.',
    psl: `policy:
  id: pol-neg-c4
  name: All Allow No Conflict
  version: '1.0'
  subjects:
    - role: editor
  resources:
    - type: storage
      name: shared-drive
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
        - data:list
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: false, detectConflict: true, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-C5',
    category: 'Conflict',
    description: 'All operations denied — uniform effect, no conflict.',
    psl: `policy:
  id: pol-neg-c5
  name: All Deny No Conflict
  version: '1.0'
  subjects:
    - role: suspended
  resources:
    - type: database
      name: customer-db
  actions:
    - effect: deny
      operations:
        - data:read
        - data:write
        - data:delete
  conditions: {}`,
    detectOptions: { detectShadow: false, detectConflict: true, detectOverperm: false },
    expectedConflicts: 0,
    expectedTypes: []
  },


  // ============ OVERPERMISSIVE NEAR-MISSES ============

  {
    id: 'NEG-O1',
    category: 'Overpermissive',
    description: 'Destructive op (data:delete) WITH MFA — should NOT be flagged.',
    psl: `policy:
  id: pol-neg-o1
  name: Delete With MFA
  version: '1.0'
  subjects:
    - role: cleaner
  resources:
    - type: storage
      name: temp-bucket
  actions:
    - effect: allow
      operations:
        - data:delete
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: false, detectConflict: false, detectOverperm: true },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-O2',
    category: 'Overpermissive',
    description: 'Write op with MFA enforced — should NOT be flagged.',
    psl: `policy:
  id: pol-neg-o2
  name: Write With MFA
  version: '1.0'
  subjects:
    - role: contributor
  resources:
    - type: database
      name: staging-db
  actions:
    - effect: allow
      operations:
        - data:write
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: false, detectConflict: false, detectOverperm: true },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-O3',
    category: 'Overpermissive',
    description: 'Large explicit action list (no wildcard) with MFA — should NOT be flagged.',
    psl: `policy:
  id: pol-neg-o3
  name: Explicit Enum With MFA
  version: '1.0'
  subjects:
    - role: power-user
  resources:
    - type: storage
      name: main-bucket
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
        - data:list
        - data:delete
  conditions:
    mfa_required: true`,
    detectOptions: { detectShadow: false, detectConflict: false, detectOverperm: true },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-O4',
    category: 'Overpermissive',
    description: 'Read-only operations without MFA — non-destructive, should NOT be flagged.',
    psl: `policy:
  id: pol-neg-o4
  name: Read Only No MFA
  version: '1.0'
  subjects:
    - role: viewer
  resources:
    - type: database
      name: public-reports
  actions:
    - effect: allow
      operations:
        - data:read
        - data:list
  conditions: {}`,
    detectOptions: { detectShadow: false, detectConflict: false, detectOverperm: true },
    expectedConflicts: 0,
    expectedTypes: []
  },

  {
    id: 'NEG-O5',
    category: 'Overpermissive',
    description: 'Deny effect with wildcard — deny rules should NEVER trigger overpermissive.',
    psl: `policy:
  id: pol-neg-o5
  name: Deny Wildcard Not Overpermissive
  version: '1.0'
  subjects:
    - role: restricted
  resources:
    - type: compute
      name: production-servers
  actions:
    - effect: deny
      operations:
        - compute:*
  conditions: {}`,
    detectOptions: { detectShadow: false, detectConflict: false, detectOverperm: true },
    expectedConflicts: 0,
    expectedTypes: []
  },

];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { ADVERSARIAL_NEGATIVES };
}
