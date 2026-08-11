/**
 * conflict-scenarios.js — Conflict Detection Test Cases
 *
 * Each case defines a PSL policy that should trigger specific conflict types.
 * Expected outcomes are derived from the conflict detection logic documented in
 * engine.js ConflictDetector (lines 252-327):
 *   - SHADOW: same effect + same operation in two rules
 *   - CONFLICT: same operation, opposing effects (allow vs deny)
 *   - OVERPERMISSIVE: allow + wildcard, or allow + destructive op without MFA
 */

const CONFLICT_SCENARIOS = [

  // ==================== SHADOW POLICIES ====================

  {
    id: 'CONF-S1',
    type: 'Shadow',
    description: 'Duplicate allow-read rule on same resource',
    psl: `policy:
  id: pol-conf-s1
  name: Duplicate Allow Read
  version: '1.0'
  subjects:
    - role: analyst
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
        - data:read`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['SHADOW'],
      detected: true
    }
  },

  {
    id: 'CONF-S2',
    type: 'Shadow',
    description: 'Redundant deny rule after identical deny',
    psl: `policy:
  id: pol-conf-s2
  name: Redundant Deny
  version: '1.0'
  subjects:
    - role: external
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: deny
      operations:
        - data:delete
        - data:delete`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['SHADOW'],
      detected: true
    }
  },

  {
    id: 'CONF-S3',
    type: 'Shadow',
    description: 'Identical network allow rule duplicated',
    psl: `policy:
  id: pol-conf-s3
  name: Duplicate Network Allow
  version: '1.0'
  subjects:
    - role: service
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
        - api:invoke
  conditions:
    mfa_required: true`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['SHADOW'],
      detected: true
    }
  },

  // ==================== CONFLICTING RULES ====================

  {
    id: 'CONF-C1',
    type: 'Conflict',
    description: 'Allow and deny same data:read operation',
    psl: `policy:
  id: pol-conf-c1
  name: Contradictory Data Read
  version: '1.0'
  subjects:
    - role: user
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:read`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['CONFLICT'],
      detected: true
    }
  },

  {
    id: 'CONF-C2',
    type: 'Conflict',
    description: 'Allow and deny same compute:start operation',
    psl: `policy:
  id: pol-conf-c2
  name: Contradictory Compute Start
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
        - compute:start`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['CONFLICT'],
      detected: true
    }
  },

  {
    id: 'CONF-C3',
    type: 'Conflict',
    description: 'Allow and deny same api:invoke action',
    psl: `policy:
  id: pol-conf-c3
  name: Contradictory API Invoke
  version: '1.0'
  subjects:
    - role: client
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
    - effect: deny
      operations:
        - api:invoke`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['CONFLICT'],
      detected: true
    }
  },

  // ==================== OVERPERMISSIVE RULES ====================

  {
    id: 'CONF-O1',
    type: 'Overpermissive',
    description: 'Wildcard (*) action grant without any conditions',
    psl: `policy:
  id: pol-conf-o1
  name: Wildcard Access
  version: '1.0'
  subjects:
    - role: admin
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:*`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['OVERPERMISSIVE'],
      detected: true
    }
  },

  {
    id: 'CONF-O2',
    type: 'Overpermissive',
    description: 'Delete permission without MFA requirement',
    psl: `policy:
  id: pol-conf-o2
  name: Delete Without MFA
  version: '1.0'
  subjects:
    - role: cleaner
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:delete`,
    expectedDetection: {
      totalConflicts: 1,
      types: ['OVERPERMISSIVE'],
      detected: true
    }
  },

  {
    id: 'CONF-O3',
    type: 'Overpermissive',
    description: 'Terminate permission without MFA — partial condition overlap (MFA present but false)',
    psl: `policy:
  id: pol-conf-o3
  name: Terminate Without Effective MFA
  version: '1.0'
  subjects:
    - role: operator
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:terminate
  conditions:
    mfa_required: false
    source_ip:
      - 10.0.0.0/8`,
    // mfa_required is false, so the engine should still flag this as overpermissive
    // because destructive op (terminate) is allowed without MFA enforcement.
    // The engine checks: conditions.mfa_required must be truthy. 'false' is falsy.
    expectedDetection: {
      totalConflicts: 1,
      types: ['OVERPERMISSIVE'],
      detected: true
    }
  },
];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { CONFLICT_SCENARIOS };
}
