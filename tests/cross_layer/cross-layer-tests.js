/**
 * cross-layer-tests.js — Cross-Layer IAM-vs-iptables Conflict Detection Suite
 *
 * 12 researcher-authored test cases (6 positive cross-layer conflicts + 6 negative
 * near-miss cases) verifying ConflictDetector._detectCrossLayer() in engine.js.
 *
 * Positive cases: identity/service allow rule + network-layer blocking rule targeting
 * the same resolved (ip, protocol, port) endpoint.
 * Negative cases: consistent cross-layer allow/allow, deny/deny, or single-layer rules.
 */

const CROSS_LAYER_TESTS = [
  // ---- 6 POSITIVE CROSS-LAYER CONFLICT CASES ----
  {
    id: 'XL-P1',
    expectedCrossLayer: true,
    description: 'IAM allows data:read on production-db-snapshots (tcp/3306) while deny network:allow drops tcp/3306',
    psl: `policy:
  id: pol-xl-p1
  name: DB Read Blocked by Firewall
  version: '1.0'
  subjects:
    - role: data-analyst
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - network:allow
  conditions:
    source_ip:
      - 10.0.0.0/8`
  },
  {
    id: 'XL-P2',
    expectedCrossLayer: true,
    description: 'IAM allows api:invoke on api-gateway (tcp/443) while network:deny drops tcp/443',
    psl: `policy:
  id: pol-xl-p2
  name: API Invoke Blocked by Network Deny
  version: '1.0'
  subjects:
    - role: external-service
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
    - effect: deny
      operations:
        - network:deny
  conditions:
    source_ip:
      - 192.168.10.0/24`
  },
  {
    id: 'XL-P3',
    expectedCrossLayer: true,
    description: 'IAM allows compute:start on staging-servers (tcp/22) while network:deny drops tcp/22',
    psl: `policy:
  id: pol-xl-p3
  name: Compute Start Blocked by SSH Firewall Drop
  version: '1.0'
  subjects:
    - role: developer
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:start
    - effect: deny
      operations:
        - network:deny
  conditions:
    source_ip:
      - 10.10.0.0/16`
  },
  {
    id: 'XL-P4',
    expectedCrossLayer: true,
    description: 'IAM allows data:read on storage-buckets (tcp/443) while deny network:allow drops tcp/443',
    psl: `policy:
  id: pol-xl-p4
  name: Storage Read Blocked by Firewall
  version: '1.0'
  subjects:
    - role: backup-service
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - network:allow
  conditions:
    source_ip:
      - 10.0.0.0/8`
  },
  {
    id: 'XL-P5',
    expectedCrossLayer: true,
    description: 'IAM allows data:list on log-archives (tcp/443) while network:deny drops tcp/443',
    psl: `policy:
  id: pol-xl-p5
  name: Auditor Log List Blocked by Network Deny
  version: '1.0'
  subjects:
    - role: auditor
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - data:list
    - effect: deny
      operations:
        - network:deny
  conditions:
    mfa_required: true`
  },
  {
    id: 'XL-P6',
    expectedCrossLayer: true,
    description: 'Multi-resource policy allowing data:read on DB + storage while network:deny blocks both endpoints',
    psl: `policy:
  id: pol-xl-p6
  name: Multi-Resource Cross-Layer Contradiction
  version: '1.0'
  subjects:
    - role: analyst
  resources:
    - type: database
      name: production-db-snapshots
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - network:deny
  conditions:
    source_ip:
      - 10.0.0.0/8`
  },

  // ---- 6 NEGATIVE NEAR-MISS CASES (0 CROSS-LAYER CONFLICTS EXPECTED) ----
  {
    id: 'XL-N1',
    expectedCrossLayer: false,
    description: 'Consistent cross-layer allow: IAM allows data:read and network:allow accepts tcp/3306',
    psl: `policy:
  id: pol-xl-n1
  name: Consistent Allow Across Layers
  version: '1.0'
  subjects:
    - role: data-analyst
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
        - network:allow
  conditions:
    source_ip:
      - 10.0.0.0/8`
  },
  {
    id: 'XL-N2',
    expectedCrossLayer: false,
    description: 'Consistent cross-layer deny: IAM denies data:delete and network:deny drops traffic',
    psl: `policy:
  id: pol-xl-n2
  name: Consistent Deny Across Layers
  version: '1.0'
  subjects:
    - role: restricted
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: deny
      operations:
        - data:delete
        - network:deny
  conditions: {}`
  },
  {
    id: 'XL-N3',
    expectedCrossLayer: false,
    description: 'Single-layer IAM policy: allow data:read, deny data:write (no network blocking rule)',
    psl: `policy:
  id: pol-xl-n3
  name: IAM Read-Only No Network Block
  version: '1.0'
  subjects:
    - role: reader
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:write
  conditions:
    mfa_required: true`
  },
  {
    id: 'XL-N4',
    expectedCrossLayer: false,
    description: 'API invoke allowed with MFA and IP condition; no network deny rule',
    psl: `policy:
  id: pol-xl-n4
  name: Clean API Invoke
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
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`
  },
  {
    id: 'XL-N5',
    expectedCrossLayer: false,
    description: 'Pure network-layer policy (allow network:allow only; no IAM service rule)',
    psl: `policy:
  id: pol-xl-n5
  name: Pure Network Allow
  version: '1.0'
  subjects:
    - role: net-admin
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - network:allow
  conditions:
    source_ip:
      - 10.0.3.0/24`
  },
  {
    id: 'XL-N6',
    expectedCrossLayer: false,
    description: 'Deny compute:terminate and deny network:allow (no IAM allow rule to contradict)',
    psl: `policy:
  id: pol-xl-n6
  name: Uniform Deny Compute and Network
  version: '1.0'
  subjects:
    - role: contractor
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: deny
      operations:
        - compute:terminate
        - network:allow
  conditions: {}`
  }
];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { CROSS_LAYER_TESTS };
}
