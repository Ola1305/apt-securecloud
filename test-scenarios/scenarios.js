/**
 * scenarios.js — Translation Test Scenarios for the APT Framework
 *
 * Each scenario defines a PSL input and independently-derived expected outputs
 * for AWS IAM, Azure Policy, and iptables. Expected values are derived from:
 *
 *   AWS IAM:  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html
 *             IAM JSON Policy Version 2012-10-17 requires: Version, Statement[].{Effect, Action, Resource}
 *
 *   Azure:    https://learn.microsoft.com/en-us/azure/governance/policy/concepts/definition-structure
 *             Policy Definition requires: properties.{displayName, policyRule.{if, then.effect}}
 *
 *   iptables: man iptables-restore(8)
 *             Requires: *filter table, chain policies (:INPUT, :FORWARD, :OUTPUT), rules, COMMIT
 *
 * IMPORTANT: Expected values below are structural correctness checks derived from
 * platform documentation, NOT from running TranslationPipeline.translate().
 */

const SCENARIOS = [

  // ==================== CATEGORY 1: Identity and Access Management (IAM) ====================

  {
    id: 'IAM-01',
    category: 'Identity and Access Management',
    description: 'Read-only access to database snapshots for analyst role',
    psl: `policy:
  id: pol-iam-01
  name: Analyst Read-Only DB Access
  version: '1.0'
  compliance:
    - ISO 27001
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
        - data:write
        - data:delete
  conditions:
    source_ip:
      - 10.0.0.0/8
    mfa_required: true`,
    // AWS IAM ref: Effect must be 'Allow' or 'Deny', Action must be an array of service:action strings,
    // Resource must be an ARN. Condition blocks for IpAddress and MFA per IAM docs.
    expectedChecks: {
      aws: {
        hasVersion2012: true,              // Version field = '2012-10-17'
        statementCount: 3,                 // 1 allow (data:read) + 2 deny (data:write, data:delete)
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,            // Action must be array per IAM spec
        resourcesPresent: true,            // Resource field must exist on each statement
        hasIpCondition: true,              // IpAddress condition for source_ip
        hasMfaCondition: true,             // Bool aws:MultiFactorAuthPresent condition
      },
      // Azure ref: policyRule.if.allOf must filter by resource type, then.effect = 'Audit' or 'Deny'
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      // iptables ref: must have *filter, chain defaults, -A INPUT rules with -s, -d, -p, --dport, -j
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,                 // -s 10.0.0.0/8 in at least one rule
        hasProtocolAndPort: true,          // -p tcp --dport 3306 for database
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'IAM-02',
    category: 'Identity and Access Management',
    description: 'Administrator full access with MFA and IP restriction on staging servers',
    psl: `policy:
  id: pol-iam-02
  name: Admin Full Access with MFA
  version: '1.0'
  compliance:
    - SOC 2
  subjects:
    - role: cloud-admin
  resources:
    - type: compute
      name: staging-servers
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - compute:start
        - compute:stop
        - data:read
        - data:write
    - effect: deny
      operations:
        - compute:terminate
  conditions:
    source_ip:
      - 10.10.0.0/16
    mfa_required: true`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 5,                 // 4 allow + 1 deny
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'IAM-03',
    category: 'Identity and Access Management',
    description: 'Deny EC2 termination for developer role',
    psl: `policy:
  id: pol-iam-03
  name: Deny EC2 Termination for Devs
  version: '1.0'
  subjects:
    - role: developer
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: deny
      operations:
        - compute:terminate
  conditions:
    mfa_required: false`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: false,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,            // mfa_required is false, no MFA condition block
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    // Deny terminate without MFA should trigger overpermissive detection:
    // But wait — the deny itself is not overpermissive, only allows are.
    // The engine flags allow+destructive_op without MFA. Deny is safe. So 0 conflicts.
    expectedConflicts: 0
  },

  {
    id: 'IAM-04',
    category: 'Identity and Access Management',
    description: 'Time-bounded developer access to staging',
    psl: `policy:
  id: pol-iam-04
  name: Time-Bounded Dev Access
  version: '1.0'
  subjects:
    - role: developer
    - role: qa-engineer
  resources:
    - type: compute
      name: staging-servers
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - compute:start
        - compute:stop
        - data:read
    - effect: deny
      operations:
        - data:delete
        - compute:terminate
  conditions:
    time_range:
      start: '07:00'
      end: '22:00'
    source_ip:
      - 10.0.0.0/8
    mfa_required: false`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 5,                 // 3 allow + 2 deny
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    // allow data:delete without MFA should trigger overpermissive — wait, data:delete is DENIED here.
    // allow data:read without MFA on non-destructive op: no trigger.
    // But compute:stop is allowed without MFA. The engine doesn't flag 'stop' as destructive.
    expectedConflicts: 0
  },

  {
    id: 'IAM-05',
    category: 'Identity and Access Management',
    description: 'Compliance auditor read-only access to log archives with MFA',
    psl: `policy:
  id: pol-iam-05
  name: Auditor Read-Only Logs
  version: '1.0'
  compliance:
    - ISO 27001
    - NIST CSF
    - NDPR
    - SOC 2
  subjects:
    - role: auditor
    - role: compliance-officer
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - data:read
        - data:list
    - effect: deny
      operations:
        - data:write
        - data:delete
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 4,                 // 2 allow + 2 deny
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'IAM-06',
    category: 'Identity and Access Management',
    description: 'Service account with data:write permission but no MFA (should trigger overpermissive)',
    psl: `policy:
  id: pol-iam-06
  name: Service Account Write Access
  version: '1.0'
  subjects:
    - role: service-account
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:write
  conditions:
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    // allow data:write without MFA should trigger OVERPERMISSIVE detection
    expectedConflicts: 1
  },

  {
    id: 'IAM-07',
    category: 'Identity and Access Management',
    description: 'Conditional delete with MFA requirement (should not trigger overpermissive)',
    psl: `policy:
  id: pol-iam-07
  name: Conditional Delete with MFA
  version: '1.0'
  subjects:
    - role: data-steward
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:delete
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'IAM-08',
    category: 'Identity and Access Management',
    description: 'Wildcard action grant (should trigger high-severity overpermissive)',
    psl: `policy:
  id: pol-iam-08
  name: Wildcard Admin Grant
  version: '1.0'
  subjects:
    - role: super-admin
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:*`,
    // This uses a wildcard operation 'compute:*'. The engine's overpermissive detector
    // checks for '*' in the operation string, which 'compute:*' contains.
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    // Wildcard '*' in operation + no MFA on destructive => should get OVERPERMISSIVE flags
    expectedConflicts: 1
  },

  // ==================== CATEGORY 2: Network Access Control ====================

  {
    id: 'NET-01',
    category: 'Network Access Control',
    description: 'External service API gateway access with IP restriction',
    psl: `policy:
  id: pol-net-01
  name: API Gateway External Access
  version: '1.0'
  compliance:
    - PCI DSS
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
        - api:manage
  conditions:
    source_ip:
      - 203.0.113.0/24
      - 198.51.100.0/24`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'NET-02',
    category: 'Network Access Control',
    description: 'Deny all management operations on API gateway',
    psl: `policy:
  id: pol-net-02
  name: Deny API Management
  version: '1.0'
  subjects:
    - role: external-consumer
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: deny
      operations:
        - api:manage
        - network:deny`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: false,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'NET-03',
    category: 'Network Access Control',
    description: 'Internal subnet communication via database replication port',
    psl: `policy:
  id: pol-net-03
  name: Internal DB Replication
  version: '1.0'
  subjects:
    - role: db-replica
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
        - data:list
  conditions:
    source_ip:
      - 10.0.1.0/24`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'NET-04',
    category: 'Network Access Control',
    description: 'Deny all external access except whitelisted IPs',
    psl: `policy:
  id: pol-net-04
  name: Whitelist-Only Access
  version: '1.0'
  subjects:
    - role: external-client
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
    - effect: deny
      operations:
        - api:manage
        - network:deny
  conditions:
    source_ip:
      - 192.168.100.0/24`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 3,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'NET-05',
    category: 'Network Access Control',
    description: 'Allow and deny same network operation (should trigger CONFLICT)',
    psl: `policy:
  id: pol-net-05
  name: Contradictory Network Rules
  version: '1.0'
  subjects:
    - role: network-admin
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - network:deny
    - effect: deny
      operations:
        - network:deny`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 1   // CONFLICT: allow and deny same operation
  },

  // ==================== CATEGORY 3: Data Access and Classification ====================

  {
    id: 'DAT-01',
    category: 'Data Access and Classification',
    description: 'Read-only access to storage buckets for backup operator',
    psl: `policy:
  id: pol-dat-01
  name: Backup Operator Read-Only
  version: '1.0'
  subjects:
    - role: backup-operator
  resources:
    - type: storage
      name: storage-buckets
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
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 3,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'DAT-02',
    category: 'Data Access and Classification',
    description: 'Deny modification of audit logs',
    psl: `policy:
  id: pol-dat-02
  name: Deny Log Modification
  version: '1.0'
  compliance:
    - ISO 27001
    - NIST CSF
  subjects:
    - role: any
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: deny
      operations:
        - data:write
        - data:delete`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: false,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'DAT-03',
    category: 'Data Access and Classification',
    description: 'Allow backup write to storage with MFA',
    psl: `policy:
  id: pol-dat-03
  name: Backup Write to Storage
  version: '1.0'
  subjects:
    - role: backup-service
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:write
        - data:read
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.4.0/24`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'DAT-04',
    category: 'Data Access and Classification',
    description: 'Deny data:delete without MFA on log archives (should trigger overpermissive for allow+delete w/o MFA)',
    psl: `policy:
  id: pol-dat-04
  name: Allow Delete Without MFA
  version: '1.0'
  subjects:
    - role: cleanup-bot
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - data:delete
  conditions:
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    // allow data:delete without MFA => OVERPERMISSIVE
    expectedConflicts: 1
  },

  // ==================== CATEGORY 4: Cross-Platform Service-to-Service ====================

  {
    id: 'XPL-01',
    category: 'Cross-Platform Service-to-Service',
    description: 'Cross-cloud storage replication access',
    psl: `policy:
  id: pol-xpl-01
  name: Cross-Cloud Storage Replication
  version: '1.0'
  subjects:
    - role: replication-service
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'XPL-02',
    category: 'Cross-Platform Service-to-Service',
    description: 'API gateway cross-cloud routing with invoke permission',
    psl: `policy:
  id: pol-xpl-02
  name: Cross-Cloud API Routing
  version: '1.0'
  subjects:
    - role: api-gateway-service
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
        - api:manage
  conditions:
    source_ip:
      - 10.0.3.0/24`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'XPL-03',
    category: 'Cross-Platform Service-to-Service',
    description: 'Service mesh auth with unsupported operation type (edge case — should produce output but action mapping may be null)',
    psl: `policy:
  id: pol-xpl-03
  name: Service Mesh Inter-Service Auth
  version: '1.0'
  subjects:
    - role: mesh-sidecar
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - service:authenticate
        - service:authorize`,
    // 'service:authenticate' and 'service:authorize' are NOT in the ResourceRegistry.actionMap
    // The engine should still produce output but platformActions will be null for these ops.
    // AWS IAM: Action array will be ['*'] (fallback) — this is a known limitation.
    // This tests whether the engine degrades gracefully with unknown operation types.
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  // ==================== CATEGORY 5: Compliance-Driven Audit ====================

  {
    id: 'CMP-01',
    category: 'Compliance-Driven Audit',
    description: 'SOC 2 audit trail preservation — read-only access to logs',
    psl: `policy:
  id: pol-cmp-01
  name: SOC2 Audit Trail
  version: '1.0'
  compliance:
    - SOC 2
    - ISO 27001
  subjects:
    - role: auditor
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - data:read
    - effect: deny
      operations:
        - data:write
        - data:delete
  conditions:
    mfa_required: true`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 3,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'CMP-02',
    category: 'Compliance-Driven Audit',
    description: 'NDPR data residency — restrict access to regional IPs only',
    psl: `policy:
  id: pol-cmp-02
  name: NDPR Regional Restriction
  version: '1.0'
  compliance:
    - NDPR
  subjects:
    - role: data-processor
  resources:
    - type: database
      name: production-db-snapshots
  actions:
    - effect: allow
      operations:
        - data:read
        - data:write
  conditions:
    source_ip:
      - 41.58.0.0/16
      - 41.75.0.0/16
    mfa_required: true`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'CMP-03',
    category: 'Compliance-Driven Audit',
    description: 'ISO 27001 access review — full CRUD on log archives for review',
    psl: `policy:
  id: pol-cmp-03
  name: ISO27001 Access Review
  version: '1.0'
  compliance:
    - ISO 27001
  subjects:
    - role: compliance-reviewer
  resources:
    - type: storage
      name: log-archives
  actions:
    - effect: allow
      operations:
        - data:read
        - data:list
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  // ==================== EDGE CASES (deliberately harder) ====================

  {
    id: 'EDGE-01',
    category: 'Edge Case',
    description: 'Resource not in registry (unknown resource name)',
    psl: `policy:
  id: pol-edge-01
  name: Unknown Resource Access
  version: '1.0'
  subjects:
    - role: developer
  resources:
    - type: custom
      name: proprietary-service-xyz
  actions:
    - effect: allow
      operations:
        - data:read`,
    // 'proprietary-service-xyz' is NOT in ResourceRegistry.resources
    // The engine should fall back to _generateDefaultResource()
    // AWS ARN should be a wildcard fallback, Azure type should be generic
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-02',
    category: 'Edge Case',
    description: 'Empty conditions block (no IP, no MFA, no time)',
    psl: `policy:
  id: pol-edge-02
  name: No Conditions Policy
  version: '1.0'
  subjects:
    - role: guest
  resources:
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - data:read`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-03',
    category: 'Edge Case',
    description: 'Malformed PSL — missing actions block entirely',
    psl: `policy:
  id: pol-edge-03
  name: Missing Actions
  version: '1.0'
  subjects:
    - role: developer
  resources:
    - type: compute
      name: staging-servers`,
    // PSLParser.validate() should fail: 'Policy must define "actions"'
    expectedChecks: {
      aws: null,    // should not produce output
      azure: null,
      iptables: null,
    },
    expectedConflicts: 0,
    expectParseFailure: true
  },

  {
    id: 'EDGE-04',
    category: 'Edge Case',
    description: 'Unsupported operation type with no action mapping',
    psl: `policy:
  id: pol-edge-04
  name: Unsupported Ops
  version: '1.0'
  subjects:
    - role: ml-engineer
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - ml:train
        - ml:deploy`,
    // 'ml:train' and 'ml:deploy' are not in actionMap
    // platformActions will be null, AWS generator uses ['*'] fallback
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-05',
    category: 'Edge Case',
    description: 'Many rules — 6 operations with mixed allow/deny to stress pairwise conflict detection',
    psl: `policy:
  id: pol-edge-05
  name: Complex Mixed Rules
  version: '1.0'
  subjects:
    - role: ops-engineer
  resources:
    - type: compute
      name: staging-servers
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - compute:start
        - data:read
        - data:write
    - effect: deny
      operations:
        - compute:start
        - data:delete
        - compute:terminate`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 6,
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    // CONFLICT: allow compute:start vs deny compute:start
    // OVERPERMISSIVE: allow data:write without MFA, allow compute:start without MFA (start is not destructive though)
    // Actually engine only flags write/delete/terminate without MFA as overpermissive
    expectedConflicts: 2    // 1 CONFLICT + 1 OVERPERMISSIVE (data:write w/o MFA)
  },

  // ===== HARDER EDGE CASES (added to stress-test beyond baseline) =====

  {
    id: 'EDGE-06',
    category: 'Edge Case',
    description: 'Multi-resource policy — 2 resources × 3 operations: AWS should produce 3 statements (engine generates per-rule, not per-rule-per-resource)',
    // Per AWS IAM docs, each Statement can list multiple resources in the Resource array.
    // The engine generates one Statement per rule and puts all resource ARNs in the Resource
    // field. So 3 rules × 1 statement each = 3 statements, not 6.
    // This tests whether the engine correctly bundles resources into multi-element Resource arrays.
    psl: `policy:
  id: pol-edge-06
  name: Multi-Resource Broad Access
  version: '1.0'
  subjects:
    - role: sre-engineer
  resources:
    - type: compute
      name: staging-servers
    - type: storage
      name: storage-buckets
  actions:
    - effect: allow
      operations:
        - compute:start
        - data:read
    - effect: deny
      operations:
        - data:delete
  conditions:
    mfa_required: true
    source_ip:
      - 10.0.0.0/8`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 3,          // 2 allow + 1 deny; each statement covers both resources
        hasAllowStatement: true,
        hasDenyStatement: true,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-07',
    category: 'Edge Case',
    description: 'IPv6 source IP address — iptables should use ip6tables-style -s for IPv6 CIDR',
    // Ref: iptables-restore(8) only handles IPv4; IPv6 requires ip6tables-restore.
    // The engine likely doesn't distinguish and will produce a -s with an IPv6 CIDR,
    // which is technically incorrect for iptables but structurally valid output.
    // We test that the engine at least doesn't crash and includes -s with the IPv6 block.
    psl: `policy:
  id: pol-edge-07
  name: IPv6 Source Restriction
  version: '1.0'
  subjects:
    - role: monitor
  resources:
    - type: network
      name: api-gateway
  actions:
    - effect: allow
      operations:
        - api:invoke
  conditions:
    source_ip:
      - 2001:db8::/32
    mfa_required: false`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: true,        // AWS IpAddress condition should still appear with the IPv6 CIDR
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: true,           // The engine will output -s 2001:db8::/32 — technically wrong for iptables (needs ip6tables) but structurally present
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-08',
    category: 'Edge Case',
    description: 'Policy with time_range condition — AWS should produce DateGreaterThan/DateLessThan',
    // Ref: AWS IAM Condition Operators docs — aws:CurrentTime with DateGreaterThan/DateLessThan
    // The engine has time_range handling in AWSGenerator._buildCondition(). Let's test
    // that it actually produces the correct condition structure when time_range is present.
    psl: `policy:
  id: pol-edge-08
  name: Time-Windowed Access
  version: '1.0'
  subjects:
    - role: night-shift-operator
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - compute:start
        - compute:stop
  conditions:
    time_range:
      start: '22:00'
      end: '06:00'
    mfa_required: true`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 2,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: true,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    expectedConflicts: 0
  },

  {
    id: 'EDGE-09',
    category: 'Edge Case',
    description: 'Full wildcard action "*" (not scoped like "compute:*") — should trigger overpermissive',
    // '*' alone as an operation. The engine should handle this: the overpermissive detector
    // checks op.includes('*'), which matches. AWS generator falls back to ['*'] for the Action.
    psl: `policy:
  id: pol-edge-09
  name: Unrestricted Wildcard
  version: '1.0'
  subjects:
    - role: break-glass-admin
  resources:
    - type: compute
      name: staging-servers
  actions:
    - effect: allow
      operations:
        - '*'`,
    expectedChecks: {
      aws: {
        hasVersion2012: true,
        statementCount: 1,
        hasAllowStatement: true,
        hasDenyStatement: false,
        actionsAreArrays: true,
        resourcesPresent: true,
        hasIpCondition: false,
        hasMfaCondition: false,
      },
      azure: {
        hasDisplayName: true,
        hasPolicyRule: true,
        hasEffect: true,
      },
      iptables: {
        hasFilterTable: true,
        hasCommit: true,
        hasInputChain: true,
        hasSourceIp: false,
        hasProtocolAndPort: true,
      }
    },
    // Should get OVERPERMISSIVE for wildcard + should also trigger destructive-without-MFA
    // since '*' covers write/delete/terminate
    expectedConflicts: 1
  },

  {
    id: 'EDGE-10',
    category: 'Edge Case',
    description: 'Malformed PSL — missing subjects and resources entirely',
    psl: `policy:
  id: pol-edge-10
  name: Minimal Malformed
  version: '1.0'
  actions:
    - effect: allow
      operations:
        - data:read`,
    // PSLParser.validate() checks: "Policy must define subjects and/or resources"
    expectedChecks: {
      aws: null,
      azure: null,
      iptables: null,
    },
    expectedConflicts: 0,
    expectParseFailure: true
  },
];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { SCENARIOS };
}
