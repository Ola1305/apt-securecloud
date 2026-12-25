/* ============================================
   APT SecureCloud — Translation Engine
   Core policy parsing, resolution, conflict
   detection, and platform-specific generation
   ============================================ */

// ---- Type Definitions ----
const PolicyEffect = { ALLOW: 'allow', DENY: 'deny' };

// ---- YAML Parser (simplified for PSL subset) ----
// Known PSL schema keys that represent real key-value pairs in array items.
// Any colon-containing array item whose left side is NOT in this set is treated
// as a plain string value (e.g. "data:read", "compute:start", "api:invoke").
const _PSL_OBJECT_KEYS = new Set([
    'role', 'type', 'name', 'effect', 'operations', 'operation',
    'start', 'end', 'timezone', 'id', 'version', 'author',
    'effective_date', 'description', 'scope', 'priority'
]);

const PSLParser = {
    parse(yamlText) {
        const lines = yamlText.split('\n');
        return this._parseBlock(lines, 0, lines.length, -1).obj;
    },

    /**
     * Recursively parse a block of YAML lines between [startIdx, endIdx).
     * Returns { obj: parsedObject }.
     */
    _parseBlock(lines, startIdx, endIdx, parentIndent) {
        const result = {};
        let i = startIdx;

        while (i < endIdx) {
            const line = lines[i];
            const trimmed = line.trim();

            // Skip blank lines and comments
            if (!trimmed || trimmed.startsWith('#')) { i++; continue; }

            const indent = line.search(/\S/);

            // If we've de-dented back to or beyond the parent, stop
            if (indent <= parentIndent && parentIndent >= 0) break;

            if (trimmed.startsWith('- ')) {
                // This shouldn't happen at the top level of _parseBlock for objects;
                // arrays are handled inside the key-processing branch below.
                // If we hit a stray array item, skip it.
                i++;
                continue;
            }

            // Must be a key: value or key: (block) line
            const colonIdx = trimmed.indexOf(':');
            if (colonIdx === -1) { i++; continue; }

            const key = trimmed.substring(0, colonIdx).trim();
            const valPart = trimmed.substring(colonIdx + 1).trim();

            if (valPart !== '' && valPart !== '|') {
                // Inline value: key: someValue
                result[key] = this._parseValue(valPart);
                i++;
            } else {
                // Block value — look ahead to determine if it's an array or sub-object
                i++;
                // Find the first non-empty, non-comment child line
                let childIdx = i;
                while (childIdx < endIdx) {
                    const cl = lines[childIdx].trim();
                    if (cl && !cl.startsWith('#')) break;
                    childIdx++;
                }

                if (childIdx >= endIdx) {
                    // No children found
                    result[key] = {};
                    continue;
                }

                const childLine = lines[childIdx].trim();
                const childIndent = lines[childIdx].search(/\S/);

                if (childLine.startsWith('- ')) {
                    // It's an array
                    result[key] = this._parseArray(lines, childIdx, endIdx, indent);
                    // Advance i past all array items
                    i = this._skipBlock(lines, childIdx, endIdx, childIndent);
                } else {
                    // It's a sub-object — recurse
                    const blockEnd = this._findBlockEnd(lines, childIdx, endIdx, indent);
                    const sub = this._parseBlock(lines, childIdx, blockEnd, indent);
                    result[key] = sub.obj;
                    i = blockEnd;
                }
            }
        }

        return { obj: result };
    },

    /**
     * Parse a YAML array starting at lines[startIdx]. Each item begins with "- ".
     * Returns a JS array.
     */
    _parseArray(lines, startIdx, endIdx, parentIndent) {
        const arr = [];
        let i = startIdx;

        while (i < endIdx) {
            const line = lines[i];
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) { i++; continue; }

            const indent = line.search(/\S/);
            if (indent <= parentIndent) break;  // De-dented past the array

            if (!trimmed.startsWith('- ')) {
                // Not an array item and not a continuation — stop
                break;
            }

            const content = trimmed.substring(2).trim();

            // Determine if this array item is a plain value or an object
            const contentColonIdx = content.indexOf(':');

            if (contentColonIdx === -1) {
                // Plain value with no colon
                arr.push(this._parseValue(content));
                i++;
            } else {
                const leftOfColon = content.substring(0, contentColonIdx).trim();

                if (_PSL_OBJECT_KEYS.has(leftOfColon)) {
                    // It's a key-value pair — this array item is an object
                    const obj = {};
                    const rightOfColon = content.substring(contentColonIdx + 1).trim();

                    if (rightOfColon !== '' && rightOfColon !== '|') {
                        obj[leftOfColon] = this._parseValue(rightOfColon);
                    } else {
                        // The value is a nested block (e.g., "- effect: allow" followed by "operations:")
                        obj[leftOfColon] = this._parseValue(rightOfColon || '');
                    }

                    i++;

                    // Collect continuation lines that belong to this same object
                    // (lines at indent+2 that are NOT new array items at the same level)
                    const itemBodyIndent = indent + 2;
                    while (i < endIdx) {
                        const nextLine = lines[i];
                        const nextTrimmed = nextLine.trim();
                        if (!nextTrimmed || nextTrimmed.startsWith('#')) { i++; continue; }

                        const nextIndent = nextLine.search(/\S/);
                        if (nextIndent <= indent) break;  // De-dented to or past array level
                        if (nextIndent === indent && nextTrimmed.startsWith('- ')) break;  // Next array item

                        // This line belongs to the current object item
                        if (nextTrimmed.startsWith('- ')) {
                            // Sub-array within this object (e.g., operations: followed by "- data:read")
                            // Find which key this belongs to — it's the last key we set on obj
                            const lastKey = Object.keys(obj).pop();
                            if (lastKey && (obj[lastKey] === '' || (typeof obj[lastKey] === 'object' && !Array.isArray(obj[lastKey]) && Object.keys(obj[lastKey]).length === 0))) {
                                obj[lastKey] = this._parseArray(lines, i, endIdx, nextIndent - 2);
                                i = this._skipBlock(lines, i, endIdx, nextIndent);
                            } else {
                                // The sub-array belongs to the most recent key set
                                const ownerKey = Object.keys(obj).pop();
                                obj[ownerKey] = this._parseArray(lines, i, endIdx, nextIndent - 2);
                                i = this._skipBlock(lines, i, endIdx, nextIndent);
                            }
                        } else if (nextTrimmed.includes(':')) {
                            const nc = nextTrimmed.indexOf(':');
                            const nk = nextTrimmed.substring(0, nc).trim();
                            const nv = nextTrimmed.substring(nc + 1).trim();

                            if (nv !== '' && nv !== '|') {
                                obj[nk] = this._parseValue(nv);
                                i++;
                            } else {
                                // Sub-block (could be sub-array or sub-object)
                                i++;
                                let subChildIdx = i;
                                while (subChildIdx < endIdx) {
                                    const sc = lines[subChildIdx].trim();
                                    if (sc && !sc.startsWith('#')) break;
                                    subChildIdx++;
                                }
                                if (subChildIdx < endIdx && lines[subChildIdx].trim().startsWith('- ')) {
                                    const subIndent = lines[subChildIdx].search(/\S/);
                                    obj[nk] = this._parseArray(lines, subChildIdx, endIdx, subIndent - 2);
                                    i = this._skipBlock(lines, subChildIdx, endIdx, subIndent);
                                } else {
                                    obj[nk] = {};
                                    i = subChildIdx;
                                }
                            }
                        } else {
                            i++;
                        }
                    }

                    arr.push(obj);
                } else {
                    // The colon is part of the value itself (e.g. "data:read", "compute:start")
                    arr.push(this._parseValue(content));
                    i++;
                }
            }
        }

        return arr;
    },

    /**
     * Find where a block starting at startIdx (with indent > parentIndent) ends.
     */
    _findBlockEnd(lines, startIdx, endIdx, parentIndent) {
        let i = startIdx;
        while (i < endIdx) {
            const line = lines[i];
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) { i++; continue; }
            const indent = line.search(/\S/);
            if (indent <= parentIndent) return i;
            i++;
        }
        return endIdx;
    },

    /**
     * Skip past all lines in a block that are at or deeper than baseIndent.
     */
    _skipBlock(lines, startIdx, endIdx, baseIndent) {
        let i = startIdx;
        while (i < endIdx) {
            const line = lines[i];
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) { i++; continue; }
            const indent = line.search(/\S/);
            if (indent < baseIndent) return i;
            i++;
        }
        return endIdx;
    },

    _parseValue(val) {
        if (val === 'true') return true;
        if (val === 'false') return false;
        if (val === 'null') return null;
        if (val === '') return '';
        const stripped = val.replace(/^['"]|['"]$/g, '');
        const num = Number(stripped);
        if (!isNaN(num) && stripped !== '') return num;
        return stripped;
    },

    validate(parsed) {
        const errors = [];
        const policy = parsed.policy || parsed;

        if (!policy.id && !policy.name) {
            errors.push('Policy must have an "id" or "name" field');
        }
        if (!policy.subjects && !policy.resources) {
            errors.push('Policy must define "subjects" and/or "resources"');
        }
        if (!policy.actions) {
            errors.push('Policy must define "actions" with at least one effect');
        }
        return { valid: errors.length === 0, errors };
    }
};


// ---- Semantic Resolver ----
const ResourceRegistry = {
    // Maps logical names to platform-specific identifiers
    resources: {
        'production-db-snapshots': {
            aws: { arn: 'arn:aws:rds:eu-west-1:123456789012:snapshot:prod-*', service: 'rds' },
            azure: { type: 'Microsoft.Sql/servers/databases', scope: '/subscriptions/sub-001/resourceGroups/prod-rg' },
            iptables: { ip: '10.0.1.0/24', port: 3306, protocol: 'tcp' }
        },
        'staging-servers': {
            aws: { arn: 'arn:aws:ec2:eu-west-1:123456789012:instance/staging-*', service: 'ec2' },
            azure: { type: 'Microsoft.Compute/virtualMachines', scope: '/subscriptions/sub-001/resourceGroups/staging-rg' },
            iptables: { ip: '10.0.2.0/24', port: 22, protocol: 'tcp' }
        },
        'api-gateway': {
            aws: { arn: 'arn:aws:apigateway:eu-west-1::/restapis/*', service: 'apigateway' },
            azure: { type: 'Microsoft.ApiManagement/service', scope: '/subscriptions/sub-001/resourceGroups/api-rg' },
            iptables: { ip: '10.0.3.0/24', port: 443, protocol: 'tcp' }
        },
        'storage-buckets': {
            aws: { arn: 'arn:aws:s3:::company-data-*', service: 's3' },
            azure: { type: 'Microsoft.Storage/storageAccounts', scope: '/subscriptions/sub-001/resourceGroups/storage-rg' },
            iptables: { ip: '10.0.4.0/24', port: 443, protocol: 'tcp' }
        },
        'log-archives': {
            aws: { arn: 'arn:aws:s3:::security-logs-*', service: 's3' },
            azure: { type: 'Microsoft.Storage/storageAccounts/blobServices', scope: '/subscriptions/sub-001/resourceGroups/logs-rg' },
            iptables: { ip: '10.0.5.0/24', port: 443, protocol: 'tcp' }
        }
    },

    actionMap: {
        'data:read': { aws: ['s3:GetObject', 'rds:DescribeDBSnapshots', 'rds:DownloadDBLogFilePortion'], azure: 'read', iptables: 'ACCEPT' },
        'data:write': { aws: ['s3:PutObject', 'rds:ModifyDBSnapshot'], azure: 'write', iptables: 'ACCEPT' },
        'data:delete': { aws: ['s3:DeleteObject', 'rds:DeleteDBSnapshot'], azure: 'delete', iptables: 'DROP' },
        'data:list': { aws: ['s3:ListBucket', 'rds:DescribeDBSnapshots'], azure: 'read', iptables: 'ACCEPT' },
        'compute:start': { aws: ['ec2:StartInstances'], azure: 'Microsoft.Compute/virtualMachines/start/action', iptables: 'ACCEPT' },
        'compute:stop': { aws: ['ec2:StopInstances'], azure: 'Microsoft.Compute/virtualMachines/deallocate/action', iptables: 'DROP' },
        'compute:terminate': { aws: ['ec2:TerminateInstances'], azure: 'Microsoft.Compute/virtualMachines/delete', iptables: 'DROP' },
        'network:allow': { aws: ['ec2:AuthorizeSecurityGroupIngress'], azure: 'Microsoft.Network/networkSecurityGroups/write', iptables: 'ACCEPT' },
        'network:deny': { aws: ['ec2:RevokeSecurityGroupIngress'], azure: 'Microsoft.Network/networkSecurityGroups/write', iptables: 'DROP' },
        'api:invoke': { aws: ['execute-api:Invoke'], azure: 'Microsoft.ApiManagement/service/apis/operations/read', iptables: 'ACCEPT' },
        'api:manage': { aws: ['apigateway:*'], azure: 'Microsoft.ApiManagement/service/*', iptables: 'ACCEPT' }
    },

    resolve(name) {
        return this.resources[name] || null;
    },

    resolveAction(action) {
        return this.actionMap[action] || null;
    }
};

const SemanticResolver = {
    resolve(ast) {
        const policy = ast.policy || ast;
        const resolved = {
            metadata: {
                id: policy.id || 'pol-' + Date.now(),
                name: policy.name || 'Untitled Policy',
                version: policy.version || '1.0',
                author: policy.author || 'Unknown',
                effectiveDate: policy.effective_date || new Date().toISOString().split('T')[0],
                compliance: []
            },
            subjects: [],
            resources: [],
            rules: [],
            conditions: {}
        };

        // Resolve compliance frameworks
        if (policy.compliance) {
            if (Array.isArray(policy.compliance)) {
                resolved.metadata.compliance = policy.compliance;
            } else if (typeof policy.compliance === 'object') {
                resolved.metadata.compliance = Object.values(policy.compliance);
            }
        }

        // Resolve subjects
        if (policy.subjects) {
            if (Array.isArray(policy.subjects)) {
                resolved.subjects = policy.subjects.map(s => typeof s === 'string' ? { role: s } : s);
            } else if (typeof policy.subjects === 'object') {
                Object.entries(policy.subjects).forEach(([k, v]) => resolved.subjects.push({ [k]: v }));
            }
        }

        // Resolve resources
        if (policy.resources) {
            const resList = Array.isArray(policy.resources) ? policy.resources : [policy.resources];
            resList.forEach(r => {
                const name = r.name || r;
                const platRes = ResourceRegistry.resolve(typeof name === 'string' ? name : '');
                resolved.resources.push({
                    logical: r,
                    platform: platRes || this._generateDefaultResource(name)
                });
            });
        }

        // Resolve actions into rules
        if (policy.actions) {
            const actionsList = Array.isArray(policy.actions) ? policy.actions : [policy.actions];
            actionsList.forEach(action => {
                const effect = action.effect || 'allow';
                const ops = action.operations || [];
                const opsList = Array.isArray(ops) ? ops : Object.values(ops);
                opsList.forEach(op => {
                    resolved.rules.push({
                        effect: effect,
                        operation: typeof op === 'string' ? op : Object.values(op)[0],
                        platformActions: ResourceRegistry.resolveAction(typeof op === 'string' ? op : Object.values(op)[0])
                    });
                });
            });
        }

        // Resolve conditions
        if (policy.conditions) {
            resolved.conditions = policy.conditions;
        }

        return resolved;
    },

    _generateDefaultResource(name) {
        return {
            aws: { arn: `arn:aws:*:*:*:${name || 'resource'}/*`, service: 'custom' },
            azure: { type: 'Microsoft.Resources/resources', scope: '/subscriptions/sub-001/resourceGroups/default-rg' },
            iptables: { ip: '0.0.0.0/0', port: 443, protocol: 'tcp' }
        };
    }
};


// ---- Conflict Detector ----
const ConflictDetector = {
    detect(resolvedPolicy, options = {}) {
        const conflicts = [];
        const rules = resolvedPolicy.rules;

        if (options.detectConflict !== false) {
            this._detectConflicts(rules, conflicts);
        }
        if (options.detectShadow !== false) {
            this._detectShadows(rules, conflicts);
        }
        if (options.detectOverperm !== false) {
            this._detectOverpermissive(rules, resolvedPolicy.conditions, conflicts);
        }
        if (options.detectCrossLayer !== false) {
            this._detectCrossLayer(resolvedPolicy, conflicts);
        }

        return conflicts;
    },

    _detectConflicts(rules, conflicts) {
        for (let i = 0; i < rules.length; i++) {
            for (let j = i + 1; j < rules.length; j++) {
                if (rules[i].operation === rules[j].operation && rules[i].effect !== rules[j].effect) {
                    conflicts.push({
                        type: 'CONFLICT',
                        severity: 'high',
                        message: `Conflicting rules: Rule ${i + 1} ${rules[i].effect}s "${rules[i].operation}" while Rule ${j + 1} ${rules[j].effect}s the same operation.`,
                        rules: [i, j]
                    });
                }
            }
        }
    },

    _detectShadows(rules, conflicts) {
        const seen = new Map();
        rules.forEach((rule, idx) => {
            const key = `${rule.effect}:${rule.operation}`;
            if (seen.has(key)) {
                conflicts.push({
                    type: 'SHADOW',
                    severity: 'medium',
                    message: `Shadow policy: Rule ${idx + 1} (${rule.effect} "${rule.operation}") is shadowed by earlier Rule ${seen.get(key) + 1} with identical scope.`,
                    rules: [seen.get(key), idx]
                });
            } else {
                seen.set(key, idx);
            }
        });
    },

    _detectOverpermissive(rules, conditions, conflicts) {
        rules.forEach((rule, idx) => {
            if (rule.effect === 'allow') {
                const op = rule.operation || '';
                // Check for wildcard actions
                if (op.includes('*') || op === 'all') {
                    conflicts.push({
                        type: 'OVERPERMISSIVE',
                        severity: 'high',
                        message: `Overpermissive rule: Rule ${idx + 1} grants wildcard "${op}" access, violating least-privilege principles.`,
                        rules: [idx]
                    });
                }
                // Check for missing conditions on sensitive operations
                if ((op.includes('write') || op.includes('delete') || op.includes('terminate')) && !conditions.mfa_required) {
                    conflicts.push({
                        type: 'OVERPERMISSIVE',
                        severity: 'medium',
                        message: `Rule ${idx + 1} allows destructive operation "${op}" without MFA requirement. Consider adding mfa_required: true.`,
                        rules: [idx]
                    });
                }
            }
        });
    },

    _detectCrossLayer(resolvedPolicy, conflicts) {
        const rules = resolvedPolicy.rules || [];
        const resources = resolvedPolicy.resources || [];
        if (rules.length < 2 || resources.length === 0) return;

        // Collect identity/service-layer allow rules (non-network:* operations)
        const iamAllows = [];
        // Collect network-layer blocking rules (network:deny or deny network:allow)
        const netBlocks = [];

        rules.forEach((rule, idx) => {
            const op = rule.operation || '';
            if (rule.effect === 'allow' && !op.startsWith('network:')) {
                iamAllows.push({ idx, rule });
            } else if (op === 'network:deny' || (rule.effect === 'deny' && op === 'network:allow')) {
                netBlocks.push({ idx, rule });
            }
        });

        if (iamAllows.length === 0 || netBlocks.length === 0) return;

        // Check resolved (ip, protocol, port) endpoints where IAM allows access while iptables drops traffic
        const reported = new Set();
        resources.forEach(res => {
            const ipt = res.platform && res.platform.iptables;
            if (!ipt) return;
            const endpointKey = `${ipt.ip || '0.0.0.0/0'}:${ipt.protocol || 'tcp'}/${ipt.port || '*'}`;
            iamAllows.forEach(ia => {
                netBlocks.forEach(nb => {
                    const pairKey = `${ia.idx}:${nb.idx}:${endpointKey}`;
                    if (reported.has(pairKey)) return;
                    reported.add(pairKey);
                    const awsActs = (ia.rule.platformActions && ia.rule.platformActions.aws)
                        ? ia.rule.platformActions.aws.join(', ')
                        : ia.rule.operation;
                    conflicts.push({
                        type: 'CROSS_LAYER_CONFLICT',
                        severity: 'high',
                        message: `Cross-layer conflict on ${endpointKey}: Rule ${ia.idx + 1} permits identity-layer "${ia.rule.operation}" (${awsActs}) while Rule ${nb.idx + 1} (${nb.rule.effect} "${nb.rule.operation}") emits an iptables DROP blocking traffic to ${endpointKey}.`,
                        rules: [ia.idx, nb.idx],
                        endpoint: endpointKey
                    });
                });
            });
        });
    }
};


// ---- AWS IAM Generator ----
const AWSGenerator = {
    generate(resolvedPolicy) {
        const statements = [];
        const resources = resolvedPolicy.resources;

        resolvedPolicy.rules.forEach(rule => {
            const awsActions = rule.platformActions ? rule.platformActions.aws : [`*`];
            const arns = resources.map(r => r.platform.aws.arn);

            const statement = {
                Sid: `APT${resolvedPolicy.metadata.id.replace(/[^a-zA-Z0-9]/g, '')}${statements.length + 1}`,
                Effect: rule.effect === 'allow' ? 'Allow' : 'Deny',
                Action: awsActions || ['*'],
                Resource: arns.length === 1 ? arns[0] : arns
            };

            // Add conditions
            const condition = this._buildCondition(resolvedPolicy.conditions, resolvedPolicy.metadata.effectiveDate);
            if (Object.keys(condition).length > 0) {
                statement.Condition = condition;
            }

            statements.push(statement);
        });

        return {
            Version: '2012-10-17',
            Statement: statements
        };
    },

    _toIsoTimestamp(timeVal, effectiveDate) {
        const raw = String(timeVal || '').trim();
        // Already full ISO 8601 date-time
        if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(raw)) {
            return raw;
        }
        const datePrefix = (effectiveDate && /^\d{4}-\d{2}-\d{2}$/.test(String(effectiveDate)))
            ? String(effectiveDate)
            : new Date().toISOString().split('T')[0];
        if (/^\d{2}:\d{2}$/.test(raw)) {
            return `${datePrefix}T${raw}:00Z`;
        }
        if (/^\d{2}:\d{2}:\d{2}$/.test(raw)) {
            return `${datePrefix}T${raw}Z`;
        }
        return raw;
    },

    _buildCondition(conditions, effectiveDate) {
        const cond = {};
        if (!conditions) return cond;

        if (conditions.time_range) {
            const tr = conditions.time_range;
            cond.DateGreaterThan = { 'aws:CurrentTime': this._toIsoTimestamp(tr.start || '00:00', effectiveDate) };
            cond.DateLessThan = { 'aws:CurrentTime': this._toIsoTimestamp(tr.end || '23:59', effectiveDate) };
        }

        if (conditions.source_ip) {
            const ips = Array.isArray(conditions.source_ip) ? conditions.source_ip : Object.values(conditions.source_ip);
            cond.IpAddress = { 'aws:SourceIp': ips };
        }

        if (conditions.mfa_required === true || conditions.mfa_required === 'true') {
            cond.Bool = { 'aws:MultiFactorAuthPresent': 'true' };
        }

        return cond;
    }
};


// ---- Azure Policy Generator ----
const AzureGenerator = {
    generate(resolvedPolicy) {
        const rules = [];

        resolvedPolicy.rules.forEach(rule => {
            const effect = rule.effect === 'allow' ? 'Audit' : 'Deny';
            const resources = resolvedPolicy.resources;

            resources.forEach(resource => {
                rules.push({
                    type: resource.platform.azure.type,
                    effect: effect,
                    operation: rule.operation,
                    scope: resource.platform.azure.scope
                });
            });
        });

        const policyDef = {
            properties: {
                displayName: `APT: ${resolvedPolicy.metadata.name}`,
                description: `Auto-generated by APT SecureCloud v1.0 | Policy ID: ${resolvedPolicy.metadata.id} | Generated: ${new Date().toISOString()}`,
                mode: 'All',
                metadata: {
                    version: resolvedPolicy.metadata.version,
                    category: 'Security',
                    aptGenerated: true,
                    compliance: resolvedPolicy.metadata.compliance
                },
                policyRule: {
                    if: {
                        allOf: this._buildConditions(rules, resolvedPolicy.conditions)
                    },
                    then: {
                        effect: rules.length > 0 ? rules[0].effect : 'Audit'
                    }
                }
            }
        };

        return policyDef;
    },

    _buildConditions(rules, conditions) {
        const allOf = [];

        if (rules.length > 0) {
            allOf.push({
                field: 'type',
                in: [...new Set(rules.map(r => r.type))]
            });
        }

        if (conditions) {
            if (conditions.source_ip) {
                const ips = Array.isArray(conditions.source_ip) ? conditions.source_ip : Object.values(conditions.source_ip);
                allOf.push({
                    field: 'Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix',
                    notIn: ips
                });
            }
        }

        if (allOf.length === 0) {
            allOf.push({ field: 'type', exists: true });
        }

        return allOf;
    }
};


// ---- iptables Generator ----
const IptablesGenerator = {
    generate(resolvedPolicy) {
        const lines = [
            '# ============================================',
            `# APT SecureCloud — iptables Rules`,
            `# Policy: ${resolvedPolicy.metadata.name}`,
            `# ID: ${resolvedPolicy.metadata.id}`,
            `# Generated: ${new Date().toISOString()}`,
            '# ============================================',
            '*filter',
            ':INPUT DROP [0:0]',
            ':FORWARD DROP [0:0]',
            ':OUTPUT ACCEPT [0:0]',
            '',
            '# Allow established connections',
            '-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT',
            '-A INPUT -i lo -j ACCEPT',
            ''
        ];

        const resources = resolvedPolicy.resources;
        const conditions = resolvedPolicy.conditions;

        resolvedPolicy.rules.forEach((rule, idx) => {
            const target = rule.effect === 'allow' ? 'ACCEPT' : 'DROP';
            const comment = `APT Rule ${idx + 1}: ${rule.effect} ${rule.operation}`;

            resources.forEach(resource => {
                const res = resource.platform.iptables;
                const srcIps = this._getSourceIPs(conditions);

                srcIps.forEach(srcIp => {
                    let ruleLine = `-A INPUT`;
                    if (srcIp !== '0.0.0.0/0') ruleLine += ` -s ${srcIp}`;
                    if (res.ip && res.ip !== '0.0.0.0/0') ruleLine += ` -d ${res.ip}`;
                    ruleLine += ` -p ${res.protocol || 'tcp'}`;
                    if (res.port) ruleLine += ` --dport ${res.port}`;
                    ruleLine += ` -m comment --comment "${comment}"`;
                    ruleLine += ` -j ${target}`;
                    lines.push(ruleLine);
                });
            });
        });

        lines.push('');
        lines.push('# Default drop all other traffic');
        lines.push('-A INPUT -j DROP');
        lines.push('');
        lines.push('COMMIT');
        lines.push('# End of APT generated rules');

        return lines.join('\n');
    },

    _getSourceIPs(conditions) {
        if (conditions && conditions.source_ip) {
            if (Array.isArray(conditions.source_ip)) return conditions.source_ip;
            if (typeof conditions.source_ip === 'object') return Object.values(conditions.source_ip);
        }
        return ['0.0.0.0/0'];
    }
};


// ---- Schema Validator ----
const PolicyValidator = {
    validateAWS(policy) {
        const errors = [];
        if (!policy.Version) errors.push('Missing Version field');
        if (!policy.Statement || !Array.isArray(policy.Statement)) errors.push('Missing or invalid Statement array');
        else {
            policy.Statement.forEach((stmt, i) => {
                if (!stmt.Effect) errors.push(`Statement ${i + 1}: Missing Effect`);
                if (!stmt.Action) errors.push(`Statement ${i + 1}: Missing Action`);
                if (!stmt.Resource) errors.push(`Statement ${i + 1}: Missing Resource`);
            });
        }
        return { valid: errors.length === 0, errors };
    },

    validateAzure(policy) {
        const errors = [];
        if (!policy.properties) errors.push('Missing properties object');
        else {
            if (!policy.properties.displayName) errors.push('Missing displayName');
            if (!policy.properties.policyRule) errors.push('Missing policyRule');
        }
        return { valid: errors.length === 0, errors };
    },

    validateIptables(rules) {
        const errors = [];
        const lines = rules.split('\n');
        const hasFilter = lines.some(l => l.trim() === '*filter');
        const hasCommit = lines.some(l => l.trim() === 'COMMIT');
        if (!hasFilter) errors.push('Missing *filter table declaration');
        if (!hasCommit) errors.push('Missing COMMIT statement');
        return { valid: errors.length === 0, errors };
    }
};


// ---- Sample Policies ----
const SamplePolicies = {
    'data-analyst-readonly': `policy:
  id: pol-001
  name: Data Analyst Read-Only Access
  version: '1.0'
  author: Security Team
  effective_date: '2025-01-01'
  compliance:
    - ISO 27001
    - NIST CSF

  subjects:
    - role: data-analyst

  resources:
    - type: database
      name: production-db-snapshots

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
    time_range:
      start: '08:00'
      end: '18:00'
      timezone: WAT
    source_ip:
      - 10.0.0.0/8
    mfa_required: true`,

    'admin-full-access': `policy:
  id: pol-002
  name: Administrator Full Access with MFA
  version: '1.0'
  author: CISO Office
  effective_date: '2025-03-01'
  compliance:
    - SOC 2
    - NDPR

  subjects:
    - role: cloud-admin
    - role: security-admin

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
      - 192.168.1.0/24
    mfa_required: true`,

    'network-restrict': `policy:
  id: pol-003
  name: Network Traffic Restriction
  version: '1.0'
  author: Network Security Team
  effective_date: '2025-02-15'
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
        - network:deny

  conditions:
    source_ip:
      - 203.0.113.0/24
      - 198.51.100.0/24`,

    'dev-staging-access': `policy:
  id: pol-004
  name: Developer Staging Environment Access
  version: '1.0'
  author: DevOps Team
  effective_date: '2025-04-01'
  compliance:
    - ISO 27001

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
      timezone: WAT
    source_ip:
      - 10.0.0.0/8
    mfa_required: false`,

    'compliance-audit': `policy:
  id: pol-005
  name: Compliance Audit Trail Policy
  version: '1.0'
  author: Compliance Officer
  effective_date: '2025-01-01'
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
      - 10.0.0.0/8`
};


// ---- Main Translation Pipeline ----
const TranslationPipeline = {
    auditLog: [],
    translationCount: 0,
    totalConflicts: 0,
    latencies: [],

    translate(yamlText, options = {}) {
        const startTime = performance.now();
        const stageTimes = {};
        const result = {
            success: false,
            aws: null,
            azure: null,
            iptables: null,
            conflicts: [],
            validations: {},
            metadata: {},
            latencyMs: 0,
            stageTimes: {}
        };

        try {
            // Stage 1: Parse
            const t1 = performance.now();
            this._log('translation', 'Stage 1: Parsing PSL document...');
            const ast = PSLParser.parse(yamlText);
            const validation = PSLParser.validate(ast);
            if (!validation.valid) {
                this._log('error', `Parse validation failed: ${validation.errors.join(', ')}`);
                result.errors = validation.errors;
                return result;
            }
            this._log('validation', 'Stage 1 complete: PSL syntax validated successfully');
            stageTimes.parse = performance.now() - t1;

            // Stage 2: Resolve
            const t2 = performance.now();
            this._log('translation', 'Stage 2: Resolving semantic references...');
            const resolved = SemanticResolver.resolve(ast);
            result.metadata = resolved.metadata;
            this._log('validation', `Stage 2 complete: Resolved ${resolved.rules.length} rules across ${resolved.resources.length} resources`);
            stageTimes.resolve = performance.now() - t2;

            // Stage 3: Detect conflicts
            const t3 = performance.now();
            this._log('translation', 'Stage 3: Running conflict detection...');
            result.conflicts = ConflictDetector.detect(resolved, {
                detectShadow: options.detectShadow !== false,
                detectConflict: options.detectConflict !== false,
                detectOverperm: options.detectOverperm !== false,
                detectCrossLayer: options.detectCrossLayer !== false
            });
            if (result.conflicts.length > 0) {
                result.conflicts.forEach(c => {
                    this._log('conflict', `${c.type}: ${c.message}`);
                });
                this.totalConflicts += result.conflicts.length;
            } else {
                this._log('validation', 'Stage 3 complete: No conflicts detected');
            }
            stageTimes.detect = performance.now() - t3;

            // Stage 4: Generate platform-specific policies
            const t4 = performance.now();
            this._log('translation', 'Stage 4: Generating platform-specific configurations...');

            if (options.targetAWS !== false) {
                result.aws = AWSGenerator.generate(resolved);
                this._log('translation', 'AWS IAM policy generated successfully');
            }

            if (options.targetAzure !== false) {
                result.azure = AzureGenerator.generate(resolved);
                this._log('translation', 'Azure Policy definition generated successfully');
            }

            if (options.targetIptables !== false) {
                result.iptables = IptablesGenerator.generate(resolved);
                this._log('translation', 'iptables rule set generated successfully');
            }
            stageTimes.generate = performance.now() - t4;

            // Stage 5: Validate generated outputs
            const t5 = performance.now();
            this._log('translation', 'Stage 5: Validating generated configurations...');
            result.validations = {};

            if (result.aws) {
                result.validations.aws = PolicyValidator.validateAWS(result.aws);
                this._log('validation', `AWS validation: ${result.validations.aws.valid ? 'PASSED' : 'FAILED — ' + result.validations.aws.errors.join(', ')}`);
            }
            if (result.azure) {
                result.validations.azure = PolicyValidator.validateAzure(result.azure);
                this._log('validation', `Azure validation: ${result.validations.azure.valid ? 'PASSED' : 'FAILED — ' + result.validations.azure.errors.join(', ')}`);
            }
            if (result.iptables) {
                result.validations.iptables = PolicyValidator.validateIptables(result.iptables);
                this._log('validation', `iptables validation: ${result.validations.iptables.valid ? 'PASSED' : 'FAILED — ' + result.validations.iptables.errors.join(', ')}`);
            }
            stageTimes.validate = performance.now() - t5;

            // Stage 6: Deploy (simulated)
            this._log('translation', 'Stage 6: Deployment ready (simulation mode — configurations available for download)');

            result.success = true;
            this.translationCount++;

        } catch (err) {
            this._log('error', `Translation pipeline error: ${err.message}`);
            result.errors = [err.message];
        }

        const endTime = performance.now();
        result.latencyMs = parseFloat((endTime - startTime).toFixed(2));
        result.stageTimes = stageTimes;
        this.latencies.push(result.latencyMs);
        this._log('translation', `Translation completed in ${result.latencyMs.toFixed(3)}ms`);

        return result;
    },

    _log(type, message) {
        this.auditLog.push({
            timestamp: new Date().toISOString(),
            type: type,
            message: message
        });
    },

    getStats() {
        const avgLatency = this.latencies.length > 0
            ? Math.round(this.latencies.reduce((a, b) => a + b, 0) / this.latencies.length)
            : 0;
        return {
            translations: this.translationCount,
            conflicts: this.totalConflicts,
            avgLatency: avgLatency,
            accuracy: '—'  // Accuracy is computed by the test harness, not hardcoded
        };
    },

    getAuditLog(filter) {
        if (!filter || filter === 'all') return this.auditLog;
        return this.auditLog.filter(e => e.type === filter);
    },

    exportAuditLog() {
        return JSON.stringify(this.auditLog, null, 2);
    }
};

// ---- Node.js module exports (no-op in browser) ----
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        PSLParser,
        SemanticResolver,
        ConflictDetector,
        AWSGenerator,
        AzureGenerator,
        IptablesGenerator,
        PolicyValidator,
        TranslationPipeline,
        SamplePolicies,
        ResourceRegistry,
        PolicyEffect
    };
}
