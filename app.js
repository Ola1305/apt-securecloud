/* ============================================
   APT SecureCloud — Application Controller
   UI logic, page routing, event handling
   ============================================ */

document.addEventListener('DOMContentLoaded', () => {
    // ---- Page Navigation ----
    const navLinks = document.querySelectorAll('[data-page]');
    const pages = document.querySelectorAll('.page');

    function navigateTo(pageId) {
        pages.forEach(p => p.classList.remove('active'));
        navLinks.forEach(l => l.classList.remove('active'));
        const target = document.getElementById('page-' + pageId);
        if (target) target.classList.add('active');
        document.querySelectorAll(`.nav-link[data-page="${pageId}"]`).forEach(l => l.classList.add('active'));
        updateDashboardStats();
    }

    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            navigateTo(link.dataset.page);
        });
    });

    // ---- Sample Policy Loader ----
    const sampleSelector = document.getElementById('sample-selector');
    const policyInput = document.getElementById('policy-input');

    sampleSelector.addEventListener('change', () => {
        const key = sampleSelector.value;
        if (key && SamplePolicies[key]) {
            policyInput.value = SamplePolicies[key];
            showStatus('Sample policy loaded: ' + key.replace(/-/g, ' '), 'success');
        }
    });

    // ---- Translate Button ----
    const btnTranslate = document.getElementById('btn-translate');
    const btnClear = document.getElementById('btn-clear');

    btnTranslate.addEventListener('click', () => {
        const yaml = policyInput.value.trim();
        if (!yaml) {
            showStatus('Please enter a PSL policy or load a sample policy.', 'error');
            return;
        }

        const options = {
            targetAWS: document.getElementById('target-aws').checked,
            targetAzure: document.getElementById('target-azure').checked,
            targetIptables: document.getElementById('target-iptables').checked,
            detectShadow: document.getElementById('detect-shadow').checked,
            detectConflict: document.getElementById('detect-conflict').checked,
            detectOverperm: document.getElementById('detect-overperm').checked
        };

        // Animate button
        btnTranslate.disabled = true;
        btnTranslate.textContent = 'Translating...';

        setTimeout(() => {
            const result = TranslationPipeline.translate(yaml, options);

            if (result.success) {
                showStatus(`Translation completed in ${result.latencyMs}ms — ${result.conflicts.length} conflict(s) detected`,
                    result.conflicts.length > 0 ? 'warning' : 'success');
                displayResults(result);
                updateDashboardStats();
                addRecentTranslation(result);
                navigateTo('results');
            } else {
                const errMsg = result.errors ? result.errors.join('; ') : 'Unknown error';
                showStatus('Translation failed: ' + errMsg, 'error');
            }

            btnTranslate.disabled = false;
            btnTranslate.innerHTML = '<svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 10V3L4 14h7v7l9-11h-7z"/></svg> Translate Policy';
        }, 300);
    });

    btnClear.addEventListener('click', () => {
        policyInput.value = '';
        sampleSelector.value = '';
        showStatus('Editor cleared.', 'success');
    });

    // ---- Results Display ----
    function displayResults(result) {
        document.getElementById('results-empty').style.display = 'none';
        document.getElementById('results-content').style.display = 'block';

        // Summary
        const summary = document.getElementById('results-summary');
        const platforms = [result.aws && 'AWS', result.azure && 'Azure', result.iptables && 'iptables'].filter(Boolean);
        summary.innerHTML = `
            <div class="summary-item"><div class="summary-value success">✓</div><div class="summary-label">Translation Status</div></div>
            <div class="summary-item"><div class="summary-value info">${platforms.length}</div><div class="summary-label">Platforms Generated</div></div>
            <div class="summary-item"><div class="summary-value ${result.conflicts.length > 0 ? 'warning' : 'success'}">${result.conflicts.length}</div><div class="summary-label">Conflicts Found</div></div>
            <div class="summary-item"><div class="summary-value info">${result.latencyMs}ms</div><div class="summary-label">Pipeline Latency</div></div>
            <div class="summary-item"><div class="summary-value success">${result.metadata.name || 'N/A'}</div><div class="summary-label">Policy Name</div></div>
        `;

        // Conflicts
        const conflictReport = document.getElementById('conflict-report');
        if (result.conflicts.length > 0) {
            conflictReport.style.display = 'block';
            conflictReport.innerHTML = '<h4>⚠ Conflict Detection Report</h4>' +
                result.conflicts.map(c => `
                    <div class="conflict-item">
                        <div class="conflict-type">${c.type} (${c.severity})</div>
                        <div class="conflict-desc">${c.message}</div>
                    </div>
                `).join('');
        } else {
            conflictReport.style.display = 'none';
        }

        // Code outputs
        if (result.aws) {
            document.getElementById('aws-output').textContent = JSON.stringify(result.aws, null, 2);
        } else {
            document.getElementById('aws-output').textContent = '// AWS IAM generation was not selected';
        }

        if (result.azure) {
            document.getElementById('azure-output').textContent = JSON.stringify(result.azure, null, 2);
        } else {
            document.getElementById('azure-output').textContent = '// Azure Policy generation was not selected';
        }

        if (result.iptables) {
            document.getElementById('iptables-output').textContent = result.iptables;
        } else {
            document.getElementById('iptables-output').textContent = '# iptables generation was not selected';
        }
    }

    // ---- Tabs ----
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
        });
    });

    // ---- Dashboard Stats ----
    function updateDashboardStats() {
        const stats = TranslationPipeline.getStats();
        document.getElementById('stat-translations').textContent = stats.translations;
        document.getElementById('stat-accuracy').textContent = stats.accuracy;
        document.getElementById('stat-conflicts').textContent = stats.conflicts;
        document.getElementById('stat-latency').textContent = stats.avgLatency > 0 ? stats.avgLatency + 'ms' : '—';

        // Update audit log display
        updateAuditLog();
    }

    // ---- Recent Translations ----
    const recentTranslations = [];

    function addRecentTranslation(result) {
        recentTranslations.unshift({
            name: result.metadata.name || 'Untitled Policy',
            id: result.metadata.id || 'N/A',
            time: new Date().toLocaleTimeString(),
            platforms: [result.aws && 'AWS', result.azure && 'Azure', result.iptables && 'iptables'].filter(Boolean).join(', '),
            conflicts: result.conflicts.length,
            latency: result.latencyMs
        });

        const emptyState = document.getElementById('recent-empty');
        const list = document.getElementById('recent-list');

        if (recentTranslations.length > 0) {
            emptyState.style.display = 'none';
            list.style.display = 'block';
            list.innerHTML = recentTranslations.map(t => `
                <div class="recent-item" onclick="document.querySelector('[data-page=results]').click()">
                    <div>
                        <div class="recent-name">${t.name}</div>
                        <div class="recent-meta">${t.platforms} • ${t.conflicts} conflicts • ${t.latency}ms</div>
                    </div>
                    <div class="recent-meta">${t.time}</div>
                </div>
            `).join('');
        }
    }

    // ---- Audit Log ----
    function updateAuditLog() {
        const filter = document.getElementById('audit-filter').value;
        const entries = TranslationPipeline.getAuditLog(filter);
        const emptyState = document.getElementById('audit-empty');
        const list = document.getElementById('audit-list');

        if (entries.length > 0) {
            emptyState.style.display = 'none';
            list.style.display = 'block';
            list.innerHTML = entries.map(e => {
                const time = new Date(e.timestamp).toLocaleString();
                return `
                    <div class="audit-entry">
                        <span class="audit-time">${time}</span>
                        <span class="audit-type ${e.type}">${e.type}</span>
                        <span class="audit-msg">${e.message}</span>
                    </div>
                `;
            }).join('');
        } else {
            emptyState.style.display = 'block';
            list.style.display = 'none';
        }
    }

    document.getElementById('audit-filter').addEventListener('change', updateAuditLog);

    // ---- Export Audit Log ----
    document.getElementById('btn-export-audit').addEventListener('click', () => {
        const data = TranslationPipeline.exportAuditLog();
        const blob = new Blob([data], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `apt-audit-log-${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        URL.revokeObjectURL(url);
    });

    // ---- Status Message ----
    function showStatus(message, type) {
        const el = document.getElementById('editor-status');
        el.textContent = message;
        el.className = 'status-msg ' + type;
        el.style.display = 'block';
        setTimeout(() => { el.style.display = 'none'; }, 5000);
    }

    // ---- Tab key in editor ----
    policyInput.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') {
            e.preventDefault();
            const start = policyInput.selectionStart;
            const end = policyInput.selectionEnd;
            policyInput.value = policyInput.value.substring(0, start) + '  ' + policyInput.value.substring(end);
            policyInput.selectionStart = policyInput.selectionEnd = start + 2;
        }
    });

    // Initialise
    updateDashboardStats();
});

// ---- Global Copy Function ----
function copyToClipboard(elementId) {
    const el = document.getElementById(elementId);
    if (el) {
        navigator.clipboard.writeText(el.textContent).then(() => {
            const btn = el.previousElementSibling ? el.previousElementSibling.querySelector('.btn') : null;
            // Brief visual feedback
        }).catch(() => {
            // Fallback
            const range = document.createRange();
            range.selectNode(el);
            window.getSelection().removeAllRanges();
            window.getSelection().addRange(range);
            document.execCommand('copy');
            window.getSelection().removeAllRanges();
        });
    }
}
