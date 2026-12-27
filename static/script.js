/* ═══════════════════════════════════════════════════════
   PhishIntel — SOC Analyst Investigation Dashboard
   Frontend Logic
═══════════════════════════════════════════════════════ */

// API base URL — empty string = same origin (local dev).
// When deployed on Netlify, set this to your Railway backend URL:
//   e.g. "https://phishintel-backend.up.railway.app"
const API_BASE = window.PHISHINTEL_API_BASE || '';

// Global state
let _lastResult = null;

// ═══════════════════════════════════════
// DRAG & DROP
// ═══════════════════════════════════════
const dropZone  = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');

dropZone.addEventListener('dragover',  e => { e.preventDefault(); dropZone.classList.add('drag-over'); });
dropZone.addEventListener('dragleave', ()  => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
    e.preventDefault(); dropZone.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file && file.name.endsWith('.eml')) uploadFile(file);
    else showToast('Please upload a .eml file', 'error');
});
dropZone.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', e => { if (e.target.files[0]) uploadFile(e.target.files[0]); });

// ═══════════════════════════════════════
// UPLOAD & ANALYSE
// ═══════════════════════════════════════
async function uploadFile(file) {
    const formData = new FormData();
    formData.append('file', file);
    await runAnalysis(formData, false);
}

async function useSampleEmail() {
    await runAnalysis(JSON.stringify({ use_sample: true }), true);
}

const STEPS = ['parse', 'ioc', 'ti', 'kc', 'mitre', 'verdict'];

async function runAnalysis(data, isJson) {
    showProgress();
    setStep('parse', 'active');

    try {
        const opts = isJson
            ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: data }
            : { method: 'POST', body: data };

        updateProgress(10, 'Parsing email headers…');
        setStep('parse', 'done'); setStep('ioc', 'active');

        // The fetch itself takes most of the time (TI calls are server-side)
        const fetchPromise = fetch(`${API_BASE}/api/analyze`, opts);

        // Animate progress during server-side TI lookups
        await animateProgress(fetchPromise);

        const resp = await fetchPromise;
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            throw new Error(err.error || `HTTP ${resp.status}`);
        }

        setStep('mitre', 'done'); setStep('verdict', 'active');
        updateProgress(95, 'Generating verdict…');

        const result = await resp.json();
        _lastResult = result;

        updateProgress(100, 'Investigation complete!');
        setStep('verdict', 'done');
        await sleep(500);

        renderResults(result);
    } catch (err) {
        hideProgress();
        showToast('Analysis failed: ' + err.message, 'error');
    }
}

async function animateProgress(fetchPromise) {
    const steps = [
        [15, 'Extracting URLs and attachments…', 'ioc'],
        [30, 'Running VirusTotal domain checks…', 'ti'],
        [50, 'Scanning URLs against threat feeds…', 'ti'],
        [65, 'Checking IPs via AbuseIPDB…', 'ti'],
        [75, 'Mapping Cyber Kill Chain stages…', 'kc'],
        [85, 'Mapping MITRE ATT&CK techniques…', 'mitre'],
    ];
    let resolved = false;
    fetchPromise.then(() => { resolved = true; });

    for (const [pct, label, step] of steps) {
        if (resolved) break;
        updateProgress(pct, label);
        setStep(step, 'active');
        await sleep(600);
        if (pct >= 30 && pct < 85) setStep('ti', 'active');
    }
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ═══════════════════════════════════════
// PROGRESS
// ═══════════════════════════════════════
function showProgress() {
    document.getElementById('upload-section').style.display = 'none';
    document.getElementById('progress-section').classList.add('active');
    document.getElementById('investigation').classList.remove('active');
    document.getElementById('header-stats').style.display = 'none';
    STEPS.forEach(s => setStep(s, ''));
}
function hideProgress() {
    document.getElementById('progress-section').classList.remove('active');
    document.getElementById('upload-section').style.display = '';
}
function updateProgress(pct, text) {
    document.getElementById('progress-fill').style.width = pct + '%';
    document.getElementById('progress-pct').textContent = pct + '%';
    document.getElementById('progress-step').textContent = text;
}
function setStep(name, state) {
    const el = document.getElementById('pstep-' + name);
    if (!el) return;
    el.className = 'pstep' + (state ? ' ' + (state === 'active' ? 'active-step' : 'done') : '');
}

// ═══════════════════════════════════════
// PANEL TOGGLE
// ═══════════════════════════════════════
function togglePanel(name) {
    document.getElementById('body-' + name).classList.toggle('collapsed');
    document.getElementById('toggle-' + name).classList.toggle('collapsed');
}

// ═══════════════════════════════════════
// RESET
// ═══════════════════════════════════════
function resetDashboard() {
    _lastResult = null;
    document.getElementById('investigation').classList.remove('active');
    document.getElementById('header-stats').style.display = 'none';
    document.getElementById('upload-section').style.display = '';
    document.getElementById('file-input').value = '';
    // Restore panel bodies
    document.querySelectorAll('.panel-body').forEach(b => b.classList.remove('collapsed'));
    document.querySelectorAll('.panel-toggle').forEach(t => t.classList.remove('collapsed'));
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ═══════════════════════════════════════
// RENDER ALL
// ═══════════════════════════════════════
function renderResults(data) {
    document.getElementById('progress-section').classList.remove('active');
    document.getElementById('investigation').classList.add('active');

    renderOverview(data.parsed_email);
    renderAuth(data.parsed_email.authentication);
    renderHeaders(data.parsed_email.received_chain, data.threat_intel);
    renderIndicators(data.parsed_email.suspicious_indicators);
    renderIOCs(data.parsed_email);
    renderThreatIntel(data.threat_intel);
    renderKillChain(data.kill_chain);
    renderMitre(data.mitre_attack || []);
    renderDefanged(data.defanged_iocs || {});
    renderBodyPreview(data.body_text || '');
    renderVerdict(data.verdict);
    renderToolbar(data.verdict);
    updateHeaderStats(data);

    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ═══════════════════════════════════════
// HEADER STATS
// ═══════════════════════════════════════
function updateHeaderStats(data) {
    const iocCount = (data.parsed_email.urls || []).length + (data.parsed_email.attachments || []).length
        + (data.threat_intel.domains || []).length + (data.threat_intel.ips || []).length;
    const indCount = (data.parsed_email.suspicious_indicators || []).length;
    const mitreCount = (data.mitre_attack || []).length;
    const score = data.verdict.risk_score;
    const scoreColor = score >= 70 ? 'var(--red)' : score >= 45 ? 'var(--orange)' : score >= 25 ? 'var(--yellow)' : 'var(--green)';

    document.getElementById('hstat-iocs').textContent = iocCount;
    document.getElementById('hstat-indicators').textContent = indCount;
    document.getElementById('hstat-score').textContent = score;
    document.getElementById('hstat-score').style.color = scoreColor;
    document.getElementById('hstat-mitre').textContent = mitreCount;
    document.getElementById('header-stats').style.display = 'flex';
}

// ═══════════════════════════════════════
// TOOLBAR
// ═══════════════════════════════════════
function renderToolbar(verdict) {
    const severityColor = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)', low: 'var(--green)' };
    const col = severityColor[verdict.severity] || 'var(--cyan)';
    document.getElementById('toolbar-verdict-badge').innerHTML =
        `<span class="badge badge-${verdict.severity}" style="font-size:0.82rem;padding:5px 14px">${esc(verdict.verdict_label)}</span>`;
    document.getElementById('toolbar-score-badge').innerHTML =
        `<span style="font-family:'JetBrains Mono',monospace;font-weight:700;color:${col};font-size:1rem">${verdict.risk_score}/100</span>`;
}

// ═══════════════════════════════════════
// 1. EMAIL OVERVIEW
// ═══════════════════════════════════════
function renderOverview(parsed) {
    const m = parsed.metadata;
    const fields = [
        ['From',              m.from],
        ['To',                m.to],
        ['Subject',           m.subject],
        ['Date',              m.date],
        ['Reply-To',          m.reply_to || '—'],
        ['Return-Path',       m.return_path || '—'],
        ['Message-ID',        m.message_id || '—'],
        ['X-Mailer',          m.x_mailer || '—'],
        ['Content-Type',      m.content_type],
        ['From Domain',       m.from_domain],
        ['Reply-To Domain',   m.reply_to_domain || '—'],
        ['Return-Path Domain',m.return_path_domain || '—'],
    ];
    document.getElementById('body-overview').innerHTML =
        '<div class="meta-grid">' + fields.map(([label, val]) =>
            `<div class="meta-item"><div class="meta-label">${label}</div><div class="meta-value">${esc(val)}</div></div>`
        ).join('') + '</div>';
}

// ═══════════════════════════════════════
// 2. AUTHENTICATION
// ═══════════════════════════════════════
function renderAuth(auth) {
    const protos = ['spf', 'dkim', 'dmarc'];
    let html = '<div class="auth-grid">';
    for (const p of protos) {
        const r = auth[p] || {};
        const cls  = r.is_pass ? 'pass' : r.is_fail ? 'fail' : '';
        const icon = r.is_pass ? '✅' : r.is_fail ? '❌' : '❓';
        const badgeCls = r.is_pass ? 'badge-pass' : r.is_fail ? 'badge-fail' : 'badge-missing';
        html += `<div class="auth-card ${cls}">
            <h3>${p.toUpperCase()}</h3>
            <div class="auth-status">${icon}</div>
            <span class="badge ${badgeCls}">${esc(r.status || 'not_found')}</span>
        </div>`;
    }
    html += '</div>';
    if (auth.raw) {
        html += `<div style="margin-top:16px">
            <div class="meta-label">Raw Authentication-Results</div>
            <div class="meta-value" style="font-size:0.73rem;color:var(--text-dim);margin-top:6px;white-space:pre-wrap;line-height:1.5">${esc(auth.raw)}</div>
        </div>`;
    }
    document.getElementById('body-auth').innerHTML = html;
}

// ═══════════════════════════════════════
// 3. MAIL PATH
// ═══════════════════════════════════════
function renderHeaders(chain, ti) {
    if (!chain || !chain.length) {
        document.getElementById('body-headers').innerHTML = '<div class="empty-state">No Received headers found</div>';
        return;
    }
    // Build lookup of flagged IPs
    const flaggedIPs = new Set((ti.ips || []).filter(i => i.abuse_score > 50).map(i => i.ip));
    let html = '';
    for (const hop of chain) {
        const flagged = hop.ip_address && flaggedIPs.has(hop.ip_address);
        html += `<div class="hop-item">
            <div class="hop-number">${hop.hop_number}</div>
            <div class="hop-details">
                <div class="hop-server">from <strong>${esc(hop.from_server || '?')}</strong> by <strong>${esc(hop.by_server || '?')}</strong></div>
                ${hop.ip_address ? `<div class="hop-ip">IP: ${esc(hop.ip_address)}${flagged ? ' <span class="badge badge-critical" style="font-size:0.65rem">HIGH ABUSE</span>' : ''}</div>` : ''}
                ${hop.timestamp ? `<div class="hop-time">${esc(hop.timestamp)}</div>` : ''}
            </div>
        </div>`;
    }
    document.getElementById('body-headers').innerHTML = html;
}

// ═══════════════════════════════════════
// 4. SUSPICIOUS INDICATORS
// ═══════════════════════════════════════
function renderIndicators(indicators) {
    const el = document.getElementById('body-indicators');
    const badge = document.getElementById('badge-indicators');

    if (!indicators || !indicators.length) {
        el.innerHTML = '<div class="empty-state">✅ No suspicious indicators detected</div>';
        badge.style.display = 'none';
        return;
    }

    badge.textContent = indicators.length;
    badge.style.display = 'inline';

    // Sort by severity
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    indicators = [...indicators].sort((a, b) => (order[a.severity] || 9) - (order[b.severity] || 9));

    el.innerHTML = indicators.map(ind => `
        <div class="indicator-item ${ind.severity}">
            <span class="badge badge-${ind.severity}">${ind.severity}</span>
            <div>
                <div class="indicator-title">${esc(ind.title)}</div>
                <div class="indicator-desc">${esc(ind.description)}</div>
            </div>
        </div>`).join('');
}

// ═══════════════════════════════════════
// 5. EXTRACTED IOCs
// ═══════════════════════════════════════
function renderIOCs(parsed) {
    const badge = document.getElementById('badge-iocs');
    let html = '';
    const urls = parsed.urls || [];
    const atts = parsed.attachments || [];
    const total = urls.length + atts.length;

    badge.textContent = total;
    badge.style.display = total ? 'inline' : 'none';

    if (urls.length) {
        html += `<div class="section-label">Extracted URLs (${urls.length})</div>`;
        for (const u of urls) {
            html += `<div class="url-item">
                <span class="url-scheme">${esc(u.scheme)}://</span><span class="url-domain">${esc(u.domain)}</span><span class="url-path">${esc(u.path)}</span>
            </div>`;
        }
    }

    if (atts.length) {
        html += `<div class="section-label" style="margin-top:20px">Attachments (${atts.length})</div>`;
        html += `<table class="ti-table"><thead>
            <tr><th>Filename</th><th>Content Type</th><th>Size</th><th>SHA-256</th><th>Risk</th></tr>
        </thead><tbody>`;
        for (const a of atts) {
            const risk = a.is_dangerous_type
                ? '<span class="badge badge-critical">⚠ Dangerous</span>'
                : '<span class="badge badge-pass">✓ Safe type</span>';
            html += `<tr>
                <td>${esc(a.filename)}</td>
                <td>${esc(a.content_type)}</td>
                <td>${a.size_bytes} B</td>
                <td style="font-size:0.68rem;max-width:200px;overflow:hidden;text-overflow:ellipsis">${esc(a.sha256 || '—')}</td>
                <td>${risk}</td>
            </tr>`;
        }
        html += '</tbody></table>';
    }

    if (!html) html = '<div class="empty-state">No IOCs extracted</div>';
    document.getElementById('body-iocs').innerHTML = html;
}

// ═══════════════════════════════════════
// 6. THREAT INTEL
// ═══════════════════════════════════════
function renderThreatIntel(ti) {
    let html = '';

    if (ti.domains && ti.domains.length) {
        html += '<div class="section-label">🌐 Domain Reputation (VirusTotal)</div>';
        html += `<table class="ti-table"><thead>
            <tr><th>Domain</th><th>Malicious</th><th>Suspicious</th><th>Harmless</th><th>Total Engines</th><th>Reputation</th></tr>
        </thead><tbody>`;
        for (const d of ti.domains) {
            if (d.status === 'success') {
                const c = d.malicious > 0 ? 'var(--red)' : 'var(--green)';
                html += `<tr>
                    <td>${esc(d.domain)}</td>
                    <td style="color:${c};font-weight:700">${d.malicious}</td>
                    <td style="color:var(--orange)">${d.suspicious}</td>
                    <td>${d.harmless}</td>
                    <td>${d.total_engines}</td>
                    <td style="color:${d.reputation < 0 ? 'var(--red)' : 'var(--green)'}">${d.reputation}</td>
                </tr>`;
            } else {
                html += `<tr><td>${esc(d.domain || '')}</td><td colspan="5" style="color:var(--text-dim)">${esc(d.message || d.status)}</td></tr>`;
            }
        }
        html += '</tbody></table>';
    }

    if (ti.urls && ti.urls.length) {
        html += '<div class="section-label" style="margin-top:20px">🔗 URL Scan (VirusTotal)</div>';
        html += `<table class="ti-table"><thead>
            <tr><th>URL</th><th>Malicious</th><th>Suspicious</th><th>Harmless</th><th>Total Engines</th></tr>
        </thead><tbody>`;
        for (const u of ti.urls) {
            if (u.status === 'success') {
                const c = u.malicious > 0 ? 'var(--red)' : 'var(--green)';
                html += `<tr>
                    <td style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(u.url)}</td>
                    <td style="color:${c};font-weight:700">${u.malicious}</td>
                    <td style="color:var(--orange)">${u.suspicious}</td>
                    <td>${u.harmless}</td>
                    <td>${u.total_engines}</td>
                </tr>`;
            } else {
                html += `<tr><td>${esc(u.url || '')}</td><td colspan="4" style="color:var(--text-dim)">${esc(u.message || u.status)}</td></tr>`;
            }
        }
        html += '</tbody></table>';
    }

    if (ti.ips && ti.ips.length) {
        html += '<div class="section-label" style="margin-top:20px">🛡️ IP Reputation (AbuseIPDB)</div>';
        html += `<table class="ti-table"><thead>
            <tr><th>IP</th><th>Abuse Score</th><th>Country</th><th>ISP</th><th>Total Reports</th><th>Last Reported</th></tr>
        </thead><tbody>`;
        for (const ip of ti.ips) {
            if (ip.status === 'success') {
                const c = ip.abuse_score > 50 ? 'var(--red)' : ip.abuse_score > 20 ? 'var(--orange)' : 'var(--green)';
                html += `<tr>
                    <td>${esc(ip.ip)}</td>
                    <td style="color:${c};font-weight:700">${ip.abuse_score}%</td>
                    <td>${esc(ip.country)}</td>
                    <td>${esc(ip.isp)}</td>
                    <td>${ip.total_reports}</td>
                    <td>${esc(ip.last_reported || '—')}</td>
                </tr>`;
            } else {
                html += `<tr><td>${esc(ip.ip || '')}</td><td colspan="5" style="color:var(--text-dim)">${esc(ip.message || ip.status)}</td></tr>`;
            }
        }
        html += '</tbody></table>';
    }

    if (ti.hashes && ti.hashes.length) {
        html += '<div class="section-label" style="margin-top:20px">📎 File Hash (VirusTotal)</div>';
        html += `<table class="ti-table"><thead>
            <tr><th>Hash (SHA-256)</th><th>Malicious</th><th>Suspicious</th><th>File Type</th><th>Engines</th></tr>
        </thead><tbody>`;
        for (const h of ti.hashes) {
            if (h.status === 'success') {
                const c = h.malicious > 0 ? 'var(--red)' : 'var(--green)';
                html += `<tr>
                    <td style="font-size:0.68rem">${esc(h.hash)}</td>
                    <td style="color:${c};font-weight:700">${h.malicious}</td>
                    <td>${h.suspicious}</td>
                    <td>${esc(h.file_type)}</td>
                    <td>${h.total_engines}</td>
                </tr>`;
            } else {
                html += `<tr><td style="font-size:0.68rem">${esc(h.hash || '')}</td><td colspan="4" style="color:var(--text-dim)">${esc(h.message || h.status)}</td></tr>`;
            }
        }
        html += '</tbody></table>';
    }

    if (!html) html = '<div class="empty-state">No threat intelligence data available</div>';
    document.getElementById('body-threatintel').innerHTML = html;
}

// ═══════════════════════════════════════
// 7. KILL CHAIN
// ═══════════════════════════════════════
function renderKillChain(stages) {
    const reached = stages.filter(s => s.reached).length;

    let html = `<div class="kc-summary">
        <div class="kc-summary-num">${reached}/7</div>
        <div>
            <strong>Kill chain stages reached</strong><br>
            <span style="font-size:0.8rem;color:var(--text-secondary)">${getKCSeverityText(reached)}</span>
        </div>
    </div>`;

    html += '<div class="kill-chain-timeline">';
    for (let i = 0; i < stages.length; i++) {
        const s = stages[i];
        const cls = s.reached ? 'reached' : 'safe';
        html += `<div class="kc-stage ${cls}">
            <div class="kc-icon">${s.icon}</div>
            <div class="kc-name">${esc(s.stage)}</div>
            <div class="kc-conf">${s.reached ? s.confidence + '% conf.' : '—'}</div>
            <ul class="kc-evidence">${s.evidence.slice(0,3).map(e => '<li>' + esc(e) + '</li>').join('')}</ul>
        </div>`;
        if (i < stages.length - 1) html += '<div class="kc-connector">›</div>';
    }
    html += '</div>';
    document.getElementById('body-killchain').innerHTML = html;
}

function getKCSeverityText(n) {
    if (n >= 6) return 'Full attack chain — immediate response required';
    if (n >= 4) return 'Advanced stage — high severity threat';
    if (n >= 2) return 'Early stage — monitor and investigate';
    return 'Minimal progression — low threat level';
}

// ═══════════════════════════════════════
// 8. MITRE ATT&CK
// ═══════════════════════════════════════
function renderMitre(techniques) {
    const badge = document.getElementById('badge-mitre');
    if (!techniques || !techniques.length) {
        document.getElementById('body-mitre').innerHTML = '<div class="empty-state">No ATT&CK techniques mapped</div>';
        badge.style.display = 'none';
        return;
    }

    badge.textContent = techniques.length + ' TTPs';
    badge.style.display = 'inline';

    // Group by tactic
    const byTactic = {};
    for (const t of techniques) {
        if (!byTactic[t.tactic]) byTactic[t.tactic] = [];
        byTactic[t.tactic].push(t);
    }

    let html = '';
    for (const [tactic, techs] of Object.entries(byTactic)) {
        html += `<div style="margin-bottom:20px">
            <div class="section-label" style="margin-bottom:10px">
                <span class="badge badge-info" style="font-size:0.68rem">${esc(tactic)}</span>
            </div>
            <div class="mitre-grid">`;
        for (const t of techs) {
            html += `<div class="mitre-card">
                <div class="mitre-card-header">
                    <div>
                        <div class="mitre-id">${esc(t.id)}</div>
                        <div class="mitre-name">${esc(t.name)}</div>
                    </div>
                </div>
                <div class="mitre-desc">${esc(t.description)}</div>
                ${t.evidence && t.evidence.length ? `<ul class="mitre-evidence">${t.evidence.map(e => '<li>' + esc(e) + '</li>').join('')}</ul>` : ''}
                <a class="mitre-link" href="${esc(t.url)}" target="_blank" rel="noopener">↗ View on MITRE ATT&CK</a>
            </div>`;
        }
        html += '</div></div>';
    }
    document.getElementById('body-mitre').innerHTML = html;
}

// ═══════════════════════════════════════
// 9. DEFANGED IOCs
// ═══════════════════════════════════════
function renderDefanged(defanged) {
    let html = '';

    function section(title, items, originalKey, safeKey) {
        if (!items || !items.length) return '';
        let s = `<div class="defang-section">
            <div class="defang-section-title">${title} (${items.length})</div>`;
        for (const item of items) {
            s += `<div class="defang-item">
                <span class="defang-original">${esc(item[originalKey])}</span>
                <span class="defang-arrow">→</span>
                <span class="defang-safe">${esc(item[safeKey])}</span>
                <button class="defang-copy" onclick="copyText('${esc(item[safeKey]).replace(/'/g,"\\'")}')">Copy</button>
            </div>`;
        }
        s += '</div>';
        return s;
    }

    html += section('URLs', defanged.urls || [], 'original', 'defanged');
    html += section('Domains', defanged.domains || [], 'original', 'defanged');
    html += section('IP Addresses', defanged.ips || [], 'original', 'defanged');

    // Emails
    if (defanged.emails && defanged.emails.length) {
        html += `<div class="defang-section">
            <div class="defang-section-title">Email Addresses (${defanged.emails.length})</div>`;
        for (const e of defanged.emails) {
            html += `<div class="defang-item">
                <span class="defang-original">${esc(e.original)}</span>
                <span class="defang-arrow">→</span>
                <span class="defang-safe">${esc(e.defanged)}</span>
                <button class="defang-copy" onclick="copyText('${esc(e.defanged).replace(/'/g,"\\'")}')">Copy</button>
            </div>`;
        }
        html += '</div>';
    }

    // Hashes
    if (defanged.hashes && defanged.hashes.length) {
        html += `<div class="defang-section">
            <div class="defang-section-title">File Hashes (${defanged.hashes.length})</div>`;
        for (const h of defanged.hashes) {
            html += `<div class="defang-item" style="flex-wrap:wrap;gap:6px">
                <span style="color:var(--text-secondary);font-size:0.78rem;font-weight:600">${esc(h.filename)}</span>
                <span class="defang-safe" style="font-size:0.72rem">${esc(h.sha256)}</span>
                <button class="defang-copy" onclick="copyText('${h.sha256}')">Copy SHA-256</button>
                ${h.is_dangerous_type ? '<span class="badge badge-critical">Dangerous Type</span>' : ''}
            </div>`;
        }
        html += '</div>';
    }

    if (!html) html = '<div class="empty-state">No IOCs to defang</div>';

    // Add a "Copy All" button
    if (html !== '<div class="empty-state">No IOCs to defang</div>') {
        html = `<div style="margin-bottom:14px">
            <button class="btn btn-secondary btn-sm" onclick="copyDefangedIOCs()">📋 Copy All Defanged IOCs</button>
        </div>` + html;
    }

    document.getElementById('body-defang').innerHTML = html;
}

// ═══════════════════════════════════════
// 10. EMAIL BODY PREVIEW
// ═══════════════════════════════════════
function renderBodyPreview(bodyText) {
    if (!bodyText || !bodyText.trim()) {
        document.getElementById('body-body').innerHTML = '<div class="empty-state">No plain-text body available</div>';
        return;
    }

    // Highlight URLs and urgency keywords
    const highlighted = esc(bodyText)
        .replace(/(hxxps?:\/\/[^\s]+|https?:\/\/[^\s<]+)/g, '<span class="highlight-url">$1</span>')
        .replace(/\b(urgent|immediate|action required|verify|suspended|expire|unauthorized|password|compromised|click here|sign in|login)\b/gi,
            '<span class="highlight-urgent">$1</span>');

    document.getElementById('body-body').innerHTML =
        `<div class="body-preview">${highlighted}</div>`;
}

// ═══════════════════════════════════════
// 11. VERDICT
// ═══════════════════════════════════════
function renderVerdict(v) {
    const icon = { critical: '🚨', high: '⚠️', medium: '🔍', low: '✅' }[v.severity] || '🔍';
    const gaugeColor = v.risk_score >= 70 ? 'var(--red)' : v.risk_score >= 45 ? 'var(--orange)' : v.risk_score >= 25 ? 'var(--yellow)' : 'var(--green)';

    // SVG semicircle gauge
    const r = 80, cx = 100, cy = 100;
    const circumference = Math.PI * r; // half-circle arc length ≈ 251.3

    let html = `<div class="verdict-card">
        <div class="verdict-icon">${icon}</div>
        <div class="verdict-label ${v.severity}">${esc(v.verdict_label)}</div>
        <div class="verdict-summary">${esc(v.summary)}</div>

        <div class="gauge-wrap">
            <svg class="gauge-svg" width="200" height="110" viewBox="0 0 200 110">
                <!-- Background arc -->
                <path class="gauge-bg-arc"
                    d="M 20 100 A 80 80 0 0 1 180 100"
                    stroke="var(--bg-secondary)" stroke-width="14" fill="none" stroke-linecap="round"/>
                <!-- Foreground arc -->
                <path class="gauge-fg-arc" id="gauge-arc"
                    d="M 20 100 A 80 80 0 0 1 180 100"
                    stroke="${gaugeColor}" stroke-width="14" fill="none" stroke-linecap="round"
                    stroke-dasharray="${circumference}" stroke-dashoffset="${circumference}"/>
                <text x="100" y="92" text-anchor="middle" class="gauge-score-text"
                    fill="${gaugeColor}" font-size="28">${v.risk_score}</text>
                <text x="100" y="108" text-anchor="middle" class="gauge-label-text">RISK SCORE / 100</text>
            </svg>
        </div>`;

    // Scoring factors
    if (v.scoring_factors && v.scoring_factors.length) {
        html += '<div class="factor-list"><div class="section-label" style="margin-bottom:10px;text-align:center">Scoring Breakdown</div>';
        for (const f of v.scoring_factors) {
            html += `<div class="factor-item">
                <span>${esc(f.factor)} <span class="factor-category">${esc(f.category)}</span></span>
                <span class="factor-points">+${f.points} pts</span>
            </div>`;
        }
        html += '</div>';
    }

    // Recommended actions
    if (v.recommended_actions && v.recommended_actions.length) {
        html += `<div style="margin-top:32px">
            <div class="section-label" style="text-align:center;margin-bottom:12px">Recommended Actions</div>
            <div class="actions-grid">`;
        for (const a of v.recommended_actions) {
            html += `<div class="action-card">
                <div class="action-icon">${a.icon}</div>
                <div>
                    <div class="action-title">${esc(a.action)}</div>
                    <div class="action-detail">${esc(a.detail)}</div>
                    <span class="action-priority ${a.priority}">${a.priority}</span>
                </div>
            </div>`;
        }
        html += '</div></div>';
    }

    html += '</div>';
    document.getElementById('body-verdict').innerHTML = html;

    // Animate gauge after paint
    requestAnimationFrame(() => {
        setTimeout(() => {
            const arc = document.getElementById('gauge-arc');
            if (arc) {
                const totalLen = Math.PI * 80;
                const offset = totalLen * (1 - v.risk_score / 100);
                arc.style.strokeDashoffset = offset;
            }
        }, 300);
    });
}

// ═══════════════════════════════════════
// EXPORT / COPY
// ═══════════════════════════════════════
function exportJSON() {
    if (!_lastResult) return;
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    const blob = new Blob([JSON.stringify(_lastResult, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `phishing_investigation_${ts}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('JSON report downloaded', 'success');
}

function copyDefangedIOCs() {
    if (!_lastResult || !_lastResult.defanged_iocs) {
        showToast('No IOCs to copy', 'error');
        return;
    }
    const d = _lastResult.defanged_iocs;
    const lines = [];
    lines.push('=== DEFANGED IOCs ===');
    lines.push(`Generated: ${new Date().toISOString()}`);
    lines.push('');
    if (d.urls?.length) {
        lines.push('-- URLs --');
        d.urls.forEach(u => lines.push(u.defanged));
        lines.push('');
    }
    if (d.domains?.length) {
        lines.push('-- Domains --');
        d.domains.forEach(x => lines.push(x.defanged));
        lines.push('');
    }
    if (d.ips?.length) {
        lines.push('-- IPs --');
        d.ips.forEach(x => lines.push(x.defanged));
        lines.push('');
    }
    if (d.emails?.length) {
        lines.push('-- Email Addresses --');
        d.emails.forEach(x => lines.push(x.defanged));
        lines.push('');
    }
    if (d.hashes?.length) {
        lines.push('-- File Hashes (SHA-256) --');
        d.hashes.forEach(h => lines.push(`${h.filename}: ${h.sha256}`));
    }
    copyText(lines.join('\n'));
}

function copyText(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard', 'success');
    }).catch(() => {
        // Fallback
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        showToast('Copied to clipboard', 'success');
    });
}

// ═══════════════════════════════════════
// TOAST NOTIFICATIONS
// ═══════════════════════════════════════
function showToast(message, type = 'info') {
    // Remove existing toast
    document.querySelectorAll('.toast').forEach(t => t.remove());

    const toast = document.createElement('div');
    toast.className = 'toast';
    const bg = type === 'success' ? 'var(--green-dim)' : type === 'error' ? 'var(--red-dim)' : 'var(--cyan-dim)';
    const color = type === 'success' ? 'var(--green)' : type === 'error' ? 'var(--red)' : 'var(--cyan)';
    toast.style.cssText = `
        position: fixed; bottom: 24px; right: 24px; z-index: 9999;
        background: ${bg}; color: ${color};
        border: 1px solid ${color}; border-radius: 10px;
        padding: 12px 20px; font-size: 0.85rem; font-weight: 600;
        backdrop-filter: blur(10px);
        animation: fadeIn 0.3s ease;
        max-width: 320px;
    `;
    toast.textContent = message;
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

// ═══════════════════════════════════════
// UTILS
// ═══════════════════════════════════════
function esc(str) {
    if (str === null || str === undefined) return '';
    const d = document.createElement('div');
    d.textContent = String(str);
    return d.innerHTML;
}
