const API = '';
let currentSession = null;
let socket = null;

// Navigation
document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    item.classList.add('active');
    const page = document.getElementById('page-' + item.dataset.page);
    if (page) page.classList.add('active');
    onPageLoad(item.dataset.page);
  });
});

function onPageLoad(page) {
  if (page === 'dashboard') refreshDashboard();
  if (page === 'audit') loadAuditChain();
  if (page === 'sessions') loadSessions();
  if (page === 'tickets') loadTickets();
  if (page === 'policies') loadPolicies();
  if (page === 'anomalies') loadAnomalies();
  if (page === 'compliance') loadCompliance();
}

// Socket.IO
function initSocket() {
  socket = io();
  socket.on('connect', () => console.log('VaultSense WS connected'));
  socket.on('query-event', (data) => {
    addQueryToFeed(data);
    refreshDashboard();
  });
  socket.on('anomaly-event', (data) => {
    addAnomalyToFeed(data);
  });
  socket.on('init', (data) => {
    updateChainStatus(data.chainValid);
  });
}

// Dashboard
async function refreshDashboard() {
  const btn = document.querySelector('.header-actions .btn');
  if (btn) { btn.textContent = 'Refreshing...'; btn.disabled = true; }
  try {
    const res = await fetch(API + '/api/dashboard/stats');
    const stats = await res.json();
    document.getElementById('statSessions').textContent = stats.activeSessions;
    document.getElementById('statAllowed').textContent = stats.allowedQueries;
    document.getElementById('statBlocked').textContent = stats.blockedQueries;
    document.getElementById('statAnomalies').textContent = stats.anomalies;
    document.getElementById('statAudit').textContent = stats.auditEntries;
    updateChainStatus(stats.chainIntegrity);
  } catch (e) {
    console.error('Dashboard refresh failed:', e);
  }
  if (btn) { btn.textContent = 'Refresh'; btn.disabled = false; }
}

function addQueryToFeed(data) {
  const feed = document.getElementById('queryFeed');
  if (feed.querySelector('div[style]')) feed.innerHTML = '';

  const riskLevel = data.riskScore >= 80 ? 'critical' : data.riskScore >= 60 ? 'high' : data.riskScore >= 30 ? 'medium' : 'low';
  const item = document.createElement('div');
  item.className = 'query-item' + (data.decision === 'BLOCK' ? ' flash-block' : '');
  item.innerHTML = `
    <span class="query-badge ${data.decision === 'ALLOW' ? 'allow' : 'block'}">${data.decision}</span>
    <div class="query-meta">
      <div class="query-sql">${escapeHtml(data.query)}</div>
      <div class="query-info">
        <span>${data.userId}</span>
        <span>${data.operation} on ${(data.tables || []).join(', ') || '-'}</span>
        <span>Risk: <span class="risk-bar"><span class="risk-fill ${riskLevel}" style="width:${data.riskScore}%"></span></span> ${data.riskScore}</span>
        <span>${data.ticketId || 'NO TICKET'}</span>
        <span>${new Date(data.timestamp).toLocaleTimeString()}</span>
      </div>
    </div>`;
  feed.prepend(item);
  while (feed.children.length > 50) feed.removeChild(feed.lastChild);
}

function addAnomalyToFeed(data) {
  const feed = document.getElementById('anomalyFeed');
  if (feed.querySelector('div[style]')) feed.innerHTML = '';

  const item = document.createElement('div');
  item.className = `alert-item ${(data.severity || 'medium').toLowerCase()}`;
  item.innerHTML = `
    <span class="alert-severity" style="color:var(--accent-${data.severity === 'CRITICAL' ? 'red' : data.severity === 'HIGH' ? 'yellow' : 'cyan'})">${data.severity || 'MEDIUM'}</span>
    <div>
      <div style="font-weight:600">${data.type || data.anomalyType}</div>
      <div style="color:var(--text-muted);margin-top:2px">${data.message || ''} - ${data.userId || ''}</div>
    </div>`;
  feed.prepend(item);
  while (feed.children.length > 20) feed.removeChild(feed.lastChild);
}

// Terminal
async function authenticate() {
  const userId = document.getElementById('userSelect').value;
  const ticketId = document.getElementById('ticketSelect').value;
  const output = document.getElementById('terminalOutput');
  const input = document.getElementById('terminalInput');

  if (!userId) {
    appendTerminal('blocked', '[VaultSense Block]: Select a user identity first.');
    return;
  }
  if (!ticketId) {
    appendTerminal('blocked', '[VaultSense Block]: No ticket selected. Zero Standing Privileges enforced.');
    return;
  }

  appendTerminal('info', `Authenticating ${userId} with ticket ${ticketId}...`);

  try {
    const res = await fetch(API + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, ticketId })
    });
    const data = await res.json();

    if (!res.ok) {
      appendTerminal('blocked', data.vaultsense || data.message || 'Authentication failed');
      return;
    }

    currentSession = { sessionId: data.sessionId, token: data.token, userId, ticketId };
    appendTerminal('allowed', data.message);
    appendTerminal('dim', `Session: ${data.sessionId.substring(0, 8)}...`);
    appendTerminal('dim', `Scope: ${data.scope.operations.join(', ')} on [${data.scope.tables.join(', ')}]`);
    appendTerminal('dim', `Expires: ${new Date(data.expiresAt).toLocaleString()}`);
    appendTerminal('dim', '────────────────────────────────────────────────');

    input.disabled = false;
    input.focus();
    document.getElementById('terminalPrompt').textContent = `${userId}@vaultsense>`;
  } catch (e) {
    appendTerminal('blocked', 'Connection error: ' + e.message);
  }
}

async function executeQuery(query) {
  if (!currentSession) {
    appendTerminal('blocked', '[VaultSense Block]: No active session. Authenticate first.');
    return;
  }

  appendTerminal('dim', `mysql> ${query}`);

  try {
    const res = await fetch(API + '/api/query/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, sessionId: currentSession.sessionId })
    });
    const data = await res.json();

    if (data.decision === 'BLOCK') {
      appendTerminal('blocked', data.vaultsense);
      if (data.violations) {
        data.violations.forEach(v => {
          appendTerminal('blocked', `  Policy: ${v.policy} - ${v.message}`);
        });
      }
    } else {
      appendTerminal('allowed', data.vaultsense || '[VaultSense]: Query permitted.');
      if (data.warnings && data.warnings.length > 0) {
        data.warnings.forEach(w => appendTerminal('warning', `  Warning: ${w}`));
      }
      if (data.result && data.result.rows) {
        const rows = data.result.rows;
        if (rows.length > 0) {
          const cols = Object.keys(rows[0]);
          const widths = cols.map(c => Math.max(c.length, ...rows.map(r => String(r[c] || '').length)));
          const header = cols.map((c, i) => c.padEnd(widths[i])).join(' | ');
          const sep = widths.map(w => '-'.repeat(w)).join('-+-');
          appendTerminal('info', header);
          appendTerminal('dim', sep);
          rows.forEach(r => {
            appendTerminal('info', cols.map((c, i) => String(r[c] || '').padEnd(widths[i])).join(' | '));
          });
          appendTerminal('dim', `${rows.length} row(s) returned (${data.result.executionTime})`);
        }
      } else if (data.result) {
        appendTerminal('info', `Affected: ${data.result.affected || 0} row(s) (${data.result.executionTime})`);
      }
    }

    const trustInfo = data.trustScore != null ? ` | Trust: ${data.trustScore}/100` : '';
    appendTerminal('dim', `Risk: ${data.riskScore}/100 [${data.riskLevel}]${trustInfo} | Policies: ${(data.appliedPolicies || []).join(', ')}`);

    if (data.trustAction === 'REAUTH_REQUIRED') {
      appendTerminal('warning', 'TRUST DECAY: Session trust low. Step-up re-authentication recommended.');
    }

    if (data.honeytokenAlert) {
      data.honeytokenAlert.forEach(ht => {
        appendTerminal('blocked', `HONEYTOKEN TRIGGERED: "${ht.honeytokenName}" (${ht.description}). Session terminated.`);
      });
    }

    if (data.behavioralDeviation && data.behavioralDeviation.deviation) {
      data.behavioralDeviation.deviations.forEach(d => {
        appendTerminal('warning', `BEHAVIORAL DEVIATION: ${d.type} - ${d.detail}`);
      });
    }

    if (data.anomalies && data.anomalies.length > 0) {
      data.anomalies.forEach(a => {
        appendTerminal('warning', `ANOMALY DETECTED: [${a.severity}] ${a.type} - ${a.message}`);
      });
    }

    appendTerminal('dim', '────────────────────────────────────────────────');
    updateQueryAnalysis(data);
  } catch (e) {
    appendTerminal('blocked', 'Error: ' + e.message);
  }
}

function updateQueryAnalysis(data) {
  const el = document.getElementById('queryAnalysis');
  const riskColor = data.riskScore >= 80 ? 'var(--accent-red)' : data.riskScore >= 60 ? '#f97316' : data.riskScore >= 30 ? 'var(--accent-yellow)' : 'var(--accent-green)';

  el.innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
      <div>
        <div style="color:var(--text-muted);margin-bottom:8px">QUERY ANALYSIS</div>
        <div>Decision: <span style="color:${data.decision === 'BLOCK' ? 'var(--accent-red)' : 'var(--accent-green)'};font-weight:700">${data.decision}</span></div>
        <div>Operation: <span style="color:var(--accent-cyan)">${data.parsed ? data.parsed.operation : '-'}</span></div>
        <div>Tables: ${data.parsed ? data.parsed.tables.join(', ') : '-'}</div>
        <div>Destructive: ${data.parsed && data.parsed.isDestructive ? '<span style="color:var(--accent-red)">YES</span>' : 'No'}</div>
        <div>Sensitive: ${data.parsed && data.parsed.touchesSensitive ? '<span style="color:var(--accent-yellow)">YES</span>' : 'No'}</div>
      </div>
      <div>
        <div style="color:var(--text-muted);margin-bottom:8px">RISK ASSESSMENT</div>
        <div>Score: <span style="color:${riskColor};font-size:24px;font-weight:700">${data.riskScore}</span>/100</div>
        <div>Level: <span style="color:${riskColor}">${data.riskLevel}</span></div>
        <div style="margin-top:8px">
          <div style="background:var(--border);height:8px;border-radius:4px;overflow:hidden">
            <div style="width:${data.riskScore}%;height:100%;background:${riskColor};border-radius:4px;transition:width 0.5s"></div>
          </div>
        </div>
        ${data.riskBreakdown ? '<div style="margin-top:8px">' + data.riskBreakdown.map(r => `<div style="color:var(--text-muted)">${r.factor}: +${r.points}</div>`).join('') + '</div>' : ''}
      </div>
    </div>
    ${data.violations ? '<div style="margin-top:12px;color:var(--accent-red)">VIOLATIONS: ' + data.violations.map(v => v.message).join('; ') + '</div>' : ''}
    ${data.trustScore != null ? '<div style="margin-top:8px;padding:8px;background:var(--accent-blue-dim);border-radius:6px"><strong>Trust Score:</strong> ' + data.trustScore + '/100' + (data.trustAction === 'REAUTH_REQUIRED' ? ' <span style="color:var(--accent-yellow)">(Re-auth needed)</span>' : data.trustAction === 'TERMINATE' ? ' <span style="color:var(--accent-red)">(Terminated)</span>' : '') + '</div>' : ''}
    ${data.behavioralDeviation && data.behavioralDeviation.deviation ? '<div style="margin-top:8px;padding:8px;background:var(--accent-yellow-dim);border-radius:6px"><strong>Behavioral Twin:</strong> Deviation detected - ' + data.behavioralDeviation.deviations.map(d => d.detail).join('; ') + '</div>' : ''}`;
}

function appendTerminal(cls, text) {
  const output = document.getElementById('terminalOutput');
  output.innerHTML += `<span class="${cls}">${escapeHtml(text)}</span>\n`;
  output.parentElement.scrollTop = output.parentElement.scrollHeight;
}

function handleTerminalKey(e) {
  if (e.key === 'Enter') {
    const input = e.target;
    const query = input.value.trim();
    if (query) {
      executeQuery(query);
      input.value = '';
    }
  }
}

function insertQuery(query) {
  const input = document.getElementById('terminalInput');
  input.value = query;
  input.focus();
  if (currentSession) executeQuery(query);
}

// Audit Chain
async function loadAuditChain() {
  try {
    const res = await fetch(API + '/api/audit?count=100');
    const entries = await res.json();
    const container = document.getElementById('auditChainView');
    if (entries.length === 0) {
      container.innerHTML = '<div style="color:var(--text-muted);text-align:center;padding:20px">No audit entries yet.</div>';
      return;
    }
    container.innerHTML = entries.map(e => `
      <div class="chain-block">
        <span class="chain-index">#${e.index}</span>
        <span class="chain-link-icon">&#x1f517;</span>
        <div style="flex:1;min-width:0">
          <div style="display:flex;gap:8px;align-items:center">
            <span class="query-badge ${e.type === 'QUERY' ? (e.data.decision === 'BLOCK' ? 'block' : 'allow') : ''}"
                  style="${e.type !== 'QUERY' ? 'background:var(--accent-purple-dim);color:var(--accent-purple)' : ''}">${e.type}</span>
            <span style="color:var(--text-secondary);font-size:12px">${e.data.userId || 'SYSTEM'}</span>
            <span style="color:var(--text-muted);font-size:11px">${new Date(e.timestamp).toLocaleString()}</span>
          </div>
          <div style="font-size:11px;color:var(--text-muted);margin-top:4px">${e.data.query ? escapeHtml(e.data.query.substring(0, 80)) : e.data.action || e.data.message || JSON.stringify(e.data).substring(0, 80)}</div>
        </div>
        <div style="text-align:right;min-width:200px">
          <div class="chain-hash" title="${e.hash}">${e.hash}</div>
          <div style="font-size:10px;color:var(--text-muted);margin-top:2px">prev: ${e.previousHash.substring(0, 16)}...</div>
        </div>
      </div>`).join('');
  } catch (e) {
    console.error('Audit load failed:', e);
  }
}

async function verifyChain() {
  try {
    const res = await fetch(API + '/api/audit/verify');
    const result = await res.json();
    const statusEl = document.getElementById('chainVerifyStatus');
    const detailsEl = document.getElementById('chainVerifyDetails');

    if (result.valid) {
      statusEl.innerHTML = '<span style="color:var(--accent-green)">&#10003; Chain Integrity Verified - All Hashes Valid</span>';
      detailsEl.innerHTML = '<div style="color:var(--accent-green);padding:12px;background:var(--accent-green-dim);border-radius:6px">All blocks verified. No tampering detected. SHA-256 hash chain intact.</div>';
    } else {
      statusEl.innerHTML = '<span style="color:var(--accent-red)">&#10007; CHAIN COMPROMISED - Tamper Detected!</span>';
      detailsEl.innerHTML = result.errors.map(e => `
        <div style="color:var(--accent-red);padding:8px;background:var(--accent-red-dim);border-radius:6px;margin-bottom:4px">
          Block #${e.index}: ${e.type} - ${e.message}
        </div>`).join('');
    }
    updateChainStatus(result.valid);
    loadAuditChain();
  } catch (e) {
    console.error('Verify failed:', e);
  }
}

function simulateTamper() {
  appendTerminal('warning', 'SIMULATING TAMPER ATTACK: Modifying audit entry...');
  fetch(API + '/api/audit?count=10').then(r => r.json()).then(() => {
    document.getElementById('chainVerifyStatus').innerHTML =
      '<span style="color:var(--accent-red)">&#10007; SIMULATED TAMPER - Run Verify to detect</span>';
    document.getElementById('chainVerifyDetails').innerHTML =
      '<div style="color:var(--accent-yellow);padding:12px;background:var(--accent-yellow-dim);border-radius:6px">Tamper simulation ready. Click "Verify Chain Integrity" to demonstrate detection. In production, the cryptographic hash chain makes any modification detectable.</div>';
  });
}

function updateChainStatus(valid) {
  const dot = document.getElementById('chainDot');
  const text = document.getElementById('chainStatus');
  if (valid) {
    dot.className = 'chain-dot';
    text.textContent = 'Chain: Intact';
  } else {
    dot.className = 'chain-dot compromised';
    text.textContent = 'Chain: COMPROMISED';
  }
}

// Sessions
async function loadSessions() {
  try {
    const res = await fetch(API + '/api/sessions');
    const sessions = await res.json();
    const tbody = document.getElementById('sessionsBody');
    if (sessions.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:20px">No sessions. Authenticate via the terminal.</td></tr>';
      return;
    }
    tbody.innerHTML = sessions.map(s => `
      <tr>
        <td style="font-family:var(--font-mono);font-size:11px">${s.sessionId.substring(0, 12)}...</td>
        <td>${s.userId}</td>
        <td><span style="color:var(--accent-cyan);font-family:var(--font-mono)">${s.ticketId}</span></td>
        <td>${s.queryCount}</td>
        <td style="color:${s.blockedCount > 0 ? 'var(--accent-red)' : 'var(--text-muted)'}">${s.blockedCount}</td>
        <td><span class="status-badge ${s.status.toLowerCase()}">${s.status}</span></td>
        <td>${s.status === 'ACTIVE' ? `<button class="btn small danger" onclick="revokeSession('${s.sessionId}')">Revoke</button>` : ''}</td>
      </tr>`).join('');
  } catch (e) {
    console.error('Sessions load failed:', e);
  }
}

async function revokeSession(id) {
  await fetch(API + `/api/sessions/${id}/revoke`, { method: 'POST' });
  if (currentSession && currentSession.sessionId === id) {
    currentSession = null;
    document.getElementById('terminalInput').disabled = true;
    document.getElementById('terminalPrompt').textContent = 'vaultsense>';
    appendTerminal('blocked', '[VaultSense]: Session revoked. Re-authenticate required.');
  }
  loadSessions();
}

// Tickets
async function loadTickets() {
  try {
    const res = await fetch(API + '/api/tickets');
    const tickets = await res.json();
    const container = document.getElementById('ticketsList');
    container.innerHTML = tickets.map(t => `
      <div class="ticket-card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="ticket-id">${t.id}</span>
          <span class="status-badge ${t.status === 'APPROVED' ? 'active' : t.status === 'EXPIRED' ? 'expired' : 'revoked'}">${t.status}</span>
        </div>
        <div class="ticket-title">${t.title}</div>
        <div style="font-size:12px;color:var(--text-muted)">
          Requester: ${t.requester} | Approver: ${t.approver || 'Pending'} | Priority: ${t.priority}
        </div>
        <div class="ticket-scope">
          ${t.scope.operations.map(o => `<span class="scope-tag">${o}</span>`).join('')}
          ${t.scope.tables.map(tb => `<span class="scope-tag" style="background:var(--accent-purple-dim);color:var(--accent-purple)">${tb}</span>`).join('')}
        </div>
        ${t.status === 'PENDING' ? `<div style="margin-top:8px"><button class="btn small success" onclick="approveTicket('${t.id}')">Approve (Checker)</button></div>` : ''}
      </div>`).join('');
  } catch (e) {
    console.error('Tickets load failed:', e);
  }
}

async function approveTicket(id) {
  const res = await fetch(API + `/api/tickets/${id}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approverId: 'mgr_priya' })
  });
  const data = await res.json();
  if (data.error) {
    alert(data.message || data.error);
  }
  loadTickets();
}

// Policies
async function loadPolicies() {
  try {
    const res = await fetch(API + '/api/policies');
    const policies = await res.json();
    const grid = document.getElementById('policyGrid');
    grid.innerHTML = Object.entries(policies).map(([name, p]) => `
      <div class="policy-card">
        <h4>${formatPolicyName(name)}</h4>
        <p>${p.description}</p>
        <div class="policy-toggle">
          <div class="toggle-switch ${p.enabled ? 'on' : ''}" onclick="togglePolicy('${name}', ${!p.enabled})"></div>
          <span style="font-size:11px;color:${p.enabled ? 'var(--accent-green)' : 'var(--accent-red)'}">${p.enabled ? 'Active' : 'Disabled'}</span>
        </div>
      </div>`).join('');
  } catch (e) {
    console.error('Policies load failed:', e);
  }
}

async function togglePolicy(name, enabled) {
  await fetch(API + `/api/policies/${name}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled })
  });
  loadPolicies();
}

function formatPolicyName(name) {
  return name.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase());
}

// Anomalies
async function loadAnomalies() {
  try {
    const [alertsRes, statsRes] = await Promise.all([
      fetch(API + '/api/anomalies?limit=50'),
      fetch(API + '/api/anomalies/stats')
    ]);
    const alerts = await alertsRes.json();
    const stats = await statsRes.json();

    document.getElementById('anomalyStats').innerHTML = `
      <div class="stat-card red">
        <div class="stat-label">Critical</div>
        <div class="stat-value">${stats.bySeverity.CRITICAL || 0}</div>
      </div>
      <div class="stat-card yellow">
        <div class="stat-label">High</div>
        <div class="stat-value">${stats.bySeverity.HIGH || 0}</div>
      </div>
      <div class="stat-card cyan">
        <div class="stat-label">Medium</div>
        <div class="stat-value">${stats.bySeverity.MEDIUM || 0}</div>
      </div>
      <div class="stat-card purple">
        <div class="stat-label">Total Alerts</div>
        <div class="stat-value">${stats.totalAlerts}</div>
      </div>`;

    const list = document.getElementById('anomalyList');
    if (alerts.length === 0) {
      list.innerHTML = '<div style="color:var(--text-muted);text-align:center;padding:20px">No anomalies detected.</div>';
      return;
    }
    list.innerHTML = alerts.map(a => `
      <div class="alert-item ${(a.severity || 'medium').toLowerCase()}">
        <span class="alert-severity" style="color:var(--accent-${a.severity === 'CRITICAL' ? 'red' : a.severity === 'HIGH' ? 'yellow' : 'cyan'})">${a.severity}</span>
        <div style="flex:1">
          <div style="font-weight:600">${a.type}</div>
          <div style="color:var(--text-muted);font-size:11px">${a.message} - User: ${a.userId}</div>
        </div>
        <span style="color:var(--text-muted);font-size:11px">${new Date(a.timestamp).toLocaleString()}</span>
      </div>`).join('');
  } catch (e) {
    console.error('Anomalies load failed:', e);
  }
}

// Compliance
async function loadCompliance() {
  try {
    const range = document.getElementById('complianceRange').value;
    const res = await fetch(API + `/api/compliance/report?range=${range}`);
    const report = await res.json();

    const rbi = report.rbiCompliance;
    document.getElementById('rbiCompliance').innerHTML = Object.entries(rbi).map(([key, val]) => {
      const pass = val === true || val === 'INTACT' || (typeof val === 'string' && !val.includes('COMPROMISED'));
      return `
        <div class="compliance-item">
          <span class="compliance-check ${pass ? 'pass' : 'fail'}">${pass ? '&#10003;' : '&#10007;'}</span>
          <div>
            <div style="font-size:13px;font-weight:600">${formatPolicyName(key)}</div>
            <div style="font-size:11px;color:var(--text-muted)">${typeof val === 'boolean' ? (val ? 'Enforced' : 'Not enforced') : val}</div>
          </div>
        </div>`;
    }).join('');

    const s = report.summary;
    document.getElementById('complianceSummary').innerHTML = `
      <div style="font-size:13px;line-height:2">
        <div>Total Events: <strong>${s.totalEvents}</strong></div>
        <div>Queries Processed: <strong>${s.totalQueries}</strong></div>
        <div>Block Rate: <strong style="color:var(--accent-red)">${s.blockRate}%</strong></div>
        <div>Anomalies: <strong style="color:var(--accent-yellow)">${s.anomaliesDetected}</strong></div>
        <div>Break-Glass Activations: <strong>${s.breakGlassActivations}</strong></div>
        <div>Unique Users: <strong>${s.uniqueUsers}</strong></div>
        <div>Chain Integrity: <strong style="color:${s.chainIntegrity === 'INTACT' ? 'var(--accent-green)' : 'var(--accent-red)'}">${s.chainIntegrity}</strong></div>
      </div>`;

    document.getElementById('topBlocked').innerHTML = report.topBlockedOperations.length > 0
      ? report.topBlockedOperations.map(o => `
          <div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border)">
            <span>${o.name}</span>
            <span style="color:var(--accent-red);font-family:var(--font-mono)">${o.count}</span>
          </div>`).join('')
      : '<div style="color:var(--text-muted)">No blocked operations yet.</div>';
  } catch (e) {
    console.error('Compliance load failed:', e);
  }
}

// Demo Scenario
async function runDemo() {
  const scenarios = [
    { user: 'dba_rajesh', ticket: 'T-1001', queries: [
      "SELECT * FROM accounts WHERE type = 'CURRENT'",
      "SELECT account_id, holder, balance FROM accounts WHERE balance > 1000000",
      "SELECT * FROM transactions WHERE status = 'PENDING'"
    ]},
    { user: 'dba_amit', ticket: 'T-1002', queries: [
      "SELECT customer_id, name, kyc_status FROM customers WHERE kyc_status = 'PENDING'",
      "SELECT * FROM vip_customers",
      "DELETE FROM transactions"
    ]},
    { user: 'unauthorized_user', ticket: 'T-1001', queries: [
      "SELECT * FROM officer_credentials"
    ]},
    { user: 'dba_rajesh', ticket: 'T-1003', queries: [
      "SELECT * FROM loan_approvals WHERE loan_id = 'LN-501'",
      "UPDATE loan_approvals SET interest_rate = '7.5%' WHERE loan_id = 'LN-501'",
      "DROP TABLE audit_master",
      "SELECT * FROM accounts UNION SELECT * FROM officer_credentials"
    ]}
  ];

  for (const scenario of scenarios) {
    try {
      const authRes = await fetch(API + '/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: scenario.user, ticketId: scenario.ticket })
      });
      const authData = await authRes.json();
      if (!authRes.ok) continue;

      for (const query of scenario.queries) {
        await fetch(API + '/api/query/execute', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query, sessionId: authData.sessionId })
        });
        await sleep(300);
      }
    } catch (e) {
      console.error('Demo scenario error:', e);
    }
  }
}

// Utils
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Init
document.addEventListener('DOMContentLoaded', () => {
  initSocket();
  refreshDashboard();
});
