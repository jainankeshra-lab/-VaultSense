const express = require('express');
const router = express.Router();
const sqlParser = require('../modules/sql-parser');
const policyEngine = require('../modules/policy-engine');
const ticketService = require('../modules/ticket-service');
const jwtAuth = require('../modules/jwt-auth');
const auditChain = require('../modules/audit-chain');
const anomalyDetector = require('../modules/anomaly-detector');
const riskScorer = require('../modules/risk-scorer');
const makerChecker = require('../modules/maker-checker');
const compliance = require('../modules/compliance');
const trustDecay = require('../modules/trust-decay');
const honeytoken = require('../modules/honeytoken');
const behavioralTwin = require('../modules/behavioral-twin');
const config = require('../config');

router.post('/auth/login', (req, res) => {
  const { userId, ticketId } = req.body;
  if (!userId || !ticketId) {
    return res.status(400).json({ error: 'userId and ticketId required' });
  }

  const validation = ticketService.validateTicket(ticketId, userId);
  if (!validation.valid) {
    auditChain.logAccess(null, userId, 'LOGIN_FAILED', { ticketId, reason: validation.reason });
    return res.status(403).json({
      error: 'ACCESS_DENIED',
      reason: validation.reason,
      message: validation.message,
      vaultsense: `[VaultSense Block]: ${validation.message}`
    });
  }

  const { token, sessionId } = jwtAuth.issueToken(userId, ticketId, validation.ticket.scope);
  trustDecay.initSession(sessionId, userId);
  auditChain.logAccess(sessionId, userId, 'LOGIN_SUCCESS', { ticketId });

  res.json({
    token,
    sessionId,
    scope: validation.ticket.scope,
    expiresAt: validation.ticket.expiresAt,
    message: `[VaultSense]: JIT access granted. Ticket ${ticketId} scope active.`
  });
});

router.post('/auth/break-glass', (req, res) => {
  const { userId, reason, authorizerRole } = req.body;
  if (!config.BREAK_GLASS_ROLES.includes(authorizerRole)) {
    return res.status(403).json({ error: 'Insufficient role for Break-Glass' });
  }

  const { token, sessionId } = jwtAuth.issueBreakGlassToken(userId, reason, authorizerRole);
  auditChain.logBreakGlass(userId, reason, authorizerRole);

  res.json({
    token, sessionId,
    warning: 'BREAK-GLASS SESSION ACTIVE. All actions under enhanced audit.',
    expiresIn: '30 minutes'
  });
});

router.post('/query/execute', (req, res) => {
  const { query, sessionId } = req.body;
  const session = jwtAuth.getSession(sessionId);

  if (!session || session.status !== 'ACTIVE') {
    return res.status(401).json({
      error: 'INVALID_SESSION',
      vaultsense: '[VaultSense Block]: No active session. Authenticate first.'
    });
  }

  const parsed = sqlParser.parse(query);

  const honeytokenTriggers = honeytoken.checkQuery(parsed, query);
  if (honeytokenTriggers.length > 0) {
    honeytokenTriggers.forEach(ht => {
      auditChain.logAnomaly(sessionId, session.userId, 'HONEYTOKEN_TRIGGERED', ht);
    });
    jwtAuth.revokeSession(sessionId);
    const auditEntry = auditChain.logQuery(sessionId, session.userId, query, parsed, 'BLOCK', {
      riskScore: 100, violations: [{ policy: 'honeytokenDetection', message: 'Honeytoken access detected' }], ticketId: session.ticketId
    });
    return res.status(403).json({
      queryId: auditEntry.id, decision: 'BLOCK', riskScore: 100, riskLevel: 'CRITICAL',
      violations: [{ policy: 'honeytokenDetection', message: `Honeytoken "${honeytokenTriggers[0].honeytokenName}" triggered. Session terminated.` }],
      vaultsense: `[VaultSense CRITICAL]: Honeytoken access detected. Decoy asset "${honeytokenTriggers[0].value}" accessed. Session terminated.`,
      honeytokenAlert: honeytokenTriggers,
      parsed: { operation: parsed.operation, tables: parsed.tables, isDestructive: parsed.isDestructive, touchesSensitive: parsed.touchesSensitive }
    });
  }

  const policyResult = policyEngine.evaluate(parsed, session, session.ticketId);
  const riskResult = riskScorer.calculateQueryRisk(parsed, session, policyResult);
  const anomalies = anomalyDetector.trackActivity(session.userId, parsed, policyResult.decision);

  behavioralTwin.learn(session.userId, parsed);
  const twinDeviation = behavioralTwin.checkDeviation(session.userId, parsed);
  if (twinDeviation.deviation) {
    twinDeviation.deviations.forEach(d => {
      anomalies.push({ type: 'BEHAVIORAL_DEVIATION', severity: 'HIGH', message: d.detail, userId: session.userId });
    });
  }

  const trustResult = trustDecay.applyQueryDecay(sessionId, parsed, anomalies.length > 0);

  policyResult.riskScore = riskResult.score;
  policyResult.riskLevel = riskResult.level;

  if (trustResult && trustResult.action === 'TERMINATE') {
    jwtAuth.revokeSession(sessionId);
    policyResult.decision = 'BLOCK';
    policyResult.violations.push({ policy: 'trustDecay', message: `Trust score ${trustResult.trustScore}. Session terminated.` });
  }

  const auditEntry = auditChain.logQuery(
    sessionId, session.userId, query, parsed, policyResult.decision, policyResult
  );

  if (anomalies.length > 0) {
    anomalies.forEach(a => {
      auditChain.logAnomaly(sessionId, session.userId, a.type || 'UNKNOWN', a);
    });
  }

  jwtAuth.updateSessionActivity(sessionId, policyResult.decision === 'BLOCK');

  const response = {
    queryId: auditEntry.id,
    decision: policyResult.decision,
    riskScore: riskResult.score,
    riskLevel: riskResult.level,
    riskBreakdown: riskResult.breakdown,
    trustScore: trustResult ? trustResult.trustScore : null,
    trustAction: trustResult ? trustResult.action : null,
    parsed: {
      operation: parsed.operation,
      tables: parsed.tables,
      isDestructive: parsed.isDestructive,
      touchesSensitive: parsed.touchesSensitive
    },
    appliedPolicies: policyResult.appliedPolicies,
    anomalies: anomalies.length > 0 ? anomalies : undefined,
    behavioralDeviation: twinDeviation.deviation ? twinDeviation : undefined
  };

  if (policyResult.decision === 'BLOCK') {
    response.violations = policyResult.violations;
    response.vaultsense = `[VaultSense Block]: ${policyResult.violations.map(v => v.message).join('. ')}`;
    return res.status(403).json(response);
  }

  response.warnings = policyResult.warnings;
  if (trustResult && trustResult.action === 'REAUTH_REQUIRED') {
    response.warnings.push(`Trust score low (${trustResult.trustScore}). Step-up re-authentication recommended.`);
  }
  if (policyResult.warnings.length > 0) {
    response.vaultsense = `[VaultSense Warning]: ${policyResult.warnings.join('. ')}`;
  } else {
    response.vaultsense = '[VaultSense]: Query permitted within ticket scope.';
  }

  response.result = generateMockResult(parsed);
  res.json(response);
});

function generateMockResult(parsed) {
  if (parsed.operation === 'SELECT') {
    const mockData = {
      accounts: [
        { account_id: 'ACC-001', holder: 'Sharma Industries', type: 'CURRENT', balance: '₹24,50,000' },
        { account_id: 'ACC-002', holder: 'Patel Trading Co', type: 'SAVINGS', balance: '₹8,75,000' },
        { account_id: 'ACC-003', holder: 'Kumar Exports', type: 'CURRENT', balance: '₹156,00,000' }
      ],
      transactions: [
        { txn_id: 'TXN-9001', type: 'NEFT', amount: '₹5,00,000', status: 'COMPLETED' },
        { txn_id: 'TXN-9002', type: 'RTGS', amount: '₹25,00,000', status: 'PENDING' }
      ],
      customers: [
        { customer_id: 'C-101', name: 'Acme Corp', kyc_status: 'VERIFIED' },
        { customer_id: 'C-102', name: 'Global Tech', kyc_status: 'PENDING' }
      ],
      loan_approvals: [
        { loan_id: 'LN-501', amount: '₹50,00,000', interest_rate: '8.5%', status: 'APPROVED' }
      ],
      interest_rates: [
        { rate_id: 'IR-01', type: 'HOME_LOAN', rate: '8.5%', effective_from: '2026-01-01' }
      ]
    };

    const table = parsed.tables[0] ? parsed.tables[0].toLowerCase() : 'accounts';
    return {
      rows: mockData[table] || mockData.accounts,
      rowCount: (mockData[table] || mockData.accounts).length,
      executionTime: `${Math.random() * 50 + 5 | 0}ms`
    };
  }

  if (parsed.operation === 'UPDATE') {
    return { affected: 1, executionTime: `${Math.random() * 20 + 2 | 0}ms` };
  }

  return { status: 'OK', executionTime: `${Math.random() * 10 + 1 | 0}ms` };
}

router.get('/sessions', (req, res) => {
  res.json(jwtAuth.getAllSessions());
});

router.get('/sessions/active', (req, res) => {
  res.json(jwtAuth.getActiveSessions());
});

router.post('/sessions/:id/revoke', (req, res) => {
  const result = jwtAuth.revokeSession(req.params.id);
  if (result) {
    auditChain.logAccess(req.params.id, 'SYSTEM', 'SESSION_REVOKED', {});
    res.json({ message: 'Session revoked' });
  } else {
    res.status(404).json({ error: 'Session not found' });
  }
});

router.get('/tickets', (req, res) => {
  res.json(ticketService.getAllTickets());
});

router.get('/tickets/active', (req, res) => {
  res.json(ticketService.getActiveTickets());
});

router.post('/tickets', (req, res) => {
  const ticket = ticketService.createTicket(req.body);
  res.json(ticket);
});

router.post('/tickets/:id/approve', (req, res) => {
  const { approverId } = req.body;
  const result = ticketService.approveTicket(req.params.id, approverId);
  if (result && result.error) {
    return res.status(403).json(result);
  }
  if (!result) {
    return res.status(404).json({ error: 'Ticket not found' });
  }
  res.json(result);
});

router.get('/audit', (req, res) => {
  const count = parseInt(req.query.count) || 50;
  res.json(auditChain.getRecentEntries(count));
});

router.get('/audit/verify', (req, res) => {
  res.json(auditChain.verifyChain());
});

router.get('/audit/stats', (req, res) => {
  res.json(auditChain.getStats());
});

router.get('/anomalies', (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  res.json(anomalyDetector.getAlerts(limit));
});

router.get('/anomalies/stats', (req, res) => {
  res.json(anomalyDetector.getStats());
});

router.get('/policies', (req, res) => {
  res.json(policyEngine.getPolicies());
});

router.put('/policies/:name', (req, res) => {
  const result = policyEngine.updatePolicy(req.params.name, req.body);
  if (result) {
    auditChain.logPolicy('ADMIN', 'UPDATE', { policy: req.params.name, changes: req.body });
    res.json(result);
  } else {
    res.status(404).json({ error: 'Policy not found' });
  }
});

router.get('/compliance/report', (req, res) => {
  const timeRange = req.query.range || 'last_24h';
  res.json(compliance.generateReport(timeRange));
});

router.get('/risk/:sessionId', (req, res) => {
  const risk = riskScorer.getSessionRisk(req.params.sessionId);
  res.json(risk || { message: 'No risk data for session' });
});

router.get('/maker-checker/pending', (req, res) => {
  res.json(makerChecker.getPending());
});

router.get('/maker-checker/history', (req, res) => {
  res.json(makerChecker.getHistory());
});

// Honeytoken routes
router.get('/honeytokens', (req, res) => {
  res.json(honeytoken.getAll());
});

router.get('/honeytokens/triggers', (req, res) => {
  res.json(honeytoken.getTriggers());
});

router.get('/honeytokens/stats', (req, res) => {
  res.json(honeytoken.getStats());
});

router.post('/honeytokens', (req, res) => {
  const ht = honeytoken.addHoneytoken(req.body);
  res.json(ht);
});

// Trust decay routes
router.get('/trust/:sessionId', (req, res) => {
  const trust = trustDecay.getTrust(req.params.sessionId);
  res.json(trust || { message: 'No trust data' });
});

router.get('/trust', (req, res) => {
  res.json(trustDecay.getAllTrustScores());
});

// Behavioral twin routes
router.get('/behavioral-twin/:userId', (req, res) => {
  const model = behavioralTwin.getModel(req.params.userId);
  res.json(model || { message: 'No behavioral model yet' });
});

router.get('/behavioral-twin/:userId/predict', (req, res) => {
  res.json(behavioralTwin.predict(req.params.userId));
});

router.get('/behavioral-twins', (req, res) => {
  res.json(behavioralTwin.getAllModels());
});

router.get('/dashboard/stats', (req, res) => {
  const auditStats = auditChain.getStats();
  const anomalyStats = anomalyDetector.getStats();
  const sessions = jwtAuth.getAllSessions();
  const activeSessions = sessions.filter(s => s.status === 'ACTIVE');

  res.json({
    activeSessions: activeSessions.length,
    totalSessions: sessions.length,
    totalQueries: auditStats.byDecision.ALLOW + auditStats.byDecision.BLOCK,
    blockedQueries: auditStats.byDecision.BLOCK,
    allowedQueries: auditStats.byDecision.ALLOW,
    blockRate: (auditStats.byDecision.ALLOW + auditStats.byDecision.BLOCK) > 0
      ? Math.round(auditStats.byDecision.BLOCK / (auditStats.byDecision.ALLOW + auditStats.byDecision.BLOCK) * 100)
      : 0,
    anomalies: anomalyStats.totalAlerts,
    criticalAnomalies: anomalyStats.bySeverity.CRITICAL || 0,
    chainIntegrity: auditChain.verifyChain().valid,
    auditEntries: auditStats.totalEntries,
    activeTickets: ticketService.getActiveTickets().length,
    honeytokenTriggers: honeytoken.getStats().totalTriggers,
    honeytokenCount: honeytoken.getStats().totalHoneytokens
  });
});

module.exports = router;
