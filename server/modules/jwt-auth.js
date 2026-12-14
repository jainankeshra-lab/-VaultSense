const jwt = require('jsonwebtoken');
const config = require('../config');
const { v4: uuidv4 } = require('uuid');

class JWTAuth {
  constructor() {
    this.activeSessions = new Map();
    this.revokedTokens = new Set();
  }

  issueToken(userId, ticketId, scope) {
    const sessionId = uuidv4();
    const payload = {
      sessionId,
      userId,
      ticketId,
      scope,
      issuedAt: Date.now(),
      type: 'JIT_ACCESS'
    };

    const token = jwt.sign(payload, config.JWT_SECRET, {
      expiresIn: config.JWT_EXPIRY,
      issuer: 'vaultsense-gateway',
      subject: userId
    });

    this.activeSessions.set(sessionId, {
      sessionId,
      userId,
      ticketId,
      token,
      issuedAt: new Date().toISOString(),
      lastActivity: new Date().toISOString(),
      queryCount: 0,
      blockedCount: 0,
      status: 'ACTIVE'
    });

    return { token, sessionId };
  }

  verifyToken(token) {
    if (this.revokedTokens.has(token)) {
      return { valid: false, reason: 'TOKEN_REVOKED' };
    }
    try {
      const decoded = jwt.verify(token, config.JWT_SECRET, { issuer: 'vaultsense-gateway' });
      return { valid: true, payload: decoded };
    } catch (err) {
      return { valid: false, reason: err.message };
    }
  }

  revokeToken(token) {
    this.revokedTokens.add(token);
    const decoded = jwt.decode(token);
    if (decoded && decoded.sessionId) {
      const session = this.activeSessions.get(decoded.sessionId);
      if (session) session.status = 'REVOKED';
    }
  }

  revokeSession(sessionId) {
    const session = this.activeSessions.get(sessionId);
    if (session) {
      session.status = 'REVOKED';
      this.revokedTokens.add(session.token);
      return true;
    }
    return false;
  }

  updateSessionActivity(sessionId, blocked = false) {
    const session = this.activeSessions.get(sessionId);
    if (session) {
      session.lastActivity = new Date().toISOString();
      session.queryCount++;
      if (blocked) session.blockedCount++;
    }
  }

  getSession(sessionId) {
    return this.activeSessions.get(sessionId) || null;
  }

  getActiveSessions() {
    return [...this.activeSessions.values()].filter(s => s.status === 'ACTIVE');
  }

  getAllSessions() {
    return [...this.activeSessions.values()];
  }

  issueBreakGlassToken(userId, reason, authorizer) {
    const sessionId = uuidv4();
    const payload = {
      sessionId,
      userId,
      type: 'BREAK_GLASS',
      reason,
      authorizer,
      scope: { operations: ['SELECT', 'UPDATE', 'INSERT', 'DELETE'], tables: ['*'], columns: ['*'] },
      issuedAt: Date.now()
    };

    const token = jwt.sign(payload, config.JWT_SECRET, {
      expiresIn: '30m',
      issuer: 'vaultsense-gateway',
      subject: userId
    });

    this.activeSessions.set(sessionId, {
      sessionId, userId, ticketId: 'BREAK_GLASS', token,
      issuedAt: new Date().toISOString(),
      lastActivity: new Date().toISOString(),
      queryCount: 0, blockedCount: 0,
      status: 'ACTIVE',
      breakGlass: true, reason, authorizer
    });

    return { token, sessionId };
  }
}

module.exports = new JWTAuth();
