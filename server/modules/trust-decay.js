class TrustDecayEngine {
  constructor() {
    this.sessionTrust = new Map();
    this.decayConfig = {
      initialTrust: 100,
      idleDecayRate: 2,
      idleCheckInterval: 60000,
      queryDecay: { SELECT: 0, INSERT: 1, UPDATE: 3, DELETE: 5, DROP: 20, ALTER: 15 },
      anomalyDecay: 15,
      sensitiveTableDecay: 5,
      reAuthThreshold: 40,
      terminateThreshold: 15
    };
  }

  initSession(sessionId, userId) {
    this.sessionTrust.set(sessionId, {
      sessionId,
      userId,
      trustScore: this.decayConfig.initialTrust,
      history: [{ score: this.decayConfig.initialTrust, reason: 'Session start', timestamp: Date.now() }],
      lastActivity: Date.now(),
      reAuthRequired: false,
      reAuthCount: 0
    });
    return this.decayConfig.initialTrust;
  }

  applyQueryDecay(sessionId, parsedQuery, hasAnomalies) {
    const trust = this.sessionTrust.get(sessionId);
    if (!trust) return null;

    let decay = this.decayConfig.queryDecay[parsedQuery.operation] || 0;
    if (parsedQuery.touchesSensitive) decay += this.decayConfig.sensitiveTableDecay;
    if (parsedQuery.isBulk) decay += 5;
    if (hasAnomalies) decay += this.decayConfig.anomalyDecay;

    const idleSeconds = (Date.now() - trust.lastActivity) / 1000;
    if (idleSeconds > 300) {
      decay += Math.floor(idleSeconds / 60) * this.decayConfig.idleDecayRate;
    }

    trust.trustScore = Math.max(0, trust.trustScore - decay);
    trust.lastActivity = Date.now();
    trust.history.push({
      score: trust.trustScore,
      decay,
      reason: `${parsedQuery.operation} on ${parsedQuery.tables.join(',')}`,
      timestamp: Date.now()
    });

    if (trust.history.length > 200) trust.history = trust.history.slice(-100);

    let action = 'CONTINUE';
    if (trust.trustScore <= this.decayConfig.terminateThreshold) {
      action = 'TERMINATE';
    } else if (trust.trustScore <= this.decayConfig.reAuthThreshold && !trust.reAuthRequired) {
      trust.reAuthRequired = true;
      trust.reAuthCount++;
      action = 'REAUTH_REQUIRED';
    }

    return { trustScore: trust.trustScore, decay, action };
  }

  confirmReAuth(sessionId) {
    const trust = this.sessionTrust.get(sessionId);
    if (!trust) return null;
    trust.trustScore = Math.min(80, trust.trustScore + 30);
    trust.reAuthRequired = false;
    trust.history.push({ score: trust.trustScore, reason: 'Re-authenticated', timestamp: Date.now() });
    return trust.trustScore;
  }

  getTrust(sessionId) {
    const trust = this.sessionTrust.get(sessionId);
    if (!trust) return null;
    return {
      trustScore: trust.trustScore,
      reAuthRequired: trust.reAuthRequired,
      reAuthCount: trust.reAuthCount,
      historyLength: trust.history.length,
      recentHistory: trust.history.slice(-10)
    };
  }

  getAllTrustScores() {
    const result = {};
    this.sessionTrust.forEach((v, k) => {
      result[k] = { userId: v.userId, trustScore: v.trustScore, reAuthRequired: v.reAuthRequired };
    });
    return result;
  }
}

module.exports = new TrustDecayEngine();
