const config = require('../config');

class RiskScorer {
  constructor() {
    this.sessionRisks = new Map();
  }

  calculateQueryRisk(parsedQuery, session, policyResult) {
    let score = 0;
    const breakdown = [];

    if (parsedQuery.isDestructive) {
      score += 40;
      breakdown.push({ factor: 'Destructive operation', points: 40 });
    }

    if (parsedQuery.touchesSensitive) {
      score += 25;
      breakdown.push({ factor: 'Sensitive table access', points: 25 });
    }

    if (parsedQuery.isBulk) {
      score += 20;
      breakdown.push({ factor: 'Bulk operation', points: 20 });
    }

    if (parsedQuery.columns.includes('*')) {
      score += 5;
      breakdown.push({ factor: 'Wildcard columns', points: 5 });
    }

    if (!parsedQuery.hasWhere && ['SELECT', 'UPDATE', 'DELETE'].includes(parsedQuery.operation)) {
      score += 10;
      breakdown.push({ factor: 'No WHERE clause', points: 10 });
    }

    parsedQuery.riskFactors.forEach(rf => {
      if (!breakdown.find(b => b.factor === rf.factor)) {
        score += rf.weight;
        breakdown.push({ factor: rf.factor, points: rf.weight });
      }
    });

    const hour = new Date().getHours();
    if (hour >= 22 || hour < 6) {
      score += 15;
      breakdown.push({ factor: 'Off-hours access', points: 15 });
    }

    if (session.breakGlass) {
      score += 10;
      breakdown.push({ factor: 'Break-Glass session', points: 10 });
    }

    score = Math.min(100, score);
    const level = this.getRiskLevel(score);

    this.updateSessionRisk(session.sessionId, score);

    return { score, level, breakdown };
  }

  getRiskLevel(score) {
    if (score >= config.RISK_THRESHOLD.CRITICAL) return 'CRITICAL';
    if (score >= config.RISK_THRESHOLD.HIGH) return 'HIGH';
    if (score >= config.RISK_THRESHOLD.MEDIUM) return 'MEDIUM';
    return 'LOW';
  }

  updateSessionRisk(sessionId, queryRisk) {
    if (!this.sessionRisks.has(sessionId)) {
      this.sessionRisks.set(sessionId, {
        queries: [],
        peakRisk: 0,
        avgRisk: 0
      });
    }
    const sr = this.sessionRisks.get(sessionId);
    sr.queries.push(queryRisk);
    sr.peakRisk = Math.max(sr.peakRisk, queryRisk);
    sr.avgRisk = Math.round(sr.queries.reduce((a, b) => a + b, 0) / sr.queries.length);
  }

  getSessionRisk(sessionId) {
    return this.sessionRisks.get(sessionId) || null;
  }
}

module.exports = new RiskScorer();
