class AnomalyDetector {
  constructor() {
    this.userProfiles = new Map();
    this.alerts = [];
    this.thresholds = {
      queryRatePerMinute: 30,
      uniqueTablesPerSession: 8,
      failedAttemptsPerHour: 5,
      offHoursAccess: { start: 22, end: 6 },
      unusualOperationRatio: 0.4
    };
  }

  trackActivity(userId, parsedQuery, decision) {
    if (!this.userProfiles.has(userId)) {
      this.userProfiles.set(userId, {
        userId,
        queryCounts: [],
        tablesAccessed: new Set(),
        operationHistory: [],
        failedAttempts: [],
        sessionHistory: [],
        baselineEstablished: false
      });
    }

    const profile = this.userProfiles.get(userId);
    const now = Date.now();

    profile.queryCounts.push(now);
    profile.queryCounts = profile.queryCounts.filter(t => now - t < 60000);

    parsedQuery.tables.forEach(t => profile.tablesAccessed.add(t));

    profile.operationHistory.push({
      operation: parsedQuery.operation,
      timestamp: now,
      tables: parsedQuery.tables,
      decision
    });
    if (profile.operationHistory.length > 1000) {
      profile.operationHistory = profile.operationHistory.slice(-500);
    }

    if (decision === 'BLOCK') {
      profile.failedAttempts.push(now);
      profile.failedAttempts = profile.failedAttempts.filter(t => now - t < 3600000);
    }

    return this.analyze(userId, parsedQuery, decision);
  }

  analyze(userId, parsedQuery, decision) {
    const profile = this.userProfiles.get(userId);
    const anomalies = [];
    const now = new Date();

    if (profile.queryCounts.length > this.thresholds.queryRatePerMinute) {
      anomalies.push({
        type: 'HIGH_QUERY_RATE',
        severity: 'HIGH',
        message: `${profile.queryCounts.length} queries/min (threshold: ${this.thresholds.queryRatePerMinute})`,
        userId
      });
    }

    if (profile.tablesAccessed.size > this.thresholds.uniqueTablesPerSession) {
      anomalies.push({
        type: 'EXCESSIVE_TABLE_ACCESS',
        severity: 'MEDIUM',
        message: `${profile.tablesAccessed.size} unique tables accessed (threshold: ${this.thresholds.uniqueTablesPerSession})`,
        userId
      });
    }

    if (profile.failedAttempts.length > this.thresholds.failedAttemptsPerHour) {
      anomalies.push({
        type: 'REPEATED_FAILURES',
        severity: 'CRITICAL',
        message: `${profile.failedAttempts.length} failed attempts in last hour`,
        userId
      });
    }

    const hour = now.getHours();
    if (hour >= this.thresholds.offHoursAccess.start || hour < this.thresholds.offHoursAccess.end) {
      anomalies.push({
        type: 'OFF_HOURS_ACCESS',
        severity: 'MEDIUM',
        message: `Access at ${now.toISOString()} outside business hours`,
        userId
      });
    }

    const recentOps = profile.operationHistory.slice(-50);
    const writeOps = recentOps.filter(o => ['INSERT', 'UPDATE', 'DELETE'].includes(o.operation));
    if (recentOps.length > 10 && writeOps.length / recentOps.length > this.thresholds.unusualOperationRatio) {
      anomalies.push({
        type: 'HIGH_WRITE_RATIO',
        severity: 'HIGH',
        message: `${Math.round(writeOps.length / recentOps.length * 100)}% write operations (threshold: ${this.thresholds.unusualOperationRatio * 100}%)`,
        userId
      });
    }

    if (parsedQuery.tables.some(t => t.toLowerCase().includes('audit') || t.toLowerCase().includes('log'))) {
      if (['UPDATE', 'DELETE', 'DROP'].includes(parsedQuery.operation)) {
        anomalies.push({
          type: 'AUDIT_TAMPERING',
          severity: 'CRITICAL',
          message: `${parsedQuery.operation} attempted on audit/log table: ${parsedQuery.tables.join(', ')}`,
          userId
        });
      }
    }

    anomalies.forEach(a => {
      a.timestamp = new Date().toISOString();
      a.id = `ANM-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      this.alerts.push(a);
    });

    if (this.alerts.length > 500) {
      this.alerts = this.alerts.slice(-250);
    }

    return anomalies;
  }

  getAlerts(limit = 50) {
    return this.alerts.slice(-limit).reverse();
  }

  getAlertsByUser(userId) {
    return this.alerts.filter(a => a.userId === userId);
  }

  getUserProfile(userId) {
    return this.userProfiles.get(userId) || null;
  }

  getStats() {
    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    const byType = {};
    this.alerts.forEach(a => {
      bySeverity[a.severity] = (bySeverity[a.severity] || 0) + 1;
      byType[a.type] = (byType[a.type] || 0) + 1;
    });
    return {
      totalAlerts: this.alerts.length,
      bySeverity,
      byType,
      activeUsers: this.userProfiles.size
    };
  }
}

module.exports = new AnomalyDetector();
