class BehavioralTwin {
  constructor() {
    this.userModels = new Map();
    this.predictions = [];
  }

  learn(userId, parsedQuery) {
    if (!this.userModels.has(userId)) {
      this.userModels.set(userId, {
        userId,
        operationFreq: {},
        tableFreq: {},
        hourlyActivity: new Array(24).fill(0),
        avgQueryLength: 0,
        queryCount: 0,
        typicalSequences: [],
        lastActions: []
      });
    }

    const model = this.userModels.get(userId);
    const hour = new Date().getHours();

    model.operationFreq[parsedQuery.operation] = (model.operationFreq[parsedQuery.operation] || 0) + 1;
    parsedQuery.tables.forEach(t => {
      model.tableFreq[t] = (model.tableFreq[t] || 0) + 1;
    });
    model.hourlyActivity[hour]++;
    model.queryCount++;
    model.avgQueryLength = ((model.avgQueryLength * (model.queryCount - 1)) + parsedQuery.raw.length) / model.queryCount;

    model.lastActions.push({
      operation: parsedQuery.operation,
      tables: parsedQuery.tables,
      timestamp: Date.now()
    });
    if (model.lastActions.length > 100) model.lastActions = model.lastActions.slice(-50);

    if (model.lastActions.length >= 3) {
      const seq = model.lastActions.slice(-3).map(a => a.operation).join(',');
      const existing = model.typicalSequences.find(s => s.pattern === seq);
      if (existing) {
        existing.count++;
      } else {
        model.typicalSequences.push({ pattern: seq, count: 1 });
      }
      if (model.typicalSequences.length > 100) {
        model.typicalSequences.sort((a, b) => b.count - a.count);
        model.typicalSequences = model.typicalSequences.slice(0, 50);
      }
    }
  }

  predict(userId) {
    const model = this.userModels.get(userId);
    if (!model || model.queryCount < 5) {
      return { predicted: null, confidence: 0, message: 'Insufficient data for prediction' };
    }

    const topOps = Object.entries(model.operationFreq).sort((a, b) => b[1] - a[1]);
    const topTables = Object.entries(model.tableFreq).sort((a, b) => b[1] - a[1]);

    const recentSeq = model.lastActions.slice(-2).map(a => a.operation).join(',');
    const matchingSeqs = model.typicalSequences
      .filter(s => s.pattern.startsWith(recentSeq))
      .sort((a, b) => b.count - a.count);

    let predictedOp = topOps[0] ? topOps[0][0] : 'SELECT';
    let confidence = 0;

    if (matchingSeqs.length > 0) {
      const nextOp = matchingSeqs[0].pattern.split(',')[2];
      if (nextOp) {
        predictedOp = nextOp;
        confidence = Math.min(90, Math.round(matchingSeqs[0].count / model.queryCount * 100 * 5));
      }
    } else {
      confidence = Math.min(60, Math.round(topOps[0][1] / model.queryCount * 100));
    }

    return {
      predicted: {
        operation: predictedOp,
        likelyTables: topTables.slice(0, 3).map(t => t[0]),
        hour: new Date().getHours()
      },
      confidence,
      basedOn: model.queryCount + ' learned actions'
    };
  }

  checkDeviation(userId, parsedQuery) {
    const model = this.userModels.get(userId);
    if (!model || model.queryCount < 10) return { deviation: false };

    const deviations = [];
    const hour = new Date().getHours();

    if (!model.operationFreq[parsedQuery.operation]) {
      deviations.push({ type: 'NEW_OPERATION', detail: `${parsedQuery.operation} never used before by this user` });
    }

    const newTables = parsedQuery.tables.filter(t => !model.tableFreq[t]);
    if (newTables.length > 0) {
      deviations.push({ type: 'NEW_TABLE_ACCESS', detail: `First-time access to: ${newTables.join(', ')}` });
    }

    if (model.hourlyActivity[hour] === 0 && model.queryCount > 20) {
      deviations.push({ type: 'UNUSUAL_HOUR', detail: `No historical activity at hour ${hour}` });
    }

    if (parsedQuery.raw.length > model.avgQueryLength * 3) {
      deviations.push({ type: 'UNUSUAL_QUERY_LENGTH', detail: `Query length ${parsedQuery.raw.length} vs avg ${Math.round(model.avgQueryLength)}` });
    }

    return {
      deviation: deviations.length > 0,
      deviations,
      modelStrength: model.queryCount >= 50 ? 'STRONG' : model.queryCount >= 20 ? 'MODERATE' : 'WEAK'
    };
  }

  getModel(userId) {
    const model = this.userModels.get(userId);
    if (!model) return null;
    return {
      userId: model.userId,
      queryCount: model.queryCount,
      topOperations: Object.entries(model.operationFreq).sort((a, b) => b[1] - a[1]).slice(0, 5),
      topTables: Object.entries(model.tableFreq).sort((a, b) => b[1] - a[1]).slice(0, 8),
      activeHours: model.hourlyActivity.map((v, h) => ({ hour: h, count: v })).filter(x => x.count > 0),
      avgQueryLength: Math.round(model.avgQueryLength),
      topSequences: model.typicalSequences.slice(0, 5)
    };
  }

  getAllModels() {
    const result = {};
    this.userModels.forEach((v, k) => {
      result[k] = { queryCount: v.queryCount, topOp: Object.entries(v.operationFreq).sort((a,b) => b[1]-a[1])[0] };
    });
    return result;
  }
}

module.exports = new BehavioralTwin();
