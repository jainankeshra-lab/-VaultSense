const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

class AuditChain {
  constructor() {
    this.chain = [];
    this.genesisBlock();
  }

  genesisBlock() {
    const genesis = {
      id: uuidv4(),
      index: 0,
      timestamp: new Date().toISOString(),
      type: 'GENESIS',
      data: { message: 'VaultSense Audit Chain Initialized' },
      previousHash: '0'.repeat(64),
      hash: '',
      nonce: 0
    };
    genesis.hash = this.calculateHash(genesis);
    this.chain.push(genesis);
  }

  calculateHash(block) {
    const data = `${block.index}${block.timestamp}${JSON.stringify(block.data)}${block.previousHash}${block.nonce}`;
    return crypto.createHash('sha256').update(data).digest('hex');
  }

  addEntry(type, data) {
    const previousBlock = this.chain[this.chain.length - 1];
    const block = {
      id: uuidv4(),
      index: this.chain.length,
      timestamp: new Date().toISOString(),
      type,
      data,
      previousHash: previousBlock.hash,
      hash: '',
      nonce: Math.floor(Math.random() * 100000)
    };
    block.hash = this.calculateHash(block);
    this.chain.push(block);
    return block;
  }

  logQuery(sessionId, userId, query, parsed, decision, policyResult) {
    return this.addEntry('QUERY', {
      sessionId,
      userId,
      query: query.substring(0, 500),
      operation: parsed.operation,
      tables: parsed.tables,
      decision,
      riskScore: policyResult.riskScore,
      policyViolations: policyResult.violations,
      ticketId: policyResult.ticketId
    });
  }

  logAccess(sessionId, userId, action, details) {
    return this.addEntry('ACCESS', {
      sessionId, userId, action, details
    });
  }

  logPolicy(userId, action, policyData) {
    return this.addEntry('POLICY_CHANGE', {
      userId, action, policyData
    });
  }

  logBreakGlass(userId, reason, authorizer) {
    return this.addEntry('BREAK_GLASS', {
      userId, reason, authorizer,
      elevated: true,
      requiresReview: true
    });
  }

  logAnomaly(sessionId, userId, anomalyType, details) {
    return this.addEntry('ANOMALY', {
      sessionId, userId, anomalyType, details,
      requiresInvestigation: true
    });
  }

  verifyChain() {
    const results = { valid: true, errors: [] };
    for (let i = 1; i < this.chain.length; i++) {
      const current = this.chain[i];
      const previous = this.chain[i - 1];
      const recalculated = this.calculateHash(current);

      if (current.hash !== recalculated) {
        results.valid = false;
        results.errors.push({
          index: i,
          type: 'HASH_MISMATCH',
          message: `Block ${i} hash tampered`
        });
      }
      if (current.previousHash !== previous.hash) {
        results.valid = false;
        results.errors.push({
          index: i,
          type: 'CHAIN_BREAK',
          message: `Block ${i} chain link broken`
        });
      }
    }
    return results;
  }

  getChain() {
    return this.chain;
  }

  getRecentEntries(count = 50) {
    return this.chain.slice(-count).reverse();
  }

  getEntriesByType(type) {
    return this.chain.filter(b => b.type === type);
  }

  getEntriesBySession(sessionId) {
    return this.chain.filter(b => b.data && b.data.sessionId === sessionId);
  }

  getStats() {
    const entries = this.chain.slice(1);
    const byType = {};
    const byDecision = { ALLOW: 0, BLOCK: 0 };

    entries.forEach(e => {
      byType[e.type] = (byType[e.type] || 0) + 1;
      if (e.data.decision) byDecision[e.data.decision]++;
    });

    return {
      totalEntries: entries.length,
      chainLength: this.chain.length,
      byType,
      byDecision,
      chainValid: this.verifyChain().valid,
      lastEntry: entries[entries.length - 1] || null
    };
  }
}

module.exports = new AuditChain();
