const { v4: uuidv4 } = require('uuid');

class HoneytokenEngine {
  constructor() {
    this.honeytokens = new Map();
    this.triggers = [];
    this.seedDefaults();
  }

  seedDefaults() {
    const defaults = [
      { name: 'admin_backup_creds', type: 'TABLE', value: 'admin_backup_credentials', description: 'Decoy admin credentials table' },
      { name: 'ceo_account', type: 'ROW', value: 'CEO_PERSONAL_ACC_9999', description: 'Decoy CEO personal account ID' },
      { name: 'swift_codes', type: 'TABLE', value: 'swift_transfer_codes', description: 'Decoy SWIFT transfer codes table' },
      { name: 'master_key', type: 'COLUMN', value: 'master_encryption_key', description: 'Decoy encryption key column' },
      { name: 'salary_data', type: 'TABLE', value: 'executive_salary_data', description: 'Decoy executive salary records' },
      { name: 'test_account', type: 'ROW', value: 'TEST_ADMIN_ACCOUNT', description: 'Decoy test admin account' },
    ];

    defaults.forEach(ht => {
      this.honeytokens.set(ht.name, {
        id: uuidv4(),
        ...ht,
        createdAt: new Date().toISOString(),
        triggerCount: 0
      });
    });
  }

  checkQuery(parsedQuery, queryText) {
    const triggers = [];
    const upperQuery = queryText.toUpperCase();

    this.honeytokens.forEach((ht, name) => {
      const upperValue = ht.value.toUpperCase();
      let triggered = false;

      if (ht.type === 'TABLE' && parsedQuery.tables.some(t => t.toUpperCase() === upperValue)) {
        triggered = true;
      } else if (ht.type === 'COLUMN' && upperQuery.includes(upperValue)) {
        triggered = true;
      } else if (ht.type === 'ROW' && upperQuery.includes(upperValue)) {
        triggered = true;
      }

      if (triggered) {
        ht.triggerCount++;
        const trigger = {
          id: `HT-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          honeytokenName: name,
          honeytokenType: ht.type,
          value: ht.value,
          description: ht.description,
          query: queryText.substring(0, 200),
          timestamp: new Date().toISOString(),
          severity: 'CRITICAL',
          confidence: 'HIGH'
        };
        triggers.push(trigger);
        this.triggers.push(trigger);
      }
    });

    if (this.triggers.length > 500) this.triggers = this.triggers.slice(-250);
    return triggers;
  }

  addHoneytoken(data) {
    const ht = {
      id: uuidv4(),
      name: data.name,
      type: data.type,
      value: data.value,
      description: data.description || '',
      createdAt: new Date().toISOString(),
      triggerCount: 0
    };
    this.honeytokens.set(data.name, ht);
    return ht;
  }

  getAll() {
    return [...this.honeytokens.values()];
  }

  getTriggers(limit = 50) {
    return this.triggers.slice(-limit).reverse();
  }

  getStats() {
    return {
      totalHoneytokens: this.honeytokens.size,
      totalTriggers: this.triggers.length,
      byType: { TABLE: 0, ROW: 0, COLUMN: 0, ...this.groupBy('type') },
      recentTriggers: this.triggers.slice(-5).reverse()
    };
  }

  groupBy(field) {
    const counts = {};
    this.honeytokens.forEach(ht => {
      counts[ht[field]] = (counts[ht[field]] || 0) + 1;
    });
    return counts;
  }
}

module.exports = new HoneytokenEngine();
