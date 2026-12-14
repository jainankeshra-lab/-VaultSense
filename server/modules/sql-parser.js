const config = require('../config');

class SQLParser {
  parse(query) {
    const normalized = query.trim().replace(/\s+/g, ' ').toUpperCase();
    const result = {
      raw: query,
      operation: this.extractOperation(normalized),
      tables: this.extractTables(normalized),
      columns: this.extractColumns(normalized),
      hasWhere: /WHERE\s+/i.test(normalized),
      hasLimit: /LIMIT\s+/i.test(normalized),
      isBulk: this.isBulkOperation(normalized),
      isDestructive: false,
      touchesSensitive: false,
      riskFactors: []
    };

    result.isDestructive = config.DESTRUCTIVE_OPS.includes(result.operation);
    result.touchesSensitive = result.tables.some(t =>
      config.SENSITIVE_TABLES.includes(t.toLowerCase())
    );

    result.riskFactors = this.assessRiskFactors(result, normalized);
    return result;
  }

  extractOperation(query) {
    const match = query.match(/^(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|EXEC|EXECUTE|CALL)\b/);
    return match ? match[1] : 'UNKNOWN';
  }

  extractTables(query) {
    const tables = new Set();
    const patterns = [
      /FROM\s+([`"]?\w+[`"]?(?:\s*,\s*[`"]?\w+[`"]?)*)/gi,
      /JOIN\s+([`"]?\w+[`"]?)/gi,
      /INTO\s+([`"]?\w+[`"]?)/gi,
      /UPDATE\s+([`"]?\w+[`"]?)/gi,
      /TABLE\s+([`"]?\w+[`"]?)/gi,
    ];

    for (const pattern of patterns) {
      let match;
      while ((match = pattern.exec(query)) !== null) {
        match[1].split(',').forEach(t => {
          const clean = t.trim().replace(/[`"]/g, '').split(/\s/)[0];
          if (clean && !['SET', 'WHERE', 'VALUES', 'ON', 'AS'].includes(clean)) {
            tables.add(clean);
          }
        });
      }
    }
    return [...tables];
  }

  extractColumns(query) {
    const selectMatch = query.match(/SELECT\s+(.*?)\s+FROM/i);
    if (!selectMatch) return ['*'];
    if (selectMatch[1].trim() === '*') return ['*'];
    return selectMatch[1].split(',').map(c => c.trim().split(/\s+AS\s+/i)[0].trim());
  }

  isBulkOperation(query) {
    if (/DELETE\s+FROM/i.test(query) && !/WHERE/i.test(query)) return true;
    if (/UPDATE\s+/i.test(query) && !/WHERE/i.test(query)) return true;
    if (/SELECT\s+\*/i.test(query) && !/WHERE/i.test(query) && !/LIMIT/i.test(query)) return true;
    return false;
  }

  assessRiskFactors(parsed, normalized) {
    const factors = [];

    if (parsed.isDestructive) {
      factors.push({ factor: 'DESTRUCTIVE_OPERATION', weight: 40, detail: `${parsed.operation} on ${parsed.tables.join(', ')}` });
    }
    if (parsed.touchesSensitive) {
      factors.push({ factor: 'SENSITIVE_TABLE_ACCESS', weight: 30, detail: `Tables: ${parsed.tables.join(', ')}` });
    }
    if (parsed.isBulk) {
      factors.push({ factor: 'BULK_OPERATION', weight: 25, detail: 'No WHERE clause on data-modifying query' });
    }
    if (parsed.columns.includes('*')) {
      factors.push({ factor: 'WILDCARD_SELECT', weight: 10, detail: 'SELECT * exposes all columns' });
    }
    if (/UNION/i.test(normalized)) {
      factors.push({ factor: 'UNION_INJECTION_PATTERN', weight: 35, detail: 'UNION detected - possible injection' });
    }
    if (/;\s*(DROP|DELETE|UPDATE|INSERT)/i.test(normalized)) {
      factors.push({ factor: 'STACKED_QUERY', weight: 45, detail: 'Multiple statements detected' });
    }
    if (/INTO\s+OUTFILE|LOAD_FILE|INTO\s+DUMPFILE/i.test(normalized)) {
      factors.push({ factor: 'FILE_OPERATION', weight: 50, detail: 'File system access attempt' });
    }

    return factors;
  }
}

module.exports = new SQLParser();
