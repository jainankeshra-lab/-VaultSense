const config = require('../config');
const ticketService = require('./ticket-service');
const auditChain = require('./audit-chain');

class PolicyEngine {
  constructor() {
    this.policies = this.loadDefaultPolicies();
  }

  loadDefaultPolicies() {
    return {
      zeroStandingPrivileges: {
        enabled: true,
        description: 'No access without active approved ticket'
      },
      makerChecker: {
        enabled: true,
        description: 'Ticket requester cannot approve own ticket',
        appliesTo: ['INSERT', 'UPDATE', 'DELETE']
      },
      sensitiveTableGuard: {
        enabled: true,
        description: 'Extra validation for sensitive banking tables',
        tables: config.SENSITIVE_TABLES
      },
      destructiveOpBlock: {
        enabled: true,
        description: 'Block DROP/TRUNCATE/ALTER without explicit authorization',
        operations: config.DESTRUCTIVE_OPS
      },
      bulkOpLimit: {
        enabled: true,
        description: 'Block bulk operations without WHERE clause',
        maxRows: 10000
      },
      timeWindowEnforcement: {
        enabled: true,
        description: 'Enforce ticket time windows strictly'
      },
      injectionDetection: {
        enabled: true,
        description: 'Detect SQL injection patterns'
      },
      columnMasking: {
        enabled: true,
        description: 'Mask sensitive columns in SELECT results',
        maskedColumns: ['ssn', 'pan_number', 'aadhaar', 'password', 'pin', 'cvv']
      }
    };
  }

  evaluate(parsedQuery, session, ticketId) {
    const result = {
      decision: 'ALLOW',
      riskScore: 0,
      violations: [],
      warnings: [],
      ticketId,
      appliedPolicies: [],
      timestamp: new Date().toISOString()
    };

    if (!ticketId && !session.breakGlass) {
      result.decision = 'BLOCK';
      result.violations.push({
        policy: 'zeroStandingPrivileges',
        message: 'No active ticket. Zero Standing Privileges enforced.'
      });
      result.riskScore = 100;
      return result;
    }

    if (ticketId && !session.breakGlass) {
      const ticketValidation = ticketService.validateTicket(ticketId, session.userId);
      if (!ticketValidation.valid) {
        result.decision = 'BLOCK';
        result.violations.push({
          policy: 'ticketValidation',
          message: ticketValidation.message
        });
        result.riskScore = 90;
        return result;
      }

      const scopeCheck = ticketService.validateScope(ticketId, parsedQuery);
      if (!scopeCheck.allowed) {
        result.decision = 'BLOCK';
        scopeCheck.violations.forEach(v => {
          result.violations.push({ policy: 'scopeEnforcement', message: v });
        });
        result.riskScore = 85;
        return result;
      }
      result.appliedPolicies.push('scopeEnforcement');
    }

    if (this.policies.destructiveOpBlock.enabled && parsedQuery.isDestructive) {
      if (!session.breakGlass) {
        result.decision = 'BLOCK';
        result.violations.push({
          policy: 'destructiveOpBlock',
          message: `${parsedQuery.operation} operations require Break-Glass authorization`
        });
        result.riskScore = Math.max(result.riskScore, 95);
        return result;
      }
      result.warnings.push('Destructive operation under Break-Glass access');
      result.riskScore = Math.max(result.riskScore, 70);
    }
    result.appliedPolicies.push('destructiveOpBlock');

    if (this.policies.sensitiveTableGuard.enabled && parsedQuery.touchesSensitive) {
      result.riskScore = Math.max(result.riskScore, 50);
      result.warnings.push(`Sensitive table access: ${parsedQuery.tables.join(', ')}`);

      const ticket = ticketService.getTicket(ticketId);
      if (ticket) {
        const sensitiveTouched = parsedQuery.tables.filter(t =>
          config.SENSITIVE_TABLES.includes(t.toLowerCase())
        );
        const unauthorized = sensitiveTouched.filter(t =>
          !ticket.scope.tables.includes(t.toLowerCase())
        );
        if (unauthorized.length > 0) {
          result.decision = 'BLOCK';
          result.violations.push({
            policy: 'sensitiveTableGuard',
            message: `Sensitive tables not in ticket scope: ${unauthorized.join(', ')}`
          });
          result.riskScore = 90;
          return result;
        }
      }
    }
    result.appliedPolicies.push('sensitiveTableGuard');

    if (this.policies.bulkOpLimit.enabled && parsedQuery.isBulk) {
      result.riskScore = Math.max(result.riskScore, 60);
      if (['DELETE', 'UPDATE'].includes(parsedQuery.operation)) {
        result.decision = 'BLOCK';
        result.violations.push({
          policy: 'bulkOpLimit',
          message: `Bulk ${parsedQuery.operation} without WHERE clause is not permitted`
        });
        return result;
      }
      result.warnings.push('Bulk query detected - consider adding WHERE clause');
    }
    result.appliedPolicies.push('bulkOpLimit');

    if (this.policies.injectionDetection.enabled) {
      const injectionFactors = parsedQuery.riskFactors.filter(f =>
        ['UNION_INJECTION_PATTERN', 'STACKED_QUERY', 'FILE_OPERATION'].includes(f.factor)
      );
      if (injectionFactors.length > 0) {
        result.decision = 'BLOCK';
        injectionFactors.forEach(f => {
          result.violations.push({
            policy: 'injectionDetection',
            message: f.detail
          });
        });
        result.riskScore = 100;
        return result;
      }
    }
    result.appliedPolicies.push('injectionDetection');

    const riskFromFactors = parsedQuery.riskFactors.reduce((sum, f) => sum + f.weight, 0);
    result.riskScore = Math.min(100, Math.max(result.riskScore, riskFromFactors));

    if (result.riskScore >= config.RISK_THRESHOLD.CRITICAL) {
      result.decision = 'BLOCK';
      result.violations.push({
        policy: 'riskThreshold',
        message: `Risk score ${result.riskScore} exceeds critical threshold`
      });
    }

    return result;
  }

  getPolicies() {
    return this.policies;
  }

  updatePolicy(policyName, updates) {
    if (this.policies[policyName]) {
      Object.assign(this.policies[policyName], updates);
      return this.policies[policyName];
    }
    return null;
  }
}

module.exports = new PolicyEngine();
