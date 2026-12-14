const { v4: uuidv4 } = require('uuid');

class TicketService {
  constructor() {
    this.tickets = new Map();
    this.seedDemoTickets();
  }

  seedDemoTickets() {
    const demoTickets = [
      {
        id: 'T-1001',
        title: 'Quarterly Account Reconciliation',
        requester: 'dba_rajesh',
        status: 'APPROVED',
        priority: 'HIGH',
        scope: {
          operations: ['SELECT'],
          tables: ['accounts', 'transactions', 'balances'],
          columns: ['*'],
          timeWindow: { start: new Date(), end: new Date(Date.now() + 4 * 3600000) },
          maxRows: 10000
        },
        approver: 'mgr_priya',
        createdAt: new Date(Date.now() - 3600000).toISOString(),
        expiresAt: new Date(Date.now() + 4 * 3600000).toISOString()
      },
      {
        id: 'T-1002',
        title: 'Customer Data Export for Audit',
        requester: 'dba_amit',
        status: 'APPROVED',
        priority: 'MEDIUM',
        scope: {
          operations: ['SELECT'],
          tables: ['customers', 'kyc_documents'],
          columns: ['customer_id', 'name', 'account_type', 'kyc_status'],
          timeWindow: { start: new Date(), end: new Date(Date.now() + 2 * 3600000) },
          maxRows: 5000
        },
        approver: 'mgr_sunita',
        createdAt: new Date(Date.now() - 7200000).toISOString(),
        expiresAt: new Date(Date.now() + 2 * 3600000).toISOString()
      },
      {
        id: 'T-1003',
        title: 'Fix Interest Calculation Bug',
        requester: 'dba_rajesh',
        status: 'APPROVED',
        priority: 'CRITICAL',
        scope: {
          operations: ['SELECT', 'UPDATE'],
          tables: ['loan_approvals', 'interest_rates'],
          columns: ['*'],
          timeWindow: { start: new Date(), end: new Date(Date.now() + 1 * 3600000) },
          maxRows: 100
        },
        approver: 'mgr_priya',
        createdAt: new Date(Date.now() - 1800000).toISOString(),
        expiresAt: new Date(Date.now() + 1 * 3600000).toISOString()
      },
      {
        id: 'T-1004',
        title: 'VIP Customer Report',
        requester: 'dba_amit',
        status: 'PENDING',
        priority: 'HIGH',
        scope: {
          operations: ['SELECT'],
          tables: ['vip_customers', 'hnw_accounts'],
          columns: ['*'],
          timeWindow: { start: new Date(), end: new Date(Date.now() + 3 * 3600000) },
          maxRows: 500
        },
        approver: null,
        createdAt: new Date(Date.now() - 900000).toISOString(),
        expiresAt: null
      },
      {
        id: 'T-1005',
        title: 'Expired Maintenance Window',
        requester: 'dba_rajesh',
        status: 'EXPIRED',
        priority: 'LOW',
        scope: {
          operations: ['SELECT', 'UPDATE'],
          tables: ['system_config'],
          columns: ['*'],
          timeWindow: { start: new Date(Date.now() - 86400000), end: new Date(Date.now() - 82800000) },
          maxRows: 50
        },
        approver: 'mgr_priya',
        createdAt: new Date(Date.now() - 86400000).toISOString(),
        expiresAt: new Date(Date.now() - 82800000).toISOString()
      }
    ];

    demoTickets.forEach(t => this.tickets.set(t.id, t));
  }

  getTicket(ticketId) {
    return this.tickets.get(ticketId) || null;
  }

  validateTicket(ticketId, userId) {
    const ticket = this.getTicket(ticketId);
    if (!ticket) {
      return { valid: false, reason: 'TICKET_NOT_FOUND', message: `Ticket ${ticketId} does not exist` };
    }
    if (ticket.status !== 'APPROVED') {
      return { valid: false, reason: 'TICKET_NOT_APPROVED', message: `Ticket ${ticketId} status: ${ticket.status}` };
    }
    if (ticket.requester !== userId) {
      return { valid: false, reason: 'REQUESTER_MISMATCH', message: `Ticket ${ticketId} belongs to ${ticket.requester}, not ${userId}` };
    }

    const now = new Date();
    const expiry = new Date(ticket.expiresAt);
    if (now > expiry) {
      ticket.status = 'EXPIRED';
      return { valid: false, reason: 'TICKET_EXPIRED', message: `Ticket ${ticketId} expired at ${ticket.expiresAt}` };
    }

    const windowStart = new Date(ticket.scope.timeWindow.start);
    const windowEnd = new Date(ticket.scope.timeWindow.end);
    if (now < windowStart || now > windowEnd) {
      return { valid: false, reason: 'OUTSIDE_TIME_WINDOW', message: `Access window: ${windowStart.toISOString()} - ${windowEnd.toISOString()}` };
    }

    return { valid: true, ticket };
  }

  validateScope(ticketId, parsedQuery) {
    const ticket = this.getTicket(ticketId);
    if (!ticket) return { allowed: false, violations: ['TICKET_NOT_FOUND'] };

    const violations = [];

    if (!ticket.scope.operations.includes(parsedQuery.operation)) {
      violations.push(`Operation ${parsedQuery.operation} not permitted. Allowed: ${ticket.scope.operations.join(', ')}`);
    }

    const unauthorizedTables = parsedQuery.tables.filter(t =>
      !ticket.scope.tables.includes(t.toLowerCase())
    );
    if (unauthorizedTables.length > 0) {
      violations.push(`Tables not in scope: ${unauthorizedTables.join(', ')}. Allowed: ${ticket.scope.tables.join(', ')}`);
    }

    return {
      allowed: violations.length === 0,
      violations,
      scope: ticket.scope
    };
  }

  createTicket(data) {
    const ticket = {
      id: `T-${Date.now().toString().slice(-4)}`,
      ...data,
      status: 'PENDING',
      createdAt: new Date().toISOString(),
      expiresAt: null
    };
    this.tickets.set(ticket.id, ticket);
    return ticket;
  }

  approveTicket(ticketId, approverId) {
    const ticket = this.getTicket(ticketId);
    if (!ticket) return null;
    if (ticket.requester === approverId) {
      return { error: 'MAKER_CHECKER_VIOLATION', message: 'Requester cannot approve own ticket' };
    }
    ticket.status = 'APPROVED';
    ticket.approver = approverId;
    ticket.expiresAt = new Date(Date.now() + 4 * 3600000).toISOString();
    return ticket;
  }

  getAllTickets() {
    return [...this.tickets.values()];
  }

  getActiveTickets() {
    return [...this.tickets.values()].filter(t => t.status === 'APPROVED');
  }
}

module.exports = new TicketService();
