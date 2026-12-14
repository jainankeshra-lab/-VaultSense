class MakerChecker {
  constructor() {
    this.pendingActions = new Map();
    this.completedActions = [];
  }

  requireDualAuth(action) {
    const criticalOps = ['DELETE', 'UPDATE', 'DROP', 'ALTER', 'TRUNCATE', 'GRANT', 'REVOKE'];
    if (criticalOps.includes(action.operation)) return true;
    if (action.touchesSensitive) return true;
    return false;
  }

  createApprovalRequest(makerId, action) {
    const id = `MC-${Date.now()}`;
    const request = {
      id,
      makerId,
      action,
      status: 'PENDING',
      createdAt: new Date().toISOString(),
      checkerHistory: []
    };
    this.pendingActions.set(id, request);
    return request;
  }

  approve(requestId, checkerId) {
    const request = this.pendingActions.get(requestId);
    if (!request) return { error: 'NOT_FOUND' };
    if (request.makerId === checkerId) {
      return { error: 'SELF_APPROVAL', message: 'Maker cannot be checker for the same action' };
    }
    request.status = 'APPROVED';
    request.checkerId = checkerId;
    request.checkedAt = new Date().toISOString();
    request.checkerHistory.push({ checkerId, action: 'APPROVED', at: new Date().toISOString() });
    this.pendingActions.delete(requestId);
    this.completedActions.push(request);
    return { approved: true, request };
  }

  reject(requestId, checkerId, reason) {
    const request = this.pendingActions.get(requestId);
    if (!request) return { error: 'NOT_FOUND' };
    request.status = 'REJECTED';
    request.checkerId = checkerId;
    request.rejectionReason = reason;
    request.checkerHistory.push({ checkerId, action: 'REJECTED', reason, at: new Date().toISOString() });
    this.pendingActions.delete(requestId);
    this.completedActions.push(request);
    return { rejected: true, request };
  }

  getPending() {
    return [...this.pendingActions.values()];
  }

  getHistory() {
    return this.completedActions.slice(-100).reverse();
  }

  validateTicketApproval(requesterId, approverId) {
    if (requesterId === approverId) {
      return { valid: false, reason: 'Maker-Checker violation: same person cannot request and approve' };
    }
    return { valid: true };
  }
}

module.exports = new MakerChecker();
