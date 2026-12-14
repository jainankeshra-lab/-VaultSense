module.exports = {
  PORT: process.env.PORT || 3000,
  JWT_SECRET: process.env.JWT_SECRET || 'vaultsense-hackz2026-secret-key',
  JWT_EXPIRY: '1h',
  PROXY_PORT: process.env.PROXY_PORT || 3307,
  DB_PATH: process.env.DB_PATH || './vaultsense.db',
  RISK_THRESHOLD: {
    LOW: 30,
    MEDIUM: 60,
    HIGH: 80,
    CRITICAL: 95
  },
  SENSITIVE_TABLES: [
    'vip_customers', 'hnw_accounts', 'transaction_logs',
    'audit_master', 'officer_credentials', 'compliance_records',
    'wire_transfers', 'loan_approvals', 'kyc_documents'
  ],
  DESTRUCTIVE_OPS: ['DROP', 'TRUNCATE', 'ALTER', 'DELETE'],
  BREAK_GLASS_ROLES: ['CISO', 'CTO', 'HEAD_DBA']
};
