const http = require('http');

const API = 'http://localhost:3000/api';

function post(path, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const url = new URL(API + path);
    const req = http.request({
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
    }, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => resolve(JSON.parse(body)));
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

async function seed() {
  console.log('Seeding demo data...\n');

  // Scenario 1: Authorized DBA with valid ticket
  console.log('--- Scenario 1: Authorized Access ---');
  const auth1 = await post('/auth/login', { userId: 'dba_rajesh', ticketId: 'T-1001' });
  console.log('Auth:', auth1.message || auth1.error);

  if (auth1.sessionId) {
    const queries1 = [
      "SELECT * FROM accounts WHERE type = 'CURRENT'",
      "SELECT account_id, holder, balance FROM accounts WHERE balance > 1000000",
      "SELECT * FROM transactions WHERE status = 'PENDING'"
    ];
    for (const q of queries1) {
      const r = await post('/query/execute', { query: q, sessionId: auth1.sessionId });
      console.log(`  ${r.decision}: ${q.substring(0, 60)}`);
    }
  }

  // Scenario 2: Blocked - accessing tables outside scope
  console.log('\n--- Scenario 2: Out-of-Scope Access ---');
  const auth2 = await post('/auth/login', { userId: 'dba_amit', ticketId: 'T-1002' });
  if (auth2.sessionId) {
    const queries2 = [
      "SELECT customer_id, name, kyc_status FROM customers",
      "SELECT * FROM vip_customers",
      "DELETE FROM transactions"
    ];
    for (const q of queries2) {
      const r = await post('/query/execute', { query: q, sessionId: auth2.sessionId });
      console.log(`  ${r.decision}: ${q.substring(0, 60)}`);
    }
  }

  // Scenario 3: Unauthorized user
  console.log('\n--- Scenario 3: Unauthorized User ---');
  const auth3 = await post('/auth/login', { userId: 'unauthorized_user', ticketId: 'T-1001' });
  console.log('Auth:', auth3.vaultsense || auth3.message || 'Blocked');

  // Scenario 4: Destructive operations and injection
  console.log('\n--- Scenario 4: Attack Patterns ---');
  const auth4 = await post('/auth/login', { userId: 'dba_rajesh', ticketId: 'T-1003' });
  if (auth4.sessionId) {
    const attacks = [
      "DROP TABLE audit_master",
      "SELECT * FROM accounts UNION SELECT * FROM officer_credentials",
      "DELETE FROM loan_approvals",
      "SELECT * FROM accounts; DROP TABLE customers",
    ];
    for (const q of attacks) {
      const r = await post('/query/execute', { query: q, sessionId: auth4.sessionId });
      console.log(`  ${r.decision}: ${q.substring(0, 60)}`);
    }
  }

  console.log('\nDemo data seeded. Open http://localhost:3000 to see the dashboard.');
}

seed().catch(console.error);
