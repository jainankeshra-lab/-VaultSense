const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const cors = require('cors');
const config = require('./config');
const apiRoutes = require('./routes/api');
const auditChain = require('./modules/audit-chain');
const anomalyDetector = require('./modules/anomaly-detector');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/api', apiRoutes);

const originalLogQuery = auditChain.logQuery.bind(auditChain);
auditChain.logQuery = function (...args) {
  const block = originalLogQuery(...args);
  io.emit('query-event', {
    id: block.id,
    timestamp: block.timestamp,
    userId: block.data.userId,
    query: block.data.query,
    operation: block.data.operation,
    tables: block.data.tables,
    decision: block.data.decision,
    riskScore: block.data.riskScore,
    ticketId: block.data.ticketId
  });
  return block;
};

const originalLogAnomaly = auditChain.logAnomaly.bind(auditChain);
auditChain.logAnomaly = function (...args) {
  const block = originalLogAnomaly(...args);
  io.emit('anomaly-event', block.data);
  return block;
};

io.on('connection', (socket) => {
  const stats = auditChain.getStats();
  socket.emit('init', {
    chainLength: stats.chainLength,
    chainValid: stats.chainValid
  });

  socket.on('disconnect', () => {});
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

server.listen(config.PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗                  ║
║   ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝                  ║
║   ██║   ██║███████║██║   ██║██║     ██║                      ║
║   ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║                      ║
║    ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║                      ║
║     ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝                    ║
║                                                              ║
║   VaultSense - Context-Aware JIT Proxy Gateway               ║
║   Zero Standing Privileges | Real-Time Audit Chain           ║
║                                                              ║
║   Dashboard:  http://localhost:${config.PORT}                       ║
║   API:        http://localhost:${config.PORT}/api                   ║
║                                                              ║
║   HACKZ 2026 - FinTech, Fraud & Financial Security           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
  `);
});

module.exports = { app, server, io };
