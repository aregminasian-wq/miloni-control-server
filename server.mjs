import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const root = path.dirname(fileURLToPath(import.meta.url));
const dataFile = path.join(root, 'data', 'store.json');
const host = process.env.HOST ?? '0.0.0.0';
const port = Number(process.env.PORT ?? 8787);
const pool = process.env.DATABASE_URL ? new pg.Pool({ connectionString: process.env.DATABASE_URL }) : null;

function initialStore() { return { users: [], sessions: [], audit: [] }; }
async function load() {
  if (pool) {
    await pool.query('CREATE TABLE IF NOT EXISTS control_state (state_key text PRIMARY KEY, payload jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())');
    const result = await pool.query('SELECT payload FROM control_state WHERE state_key = $1', ['primary']);
    return result.rowCount ? { ...initialStore(), ...result.rows[0].payload } : initialStore();
  }
  fs.mkdirSync(path.dirname(dataFile), { recursive: true });
  if (!fs.existsSync(dataFile)) return initialStore();
  try { return { ...initialStore(), ...JSON.parse(fs.readFileSync(dataFile, 'utf8')) }; }
  catch { throw new Error(`Cannot read ${dataFile}`); }
}
let db = initialStore();
let saveQueue = Promise.resolve();
function save() {
  const snapshot = JSON.stringify(db);
  if (pool) {
    saveQueue = saveQueue.then(() => pool.query(
      'INSERT INTO control_state (state_key, payload) VALUES ($1, $2::jsonb) ON CONFLICT (state_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()',
      ['primary', snapshot],
    ));
    return saveQueue;
  }
  const temp = `${dataFile}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(db, null, 2));
  fs.renameSync(temp, dataFile);
  return Promise.resolve();
}
function now() { return new Date().toISOString(); }
function id() { return crypto.randomUUID(); }
function token() { return crypto.randomBytes(32).toString('base64url'); }
function passwordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}
function passwordMatches(password, saved) {
  const [salt, expected] = String(saved).split(':');
  if (!salt || !expected) return false;
  const actual = crypto.scryptSync(password, salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
}
function publicUser(user) {
  return { id: user.id, username: user.username, role: user.role, createdAt: user.createdAt,
    lastSeen: user.lastSeen ?? null, banned: Boolean(user.ban), banReason: user.ban?.reason ?? null,
    deviceCount: user.devices.length };
}
function audit(actor, action, target, details = '') {
  db.audit.unshift({ id: id(), time: now(), actor, action, target, details });
  db.audit.splice(500);
}
function json(response, status, body) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  response.end(JSON.stringify(body));
}
async function body(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(chunk);
    if (Buffer.concat(chunks).length > 64 * 1024) throw new Error('Request too large');
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
  catch { throw new Error('Invalid JSON'); }
}
function validUsername(value) { return typeof value === 'string' && /^[a-zA-Z0-9_.-]{3,32}$/.test(value); }
function validPassword(value) { return typeof value === 'string' && value.length >= 6 && value.length <= 128; }
function validHwid(value) { return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value); }
function activeSession(request) {
  const auth = request.headers.authorization ?? '';
  const value = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const session = db.sessions.find(item => item.token === value && !item.revokedAt);
  if (!session || Date.parse(session.expiresAt) <= Date.now()) return null;
  const user = db.users.find(item => item.id === session.userId);
  return user ? { session, user } : null;
}
function issueSession(user, hwid, ip) {
  db.sessions = db.sessions.filter(item => item.userId !== user.id || item.hwid !== hwid || item.revokedAt);
  const session = { id: id(), token: token(), userId: user.id, hwid, ip, createdAt: now(), lastSeen: now(),
    expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 7).toISOString(), revokedAt: null };
  db.sessions.push(session);
  user.lastSeen = session.lastSeen;
  return session;
}
function denied(reason) { return { ok: false, allowed: false, error: reason }; }
function allowed(user, session) { return { ok: true, allowed: true, token: session.token, role: user.role, username: user.username }; }
function requireAdmin(request, response) {
  const auth = activeSession(request);
  if (!auth || auth.user.role !== 'admin') { json(response, 403, denied('Admin access required')); return null; }
  return auth;
}

const server = http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, `http://${request.headers.host}`);
    const route = `${request.method} ${url.pathname}`;
    if (route === 'GET /v1/health') return json(response, 200, { ok: true, time: now() });
    const input = request.method === 'GET' ? {} : await body(request);
    const ip = request.socket.remoteAddress ?? '';
    if (route === 'POST /v1/auth/enter') {
      if (!validUsername(input.username)) return json(response, 400, denied('Nickname must contain 3–32 letters, digits, dot, dash, or underscore'));
      if (!validHwid(input.hwid)) return json(response, 400, denied('Device identifier could not be generated'));
      let user = db.users.find(item => item.username.toLowerCase() === input.username.toLowerCase());
      if (!user) {
        const owner = !db.users.some(item => item.role === 'admin');
        user = { id: id(), username: input.username, passwordHash: '', role: owner ? 'admin' : 'user',
          devices: [{ hwid: input.hwid, firstSeen: now(), lastSeen: now() }], createdAt: now(), lastSeen: now(), ban: null };
        db.users.push(user);
        audit(user.username, 'create-profile', user.username, owner ? 'bootstrap admin' : 'user');
      }
      if (user.ban) return json(response, 403, denied(`Blocked: ${user.ban.reason || 'no reason supplied'}`));
      let device = user.devices.find(item => item.hwid === input.hwid);
      if (!device && user.devices.length === 0) {
        device = { hwid: input.hwid, firstSeen: now(), lastSeen: now() };
        user.devices.push(device);
      }
      if (!device) return json(response, 403, denied('This nickname is linked to another device'));
      device.lastSeen = now();
      const session = issueSession(user, input.hwid, ip);
      audit(user.username, 'enter', user.username);
      await save();
      return json(response, 200, allowed(user, session));
    }
    if (route === 'POST /v1/auth/register') {
      if (!validUsername(input.username)) return json(response, 400, denied('Login must contain 3–32 letters, digits, dot, dash, or underscore'));
      if (!validPassword(input.password)) return json(response, 400, denied('Password must contain 6–128 characters'));
      if (!validHwid(input.hwid)) return json(response, 400, denied('Device identifier could not be generated'));
      if (db.users.some(item => item.username.toLowerCase() === input.username.toLowerCase())) return json(response, 409, denied('Login already exists'));
      const owner = db.users.length === 0;
      const user = { id: id(), username: input.username, passwordHash: passwordHash(input.password), role: owner ? 'admin' : 'user',
        devices: [{ hwid: input.hwid, firstSeen: now(), lastSeen: now() }], createdAt: now(), lastSeen: now(), ban: null };
      db.users.push(user);
      const session = issueSession(user, input.hwid, ip);
      audit(user.username, 'register', user.username, owner ? 'bootstrap admin' : 'user');
      await save();
      return json(response, 201, allowed(user, session));
    }
    if (route === 'POST /v1/auth/login') {
      const user = db.users.find(item => item.username.toLowerCase() === String(input.username ?? '').toLowerCase());
      if (!user || !validHwid(input.hwid) || !passwordMatches(String(input.password ?? ''), user.passwordHash)) return json(response, 401, denied('Invalid login or password'));
      if (user.ban) return json(response, 403, denied(`Blocked: ${user.ban.reason || 'no reason supplied'}`));
      let device = user.devices.find(item => item.hwid === input.hwid);
      if (!device && user.devices.length === 0) {
        device = { hwid: input.hwid, firstSeen: now(), lastSeen: now() };
        user.devices.push(device);
      }
      if (!device) return json(response, 403, denied('This account is linked to another device'));
      device.lastSeen = now();
      const session = issueSession(user, input.hwid, ip);
      audit(user.username, 'login', user.username);
      await save();
      return json(response, 200, allowed(user, session));
    }
    if (route === 'POST /v1/auth/hwid-status') {
      if (!validHwid(input.hwid)) return json(response, 400, denied('Invalid device id'));
      const user = db.users.find(item => item.devices.some(device => device.hwid === input.hwid));
      if (user?.ban) return json(response, 403, denied(`Blocked: ${user.ban.reason || 'no reason supplied'}`));
      return json(response, 200, { ok: true, allowed: true });
    }
    if (route === 'POST /v1/session/heartbeat') {
      const auth = activeSession(request);
      if (!auth || input.hwid !== auth.session.hwid) return json(response, 401, denied('Session expired'));
      auth.session.lastSeen = now(); auth.user.lastSeen = auth.session.lastSeen;
      if (auth.user.ban) { auth.session.revokedAt = now(); await save(); return json(response, 403, denied(`Blocked: ${auth.user.ban.reason || 'no reason supplied'}`)); }
      await save(); return json(response, 200, { ok: true, allowed: true, role: auth.user.role });
    }
    if (route === 'POST /v1/session/end') {
      const auth = activeSession(request);
      if (auth) { auth.session.revokedAt = now(); audit(auth.user.username, 'logout', auth.user.username); await save(); }
      return json(response, 200, { ok: true });
    }
    if (route === 'GET /v1/admin/users') {
      const auth = requireAdmin(request, response); if (!auth) return;
      const query = (url.searchParams.get('q') ?? '').toLowerCase();
      const users = db.users.filter(user => !query || user.username.toLowerCase().includes(query) || user.devices.some(device => device.hwid.includes(query))).map(publicUser);
      return json(response, 200, { ok: true, users });
    }
    if (route === 'GET /v1/admin/summary') {
      const auth = requireAdmin(request, response); if (!auth) return;
      const query = (url.searchParams.get('q') ?? '').toLowerCase();
      const users = db.users.filter(user => !query || user.username.toLowerCase().includes(query) || user.devices.some(device => device.hwid.includes(query)));
      const text = users.map(user => {
        const online = db.sessions.some(session => session.userId === user.id && !session.revokedAt && Date.parse(session.lastSeen) > Date.now() - 90000);
        const hwid = user.devices[0]?.hwid?.slice(0, 12) ?? 'none';
        return `${online ? 'ONLINE' : 'OFFLINE'} | ${user.username} | ${user.role} | ${user.ban ? 'BANNED' : 'ACTIVE'} | ${hwid} | ${user.id}`;
      }).join('\n') || 'No users found';
      return json(response, 200, { ok: true, text });
    }
    const adminMatch = url.pathname.match(/^\/v1\/admin\/users\/([^/]+)\/(ban|unban|kick|reset-device)$/);
    if (request.method === 'POST' && adminMatch) {
      const auth = requireAdmin(request, response); if (!auth) return;
      const user = db.users.find(item => item.id === adminMatch[1]);
      if (!user) return json(response, 404, denied('User not found'));
      const action = adminMatch[2];
      if (action === 'ban') user.ban = { reason: String(input.reason ?? 'Blocked by administrator').slice(0, 160), at: now(), by: auth.user.username };
      if (action === 'unban') user.ban = null;
      if (action === 'reset-device') user.devices = [];
      if (action === 'kick' || action === 'ban' || action === 'reset-device') {
        for (const session of db.sessions) if (session.userId === user.id && !session.revokedAt) session.revokedAt = now();
      }
      audit(auth.user.username, action, user.username, String(input.reason ?? ''));
      await save(); return json(response, 200, { ok: true, user: publicUser(user) });
    }
    json(response, 404, denied('Route not found'));
  } catch (error) { json(response, 400, denied(error.message)); }
});

async function start() {
  db = await load();
  server.listen(port, host, () => console.log(`Control server listening on http://${host}:${port} (${pool ? 'PostgreSQL' : 'local JSON'})`));
}

start().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
