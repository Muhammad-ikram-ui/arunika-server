// Arunika server — akun, teman, lokasi live, chat, signaling WebRTC.
// Tanpa database eksternal: data disimpan di data.json (file lokal server).
// CATATAN JUJUR: di hosting gratis (Render/Railway) file lokal bisa hilang
// saat server restart/redeploy. Cukup untuk tes berdua; untuk pemakaian
// serius pindahkan ke database sungguhan.

const express = require('express');
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');

// ---------- penyimpanan JSON ----------
let db = { users: [], friendships: [], messages: [] };
try {
  if (fs.existsSync(DATA_FILE)) {
    db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  }
} catch (e) {
  console.error('data.json rusak, mulai dari kosong:', e.message);
  db = { users: [], friendships: [], messages: [] };
}

let saveTimer = null;
function save() {
  // Debounce supaya tidak menulis file di setiap pesan.
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.writeFile(DATA_FILE, JSON.stringify(db, null, 2), (err) => {
      if (err) console.error('gagal simpan data.json:', err.message);
    });
  }, 500);
}

// ---------- helper ----------
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function makeFriendCode() {
  let code;
  do {
    code = 'ARU-' + Math.floor(100000 + Math.random() * 900000);
  } while (db.users.some((u) => u.friendCode === code));
  return code;
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    displayName: u.displayName,
    friendCode: u.friendCode,
  };
}

function findUserByLogin(login) {
  const key = String(login || '').trim().toLowerCase().replace(/^@/, '');
  return db.users.find(
    (u) => u.username.toLowerCase() === key || u.friendCode.toLowerCase() === key
  );
}

// Token sederhana: acak, disimpan di user. Bukan JWT.
function issueToken(user) {
  user.token = crypto.randomBytes(32).toString('hex');
  save();
  return user.token;
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const user = db.users.find((u) => u.token && u.token === token);
  if (!user) return res.status(401).json({ error: 'Token tidak valid, login lagi.' });
  req.user = user;
  next();
}

// Relasi pertemanan: { a: userId, b: userId, status: 'pending'|'accepted', requestedBy: userId }
function friendshipBetween(id1, id2) {
  return db.friendships.find(
    (f) => (f.a === id1 && f.b === id2) || (f.a === id2 && f.b === id1)
  );
}

function areFriends(id1, id2) {
  const f = friendshipBetween(id1, id2);
  return !!f && f.status === 'accepted';
}

function acceptedFriendIds(userId) {
  return db.friendships
    .filter((f) => f.status === 'accepted' && (f.a === userId || f.b === userId))
    .map((f) => (f.a === userId ? f.b : f.a));
}

// ---------- HTTP API ----------
const app = express();
app.use(express.json({ limit: '256kb' }));

app.get('/', (req, res) => {
  res.json({ app: 'Arunika server', ok: true });
});

app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/api/register', (req, res) => {
  const username = String(req.body.username || '').trim().replace(/^@/, '');
  const password = String(req.body.password || '');
  const displayName = String(req.body.displayName || username).trim();
  if (username.length < 3) {
    return res.status(400).json({ error: 'Username minimal 3 karakter.' });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: 'Password minimal 4 karakter.' });
  }
  if (db.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
    return res.status(409).json({ error: 'Username sudah dipakai.' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: crypto.randomUUID(),
    username,
    displayName,
    friendCode: makeFriendCode(),
    salt,
    passwordHash: hashPassword(password, salt),
    token: null,
    createdAt: new Date().toISOString(),
  };
  db.users.push(user);
  const token = issueToken(user);
  res.status(201).json({ token, user: publicUser(user) });
});

app.post('/api/login', (req, res) => {
  const username = String(req.body.username || '').trim().replace(/^@/, '');
  const password = String(req.body.password || '');
  const user = db.users.find(
    (u) => u.username.toLowerCase() === username.toLowerCase()
  );
  if (!user || hashPassword(password, user.salt) !== user.passwordHash) {
    return res.status(401).json({ error: 'Username atau password salah.' });
  }
  const token = issueToken(user);
  res.json({ token, user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// Tambah teman pakai username ATAU friend code.
// Body: { "query": "temansatu" } atau { "query": "ARU-123456" }
app.post('/api/friends/add', auth, (req, res) => {
  const target = findUserByLogin(req.body.query);
  if (!target) return res.status(404).json({ error: 'User tidak ditemukan.' });
  if (target.id === req.user.id) {
    return res.status(400).json({ error: 'Tidak bisa menambah diri sendiri.' });
  }
  const existing = friendshipBetween(req.user.id, target.id);
  if (existing) {
    if (existing.status === 'accepted') {
      return res.json({ status: 'accepted', friend: publicUser(target) });
    }
    // Kalau dia yang minta duluan, permintaan ini sekalian menerima.
    if (existing.requestedBy === target.id) {
      existing.status = 'accepted';
      save();
      notifyUser(target.id, { type: 'friend_accepted', friend: publicUser(req.user) });
      return res.json({ status: 'accepted', friend: publicUser(target) });
    }
    return res.json({ status: 'pending', friend: publicUser(target) });
  }
  db.friendships.push({
    a: req.user.id,
    b: target.id,
    status: 'pending',
    requestedBy: req.user.id,
    createdAt: new Date().toISOString(),
  });
  save();
  notifyUser(target.id, { type: 'friend_request', friend: publicUser(req.user) });
  res.status(201).json({ status: 'pending', friend: publicUser(target) });
});

// Terima permintaan teman. Body: { "userId": "..." }
app.post('/api/friends/accept', auth, (req, res) => {
  const otherId = String(req.body.userId || '');
  const f = friendshipBetween(req.user.id, otherId);
  if (!f) return res.status(404).json({ error: 'Permintaan tidak ditemukan.' });
  f.status = 'accepted';
  save();
  const other = db.users.find((u) => u.id === otherId);
  notifyUser(otherId, { type: 'friend_accepted', friend: publicUser(req.user) });
  res.json({ status: 'accepted', friend: other ? publicUser(other) : null });
});

app.get('/api/friends', auth, (req, res) => {
  const friends = [];
  const incoming = [];
  const outgoing = [];
  for (const f of db.friendships) {
    if (f.a !== req.user.id && f.b !== req.user.id) continue;
    const otherId = f.a === req.user.id ? f.b : f.a;
    const other = db.users.find((u) => u.id === otherId);
    if (!other) continue;
    const entry = { ...publicUser(other), online: onlineUsers.has(otherId) };
    if (f.status === 'accepted') friends.push(entry);
    else if (f.requestedBy === req.user.id) outgoing.push(entry);
    else incoming.push(entry);
  }
  res.json({ friends, incoming, outgoing });
});

// Riwayat chat dengan satu teman. Query: ?with=<userId>&limit=50
app.get('/api/messages', auth, (req, res) => {
  const withId = String(req.query.with || '');
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 200);
  if (!areFriends(req.user.id, withId)) {
    return res.status(403).json({ error: 'Bukan teman.' });
  }
  const msgs = db.messages
    .filter(
      (m) =>
        (m.from === req.user.id && m.to === withId) ||
        (m.from === withId && m.to === req.user.id)
    )
    .slice(-limit);
  res.json({ messages: msgs });
});

// ---------- WebSocket: lokasi, chat, signaling call ----------
// Sambung ke: ws(s)://<server>/ws?token=<token>
// Pesan masuk (JSON):
//   { type: 'location', lat, lng, speedKmh }      -> diteruskan ke teman
//   { type: 'chat', to: userId, text }            -> disimpan + diteruskan
//   { type: 'ping', to: userId }                  -> ping berisik ke teman
//   { type: 'ping' } tanpa 'to'                   -> heartbeat, diabaikan
//   { type: 'call_offer'|'call_answer'|'call_ice'|'call_end', to: userId, data }
// Pesan keluar (JSON):
//   { type: 'location', from, lat, lng, speedKmh, at }
//   { type: 'chat', message: { id, from, to, text, at } }
//   { type: 'ping', from, at }                    -> teman memanggil (ping)
//   { type: 'call_*', from, data }
//   { type: 'friend_request'|'friend_accepted', friend }
//   { type: 'presence', userId, online }

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const onlineUsers = new Map(); // userId -> Set<WebSocket>
const lastLocation = new Map(); // userId -> { lat, lng, speedKmh, at }
const lastPingAt = new Map(); // 'pengirim->penerima' -> timestamp ms (anti-spam)

function notifyUser(userId, payload) {
  const sockets = onlineUsers.get(userId);
  if (!sockets) return;
  const text = JSON.stringify(payload);
  for (const ws of sockets) {
    if (ws.readyState === ws.OPEN) ws.send(text);
  }
}

function broadcastPresence(userId, online) {
  for (const friendId of acceptedFriendIds(userId)) {
    notifyUser(friendId, { type: 'presence', userId, online });
  }
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token') || '';
  const user = db.users.find((u) => u.token && u.token === token);
  if (!user) {
    ws.close(4001, 'token tidak valid');
    return;
  }
  if (!onlineUsers.has(user.id)) onlineUsers.set(user.id, new Set());
  onlineUsers.get(user.id).add(ws);
  broadcastPresence(user.id, true);

  // Kirim lokasi terakhir teman yang sudah diketahui.
  for (const friendId of acceptedFriendIds(user.id)) {
    const loc = lastLocation.get(friendId);
    if (loc) {
      ws.send(JSON.stringify({ type: 'location', from: friendId, ...loc }));
    }
  }

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'location') {
      const lat = Number(msg.lat);
      const lng = Number(msg.lng);
      if (!Number.isFinite(lat) || !Number.isFinite(lng)) return;
      const loc = {
        lat,
        lng,
        speedKmh: Number(msg.speedKmh) || 0,
        at: new Date().toISOString(),
      };
      lastLocation.set(user.id, loc);
      for (const friendId of acceptedFriendIds(user.id)) {
        notifyUser(friendId, { type: 'location', from: user.id, ...loc });
      }
      return;
    }

    if (msg.type === 'chat') {
      const to = String(msg.to || '');
      const text = String(msg.text || '').trim().slice(0, 2000);
      if (!text || !areFriends(user.id, to)) return;
      const message = {
        id: crypto.randomUUID(),
        from: user.id,
        to,
        text,
        at: new Date().toISOString(),
      };
      db.messages.push(message);
      if (db.messages.length > 5000) db.messages = db.messages.slice(-5000);
      save();
      notifyUser(to, { type: 'chat', message });
      notifyUser(user.id, { type: 'chat', message }); // echo ke pengirim (multi-device)
      return;
    }

    // Ping berisik: hanya ke teman yang sudah saling menerima.
    // Heartbeat klien adalah { type: 'ping' } tanpa 'to' dan diabaikan.
    // Tidak disimpan; penerima menampilkan notifikasi lokal prioritas
    // tinggi. Struktur ini siap disambung FCM nanti di titik yang sama.
    if (msg.type === 'ping' && msg.to) {
      const to = String(msg.to);
      if (!areFriends(user.id, to)) return;
      const kunci = `${user.id}->${to}`;
      const sekarang = Date.now();
      if (sekarang - (lastPingAt.get(kunci) || 0) < 10000) return;
      lastPingAt.set(kunci, sekarang);
      notifyUser(to, {
        type: 'ping',
        from: user.id,
        at: new Date().toISOString(),
      });
      return;
    }

    // Signaling WebRTC: server hanya meneruskan, media jalan peer-to-peer.
    if (
      msg.type === 'call_offer' ||
      msg.type === 'call_answer' ||
      msg.type === 'call_ice' ||
      msg.type === 'call_end'
    ) {
      const to = String(msg.to || '');
      if (!areFriends(user.id, to)) return;
      notifyUser(to, { type: msg.type, from: user.id, data: msg.data || null });
      return;
    }
  });

  ws.on('close', () => {
    const sockets = onlineUsers.get(user.id);
    if (sockets) {
      sockets.delete(ws);
      if (sockets.size === 0) {
        onlineUsers.delete(user.id);
        broadcastPresence(user.id, false);
      }
    }
  });
});

server.listen(PORT, () => {
  console.log(`Arunika server jalan di port ${PORT}`);
});
