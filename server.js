const express = require('express'), multer = require('multer');
const crypto = require('crypto'), fs = require('fs'), path = require('path');

const DATA = path.join(__dirname, 'data'), UP = path.join(DATA, 'uploads');
const DB = path.join(DATA, 'db.json');
fs.mkdirSync(UP, { recursive: true });
const db = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : { users: [], songs: [] };
const save = () => fs.writeFileSync(DB, JSON.stringify(db, null, 2));

// Demo tracks are synthesised here, so there are no copyright problems.
function wav(notes, beat) {
  const rate = 22050, per = Math.floor(rate * beat), total = per * notes.length * 4;
  const b = Buffer.alloc(44 + total * 2);
  b.write('RIFF', 0); b.writeUInt32LE(36 + total * 2, 4); b.write('WAVEfmt ', 8);
  b.writeUInt32LE(16, 16); b.writeUInt16LE(1, 20); b.writeUInt16LE(1, 22);
  b.writeUInt32LE(rate, 24); b.writeUInt32LE(rate * 2, 28);
  b.writeUInt16LE(2, 32); b.writeUInt16LE(16, 34);
  b.write('data', 36); b.writeUInt32LE(total * 2, 40);
  for (let i = 0; i < total; i++) {
    const f = 440 * 2 ** (notes[Math.floor(i / per) % notes.length] / 12);
    const t = (i % per) / rate;
    const env = Math.min(1, t * 50) * Math.exp(-3 * t);
    const v = Math.sin(2 * Math.PI * f * t) + 0.3 * Math.sin(Math.PI * f * t);
    b.writeInt16LE(Math.round(v * env * 9000), 44 + i * 2);
  }
  return b;
}
const demos = [
  ['demo1', 'Morning Steps', [0, 4, 7, 12, 7, 4, 2, 5], 0.35],
  ['demo2', 'Night Window', [-9, -5, -2, 3, -2, -5, -7, -4], 0.55],
  ['demo3', 'Quick Rain', [3, 7, 10, 15, 14, 10, 7, 5], 0.2]
].map(([id, title, notes, beat]) => {
  fs.writeFileSync(path.join(UP, id + '.wav'), wav(notes, beat));
  return { id, title, artist: 'Demo synth', file: id + '.wav', owner: null };
});

const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
// Admin account comes from environment variables, never from the code.
const AN = (process.env.ADMIN_NAME || '').trim().toLowerCase(), AP = process.env.ADMIN_PASSWORD || '';
db.users.forEach(u => u.admin = false);
if (AN && AP.length >= 8) {
  let a = db.users.find(u => u.name === AN);
  if (!a) db.users.push(a = { id: crypto.randomUUID(), name: AN, likes: [] });
  a.salt = crypto.randomBytes(16).toString('hex'); a.hash = hash(AP, a.salt); a.admin = true;
  save();
}
const who = u => ({ name: u.name, admin: !!u.admin });
const sessions = new Map(), attempts = new Map(), DAY = 864e5;
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const token = req => /(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || '')?.[1];
function login(res, user) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { id: user.id, expires: Date.now() + DAY });
  res.cookie('sid', sid, { httpOnly: true, sameSite: 'strict', maxAge: DAY,
    secure: process.env.NODE_ENV === 'production' });
  user.logins = (user.logins || 0) + 1; user.lastLogin = new Date().toISOString();
  save(); res.json(who(user));
}
function auth(req, res, next) {
  const s = sessions.get(token(req));
  req.user = s && s.expires > Date.now() && db.users.find(u => u.id === s.id);
  req.user ? next() : res.status(401).json({ error: 'Please log in.' });
}
function limit(req, res, next) {
  const now = Date.now(), a = attempts.get(req.ip);
  if (!a || a.reset < now) attempts.set(req.ip, { n: 1, reset: now + 9e5 });
  else if (++a.n > 20) return res.status(429).json({ error: 'Too many tries. Wait 15 minutes.' });
  next();
}

app.post('/api/register', limit, (req, res) => {
  const name = String(req.body?.name || '').trim().toLowerCase();
  const pw = String(req.body?.password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(name))
    return res.status(400).json({ error: 'Username: 3–20 letters, numbers or _.' });
  if (pw.length < 8 || pw.length > 100)
    return res.status(400).json({ error: 'Password: 8–100 characters.' });
  if (db.users.some(u => u.name === name))
    return res.status(409).json({ error: 'That username is taken.' });
  const salt = crypto.randomBytes(16).toString('hex');
  const user = { id: crypto.randomUUID(), name, salt, hash: hash(pw, salt), likes: [], joined: new Date().toISOString() };
  db.users.push(user); save(); login(res, user);
});
app.post('/api/login', limit, (req, res) => {
  const name = String(req.body?.name || '').trim().toLowerCase();
  const pw = String(req.body?.password || '').slice(0, 100);
  const u = db.users.find(x => x.name === name);
  if (!u || !crypto.timingSafeEqual(Buffer.from(hash(pw, u.salt)), Buffer.from(u.hash)))
    return res.status(401).json({ error: 'Wrong username or password.' });
  login(res, u);
});
app.post('/api/logout', (req, res) => {
  sessions.delete(token(req)); res.clearCookie('sid'); res.json({});
});
app.get('/api/me', auth, (req, res) => res.json(who(req.user)));
const admin = (req, res, next) => req.user.admin ? next() : res.status(403).json({ error: 'Admins only.' });

const visible = () => [...demos, ...db.songs];
const find = req => visible().find(s => s.id === req.params.id);
app.get('/api/songs', auth, (req, res) => res.json(visible().map(
  ({ id, title, artist }) => ({ id, title, artist, liked: req.user.likes.includes(id) }))));
app.get('/api/songs/:id/audio', auth, (req, res) => {
  const s = find(req);
  s ? res.sendFile(path.join(UP, s.file)) : res.sendStatus(404);
});
app.post('/api/songs/:id/like', auth, (req, res) => {
  if (!find(req)) return res.sendStatus(404);
  const l = req.user.likes, i = l.indexOf(req.params.id);
  i < 0 ? l.push(req.params.id) : l.splice(i, 1);
  save(); res.json({});
});

app.post('/api/songs/:id/play', auth, (req, res) => {
  if (!find(req)) return res.sendStatus(404);
  req.user.plays = (req.user.plays || 0) + 1; save(); res.json({});
});
app.get('/api/admin/stats', auth, admin, (req, res) => res.json({
  songs: visible().length,
  users: db.users.map(u => ({ name: u.name, admin: !!u.admin, logins: u.logins || 0,
    plays: u.plays || 0, liked: u.likes.length, joined: u.joined, lastLogin: u.lastLogin }))
}));
app.delete('/api/songs/:id', auth, admin, (req, res) => {
  const i = db.songs.findIndex(s => s.id === req.params.id);
  if (i < 0) return res.status(400).json({ error: 'Demo songs cannot be deleted.' });
  fs.rmSync(path.join(UP, db.songs[i].file), { force: true });
  db.songs.splice(i, 1); save(); res.json({});
});

const types = ['.mp3', '.wav', '.ogg', '.m4a'];
const ext = f => path.extname(f.originalname).toLowerCase();
const upload = multer({
  storage: multer.diskStorage({ destination: UP,
    filename: (r, f, cb) => cb(null, crypto.randomUUID() + ext(f)) }),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 },,
  fileFilter: (r, f, cb) => cb(null, types.includes(ext(f)))
});
app.post('/api/songs', auth, admin, upload.single('song'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose an MP3, WAV, OGG or M4A file.' });
  db.songs.push({ id: crypto.randomUUID(), owner: req.user.id, file: req.file.filename,
    title: String(req.body.title || 'Untitled').slice(0, 80), artist: String(req.body.artist || 'Unknown artist').slice(0, 80) });
  save(); res.json({});
});
app.use((err, req, res, next) =>
  res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File is over 15 MB.' : 'Request failed.' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Open http://localhost:${PORT}`));
