// বন্ধুমহল — standalone server, Node built-ins only (no dependencies)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
// One-time owner setup code, stored only as a hash. The code itself was given to the owner in chat; it is not in this package.
const OWNER_SETUP = { salt: 'bb042dcf7d5265a6e3b5ee9acf67e319', hash: 'd9e24027f5f74b9f731e18e5f779651e0439e62e068ede86aaae772b116d5fa272a0062d0785e31f2e80c6e20829a8414aa5f55845a2212f9e6094f54e4cbc54' };

let db = { members: [], posts: [], comments: [], likes: [], messages: [], owner: null, sessions: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); } catch (e) {}
function save() { try { fs.writeFileSync(DATA_FILE, JSON.stringify(db)); } catch (e) { console.error('save failed', e.message); } }

function hashPw(pw, salt) { return crypto.scryptSync(String(pw), salt, 64).toString('hex'); }
function newPw(pw) { const salt = crypto.randomBytes(16).toString('hex'); return { salt, hash: hashPw(pw, salt) }; }
function checkPw(pw, rec) { if (!rec) return false; const h = hashPw(pw, rec.salt); return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(rec.hash)); }
function token() { return crypto.randomBytes(24).toString('hex'); }
function id() { return Date.now().toString(36) + crypto.randomBytes(4).toString('hex'); }

function send(res, code, obj) { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(b); }
function body(req) { return new Promise(r => { let d = ''; req.on('data', c => { d += c; if (d.length > 1e6) req.destroy(); }); req.on('end', () => { try { r(JSON.parse(d || '{}')); } catch (e) { r({}); } }); }); }
function auth(req) { const t = (req.headers.authorization || '').replace('Bearer ', ''); const s = db.sessions[t]; return s || null; }
function publicMember(m) { return { id: m.id, name: m.name, identifier: m.identifier, dob: m.dob, gender: m.gender, blocked: !!m.blocked, createdAt: m.createdAt }; }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;

  if (!p.startsWith('/api/')) {
    const file = p === '/' ? 'index.html' : p.slice(1);
    const fp = path.join(PUBLIC_DIR, path.basename(file));
    if (fs.existsSync(fp)) {
      const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript' };
      res.writeHead(200, { 'Content-Type': types[path.extname(fp)] || 'text/plain' });
      return res.end(fs.readFileSync(fp));
    }
    res.writeHead(404); return res.end('Not found');
  }

  const b = req.method === 'POST' ? await body(req) : {};
  const me = auth(req);
  const isOwner = me && me.role === 'owner';
  const member = me && me.role === 'member' ? db.members.find(m => m.id === me.id) : null;

  try {
    if (p === '/api/signup' && req.method === 'POST') {
      const { name, identifier, password, dob, gender } = b;
      if (!name || !identifier || !password || password.length < 6) return send(res, 400, { error: 'নাম, মোবাইল/ইমেইল আর কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড লাগবে।' });
      if (db.members.some(m => m.identifier.toLowerCase() === String(identifier).toLowerCase())) return send(res, 400, { error: 'এই মোবাইল/ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে। লগইন করুন।' });
      const m = { id: id(), name, identifier, pw: newPw(password), dob: dob || '', gender: gender || '', blocked: false, createdAt: Date.now() };
      db.members.push(m);
      const t = token(); db.sessions[t] = { role: 'member', id: m.id }; save();
      return send(res, 200, { token: t, member: publicMember(m) });
    }
    if (p === '/api/login' && req.method === 'POST') {
      const m = db.members.find(x => x.identifier.toLowerCase() === String(b.identifier || '').toLowerCase());
      if (!m || !checkPw(b.password || '', m.pw)) return send(res, 401, { error: 'মোবাইল/ইমেইল বা পাসওয়ার্ড ভুল।' });
      if (m.blocked) return send(res, 403, { error: 'আপনার অ্যাকাউন্ট বন্ধ করা হয়েছে।' });
      const t = token(); db.sessions[t] = { role: 'member', id: m.id }; save();
      return send(res, 200, { token: t, member: publicMember(m) });
    }
    if (p === '/api/logout' && req.method === 'POST') { const t = (req.headers.authorization || '').replace('Bearer ', ''); delete db.sessions[t]; save(); return send(res, 200, { ok: true }); }
    if (p === '/api/me') { if (isOwner) return send(res, 200, { role: 'owner' }); if (member) return send(res, 200, { role: 'member', member: publicMember(member) }); return send(res, 401, { error: 'লগইন করুন।' }); }

    if (p === '/api/feed') {
      const posts = db.posts.slice().reverse().map(post => ({
        ...post,
        authorName: (db.members.find(m => m.id === post.authorId) || {}).name || 'মেম্বার',
        likeCount: db.likes.filter(l => l.postId === post.id).length,
        likedByMe: member ? db.likes.some(l => l.postId === post.id && l.memberId === member.id) : false,
        comments: db.comments.filter(c => c.postId === post.id).map(c => ({ ...c, authorName: (db.members.find(m => m.id === c.authorId) || {}).name || 'মেম্বার' }))
      }));
      return send(res, 200, { posts });
    }
    if (p === '/api/posts' && req.method === 'POST') {
      if (!member) return send(res, 401, { error: 'পোস্ট করতে লগইন করুন।' });
      if (!b.text || !String(b.text).trim()) return send(res, 400, { error: 'কিছু লিখুন।' });
      const post = { id: id(), authorId: member.id, text: String(b.text).slice(0, 2000), createdAt: Date.now() };
      db.posts.push(post); save(); return send(res, 200, { post });
    }
    if (p === '/api/like' && req.method === 'POST') {
      if (!member) return send(res, 401, { error: 'লগইন করুন।' });
      const i = db.likes.findIndex(l => l.postId === b.postId && l.memberId === member.id);
      if (i >= 0) db.likes.splice(i, 1); else db.likes.push({ postId: b.postId, memberId: member.id });
      save(); return send(res, 200, { ok: true });
    }
    if (p === '/api/comment' && req.method === 'POST') {
      if (!member) return send(res, 401, { error: 'লগইন করুন।' });
      if (!b.text || !String(b.text).trim()) return send(res, 400, { error: 'মন্তব্য লিখুন।' });
      const c = { id: id(), postId: b.postId, authorId: member.id, text: String(b.text).slice(0, 1000), createdAt: Date.now() };
      db.comments.push(c); save(); return send(res, 200, { comment: c });
    }
    if (p === '/api/members') {
      if (!member && !isOwner) return send(res, 401, { error: 'লগইন করুন।' });
      return send(res, 200, { members: db.members.filter(m => !member || m.id !== member.id).map(publicMember) });
    }
    if (p === '/api/messages' && req.method === 'GET') {
      if (!member) return send(res, 401, { error: 'লগইন করুন।' });
      const other = url.searchParams.get('with');
      const msgs = db.messages.filter(m => (m.from === member.id && m.to === other) || (m.from === other && m.to === member.id));
      return send(res, 200, { messages: msgs });
    }
    if (p === '/api/messages' && req.method === 'POST') {
      if (!member) return send(res, 401, { error: 'লগইন করুন।' });
      if (!b.to || !b.text) return send(res, 400, { error: 'বার্তা লিখুন।' });
      const msg = { id: id(), from: member.id, to: b.to, text: String(b.text).slice(0, 2000), createdAt: Date.now() };
      db.messages.push(msg); save(); return send(res, 200, { message: msg });
    }

    // Owner master login
    if (p === '/api/owner/status') return send(res, 200, { setupDone: !!db.owner });
    if (p === '/api/owner/setup' && req.method === 'POST') {
      if (db.owner) return send(res, 400, { error: 'মাস্টার পাসওয়ার্ড আগেই বসানো আছে।' });
      if (!checkPw(String(b.setupCode || '').trim().toUpperCase(), OWNER_SETUP)) return send(res, 401, { error: 'সেটআপ কোড ভুল। শুধু সাইটের মালিকই মাস্টার পাসওয়ার্ড বসাতে পারবেন।' });
      if (!b.password || b.password.length < 8) return send(res, 400, { error: 'কমপক্ষে ৮ অক্ষরের মাস্টার পাসওয়ার্ড দিন।' });
      db.owner = { pw: newPw(b.password), createdAt: Date.now() };
      const t = token(); db.sessions[t] = { role: 'owner' }; save();
      return send(res, 200, { token: t });
    }
    if (p === '/api/owner/login' && req.method === 'POST') {
      if (!db.owner) return send(res, 400, { error: 'আগে মাস্টার পাসওয়ার্ড বসান।' });
      if (!checkPw(b.password || '', db.owner.pw)) return send(res, 401, { error: 'মাস্টার পাসওয়ার্ড ভুল।' });
      const t = token(); db.sessions[t] = { role: 'owner' }; save();
      return send(res, 200, { token: t });
    }
    if (p.startsWith('/api/admin/')) {
      if (!isOwner) return send(res, 403, { error: 'শুধু মালিকের জন্য।' });
      if (p === '/api/admin/data') return send(res, 200, {
        counts: { members: db.members.length, posts: db.posts.length, comments: db.comments.length, messages: db.messages.length },
        members: db.members.map(publicMember),
        posts: db.posts.slice().reverse().map(post => ({ ...post, authorName: (db.members.find(m => m.id === post.authorId) || {}).name || 'মেম্বার' })),
        comments: db.comments.slice().reverse().map(c => ({ ...c, authorName: (db.members.find(m => m.id === c.authorId) || {}).name || 'মেম্বার' }))
      });
      if (p === '/api/admin/delete-post') { db.posts = db.posts.filter(x => x.id !== b.id); db.comments = db.comments.filter(x => x.postId !== b.id); db.likes = db.likes.filter(x => x.postId !== b.id); save(); return send(res, 200, { ok: true }); }
      if (p === '/api/admin/delete-comment') { db.comments = db.comments.filter(x => x.id !== b.id); save(); return send(res, 200, { ok: true }); }
      if (p === '/api/admin/block-member') { const m = db.members.find(x => x.id === b.id); if (m) { m.blocked = !m.blocked; if (m.blocked) Object.keys(db.sessions).forEach(t => { if (db.sessions[t].id === m.id) delete db.sessions[t]; }); } save(); return send(res, 200, { ok: true }); }
      if (p === '/api/admin/remove-member') { db.members = db.members.filter(x => x.id !== b.id); save(); return send(res, 200, { ok: true }); }
      if (p === '/api/admin/change-password') {
        if (!checkPw(b.current || '', db.owner.pw)) return send(res, 401, { error: 'বর্তমান পাসওয়ার্ড ভুল।' });
        if (!b.next || b.next.length < 8) return send(res, 400, { error: 'নতুন পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে।' });
        db.owner.pw = newPw(b.next); save(); return send(res, 200, { ok: true });
      }
    }
    return send(res, 404, { error: 'পাওয়া যায়নি।' });
  } catch (e) { console.error(e); return send(res, 500, { error: 'সার্ভারে সমস্যা হয়েছে।' }); }
});

server.listen(PORT, () => console.log('বন্ধুমহল চলছে: http://localhost:' + PORT));
