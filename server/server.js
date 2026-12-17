const http = require('http'), fs = require('fs'), crypto = require('crypto');
const FILE = process.env.DATA_FILE || 'data.json';
let db = { users: {}, phones: {}, reqs: {}, locs: {}, blocked: {}, hist: {}, tokens: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(FILE))); } catch {}
let timer; const save = () => { clearTimeout(timer); timer = setTimeout(() => fs.writeFile(FILE, JSON.stringify(db), () => {}), 500); };
const id = () => crypto.randomBytes(8).toString('hex');
const hash = (p, s) => crypto.scryptSync(p, s, 32).toString('hex');
const norm = p => String(p || '').replace(/\D/g, '');
const pub = u => ({ uid: u.uid, name: u.name, phone: u.phone });
const send = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type,Authorization', 'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS' });
  res.end(JSON.stringify(obj));
};
const session = (res, uid) => { const t = id() + id(); db.tokens[t] = uid; save(); send(res, 200, { token: t, user: pub(db.users[uid]) }); };
const isBlocked = (owner, other) => (db.blocked[owner] || []).includes(other);

function route(req, res, m, p, url, b) {
  const r = p[0];
  if (m === 'OPTIONS') return send(res, 200, {});
  if (m === 'GET' && !r) return send(res, 200, { ok: true });
  if (m === 'POST' && r === 'register') {
    const name = String(b.name || '').trim().slice(0, 80), ph = norm(b.phone), pw = String(b.password || '');
    if (!name || ph.length < 9 || pw.length < 6) return send(res, 400, { error: 'Preencha nome, telefone (9+ dígitos) e palavra-passe (6+).' });
    if (db.phones[ph]) return send(res, 409, { error: 'Este número já está registado.' });
    const uid = id(), salt = id();
    db.users[uid] = { uid, name, phone: ph, salt, hash: hash(pw, salt) }; db.phones[ph] = uid;
    return session(res, uid);
  }
  if (m === 'POST' && r === 'login') {
    const u = db.users[db.phones[norm(b.phone)]];
    if (!u || u.hash !== hash(String(b.password || ''), u.salt)) return send(res, 401, { error: 'Número ou palavra-passe incorretos.' });
    return session(res, u.uid);
  }
  const me = db.tokens[(req.headers.authorization || '').replace('Bearer ', '')];
  if (!me) return send(res, 401, { error: 'Sessão inválida.' });

  if (m === 'GET' && r === 'me') return send(res, 200, pub(db.users[me]));
  if (m === 'GET' && r === 'lookup') {
    const uid = db.phones[norm(url.searchParams.get('phone'))];
    return uid ? send(res, 200, { uid, name: db.users[uid].name }) : send(res, 404, { error: 'Número não registado.' });
  }
  if (r === 'requests') {
    if (m === 'POST' && !p[1]) {
      const to = db.users[b.to];
      if (!to || to.uid === me) return send(res, 400, { error: 'Contacto inválido.' });
      if (isBlocked(to.uid, me)) return send(res, 403, { error: 'Não foi possível enviar o pedido.' });
      if (Object.values(db.reqs).some(q => q.from === me && q.to === to.uid && ['pending', 'accepted'].includes(q.status))) return send(res, 409, { error: 'Já existe um pedido ativo.' });
      const q = { id: id(), from: me, to: to.uid, fromName: db.users[me].name, toName: to.name, status: 'pending', ts: Date.now() };
      db.reqs[q.id] = q; save(); return send(res, 200, q);
    }
    if (m === 'GET' && !p[1]) {
      const all = Object.values(db.reqs).sort((a, c) => c.ts - a.ts);
      return send(res, 200, { incoming: all.filter(q => q.to === me), outgoing: all.filter(q => q.from === me) });
    }
    if (m === 'POST' && p[2] === 'status') {
      const q = db.reqs[p[1]], s = b.status;
      if (!q || (q.from !== me && q.to !== me)) return send(res, 404, { error: 'Pedido não encontrado.' });
      const ok = (q.to === me && q.status === 'pending' && ['accepted', 'declined'].includes(s)) || (s === 'stopped' && ['pending', 'accepted'].includes(q.status));
      if (!ok) return send(res, 400, { error: 'Ação inválida.' });
      q.status = s; if (s !== 'accepted') delete db.locs[q.id];
      save(); return send(res, 200, q);
    }
  }
  if (r === 'location' && p[1]) {
    const q = db.reqs[p[1]];
    if (m === 'POST' && q && q.to === me && q.status === 'accepted') {
      const lat = +b.lat, lng = +b.lng;
      if (!isFinite(lat) || !isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return send(res, 400, { error: 'Coordenadas inválidas.' });
      db.locs[q.id] = { lat, lng, acc: +b.acc || 0, ts: Date.now() }; save(); return send(res, 200, { ok: true });
    }
    if (m === 'GET' && q && q.from === me && q.status === 'accepted') return send(res, 200, db.locs[q.id] || null);
    return send(res, 403, { error: 'Sem autorização.' });
  }
  if (r === 'block') {
    if (m === 'POST') {
      const o = db.users[b.uid]; if (!o) return send(res, 404, { error: 'Utilizador não encontrado.' });
      db.blocked[me] = [...new Set([...(db.blocked[me] || []), o.uid])];
      Object.values(db.reqs).forEach(q => { if (q.from === o.uid && q.to === me && ['pending', 'accepted'].includes(q.status)) { q.status = 'stopped'; delete db.locs[q.id]; } });
      save(); return send(res, 200, { ok: true });
    }
    if (m === 'DELETE' && p[1]) { db.blocked[me] = (db.blocked[me] || []).filter(x => x !== p[1]); save(); return send(res, 200, { ok: true }); }
  }
  if (m === 'GET' && r === 'blocked') return send(res, 200, (db.blocked[me] || []).map(u => ({ uid: u, name: db.users[u]?.name || '' })));
  if (r === 'history') {
    if (m === 'GET') return send(res, 200, db.hist[me] || []);
    if (m === 'POST') { (db.hist[me] = db.hist[me] || []).push({ name: String(b.name || '').slice(0, 80), rua: String(b.rua || '').slice(0, 120), bairro: String(b.bairro || '').slice(0, 120), lat: +b.lat || 0, lng: +b.lng || 0, ts: Date.now() }); save(); return send(res, 200, { ok: true }); }
    if (m === 'DELETE') { db.hist[me] = []; save(); return send(res, 200, { ok: true }); }
  }
  send(res, 404, { error: 'Não encontrado.' });
}

http.createServer((req, res) => {
  let body = ''; req.on('data', c => { body += c; if (body.length > 1e5) req.destroy(); });
  req.on('end', () => {
    let b = {}; try { b = body ? JSON.parse(body) : {}; } catch { return send(res, 400, { error: 'JSON inválido.' }); }
    try { route(req, res, req.method, new URL(req.url, 'http://x').pathname.split('/').filter(Boolean), new URL(req.url, 'http://x'), b); }
    catch (e) { send(res, 500, { error: 'Erro no servidor.' }); }
  });
}).listen(process.env.PORT || 3000, () => console.log('Servidor ligado'));
