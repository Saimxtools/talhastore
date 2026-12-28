// Talha Store backend logic. One JSON document holds users, orders, settings and products.
// The storage is injected, so the same code runs on Vercel Blob and in tests.
import crypto from 'node:crypto';

const DAY = 864e5;
const STATUSES = ['Pending', 'Approved', 'Rejected', 'Shipped', 'Delivered'];

const b64u = b => Buffer.from(b).toString('base64url');
const clean = (v, n = 200) => String(v == null ? '' : v).trim().slice(0, n);
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

function sign(secret, payload) {
  const body = b64u(JSON.stringify(payload));
  const mac = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return body + '.' + mac;
}
function verify(secret, token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, mac] = token.split('.');
  const good = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  const a = Buffer.from(mac || ''), b = Buffer.from(good);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.x > Date.now() ? p : null;
  } catch { return null; }
}
function hashPw(pw, salt) {
  return crypto.scryptSync(pw, salt, 32).toString('hex');
}
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export function createApp({ store, env }) {
  const secret = env.AUTH_SECRET;
  let chain = Promise.resolve();
  const locked = fn => { const run = chain.then(fn, fn); chain = run.catch(() => {}); return run; };
  const fresh = () => ({ v: 1, users: [], orders: [], settings: null, products: null, removed: [] });
  const load = async () => (await store.read()) || fresh();

  const tokenFor = u => sign(secret, { e: u.email, a: !!u.isAdmin, x: Date.now() + 30 * DAY });
  const userOut = u => ({ name: u.name, email: u.email, whatsapp: u.whatsapp || '', isAdmin: !!u.isAdmin });
  const who = body => verify(secret, body._t);

  const ACTIONS = {
    async state() {
      const db = await load();
      return { settings: db.settings, products: db.products, removed: db.removed || [] };
    },

    async signup(b) {
      const name = clean(b.name, 80), email = clean(b.email, 120).toLowerCase(), whatsapp = clean(b.whatsapp, 30), pw = String(b.password || '');
      if (!name) return [400, { error: 'Enter your name.' }];
      if (!emailOk(email)) return [400, { error: 'Enter a valid email address.' }];
      if (pw.length < 5) return [400, { error: 'Password must be at least 5 characters.' }];
      if (pw.length > 200) return [400, { error: 'Password is too long.' }];
      if (email === String(env.ADMIN_EMAIL || '').toLowerCase()) return [409, { error: 'An account with this email already exists.' }];
      return locked(async () => {
        const db = await load();
        if (db.users.some(u => u.email === email)) return [409, { error: 'An account with this email already exists.' }];
        const salt = crypto.randomBytes(16).toString('hex');
        const u = { name, email, whatsapp, salt, hash: hashPw(pw, salt), created: Date.now() };
        db.users.push(u);
        await store.write(db);
        return { token: tokenFor(u), user: userOut(u) };
      });
    },

    async login(b) {
      const email = clean(b.email, 120).toLowerCase(), pw = String(b.password || '');
      const fail = async () => { await new Promise(r => setTimeout(r, 350)); return [401, { error: 'Email or password is incorrect.' }]; };
      if (env.ADMIN_EMAIL && env.ADMIN_PASSWORD && email === String(env.ADMIN_EMAIL).toLowerCase()) {
        if (!safeEq(pw, env.ADMIN_PASSWORD)) return fail();
        const u = { name: 'Admin', email, whatsapp: '', isAdmin: true };
        return { token: tokenFor(u), user: userOut(u) };
      }
      const db = await load();
      const u = db.users.find(x => x.email === email);
      if (!u || !safeEq(hashPw(pw, u.salt), u.hash)) return fail();
      return { token: tokenFor(u), user: userOut(u) };
    },

    async me(b) {
      const t = who(b); if (!t) return [401, { error: 'Please log in again.' }];
      if (t.a) return { user: { name: 'Admin', email: t.e, whatsapp: '', isAdmin: true } };
      const db = await load(); const u = db.users.find(x => x.email === t.e);
      return u ? { user: userOut(u) } : [401, { error: 'Please log in again.' }];
    },

    async order(b) {
      const t = who(b); if (!t) return [401, { error: 'Please log in to place an order.' }];
      const o = b.order || {};
      const items = Array.isArray(o.items) ? o.items.slice(0, 50).map(i => ({
        id: clean(i.id, 60), name: clean(i.name, 120), qty: Math.max(1, Math.min(99, parseInt(i.qty, 10) || 1)), unit: Math.max(0, Number(i.unit) || 0)
      })) : [];
      if (!items.length) return [400, { error: 'Your cart is empty.' }];
      const d = o.delivery || {}, p = o.payment || {};
      const delivery = { name: clean(d.name, 80), phone: clean(d.phone, 30), city: clean(d.city, 60), address: clean(d.address, 300), landmark: clean(d.landmark, 100), notes: clean(d.notes, 300) };
      const payment = { senderName: clean(p.senderName, 80), senderNumber: clean(p.senderNumber, 40), tid: clean(p.tid, 60), note: clean(p.note, 300) };
      if (!delivery.name || !delivery.phone || !delivery.city || !delivery.address) return [400, { error: 'Fill in your delivery details.' }];
      if (!payment.senderName || !payment.senderNumber || !payment.tid) return [400, { error: 'Fill in your payment details.' }];
      return locked(async () => {
        const db = await load();
        /* Prices and stock come from the server's own product list whenever it has one. */
        let unverified = false, orig = 0;
        if (Array.isArray(db.products) && db.products.length) {
          const st = db.settings || {};
          const saleOn = !!st.saleActive && (!st.saleEnds || st.saleEnds > Date.now());
          for (const i of items) {
            const p = db.products.find(x => x && x.id === i.id);
            if (!p) { unverified = true; i.orig = i.unit; continue; }
            const stock = Math.max(0, parseInt(p.stock, 10) || 0);
            if (stock < 1) return [400, { error: p.name + ' is out of stock.' }];
            if (i.qty > stock) return [400, { error: 'Only ' + stock + ' left of ' + p.name + '. Please lower the quantity.' }];
            const base = Math.max(0, Number(p.price) || 0);
            let d = 0;
            if (p.discType === 'percent') d = base * (Number(p.discValue) || 0) / 100;
            else if (p.discType === 'flat') d = Number(p.discValue) || 0;
            if (saleOn) d = Math.max(d, base * (Number(st.salePercent) || 0) / 100);
            d = Math.min(Math.max(d, 0), base);
            i.unit = Math.round(base - d); i.orig = base; i.name = clean(p.name, 120);
          }
          for (const i of items) { const p = db.products.find(x => x && x.id === i.id); if (p) p.stock = Math.max(0, (parseInt(p.stock, 10) || 0) - i.qty); }
        } else { unverified = true; items.forEach(i => { i.orig = i.unit; }); }
        const total = items.reduce((a, i) => a + i.unit * i.qty, 0);
        orig = items.reduce((a, i) => a + (i.orig || i.unit) * i.qty, 0);
        let customer;
        if (t.a) customer = { name: 'Admin', email: t.e, whatsapp: '' };
        else { const u = db.users.find(x => x.email === t.e); if (!u) return [401, { error: 'Please log in again.' }]; customer = { name: u.name, email: u.email, whatsapp: u.whatsapp || '' }; }
        const order = {
          id: 'TS-' + (Date.now().toString(36) + crypto.randomBytes(2).toString('hex')).toUpperCase(),
          ts: Date.now(), status: 'Pending', customer, items, subtotal: orig, discount: Math.max(0, orig - total), total, unverified,
          delivery, payment,
          pay: { method: clean(o.pay && o.pay.method, 40), accountName: clean(o.pay && o.pay.accountName, 80), number: clean(o.pay && o.pay.number, 60) }
        };
        db.orders.unshift(order);
        await store.write(db);
        return { order };
      });
    },

    async orders(b) {
      const t = who(b); if (!t) return [401, { error: 'Please log in again.' }];
      const db = await load();
      return { orders: t.a ? db.orders : db.orders.filter(o => o.customer.email === t.e) };
    },

    async 'order-status'(b) {
      const t = who(b); if (!t || !t.a) return [403, { error: 'Admin only.' }];
      const status = clean(b.status, 20);
      if (!STATUSES.includes(status)) return [400, { error: 'Unknown status.' }];
      return locked(async () => {
        const db = await load();
        const o = db.orders.find(x => x.id === b.id);
        if (!o) return [404, { error: 'Order not found.' }];
        /* a rejected order gives its stock back; moving it out of Rejected takes the stock again */
        if (Array.isArray(db.products) && !o.unverified && ((o.status === 'Rejected') !== (status === 'Rejected'))) {
          const sign = status === 'Rejected' ? 1 : -1;
          for (const i of o.items) { const p = db.products.find(x => x && x.id === i.id); if (p) p.stock = Math.max(0, (parseInt(p.stock, 10) || 0) + sign * i.qty); }
        }
        o.status = status; await store.write(db);
        return { order: o };
      });
    },

    async save(b) {
      const t = who(b); if (!t || !t.a) return [403, { error: 'Admin only.' }];
      return locked(async () => {
        const db = await load();
        if (b.settings && typeof b.settings === 'object') db.settings = b.settings;
        if (Array.isArray(b.products)) db.products = b.products.slice(0, 500);
        if (Array.isArray(b.removed)) db.removed = b.removed.slice(0, 500).map(x => clean(x, 80));
        const size = JSON.stringify(db).length;
        if (size > 4_000_000) return [413, { error: 'Too much data. Use image links instead of uploaded pictures.' }];
        await store.write(db);
        return { ok: true };
      });
    }
  };

  return async function handle(action, method, body) {
    const read = ['state'].includes(action);
    if (read ? method !== 'GET' : method !== 'POST') return [405, { error: 'Method not allowed' }];
    const fn = ACTIONS[action];
    if (!fn) return [404, { error: 'Not found' }];
    if (!secret) return [500, { error: 'Server is not configured.' }];
    try {
      const r = await fn(body || {});
      return Array.isArray(r) ? r : [200, r];
    } catch (e) {
      console.error('api error', action, e && e.message);
      return [500, { error: 'Something went wrong. Please try again.' }];
    }
  };
}
