import { get, put } from '@vercel/blob';
import { createApp } from './_core.js';

const KEY = 'talhastore/db.json';
const store = {
  async read() {
    const r = await get(KEY, { access: 'private', useCache: false });
    if (!r || r.statusCode !== 200) return null;
    return JSON.parse(await new Response(r.stream).text());
  },
  async write(db) {
    await put(KEY, JSON.stringify(db), { access: 'private', allowOverwrite: true, addRandomSuffix: false, contentType: 'application/json', cacheControlMaxAge: 60 });
  }
};
const app = createApp({ store, env: process.env });

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  const [status, json] = await app(String(req.query.action || ''), req.method, body);
  res.status(status).json(json);
}
