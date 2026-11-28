// JIZZAX SAVDO — umumiy baza va kirish (Cloudflare Pages Function)
// Kerak: Settings → Bindings → KV namespace “DB”; Variables: ADMIN_USER, ADMIN_PASS (Secret)

const enc = new TextEncoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ‘content-type’: ‘application/json; charset=utf-8’, ‘cache-control’: ‘no-store’ }
  });
}

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey(‘raw’, enc.encode(key), { name: ‘HMAC’, hash: ‘SHA-256’ }, false, [‘sign’]);
  const sig = new Uint8Array(await crypto.subtle.sign(‘HMAC’, k, enc.encode(msg)));
  let s = ‘’;
  for (const b of sig) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, ‘-‘).replace(/\//g, ‘_’).replace(/=+$/, ‘’);
}

function secret(env) {
  return ‘jsn|’ + String(env.ADMIN_USER) + ‘|’ + String(env.ADMIN_PASS) + ‘|’ + String(env.SESSION_SECRET || ‘’);
}

function safeEqual(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function makeToken(env) {
  const exp = String(Date.now() + 30 * 24 * 3600 * 1000);
  return exp + ‘.’ + (await hmac(secret(env), exp));
}

async function checkToken(request, env) {
  const t = (request.headers.get(‘authorization’) || ‘’).replace(/^Bearer\s+/i, ‘’);
  const i = t.indexOf(‘.’);
  if (i < 1) return false;
  const exp = t.slice(0, i), sig = t.slice(i + 1);
  if (!(+exp > Date.now())) return false;
  return safeEqual(sig, await hmac(secret(env), exp));
}

export async function onRequest({ request, env, params }) {
  const route = [].concat(params.route || []).join(‘/‘);
  const method = request.method.toUpperCase();

  if (route === ‘ping’) {
    const problems = [];
    if (!env.DB) problems.push(‘KV (DB) bog\’lanmagan’);
    if (!env.ADMIN_USER || !env.ADMIN_PASS) problems.push(‘ADMIN_USER / ADMIN_PASS kiritilmagan’);
    return json({ ok: problems.length === 0, cloud: true, problems });
  }
  if (!env.DB) return json({ error: ‘Cloudflare sozlamasida KV (DB) bog\’lanmagan’ }, 500);
  if (!env.ADMIN_USER || !env.ADMIN_PASS) return json({ error: ‘Cloudflare sozlamasida ADMIN_USER / ADMIN_PASS kiritilmagan’ }, 500);

  if (route === ‘login’ && method === ‘POST’) {
    const ip = request.headers.get(‘cf-connecting-ip’) || ‘x’;
    const rk = ‘rl:’ + ip;
    const fails = +(await env.DB.get(rk)) || 0;
    if (fails >= 10) return json({ error: ‘Juda ko\’p noto\’g\’ri urinish. 15 daqiqadan keyin qayta urinib ko\’ring.’ }, 429);
    let b = {};
    try { b = await request.json(); } catch (e) {}
    const okUser = String(b.user || ‘’).trim().toLowerCase() === String(env.ADMIN_USER).trim().toLowerCase();
    const okPass = safeEqual(String(b.pass || ‘’), String(env.ADMIN_PASS));
    if (!(okUser && okPass)) {
      await env.DB.put(rk, String(fails + 1), { expirationTtl: 900 });
      return json({ error: ‘Login yoki parol noto\’g\’ri’ }, 401);
    }
    return json({ token: await makeToken(env), user: String(env.ADMIN_USER) });
  }

  if (!(await checkToken(request, env))) return json({ error: ‘auth’ }, 401);

  if (route === ‘all’ && method === ‘GET’) {
    const data = {};
    let cursor;
    do {
      const l = await env.DB.list({ prefix: ‘d:’, cursor });
      await Promise.all(l.keys.map(async (k) => { data[k.name.slice(2)] = await env.DB.get(k.name); }));
      cursor = l.list_complete ? null : l.cursor;
    } while (cursor);
    return json({ data });
  }

  if (route.startsWith(‘d/‘)) {
    const key = decodeURIComponent(route.slice(2));
    if (!/^[\w.-]{1,80}$/.test(key)) return json({ error: ‘Noto\’g\’ri kalit’ }, 400);
    if (method === ‘PUT’) {
      const body = await request.text();
      if (body.length > 20 * 1024 * 1024) return json({ error: ‘Juda katta’ }, 413);
      await env.DB.put(‘d:’ + key, body);
      return json({ ok: true });
    }
    if (method === ‘DELETE’) { await env.DB.delete(‘d:’ + key); return json({ ok: true }); } if (method === ‘GET’) return json({ value: await env.DB.get(‘d:’ + key) });
  }

  return json({ error: ‘Topilmadi’ }, 404);
}
