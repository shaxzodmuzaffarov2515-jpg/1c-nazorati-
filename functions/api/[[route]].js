// JIZZAX SAVDO — umumiy baza va kirish (Cloudflare Pages Function)
// Kerak: Settings → Bindings → KV namespace "DB"; Variables: ADMIN_USER, ADMIN_PASS (Secret)
// ADMIN_PASS — zaxira (asosiy) parol: har doim ishlaydi. Ilovada qo'yilgan yangi parol ham ishlaydi.

const enc = new TextEncoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg))));
}

async function sha(text) {
  return b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text))));
}

function randHex(n) {
  const a = new Uint8Array(n); crypto.getRandomValues(a);
  return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function getJSON(env, key) {
  const v = await env.DB.get(key);
  if (!v) return null;
  try { return JSON.parse(v); } catch (e) { return null; }
}

async function secret(env) {
  const ov = await getJSON(env, 'auth:pw');
  return 'jsn|' + String(env.ADMIN_USER) + '|' + String(env.ADMIN_PASS) + '|' + String(env.SESSION_SECRET || '') + '|' + (ov ? ov.hash : '');
}

async function makeToken(env) {
  const exp = String(Date.now() + 30 * 24 * 3600 * 1000);
  return exp + '.' + (await hmac(await secret(env), exp));
}

async function checkToken(request, env) {
  const t = (request.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const i = t.indexOf('.');
  if (i < 1) return false;
  const exp = t.slice(0, i), sig = t.slice(i + 1);
  if (!(+exp > Date.now())) return false;
  return safeEqual(sig, await hmac(await secret(env), exp));
}

// Parol: Cloudflare'dagi ADMIN_PASS (zaxira) YOKI ilovada o'rnatilgan parol
async function checkPass(env, pass) {
  pass = String(pass || '');
  if (safeEqual(pass, String(env.ADMIN_PASS))) return true;
  const ov = await getJSON(env, 'auth:pw');
  if (ov && ov.salt && ov.hash) return safeEqual(await sha(ov.salt + '|' + pass), ov.hash);
  return false;
}

async function setPass(env, pass) {
  const salt = randHex(16);
  await env.DB.put('auth:pw', JSON.stringify({ salt, hash: await sha(salt + '|' + pass), at: Date.now() }));
}

async function readBody(request) {
  try { return await request.json(); } catch (e) { return {}; }
}

async function tooMany(env, request, limit) {
  const ip = request.headers.get('cf-connecting-ip') || 'x';
  const rk = 'rl:' + ip;
  const fails = +(await env.DB.get(rk)) || 0;
  return { blocked: fails >= limit, fail: () => env.DB.put(rk, String(fails + 1), { expirationTtl: 900 }) };
}

async function tgSend(token, chatId, text) {
  const r = await fetch('https://api.telegram.org/bot' + token + '/sendMessage', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text })
  });
  const j = await r.json().catch(() => ({}));
  if (!j.ok) throw new Error(j.description || ('Telegram HTTP ' + r.status));
}


// ===================== TELEGRAM BOT (faqat egasi uchun) =====================
const NF = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 2 });
const $m = (n) => '$' + NF.format(Math.round((+n || 0) * 100) / 100);
const hkey = (h) => h.key || h.date;
const hlab = (h) => fmtD(h.date) + (h.time ? ' ' + h.time : '');
const fmtD = (iso) => (iso && iso.length === 10) ? iso.slice(8, 10) + '.' + iso.slice(5, 7) + '.' + iso.slice(0, 4) : iso;
const nk = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();

function rowsToList(rows) {
  let list = (Array.isArray(rows) ? rows : []).map((r) => ({ name: r[0], phone: r[1] || '', debt: +r[2] || 0, over: Math.max(0, +r[3] || 0), days: +r[4] || 0 }));
  // butun ro'yxat "jami" qatori bo'lsa — tashlab ketish
  for (let g = 0; g < 3 && list.length >= 3; g++) {
    const T = list.reduce((a, c) => a + c.debt, 0), O = list.reduce((a, c) => a + c.over, 0);
    const near = (a, b) => Math.abs(a - b) <= Math.max(1, Math.abs(b) * 0.002);
    const i = list.findIndex((c) => (c.debt > 0 && near(c.debt, T - c.debt)) || (c.over > 0 && !c.phone && near(c.over, O - c.over)));
    if (i < 0) break;
    list.splice(i, 1);
  }
  return list;
}
async function loadHist(env) {
  const hidx = (await getJSON(env, 'd:hidx')) || [];
  return hidx.filter((h) => h && h.date).sort((a, b) => hkey(a).localeCompare(hkey(b)));
}
async function loadDay(env, date) { return rowsToList(await getJSON(env, 'd:h_' + date)); }

function chunks(text, max = 3900) {
  const out = []; let cur = '';
  for (const line of String(text).split('\n')) {
    if ((cur + '\n' + line).length > max && cur) { out.push(cur); cur = line; } else cur = cur ? cur + '\n' + line : line;
  }
  if (cur) out.push(cur);
  return out;
}
const KB = { keyboard: [[{ text: '/jami' }, { text: '/prosrochka 5' }], [{ text: '/top' }, { text: '/dinamika 7' }], [{ text: '/otchyot' }, { text: '/yordam' }]], resize_keyboard: true, is_persistent: true };

async function botReply(tg, chatId, text) {
  const parts = chunks(text);
  for (let i = 0; i < parts.length; i++) {
    await fetch('https://api.telegram.org/bot' + tg.token + '/sendMessage', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: parts[i], disable_web_page_preview: true, reply_markup: i === parts.length - 1 ? KB : undefined })
    });
  }
}

const HELP = '🤖 JIZZAX SAVDO bot\n\n' +
  '• Mijoz ismi yoki telefonini yozing — qarzi chiqadi\n' +
  '/jami — umumiy qarz va prosrochka\n' +
  '/prosrochka 5 — 5 kun va undan ko\'p prosrochkasi borlar\n' +
  '/top — eng ko\'p qarzdorlar (10 ta)\n' +
  '/dinamika 7 — 7 kunda kim kamaytirdi / cho\'zyapti\n' +
  '/otchyot — bugungi tekshiruvlar (/otchyot kecha, /otchyot 25.11.2026)\n' +
  '/id — chat ID';

function clientLine(c, i) {
  return (i != null ? (i + 1) + '. ' : '') + c.name + (c.phone ? ' (' + c.phone + ')' : '') +
    '\n   💰 ' + $m(c.debt) + (c.over > 0 ? ' · ⚠️ ' + $m(c.over) + ' · ' + c.days + ' kun' : ' · prosrochka yo\'q');
}

async function botCommand(env, text) {
  const hist = await loadHist(env);
  const t = String(text || '').trim();
  const [cmdRaw, ...rest] = t.split(/\s+/);
  const cmd = cmdRaw.toLowerCase().replace(/@\w+$/, '');
  const arg = rest.join(' ').trim();
  if (cmd === '/start' || cmd === '/yordam' || cmd === '/help') return HELP;
  if (!hist.length) return 'Bazada hali 1C ro\'yxati yo\'q. Ilovada "Qarzlar" bo\'limida fayl yuklang.';
  const last = hist[hist.length - 1];
  const list = await loadDay(env, hkey(last));
  const head = '📅 ' + hlab(last) + ' holatiga\n\n';

  if (cmd === '/jami') {
    const T = list.reduce((a, c) => a + c.debt, 0), O = list.reduce((a, c) => a + c.over, 0), n = list.filter((c) => c.over > 0).length;
    let s = head + '👥 Mijozlar: ' + list.length + '\n💰 Umumiy qarz: ' + $m(T) + '\n⚠️ Prosrochka: ' + $m(O) + ' (' + n + ' mijoz)';
    if (hist.length > 1) {
      const p = await loadDay(env, hkey(hist[hist.length - 2]));
      const pT = p.reduce((a, c) => a + c.debt, 0), pO = p.reduce((a, c) => a + c.over, 0);
      const d = (x) => (x > 0 ? '▲ +' : x < 0 ? '▼ −' : '') + $m(Math.abs(x));
      s += '\n\n' + hlab(hist[hist.length - 2]) + ' ga nisbatan:\n   qarz ' + d(T - pT) + '\n   prosrochka ' + d(O - pO);
    }
    return s;
  }
  if (cmd === '/top') {
    const top = list.slice().sort((a, b) => b.debt - a.debt).slice(0, +arg > 0 ? Math.min(50, +arg) : 10);
    return head + '🏆 Eng ko\'p qarzdorlar:\n\n' + top.map(clientLine).join('\n');
  }
  if (cmd === '/prosrochka') {
    const min = Math.max(0, parseInt(arg, 10) || 0);
    const l = list.filter((c) => c.over > 0 && c.days >= min).sort((a, b) => b.days - a.days || b.over - a.over);
    if (!l.length) return head + 'Prosrochka ' + min + ' kun va undan ko\'p bo\'lgan mijoz yo\'q.';
    return head + '⏰ Prosrochka ≥ ' + min + ' kun (' + l.length + ' ta), jami ' + $m(l.reduce((a, c) => a + c.over, 0)) + ':\n\n' + l.map(clientLine).join('\n');
  }
  if (cmd === '/dinamika') {
    if (hist.length < 2) return 'Dinamika uchun kamida 2 kunlik ro\'yxat kerak.';
    const n = Math.max(1, parseInt(arg, 10) || 7);
    const target = new Date(last.date + 'T12:00:00'); target.setDate(target.getDate() - n);
    const tIso = target.toISOString().slice(0, 10);
    let from = hist[0];
    hist.forEach((h) => { if (h.date <= tIso) from = h; });
    if (hkey(from) === hkey(last)) from = hist[hist.length - 2];
    const A = new Map((await loadDay(env, hkey(from))).map((c) => [nk(c.name), c]));
    const B = new Map(list.map((c) => [nk(c.name), c]));
    const keys = new Set([...A.keys(), ...B.keys()]);
    const g = { closed: [], down: [], up: [], stretch: [], new: [] };
    keys.forEach((k) => {
      const a = A.get(k), b = B.get(k); const o1 = a ? a.over : 0, o2 = b ? b.over : 0; const c = b || a;
      const r = { name: c.name, o1, o2, d1: a ? a.days : 0, d2: b ? b.days : 0 };
      if (o1 <= 0.009 && o2 <= 0.009) return;
      if (o1 > 0.009 && o2 <= 0.009) g.closed.push(r);
      else if (o1 <= 0.009) g.new.push(r);
      else if (o2 < o1 - 0.009) g.down.push(r);
      else if (o2 > o1 + 0.009) g.up.push(r);
      else g.stretch.push(r);
    });
    const ln = (r) => '• ' + r.name + ': ' + $m(r.o1) + ' → ' + $m(r.o2) + ' (' + r.d1 + ' → ' + r.d2 + ' kun)';
    const sec = (title, arr) => arr.length ? '\n\n' + title + ' (' + arr.length + '):\n' + arr.sort((x, y) => (y.o2 - y.o1) - (x.o2 - x.o1)).slice(0, 15).map(ln).join('\n') : '';
    return '📈 Dinamika: ' + hlab(from) + ' → ' + hlab(last) +
      '\n🟢 Yopdi: ' + g.closed.length + ' · Kamaytirdi: ' + g.down.length + '\n🔴 Oshirdi: ' + g.up.length + ' · Cho\'zyapti: ' + g.stretch.length + ' · Yangi: ' + g.new.length +
      sec('🔴 Cho\'zyapti (to\'lamayapti)', g.stretch) + sec('🔴 Oshirdi', g.up) + sec('🟠 Yangi prosrochka', g.new) + sec('🟢 Kamaytirdi', g.down) + sec('🟢 Yopdi', g.closed);
  }
  if (cmd === '/otchyot') {
    const reps = (await getJSON(env, 'd:reports')) || [];
    const now = new Date(Date.now() + 5 * 3600 * 1000); // Toshkent vaqti
    let d = now.toISOString().slice(0, 10);
    if (/^kecha$/i.test(arg)) { now.setDate(now.getDate() - 1); d = now.toISOString().slice(0, 10); }
    const m = arg.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/); if (m) d = m[3] + '-' + m[2].padStart(2, '0') + '-' + m[1].padStart(2, '0');
    const l = reps.filter((r) => r.date === d);
    if (!l.length) return '📊 ' + fmtD(d) + ' kuni tekshiruv yo\'q.';
    const ok = l.filter((r) => r.status === 'IJOBIY').length;
    const bal = l.reduce((a, r) => a + (+r.balance || 0), 0);
    return '📊 Otchyot ' + fmtD(d) + ' — ' + l.length + ' ta tekshiruv (' + ok + ' ijobiy, ' + (l.length - ok) + ' salbiy)\n\n' +
      l.map((r, i) => (i + 1) + '. ' + r.client + '\n   Tovar ' + $m(r.goods) + ' · qarz ' + $m(r.debt) + ' · balans ' + (r.balance >= 0 ? '+' : '−') + $m(Math.abs(r.balance)) + ' ' + (r.status === 'IJOBIY' ? '✅' : '🔴')).join('\n') +
      '\n\nJami balans: ' + (bal >= 0 ? '+' : '−') + $m(Math.abs(bal));
  }
  // Oddiy matn — mijoz qidirish
  const q = nk(cmd === '/qarz' ? arg : t);
  if (!q || q.startsWith('/')) return HELP;
  const qd = q.replace(/\D/g, '');
  const found = list.filter((c) => nk(c.name).includes(q) || (qd.length >= 4 && String(c.phone).replace(/\D/g, '').includes(qd)));
  if (!found.length) return '🔎 "' + t + '" topilmadi (' + hlab(last) + ' ro\'yxatida).';
  return head + '🔎 Topildi: ' + found.length + (found.length > 20 ? ' (birinchi 20 tasi)' : '') + '\n\n' + found.slice(0, 20).map(clientLine).join('\n');
}

async function tgWebhook(request, env) {
  const sec = await env.DB.get('tg:whsecret');
  if (!sec || request.headers.get('x-telegram-bot-api-secret-token') !== sec) return new Response('forbidden', { status: 403 });
  const upd = await readBody(request);
  const msg = upd.message || upd.edited_message;
  if (!msg || !msg.chat) return new Response('ok');
  const tg = await getJSON(env, 'd:tg');
  if (!tg || !tg.token) return new Response('ok');
  const chatId = String(msg.chat.id);
  const text = String(msg.text || '');
  try {
    if (/^\/id\b/i.test(text)) { await botReply(tg, chatId, 'Chat ID: ' + chatId); return new Response('ok'); }
    const owner = String(tg.chatId || '').trim();
    const subs = Array.isArray(tg.subs) ? tg.subs : [];
    const allowed = chatId === owner || subs.some((x) => String(x.id).trim() === chatId);
    if (!allowed) {
      // Ruxsatsiz foydalanuvchi: so'rov sifatida yoziladi, egasiga xabar boradi. Hech qanday ma'lumot berilmaydi.
      if (msg.chat.type !== 'private') { return new Response('ok'); }
      const req = (await getJSON(env, 'd:tgreq')) || [];
      const f = msg.from || {};
      const name = [f.first_name, f.last_name].filter(Boolean).join(' ') || 'Noma\'lum';
      const isNew = !req.some((r) => String(r.id) === chatId);
      if (isNew) {
        const d = new Date(Date.now() + 5 * 3600000);
        const at = String(d.getUTCDate()).padStart(2, '0') + '.' + String(d.getUTCMonth() + 1).padStart(2, '0') + ' ' + String(d.getUTCHours()).padStart(2, '0') + ':' + String(d.getUTCMinutes()).padStart(2, '0');
        req.push({ id: chatId, name, user: f.username || '', at });
        await env.DB.put('d:tgreq', JSON.stringify(req.slice(-50)));
        if (owner) { try { await botReply(tg, owner, '👤 Botga yangi foydalanuvchi yozdi: ' + name + (f.username ? ' (@' + f.username + ')' : '') + ', ID ' + chatId + '.\nRuxsat berish uchun: ilova → Sozlamalar → 👥 Bot foydalanuvchilari.'); } catch (e) {} }
      }
      await botReply(tg, chatId, '📨 So\'rovingiz bot egasiga yuborildi. Ruxsat berilgach, xabarlar shu yerga keladi.\nSizning ID: ' + chatId);
      return new Response('ok');
    }
    await botReply(tg, chatId, await botCommand(env, text));
  } catch (e) {
    try { await botReply(tg, chatId, '⚠️ Xatolik: ' + e.message); } catch (e2) {}
  }
  return new Response('ok');
}

async function tgCall(token, method, body) {
  const r = await fetch('https://api.telegram.org/bot' + token + '/' + method, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
  const j = await r.json().catch(() => ({}));
  if (!j.ok) throw new Error(j.description || ('Telegram HTTP ' + r.status));
  return j.result;
}

export async function onRequest({ request, env, params }) {
  const route = [].concat(params.route || []).join('/');
  const method = request.method.toUpperCase();

  if (route === 'ping') {
    const problems = [];
    if (!env.DB) problems.push('KV (DB) bog\'lanmagan');
    if (!env.ADMIN_USER || !env.ADMIN_PASS) problems.push('ADMIN_USER / ADMIN_PASS kiritilmagan');
    return json({ ok: problems.length === 0, cloud: true, problems, v: 3 });
  }
  if (!env.DB) return json({ error: 'Cloudflare sozlamasida KV (DB) bog\'lanmagan' }, 500);
  if (!env.ADMIN_USER || !env.ADMIN_PASS) return json({ error: 'Cloudflare sozlamasida ADMIN_USER / ADMIN_PASS kiritilmagan' }, 500);

  if (route === 'tgwh' && method === 'POST') return tgWebhook(request, env);

  // ---- Kirish ----
  if (route === 'login' && method === 'POST') {
    const rl = await tooMany(env, request, 10);
    if (rl.blocked) return json({ error: 'Juda ko\'p noto\'g\'ri urinish. 15 daqiqadan keyin qayta urinib ko\'ring.' }, 429);
    const b = await readBody(request);
    const okUser = String(b.user || '').trim().toLowerCase() === String(env.ADMIN_USER).trim().toLowerCase();
    const okPass = await checkPass(env, b.pass);
    if (!(okUser && okPass)) { await rl.fail(); return json({ error: 'Login yoki parol noto\'g\'ri' }, 401); }
    return json({ token: await makeToken(env), user: String(env.ADMIN_USER) });
  }

  // ---- Parolni tiklash: kod Telegramga ----
  if (route === 'recover' && method === 'POST') {
    const tg = await getJSON(env, 'd:tg');
    if (!tg || !tg.token || !tg.chatId) return json({ error: 'Telegram sozlanmagan (Sozlamalar → Shaxsiy Telegram). Zaxira yo\'l: Cloudflare → Settings → Variables → ADMIN_PASS.' }, 400);
    const old = await getJSON(env, 'rc:code');
    if (old && Date.now() - old.at < 60000) return json({ error: 'Kod yaqinda yuborildi — 1 daqiqadan keyin qayta so\'rang.' }, 429);
    const a = new Uint32Array(1); crypto.getRandomValues(a);
    const code = String(a[0] % 1000000).padStart(6, '0');
    await env.DB.put('rc:code', JSON.stringify({ code, at: Date.now(), tries: 0 }), { expirationTtl: 600 });
    try {
      await tgSend(tg.token, tg.chatId, '🔐 JIZZAX SAVDO — parolni tiklash kodi: ' + code + '\n👤 Login: ' + env.ADMIN_USER + '\nKod 10 daqiqa amal qiladi. Siz so\'ramagan bo\'lsangiz — e\'tibor bermang.');
    } catch (e) {
      await env.DB.delete('rc:code');
      return json({ error: 'Telegramga yuborilmadi: ' + e.message }, 502);
    }
    return json({ ok: true });
  }
  if (route === 'reset' && method === 'POST') {
    const b = await readBody(request);
    const rc = await getJSON(env, 'rc:code');
    if (!rc) return json({ error: 'Kod topilmadi yoki muddati tugagan — yangi kod so\'rang.' }, 400);
    if (rc.tries >= 5) { await env.DB.delete('rc:code'); return json({ error: 'Urinishlar ko\'p — yangi kod so\'rang.' }, 429); }
    if (!safeEqual(String(b.code || '').trim(), rc.code)) {
      rc.tries++; await env.DB.put('rc:code', JSON.stringify(rc), { expirationTtl: 600 });
      return json({ error: 'Kod noto\'g\'ri' }, 400);
    }
    const np = String(b.newPass || '');
    if (np.length < 6) return json({ error: 'Yangi parol kamida 6 belgi bo\'lsin' }, 400);
    await setPass(env, np);
    await env.DB.delete('rc:code');
    return json({ ok: true, token: await makeToken(env), user: String(env.ADMIN_USER) });
  }

  if (!(await checkToken(request, env))) return json({ error: 'auth' }, 401);

  // ---- Botni ilovaga ulash / uzish ----
  if (route === 'tg-setup' && method === 'POST') {
    const tg = await getJSON(env, 'd:tg');
    if (!tg || !tg.token || !tg.chatId) return json({ error: 'Avval Bot Token va Chat ID ni kiriting va saqlang' }, 400);
    const b = await readBody(request);
    try {
      if (b.off) { await tgCall(tg.token, 'deleteWebhook', { drop_pending_updates: false }); await env.DB.delete('tg:whsecret'); return json({ ok: true, off: true }); }
      const secretTok = randHex(24);
      await env.DB.put('tg:whsecret', secretTok);
      const url = new URL(request.url).origin + '/api/tgwh';
      await tgCall(tg.token, 'setWebhook', { url, secret_token: secretTok, allowed_updates: ['message', 'edited_message'], drop_pending_updates: true });
      await tgCall(tg.token, 'setMyCommands', { commands: [
        { command: 'jami', description: 'Umumiy qarz va prosrochka' },
        { command: 'prosrochka', description: 'Prosrochkasi borlar (masalan: /prosrochka 5)' },
        { command: 'top', description: 'Eng ko\'p qarzdorlar' },
        { command: 'dinamika', description: 'Kim kamaytirdi / cho\'zyapti (/dinamika 7)' },
        { command: 'otchyot', description: 'Bugungi tekshiruvlar' },
        { command: 'yordam', description: 'Yordam' }] });
      const me = await tgCall(tg.token, 'getMe', {});
      return json({ ok: true, bot: me.username, url });
    } catch (e) { return json({ error: 'Telegram: ' + e.message }, 502); }
  }
  if (route === 'tg-status' && method === 'GET') {
    const tg = await getJSON(env, 'd:tg');
    if (!tg || !tg.token) return json({ on: false });
    try { const info = await tgCall(tg.token, 'getWebhookInfo', {}); return json({ on: !!info.url && info.url.endsWith('/api/tgwh'), url: info.url || '', err: info.last_error_message || '' }); }
    catch (e) { return json({ on: false, err: e.message }); }
  }

  // ---- Parolni ilovada almashtirish ----
  if (route === 'passwd' && method === 'POST') {
    const b = await readBody(request);
    if (!(await checkPass(env, b.oldPass))) return json({ error: 'Joriy parol noto\'g\'ri' }, 400);
    const np = String(b.newPass || '');
    if (np.length < 6) return json({ error: 'Yangi parol kamida 6 belgi bo\'lsin' }, 400);
    await setPass(env, np);
    return json({ ok: true, token: await makeToken(env) });
  }

  if (route === 'all' && method === 'GET') {
    // lite=1 — eski ro'yxatlar (h_*) yuborilmaydi, faqat nomlari (hkeys). Baza qancha katta bo'lsa ham tez.
    const lite = new URL(request.url).searchParams.get('lite') === '1';
    const data = {}, hkeys = [];
    let cursor;
    do {
      const l = await env.DB.list({ prefix: 'd:', cursor });
      const get = [];
      l.keys.forEach((k) => { const n = k.name.slice(2); if (lite && n.startsWith('h_')) hkeys.push(n); else get.push(k.name); });
      await Promise.all(get.map(async (name) => { data[name.slice(2)] = await env.DB.get(name); }));
      cursor = l.list_complete ? null : l.cursor;
    } while (cursor);
    return json(lite ? { data, hkeys } : { data });
  }

  if (route === 'many' && method === 'POST') {
    let b = {}; try { b = await request.json(); } catch (e) {}
    const keys = Array.isArray(b.keys) ? b.keys.filter((k) => typeof k === 'string' && /^[\w.-]{1,80}$/.test(k)).slice(0, 200) : [];
    const data = {};
    await Promise.all(keys.map(async (k) => { data[k] = await env.DB.get('d:' + k); }));
    return json({ data });
  }

  if (route.startsWith('d/')) {
    const key = decodeURIComponent(route.slice(2));
    if (!/^[\w.-]{1,80}$/.test(key)) return json({ error: 'Noto\'g\'ri kalit' }, 400);
    if (method === 'PUT') {
      const body = await request.text();
      if (body.length > 20 * 1024 * 1024) return json({ error: 'Juda katta' }, 413);
      await env.DB.put('d:' + key, body);
      return json({ ok: true });
    }
    if (method === 'DELETE') { await env.DB.delete('d:' + key); return json({ ok: true }); }
    if (method === 'GET') return json({ value: await env.DB.get('d:' + key) });
  }

  return json({ error: 'Topilmadi' }, 404);
}
