/* Paycheck Pantry bank proxy (Cloudflare Worker)
   Holds your SimpleFIN access URL privately and hands balances to the app.
   Only YOUR Google account can use it: every request must carry a Firebase sign-in
   token whose user id matches ALLOWED_UID.

   Settings needed (Cloudflare dashboard > your Worker > Settings):
     Variables:   FIREBASE_PROJECT_ID  = paycheck-pantry
                  ALLOWED_UID          = (your Firebase user id)
                  ALLOWED_ORIGIN       = https://furthew-dev.github.io
     Secret:      OPENAI_API_KEY (receipt reader). Optional: OPENAI_MODEL, RECEIPT_DAILY_LIMIT (default 40)
     KV binding:  name PANTRY  (a KV namespace you create)
*/
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let jwks = null, jwksAt = 0;
const MIN_REFRESH_MS = 10 * 60 * 1000;     // SimpleFIN allows about 24 requests a day
const AUTO_REFRESH_MS = 2 * 60 * 60 * 1000;   // automatic (non-forced) pulls reuse data younger than 2 hours

const b64uToBytes = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while(s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const dec = (s) => JSON.parse(new TextDecoder().decode(b64uToBytes(s)));

async function getKeys(){
  if(jwks && Date.now() - jwksAt < 3600000) return jwks;
  const r = await fetch(JWKS_URL); if(!r.ok) throw new Error('keys');
  jwks = (await r.json()).keys; jwksAt = Date.now(); return jwks;
}
async function verifyUser(request, env){
  const m = /^Bearer (.+)$/.exec(request.headers.get('Authorization') || ''); if(!m) throw new Error('no_token');
  const [h, p, sig] = m[1].split('.'); if(!sig) throw new Error('bad_token');
  const header = dec(h), payload = dec(p);
  if(header.alg !== 'RS256') throw new Error('bad_token');
  const jwk = (await getKeys()).find(k => k.kid === header.kid); if(!jwk) throw new Error('bad_token');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64uToBytes(sig), new TextEncoder().encode(h + '.' + p));
  const now = Date.now() / 1000;
  if(!ok) throw new Error('bad_signature');
  if(!env.FIREBASE_PROJECT_ID || payload.aud !== env.FIREBASE_PROJECT_ID || payload.iss !== 'https://securetoken.google.com/' + env.FIREBASE_PROJECT_ID) throw new Error('wrong_project');
  if(payload.exp < now) throw new Error('expired');
  if(!env.ALLOWED_UID) throw new Error('allowed_uid_not_set');
  if(!payload.sub || payload.sub !== env.ALLOWED_UID) throw new Error('uid_mismatch');
}

function cors(env){
  return { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Vary': 'Origin' };
}
const json = (env, obj, status) => new Response(JSON.stringify(obj), { status: status || 200, headers: Object.assign({ 'Content-Type': 'application/json' }, cors(env)) });

async function simplefinFetch(accessUrl, withTx){
  const u = new URL(accessUrl);
  const auth = 'Basic ' + btoa(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password));
  const q = withTx ? 'start-date=' + Math.floor(Date.now() / 1000 - 30 * 86400) : 'balances-only=1';
  const r = await fetch(u.origin + u.pathname.replace(/\/$/, '') + '/accounts?' + q, { headers: { Authorization: auth } });
  if(!r.ok) throw new Error('SimpleFIN answered ' + r.status);
  return r.json();
}
function slim(data, withTx){
  return {
    errors: data.errors || [],
    accounts: (data.accounts || []).map(a => {
      const o = { id: a.id, name: a.name, org: (a.org && (a.org.name || a.org.domain)) || '', currency: a.currency, balance: Number(a.balance), available: a['available-balance'] != null ? Number(a['available-balance']) : null, balanceDate: a['balance-date'] || 0 };
      if(withTx) o.transactions = (a.transactions || []).map(t => ({ id: t.id, posted: t.posted, amount: Number(t.amount), description: t.description, pending: !!t.pending }));
      return o;
    })
  };
}

export default {
  async fetch(request, env){
    if(request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env) });
    const path = new URL(request.url).pathname;
    try{ await verifyUser(request, env); }catch(e){ return json(env, { error: 'Not signed in as the allowed user. (reason: ' + (e && e.message || 'unknown') + ')' }, 401); }
    try{
      if(path === '/status'){
        return json(env, { connected: !!(await env.PANTRY.get('access_url')), fetchedAt: Number(await env.PANTRY.get('fetched_at')) || 0 });
      }
      if(path === '/claim' && request.method === 'POST'){
        const body = await request.json();
        let claimUrl; try{ claimUrl = atob(String(body.token || '').trim()); }catch(_){ return json(env, { error: 'That does not look like a setup token.' }, 400); }
        if(!/^https:\/\/(beta-)?bridge\.simplefin\.org\//.test(claimUrl)) return json(env, { error: 'That setup token is not from SimpleFIN Bridge.' }, 400);
        const r = await fetch(claimUrl, { method: 'POST', headers: { 'Content-Length': '0' } });
        if(!r.ok) return json(env, { error: 'SimpleFIN rejected the token (it may already be used). Make a new one.' }, 400);
        await env.PANTRY.put('access_url', (await r.text()).trim());
        await env.PANTRY.delete('cache'); await env.PANTRY.delete('fetched_at');
        return json(env, { connected: true });
      }
      if(path === '/disconnect' && request.method === 'POST'){
        await Promise.all(['access_url', 'cache', 'fetched_at'].map(k => env.PANTRY.delete(k)));
        return json(env, { connected: false });
      }
      if(path === '/data'){
        const accessUrl = await env.PANTRY.get('access_url'); if(!accessUrl) return json(env, { error: 'No bank is connected yet.' }, 409);
        const url = new URL(request.url), force = url.searchParams.get('force') === '1', withTx = url.searchParams.get('tx') === '1';
        const last = Number(await env.PANTRY.get('fetched_at')) || 0, cached = await env.PANTRY.get('cache');
        const age = Date.now() - last;
        if(cached && !withTx && (age < MIN_REFRESH_MS || (!force && age < AUTO_REFRESH_MS))) return json(env, Object.assign(JSON.parse(cached), { fetchedAt: last, cached: true }));
        const out = slim(await simplefinFetch(accessUrl, withTx), withTx);
        if(!withTx){ await env.PANTRY.put('cache', JSON.stringify(out)); await env.PANTRY.put('fetched_at', String(Date.now())); }
        return json(env, Object.assign(out, { fetchedAt: withTx ? Date.now() : Date.now(), cached: false }));
      }
      if(path === '/receipt' && request.method === 'POST'){
        if(!env.OPENAI_API_KEY) return json(env, { error: 'The receipt reader is not set up yet. Add the OPENAI_API_KEY secret to the Worker.' }, 503);
        const day = 'rcpt:' + new Date().toISOString().slice(0, 10), used = Number(await env.PANTRY.get(day)) || 0;
        if(used >= (Number(env.RECEIPT_DAILY_LIMIT) || 40)) return json(env, { error: 'Daily receipt limit reached. Try again tomorrow.' }, 429);
        const body = await request.json();
        const image = String(body.image || '');
        if(!/^data:image\/(jpeg|png|webp);base64,/.test(image) || image.length > 5000000) return json(env, { error: 'That image could not be used. Try a clearer, smaller photo.' }, 400);
        const cats = (Array.isArray(body.categories) ? body.categories : []).map(x => String(x).slice(0, 60)).slice(0, 40);
        const allowed = cats.concat(['Other']);
        const schema = { name: 'receipt', strict: true, schema: { type: 'object', additionalProperties: false, required: ['store', 'date', 'items', 'tax', 'total'], properties: {
          store: { type: 'string' }, date: { type: 'string' }, tax: { type: 'number' }, total: { type: 'number' },
          items: { type: 'array', items: { type: 'object', additionalProperties: false, required: ['name', 'amount', 'category'], properties: { name: { type: 'string' }, amount: { type: 'number' }, category: { type: 'string', enum: allowed } } } } } } };
        const prompt = 'Read this store receipt. List every purchased item with its final line total in dollars (quantity times price already applied). Put coupons or discounts as negative amounts on their own lines. Do not list tax or the grand total as items; give tax and total in their own fields (0 if not shown). date must be YYYY-MM-DD, or an empty string if unreadable. Give each item the single best matching category from this list: ' + allowed.join(' | ') + '. Use Other when none fits. Use plain readable item names (expand receipt abbreviations when obvious).';
        const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + env.OPENAI_API_KEY },
          body: JSON.stringify({ model: env.OPENAI_MODEL || 'gpt-4o-mini', temperature: 0, max_tokens: 2500, response_format: { type: 'json_schema', json_schema: schema },
            messages: [{ role: 'user', content: [{ type: 'text', text: prompt }, { type: 'image_url', image_url: { url: image, detail: 'high' } }] }] }) });
        const j = await r.json().catch(() => ({}));
        if(!r.ok) return json(env, { error: 'The receipt reader said: ' + ((j.error && j.error.message) || r.status) }, 502);
        let out; try{ out = JSON.parse(j.choices[0].message.content); }catch(_){ return json(env, { error: 'Could not read that receipt. Try a clearer photo.' }, 502); }
        await env.PANTRY.put(day, String(used + 1), { expirationTtl: 172800 });
        return json(env, out);
      }
      return json(env, { error: 'Not found' }, 404);
    }catch(e){ return json(env, { error: String(e && e.message || e) }, 502); }
  }
};
