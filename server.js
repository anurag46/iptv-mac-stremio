// IPTV MAC Portal — Stremio addon for Stalker/MAG portals.
// The user supplies their own portal URL + MAC address on the configure
// page; the addon lists that portal's Live TV, VOD movies and series in
// Stremio and resolves playable stream URLs via the portal's create_link.
// Use only with a service/subscription you are authorized to use.
// Portal/MAC are taken from the addon config URL per request and are
// never stored or logged.

const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 7000;
const UA =
  'Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) ' +
  'MAG200 stbapp ver: 2 rev: 250 Safari/533.3';

const manifest = {
  id: 'community.iptv.macportal',
  version: '1.7.4',
  name: 'IPTV MAC Portal',
  description:
    'Watch your Stalker/MAG IPTV portal in Stremio: Live TV, VOD movies and series. ' +
    'Configure with your own portal URL and MAC address.',
  resources: ['catalog', 'meta', 'stream'],
  types: ['tv', 'movie', 'series'],
  idPrefixes: ['iptv:', 'tt'],
  catalogs: [
    {
      type: 'tv',
      id: 'iptv-live',
      name: 'IPTV Live TV',
      extraSupported: ['search', 'skip', 'genre'],
      extra: [
        { name: 'search', isRequired: false },
        { name: 'skip', isRequired: false },
        { name: 'genre', isRequired: false, options: [] },
      ],
    },
    {
      type: 'movie',
      id: 'iptv-vod',
      name: 'IPTV Movies (VOD)',
      extraSupported: ['search', 'skip', 'genre'],
      extra: [
        { name: 'search', isRequired: false },
        { name: 'skip', isRequired: false },
        { name: 'genre', isRequired: false, options: [] },
      ],
    },
    {
      type: 'series',
      id: 'iptv-series',
      name: 'IPTV Series',
      extraSupported: ['search', 'skip', 'genre'],
      extra: [
        { name: 'search', isRequired: false },
        { name: 'skip', isRequired: false },
        { name: 'genre', isRequired: false, options: [] },
      ],
    },
  ],
  config: [
    { key: 'portal', type: 'text', title: 'Portal URL (e.g. http://host:8080/c/)', required: true },
    { key: 'mac', type: 'text', title: 'MAC address (e.g. 00:1A:79:XX:XX:XX)', required: true },
    { key: 'sn', type: 'text', title: 'Serial number (optional)' },
    { key: 'device_id', type: 'text', title: 'Device ID (optional)' },
    { key: 'device_id2', type: 'text', title: 'Device ID 2 (optional)' },
    { key: 'signature', type: 'text', title: 'Signature / SG (optional)' },
  ],
  behaviorHints: { configurable: true, configurationRequired: true },
};

// ---------- config ----------
function parseConfig(segment) {
  if (!segment) return null;
  try {
    const decoded = decodeURIComponent(segment);
    const obj = JSON.parse(decoded);
    if (obj && obj.portal && obj.mac) return normalizeConfig(obj);
  } catch {}
  try {
    const obj = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    if (obj && obj.portal && obj.mac) return normalizeConfig(obj);
  } catch {}
  return null;
}
function normalizeConfig(obj) {
  let portal = String(obj.portal).trim();
  if (!/^https?:\/\//i.test(portal)) portal = 'http://' + portal;
  const mac = String(obj.mac).trim().toUpperCase().replace(/-/g, ':');
  const sn = obj.sn ? String(obj.sn).trim() : '';
  const deviceId = obj.device_id ? String(obj.device_id).trim() : '';
  const deviceId2 = obj.device_id2 ? String(obj.device_id2).trim() : deviceId;
  const signature = obj.signature ? String(obj.signature).trim() : '';
  const catalogs = Array.isArray(obj.catalogs) && obj.catalogs.length ? obj.catalogs : ['live','vod','series'];
  const includeCats = Array.isArray(obj.includeCats) ? obj.includeCats : null;
  const base = { portal, mac, sn, deviceId, deviceId2, signature, catalogs, includeCats, name: obj.name ? String(obj.name) : 'Provider 1', pidx: 0 };
  base.providers = [base];
  if (Array.isArray(obj.providers)) {
    obj.providers.forEach((pr, i) => {
      if (pr && pr.portal && pr.mac) {
        const c = normalizeConfig({ ...pr, catalogs, includeCats });
        c.pidx = base.providers.length; c.name = pr.name ? String(pr.name) : 'Provider ' + (c.pidx + 1);
        base.providers.push(c);
      }
    });
  }
  return base;
}
function configKey(cfg) {
  return crypto.createHash('sha256').update(cfg.portal + '|' + cfg.mac + '|' + (cfg.sn||'') + '|' + (cfg.deviceId||'')).digest('hex').slice(0, 16);
}

// ---------- Stalker portal client ----------
function endpointCandidates(portal) {
  const u = new URL(portal);
  const path = u.pathname.replace(/\/+$/, '');
  const candidates = [];
  if (/\/stalker_portal\/c$/i.test(path) || /\/stalker_portal$/i.test(path)) {
    candidates.push(`${u.origin}/stalker_portal/server/load.php`);
  }
  if (/\/c$/i.test(path)) {
    const base = path.replace(/\/c$/i, '');
    candidates.push(`${u.origin}${base}/portal.php`);
    candidates.push(`${u.origin}${base}/server/load.php`);
  }
  candidates.push(`${u.origin}/portal.php`);
  candidates.push(`${u.origin}/server/load.php`);
  candidates.push(`${u.origin}/stalker_portal/server/load.php`);
  candidates.push(`${u.origin}${path}/portal.php`);
  return [...new Set(candidates)];
}

const sessions = new Map(); // key -> { endpoint, token, at }
const listCache = new Map(); // key+kind -> { at, items }
const SESSION_MS = 25 * 60 * 1000;
const LIST_MS = 10 * 60 * 1000;

async function portalRequest(cfg, endpoint, params, token, noAuth = false, authMode = 'both') {
  const url = `${endpoint}?${new URLSearchParams({ ...params, JsHttpRequest: '1-xml' })}`;
  const headers = {
    'User-Agent': UA,
    'X-User-Agent': 'Model: MAG250; Link: WiFi',
    Accept: '*/*',
    Cookie: `mac=${encodeURIComponent(cfg.mac)}; stb_lang=en; timezone=America/Toronto`,
    Referer: cfg.portal.endsWith('/') ? cfg.portal : cfg.portal + '/',
  };
  if (token && !noAuth && authMode !== 'cookie' && authMode !== 'none') headers.Authorization = `Bearer ${token}`;
  if (token && authMode !== 'bearer' && authMode !== 'none') headers.Cookie += `; token=${token}`;
  const res = await fetch(url, { headers, redirect: 'follow' });
  const text = await res.text();
  if (!res.ok) throw new Error(`portal HTTP ${res.status}`);
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    // Some portals wrap JSON in junk (e.g. /*-secure-*/ ... ); extract it.
    const start = Math.min(
      ...['{', '['].map((c) => {
        const i = text.indexOf(c);
        return i === -1 ? Infinity : i;
      })
    );
    const end = Math.max(text.lastIndexOf('}'), text.lastIndexOf(']'));
    try {
      data = JSON.parse(text.slice(start, end + 1));
    } catch {
      const ct = res.headers.get('content-type') || 'unknown';
      const snippet = text.replace(/[<>&"']/g, '').trim().slice(0, 60);
      throw new Error(`portal returned non-JSON (HTTP ${res.status}, ${ct}, ${text.length} bytes): ${snippet}`);
    }
  }
  return data.js !== undefined ? data.js : data;
}

async function getSession(cfg, force = false) {
  const key = configKey(cfg);
  const hit = sessions.get(key);
  if (!force && hit && Date.now() - hit.at < SESSION_MS) return hit;
  const errors = [];
  for (const endpoint of endpointCandidates(cfg.portal)) {
    try {
      let hs;
      try {
        hs = await portalRequest(cfg, endpoint, {
          type: 'stb',
          action: 'handshake',
          prehash: '',
        token: '',
        });
      } catch (e1) {
        const genToken = crypto.randomBytes(16).toString('hex').toUpperCase();
        const prehash = crypto.createHash('sha1').update(genToken).digest('hex');
        hs = await portalRequest(cfg, endpoint, {
          type: 'stb',
          action: 'handshake',
          token: genToken,
          prehash,
        });
      }
      const token = hs && hs.token;
      const hsKeys = hs && typeof hs === 'object' ? Object.keys(hs).join(',') : typeof hs;
      if (!token) throw new Error('no token in handshake');
      const sn = cfg.sn || '';
      const deviceId = cfg.deviceId || '';
      const deviceId2 = cfg.deviceId2 || deviceId;
      const signature = cfg.signature || '';
      const ver = 'ImageDescription: 0.2.18-r23-250; ImageDate: Fri Jan 15 15:20:44 EET 2016; PORTAL version: 5.6.1; API Version: JS API version: 328; STB API version: 134; Player Engine version: 0x566';
      // Many portals work with URL+MAC only; extra identity/hash params
      // trigger "Not valid hash". Try minimal first, identity second.
      const variants = [];
      if (sn || deviceId || signature) {
        variants.push({ type: 'stb', action: 'get_profile', hd: '1', ver, num_banks: '2', sn, stb_type: 'MAG250', image_version: '218', video_out: 'hdmi', device_id: deviceId, device_id2: deviceId2, signature, auth_second_step: '0', hw_version: '1.7-BD-00', hw_version_2: '1.7-BD-00' });
      }
      // Portals answering "Old firmware, missing metrics or hash" want a
      // full MAG identity derived from the MAC, sent as second login step.
      const dSn = sn || crypto.createHash('md5').update(cfg.mac).digest('hex').slice(0, 13).toUpperCase();
      const dId = deviceId || crypto.createHash('sha256').update(cfg.mac).digest('hex').toUpperCase();
      const dId2 = deviceId2 || dId;
      const dSig = signature || crypto.createHash('sha256').update(dSn + cfg.mac + dId + dId2).digest('hex').toUpperCase();
      const metrics = JSON.stringify({ mac: cfg.mac, sn: dSn, model: 'MAG250', type: 'STB', uid: dId });
      for (const step of ['1', '0']) {
        variants.push({ type: 'stb', action: 'get_profile', hd: '1', ver, num_banks: '2', sn: dSn, stb_type: 'MAG250', image_version: '218', video_out: 'hdmi', device_id: dId, device_id2: dId2, signature: dSig, auth_second_step: step, hw_version: '1.7-BD-00', not_valid_token: '0', metrics, hw_version_2: '1.7-BD-00', timestamp: String(Math.floor(Date.now() / 1000)), api_signature: '262', prehash: '' });
      }
      variants.push({ type: 'stb', action: 'get_profile', hd: '1', ver, num_banks: '2', stb_type: 'MAG250', auth_second_step: '0' });
      let profile = null;
      let lastProfileError = '';
      for (const params of variants) {
       for (const withBearer of [false, true]) {
        try {
          const pr = await portalRequest(cfg, endpoint, params, token, !withBearer);
          if (pr && pr.status === 1) { lastProfileError = `blocked: ${pr.msg || pr.block_msg || 'status 1'}`; continue; }
          if (pr && pr.status === 2) { lastProfileError = 'login/password required (status 2)'; continue; }
          // Profile success alone does not prove token adoption:
          // validate with a token-protected call before accepting.
          try {
            await portalRequest(cfg, endpoint, { type: 'itv', action: 'get_genres' }, token);
          } catch (ve) {
            lastProfileError = 'variant ' + variants.indexOf(params) + (withBearer ? 'b' : '') + ' genres: ' + ve.message;
            continue;
          }
          profile = pr;
          profile._variant = variants.indexOf(params) + (withBearer ? 'b' : '');
          break;
        } catch (e) { lastProfileError = e.message; }
        if (profile) break;
       }
       if (profile) break;
      }
      if (!profile) profile = { profileError: lastProfileError || 'get_profile failed' };
      if (profile && typeof profile === 'object') profile._hsKeys = hsKeys;
      const session = { endpoint, token, at: Date.now(), profile };
      sessions.set(key, session);
      return session;
    } catch (err) {
      let path = endpoint;
      try { path = new URL(endpoint).pathname; } catch {}
      errors.push(`${path}: ${err.message}`);
    }
  }
  throw new Error('Could not connect to portal. ' + errors.join(' | '));
}

async function portalCall(cfg, params) {
  let session = await getSession(cfg);
  const modes = ['both', 'bearer', 'cookie', 'none'];
  let lastErr;
  for (const mode of modes) {
    try {
      return await portalRequest(cfg, session.endpoint, params, session.token, false, mode);
    } catch (err) {
      lastErr = err;
      if (!/Authorization failed|Access denied|Unauthorized/.test(err.message)) throw err;
    }
  }
  // Token may have expired: re-handshake once, then try modes again.
  session = await getSession(cfg, true);
  for (const mode of modes) {
    try {
      return await portalRequest(cfg, session.endpoint, params, session.token, false, mode);
    } catch (err) { lastErr = err; }
  }
  throw lastErr;
}

function asArray(data) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data.data)) return data.data;
  if (data && typeof data === 'object') return Object.values(data).filter((v) => v && typeof v === 'object');
  return [];
}

async function fetchList(cfg, kind, categoryId) {
  const key = configKey(cfg) + ':' + kind + (categoryId ? ':cat' + categoryId : '');
  const hit = listCache.get(key);
  if (hit && Date.now() - hit.at < LIST_MS) return hit.items;
  let items = [];
  if (kind === 'live' && !categoryId) {
    try {
      const data = await portalCall(cfg, { type: 'itv', action: 'get_all_channels' });
      items = asArray(data);
    } catch (e1) {
      const data = await portalCall(cfg, {
        type: 'itv', action: 'get_ordered_list', genre: categoryId || '*', sortby: 'number', hd: '0', p: '1',
      }).catch((e2) => { throw new Error(`channels: ${e1.message} | ordered_list: ${e2.message}`); });
      items = asArray(data);
    }
  } else if (kind === 'live') {
    const data = await portalCall(cfg, { type: 'itv', action: 'get_ordered_list', genre: categoryId, sortby: 'number', hd: '0', p: '1' });
    items = asArray(data);
  } else {
    const type = kind === 'vod' ? 'vod' : 'series';
    // Fetch pages in parallel batches so stream/meta lookups stay fast.
    const fetchPage = (page) => portalCall(cfg, {
      type, action: 'get_ordered_list', category: categoryId || '*', sortby: 'added',
      hd: '0', not_ended: '0', p: String(page),
    }).catch(() => null);
    const first = await fetchPage(1);
    if (!first) throw new Error('vod list failed');
    items.push(...asArray(first));
    const total = first.total_items ? Number(first.total_items) : items.length;
    const pages = Math.min(30, Math.ceil(total / Math.max(1, asArray(first).length || 14)));
    for (let start = 2; start <= pages; start += 10) {
      const batch = await Promise.all(
        Array.from({ length: Math.min(10, pages - start + 1) }, (_, i) => fetchPage(start + i))
      );
      for (const d of batch) if (d) items.push(...asArray(d));
    }
  }
  listCache.set(key, { at: Date.now(), items });
  return items;
}

function logoUrl(cfg, logo) {
  if (!logo) return undefined;
  if (/^https?:\/\//i.test(logo)) return logo;
  try {
    const u = new URL(cfg.portal);
    return `${u.origin}/misc/logos/320/${logo}`;
  } catch {
    return undefined;
  }
}

function toMeta(cfg, kind, item) {
  const type = kind === 'live' ? 'tv' : kind === 'vod' ? 'movie' : 'series';
  const name = item.name || item.title || 'Unknown';
  return {
    id: `iptv:p${cfg.pidx || 0}:${kind}:${item.id}`,
    type,
    name: kind === 'live' && item.number ? `${item.number}. ${name}` : name,
    poster: logoUrl(cfg, item.logo || item.screenshot_uri || item.cover),
    posterShape: kind === 'live' ? 'square' : 'poster',
    description: item.description || undefined,
    releaseInfo: item.year ? String(item.year) : undefined,
    genres: item.genres_str ? [item.genres_str] : undefined,
  };
}

const catCache = new Map();
async function fetchCategories(cfg, kind) {
  const key = configKey(cfg) + ':' + kind + ':cats';
  const hit = catCache.get(key);
  if (hit && Date.now() - hit.at < 10 * 60 * 1000) return hit.items;
  let items = [];
  try {
    const type = kind === 'live' ? 'itv' : kind;
    const actions = kind === 'live' ? ['get_genres'] : ['get_categories', 'get_genres'];
    for (const action of actions) {
      try {
        const data = await portalCall(cfg, { type, action });
        items = asArray(data).map((c) => ({ id: String(c.id), title: c.title || c.name || String(c.id) })).filter((c) => c.title && c.id !== '*');
        global.__cd = { ...(global.__cd || {}), [kind]: action + ':' + items.length + ' keys:' + (asArray(data)[0] ? Object.keys(asArray(data)[0]).slice(0,8).join(',') : 'none') };
        if (items.length) break;
      } catch (e) { global.__cd = { ...(global.__cd || {}), [kind]: action + ' err ' + e.message.slice(0,60) }; }
    }
  } catch {}
  catCache.set(key, { at: Date.now(), items });
  return items;
}
async function findItem(cfg, kind, id) {
  const items = await fetchList(cfg, kind);
  return items.find((it) => String(it.id) === String(id));
}

async function createStream(cfg, kind, item) {
  const type = kind === 'live' ? 'itv' : kind;
  const seriesVal = Array.isArray(item.series) && item.series.length ? String(item.series[0]) : '';
  const attempts = [
    { type, action: 'create_link', cmd: item.cmd || '', series: seriesVal, forced_storage: 'undefined', disable_ad: '0', download: '0' },
    { type, action: 'create_link', cmd: item.cmd || '', series: seriesVal, forced_storage: '', disable_ad: '0', download: '0', force_ch_link_check: '0' },
    { type, action: 'create_link', cmd: `/media/file_${item.id}.mpg`, series: seriesVal, forced_storage: 'undefined', disable_ad: '0', download: '0' },
    { type, action: 'create_link', cmd: item.cmd || '', series: seriesVal },
  ];
  let data = null; const errs = [];
  for (const a of (kind === 'vod' ? [] : attempts)) {
    const r = await portalCall(cfg, a).catch((e) => ({ error: e.message }));
    if (r && r.cmd) { data = r; break; }
    errs.push(String((r && r.error) || 'empty'));
    if (!data) data = r;
  }
  global.__clErrs = errs;
  global.__itemKeys = Object.keys(item).join(',');
  global.__itemFlags = { is_series: item.is_series, has_files: item.has_files, series: Array.isArray(item.series) ? item.series.length : item.series, use_tmp: item.use_http_tmp_link, lb: item.use_load_balancing, storage: item.storage_id };
  if (!data || !data.cmd) {
    // VOD files/seasons live under movie_id
    try {
      const files = await portalCall(cfg, { type, action: 'get_ordered_list', movie_id: String(item.id), category: '*', sortby: 'added', hd: '0', not_ended: '0', p: '1' });
      const rows = asArray(files);
      global.__filesDiag = { n: rows.length, keys: rows[0] ? Object.keys(rows[0]).join(',') : '', cmdShape: rows[0] && rows[0].cmd ? String(rows[0].cmd).slice(0,30) : '', urlShape: rows[0] && rows[0].url ? String(rows[0].url).slice(0,40).replace(/\/\/[^/]+/, '//HOST') : '', protocol: rows[0] ? rows[0].protocol : '', tmp: rows[0] ? rows[0].tmp_link_type : '', fstorage: rows[0] ? rows[0].storage_id : '', fstatus: rows[0] ? rows[0].status : '', faccessed: rows[0] ? rows[0].accessed : '' };
      let playRows = rows;
      if (rows.length && rows[0].is_season) {
        const eps = await portalCall(cfg, { type, action: 'get_ordered_list', movie_id: String(item.id), season_id: String(rows[0].id), category: '*', sortby: 'added', hd: '0', not_ended: '0', p: '1' }).catch(() => null);
        playRows = asArray(eps);
        global.__filesDiag = { ...global.__filesDiag, eps: playRows.length, epKeys: playRows[0] ? Object.keys(playRows[0]).join(',') : '', epCmd: playRows[0] && playRows[0].cmd ? String(playRows[0].cmd).slice(0,30) : '' };
        if (playRows.length && !playRows[0].cmd && playRows[0].id) {
          const fr = await portalCall(cfg, { type, action: 'get_ordered_list', movie_id: String(item.id), season_id: String(rows[0].id), episode_id: String(playRows[0].id), category: '*', sortby: 'added', hd: '0', not_ended: '0', p: '1' }).catch(() => null);
          const frows = asArray(fr);
          global.__filesDiag = { ...global.__filesDiag, frows: frows.length, fKeys: frows[0] ? Object.keys(frows[0]).join(',') : '', fCmd: frows[0] && frows[0].cmd ? String(frows[0].cmd).slice(0,30) : '' };
          if (frows.length) playRows = frows;
        }
      }
      for (const row of playRows) {
        const sv = Array.isArray(row.series) && row.series.length ? String(row.series[0]) : (row.series_number || row.episode_number || seriesVal);
        for (const cmdTry of [row.cmd]) {
          if (!cmdTry) continue;
          for (const fs of ['undefined']) {
          const variants = [
            { type, action: 'create_link', cmd: cmdTry, series: sv, forced_storage: '', disable_ad: '0', download: '0', force_ch_link_check: '0' },
            { type, action: 'create_link', cmd: cmdTry, series: sv, forced_storage: fs, disable_ad: '0', download: '0' },
            { type, action: 'create_link', cmd: cmdTry, series: String(row.id), forced_storage: fs, disable_ad: '0', download: '0' },
            { type, action: 'create_link', cmd: cmdTry, movie_id: String(item.id), forced_storage: fs, disable_ad: '0', download: '0' },
          ];
          let r = null;
          for (const v of variants) { r = await portalCall(cfg, v).catch(() => null); if (r && r.cmd) break; errs.push('v:' + String((r && r.error) || 'empty')); }
          if (r && r.cmd) { data = r; break; }
          errs.push('file:' + String((r && r.error) || 'empty'));
          if (data && data.cmd) break;
          }
          if (data && data.cmd) break;
        }
        if (data && data.cmd) break;
      }
    } catch (e) { global.__filesDiag = { err: e.message.slice(0,80) }; }
  }
  global.__cl = { keys: data ? Object.keys(data).join(',') : 'null', err: data ? String(data.error || '').slice(0,80) : '', storage: data ? String(data.storage_id || '') : '', cmdShape: data && data.cmd ? String(data.cmd).slice(0, 30).replace(/\/\/[^/]+/, '//HOST') : '', itemCmdShape: item.cmd ? String(item.cmd).slice(0,30).replace(/\/\/[^/]+/, '//HOST') : '' };
  let cmd = (data && data.cmd) || item.cmd || '';
  // cmd is usually "ffmpeg http://..." or "auto http://..."
  const m = cmd.match(/https?:\/\/\S+/);
  let url = m ? m[0] : cmd.trim().replace(/^(ffmpeg|auto)\s+/i, '');
  if (url.startsWith('/')) {
    try { url = new URL(url, cfg.portal).toString(); } catch {}
  }
  if (!url) throw new Error('portal did not return a stream URL');
  return { name: 'IPTV', title: item.name || 'Play', url,
    behaviorHints: { notWebReady: true, proxyHeaders: { request: { 'User-Agent': UA } } } };
}

// ---------- HTTP ----------
function sendJson(res, obj, status = 200) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(obj));
}

function configurePage(host) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IPTV MAC Portal — Configure</title>
<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:40px auto;padding:0 16px}
label{display:block;margin:16px 0 6px;font-weight:600}input{width:100%;padding:10px;font-size:16px;box-sizing:border-box}
button{margin-top:20px;padding:12px 20px;font-size:16px;cursor:pointer}
code{word-break:break-all;display:block;margin-top:16px;background:#f4f4f4;padding:12px}</style></head>
<body><h1>IPTV MAC Portal</h1>
<p>Enter your own Stalker/MAG portal details. They are encoded into your personal
addon URL only — use a service you are authorized to use, and don't share your install link.</p>
<label>Portal URL</label><input id="portal" placeholder="http://host:8080/c/">
<label>MAC address</label><input id="mac" placeholder="00:1A:79:XX:XX:XX">
<label>Serial number (optional, from your STB app)</label><input id="sn" placeholder="e.g. 0123456789ABC">
<label>Device ID (optional)</label><input id="device_id" placeholder="Device ID from your STB app">
<label>Device ID 2 (optional, if different)</label><input id="device_id2" placeholder="Leave blank if same as Device ID">
<label>Signature / SG (optional, from your STB app)</label><input id="signature" placeholder="Signature if your app shows one">
<div id="providers"></div>
<button id="addprov" type="button">+ Add another IPTV provider</button>
<label>Catalogs to include</label>
<label style="font-weight:400"><input type="checkbox" id="cat_live" checked style="width:auto"> Live TV</label>
<label style="font-weight:400"><input type="checkbox" id="cat_vod" checked style="width:auto"> Movies (VOD)</label>
<label style="font-weight:400"><input type="checkbox" id="cat_series" checked style="width:auto"> Series</label>
<button id="loadcats" type="button">Load categories to filter</button><div id="cats"></div>
<button id="install">Install in Stremio</button> <button id="copy" type="button">Copy manifest link</button> <button id="test" type="button">Test portal</button><p id="testresult"></p>
<code id="link"></code>
<script>
function build(){
  var cfg={portal:document.getElementById('portal').value.trim(),mac:document.getElementById('mac').value.trim()};
  var sn=document.getElementById('sn').value.trim(); if(sn)cfg.sn=sn;
  var did=document.getElementById('device_id').value.trim(); if(did)cfg.device_id=did;
  var did2=document.getElementById('device_id2').value.trim(); if(did2)cfg.device_id2=did2;
  var sig=document.getElementById('signature').value.trim(); if(sig)cfg.signature=sig;
  var picks=document.querySelectorAll('.catpick');
  if(picks.length){cfg.includeCats=[];picks.forEach(function(i){if(i.checked)cfg.includeCats.push(i.value)});}
  cfg.catalogs=[]; if(document.getElementById('cat_live').checked)cfg.catalogs.push('live');
  if(document.getElementById('cat_vod').checked)cfg.catalogs.push('vod');
  if(document.getElementById('cat_series').checked)cfg.catalogs.push('series');
  cfg.providers=[];
  document.querySelectorAll('.prov').forEach(function(b){
    var portal=b.querySelector('.prov-portal').value.trim(); var mac=b.querySelector('.prov-mac').value.trim();
    if(portal&&mac)cfg.providers.push({name:b.querySelector('.prov-name').value.trim(),portal:portal,mac:mac});
  });
  if(!cfg.providers.length)delete cfg.providers;
  var enc=encodeURIComponent(JSON.stringify(cfg));
  var manifest='https://${host}/'+enc+'/manifest.json';
  document.getElementById('link').textContent=manifest;
  return manifest;
}
document.querySelectorAll('input').forEach(function(i){i.addEventListener('input',build);i.addEventListener('change',build)});
document.getElementById('loadcats').onclick=async function(){
  var out=document.getElementById('cats'); out.textContent='Loading categories...';
  try{
    var m=build(); var r=await fetch(m.replace(/manifest\.json$/,'categories')); var d=await r.json();
    out.innerHTML='';
    for(var kind of ['live','vod','series']){
      var h=document.createElement('div'); h.innerHTML='<b>'+kind+'</b>'; out.appendChild(h);
      for(var c of (d.categories[kind]||[])){
        var l=document.createElement('label'); l.style.fontWeight='400';
        l.innerHTML='<input type="checkbox" class="catpick" value="'+kind+':'+c.id+'" checked style="width:auto"> '+c.title;
        out.appendChild(l);
      }
    }
    document.querySelectorAll('.catpick').forEach(function(i){i.addEventListener('change',build)});
    build();
  }catch(e){out.textContent='Failed: '+e.message;}
};
document.getElementById('test').onclick=async function(){
  var out=document.getElementById('testresult');
  out.textContent='Testing portal connection...';
  try{
    var m=build();
    var r=await fetch(m.replace(/manifest\.json$/,'test'));
    var d=await r.json();
    out.textContent=d.ok?('Portal OK - '+d.channels+' live channels found ('+(d.detail||'')+'). Now copy the manifest link into Stremio.'):('Portal test failed: '+d.error);
  }catch(e){out.textContent='Test failed: '+e.message;}
};
document.getElementById('copy').onclick=function(){
  var m=build();
  if(navigator.clipboard){navigator.clipboard.writeText(m);}
  this.textContent='Copied!';
};
document.getElementById('install').onclick=function(){
  var m=build();
  window.location='stremio://'+m.replace(/^https?:\\/\\//,'');
};
document.getElementById('addprov').onclick=function(){
  var n=document.querySelectorAll('.prov').length+2;
  var d=document.createElement('div'); d.className='prov';
  d.innerHTML='<label>Provider '+n+' name</label><input class="prov-name" placeholder="Provider '+n+'"><label>Portal URL</label><input class="prov-portal" placeholder="http://host:8080/c/"><label>MAC address</label><input class="prov-mac" placeholder="00:1A:79:XX:XX:XX">';
  document.getElementById('providers').appendChild(d);
  d.querySelectorAll('input').forEach(function(i){i.addEventListener('input',build)});
};
build();
</script></body></html>`;
}

const lastReqs = [];
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    let parts = url.pathname.split('/').filter(Boolean);
    let cfg = null;
    if (parts.length && parts[0] !== 'manifest.json' && parts[0] !== 'configure' && parts[0] !== 'health') {
      cfg = parseConfig(parts[0]);
      if (cfg) parts = parts.slice(1);
    }

    if (url.pathname === '/' || parts[0] === 'configure') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(configurePage(req.headers.host));
    }
    if (parts[0] === 'health') return sendJson(res, { ok: true, name: manifest.name, last: lastReqs.slice(-10), streamDiag: global.__sd || null, playDiag: global.__pd || null, catDiag: global.__cd || null, clDiag: global.__cl || null, clAlt: global.__clAlt || null, clErrs: global.__clErrs || null, itemKeys: global.__itemKeys || null, itemFlags: global.__itemFlags || null, filesDiag: global.__filesDiag || null, searchDiag: global.__searchDiag || null, ttDiag: global.__ttDiag || null });
    lastReqs.push(parts.slice(0, 3).join('/').slice(0, 80));
    if (parts[0] === 'categories') {
      if (!cfg) return sendJson(res, { ok: false }, 400);
      const out = {};
      for (const kind of ['live','vod','series']) out[kind] = await fetchCategories(cfg, kind);
      return sendJson(res, { ok: true, categories: out });
    }
    if (parts[0] === 'test') {
      if (!cfg) return sendJson(res, { ok: false, error: 'missing portal/MAC' }, 400);
      try {
        const session = await getSession(cfg, true);
        const prof = session.profile || {};
        const profInfo = prof.profileError
          ? `profile error: ${prof.profileError}`
          : `profile status=${prof.status !== undefined ? prof.status : '?'}${prof.msg ? ' msg=' + String(prof.msg).slice(0, 80) : ''}${prof._variant !== undefined ? ' variant=' + prof._variant : ''} hsKeys=${prof._hsKeys || '?'} profKeys=${Object.keys(prof).filter(k=>!k.startsWith('_')).slice(0,25).join(',')}`;
        try {
          const items = await fetchList(cfg, 'live');
          let streamInfo = 'stream: no channels';
          if (items.length) {
            try {
              const st = await createStream(cfg, 'live', items[0]);
              streamInfo = 'stream: ok (' + (st.url.startsWith('https') ? 'https' : 'http') + ')';
            } catch (e) { streamInfo = 'stream: ' + e.message.slice(0, 120); }
          }
          let vodInfo = '';
          try {
            const vod = await fetchList(cfg, 'vod');
            vodInfo = ' | vod: ' + vod.length;
            if (vod.length) {
              try { await createStream(cfg, 'vod', vod[0]); vodInfo += ' stream ok'; }
              catch (e) { vodInfo += ' stream: ' + e.message.slice(0, 80); }
            }
          } catch (e) { vodInfo = ' | vod: ' + e.message.slice(0, 80); }
          let provInfo = '';
          for (const prov of cfg.providers.slice(1)) {
            try { const pi = await fetchList(prov, 'live'); provInfo += ` | ${prov.name}: ${pi.length} channels`; }
            catch (e) { provInfo += ` | ${prov.name}: FAILED ${e.message.slice(0,80)}`; }
          }
          return sendJson(res, { ok: true, channels: items.length, detail: profInfo + ' | ' + streamInfo + vodInfo + provInfo });
        } catch (err) {
          const probes = [];
          for (const [name, params] of [
            ['genres', { type: 'itv', action: 'get_genres' }],
            ['events', { type: 'watchdog', action: 'get_events', cur_play_type: '0', event_active_id: '0' }],
            ['localization', { type: 'stb', action: 'get_localization' }],
            ['account', { type: 'account_info', action: 'get_main_info' }],
          ]) {
            try { await portalCall(cfg, params); probes.push(name + '=ok'); }
            catch (e) { probes.push(name + '=' + (/Authorization failed/.test(e.message) ? 'auth-failed' : e.message.slice(0, 40))); }
          }
          return sendJson(res, { ok: false, error: `${profInfo} | probes: ${probes.join(', ')} | ${err.message}` });
        }
      } catch (err) {
        return sendJson(res, { ok: false, error: err.message });
      }
    }
    if (parts[0] === 'manifest.json') {
      if (!cfg) return sendJson(res, manifest);
      // Configured install: Stremio must not ask for configuration again.
      const { config, behaviorHints, ...rest } = manifest;
      const kindById = { 'iptv-live': 'live', 'iptv-vod': 'vod', 'iptv-series': 'series' };
      const allCatalogs = [];
      for (const prov of cfg.providers) {
        const baseCats = JSON.parse(JSON.stringify(manifest.catalogs.filter((c) => cfg.catalogs.includes(kindById[c.id]))));
        for (const c of baseCats) {
          const kind = kindById[c.id];
          c.id = `iptv-p${prov.pidx}-${kind}`;
          if (cfg.providers.length > 1) c.name = `${prov.name} ${c.name.replace('IPTV ', '')}`;
          const cats = await fetchCategories(prov, kind).catch(() => []);
          const g = c.extra.find((e) => e.name === 'genre');
          if (g) g.options = cats.map((x) => x.title);
          allCatalogs.push(c);
          for (const cat of cats.filter((x) => !/^(.*\btv channels?\b.*|movies?\b.*|series\b.*)$/i.test(String(x.title||'').trim()) && (!cfg.includeCats || cfg.includeCats.includes(kind + ':' + x.id))).slice(0, 60)) {
            allCatalogs.push({ type: c.type, id: `iptv-p${prov.pidx}-${kind}-cat-${cat.id}`, name: `${c.name} - ${cat.title}`,
              extraSupported: ['search', 'skip'], extra: [{ name: 'search', isRequired: false }, { name: 'skip', isRequired: false }] });
          }
        }
      }
      rest.catalogs = allCatalogs;
      return sendJson(res, rest);
    }

    if (!cfg) {
      return sendJson(
        res,
        { error: 'Addon not configured. Open /configure and enter your portal URL and MAC address.' },
        400
      );
    }

    const kindByCatalog = { 'iptv-live': 'live', 'iptv-vod': 'vod', 'iptv-series': 'series' };

    if (parts[0] === 'seg') {
      const target = url.searchParams.get('u');
      if (!target) { res.writeHead(400); return res.end(); }
      const upstream = await fetch(target, { headers: { 'User-Agent': UA, ...(req.headers.range ? { Range: req.headers.range } : {}) }, redirect: 'follow' });
      const ct = upstream.headers.get('content-type') || '';
      const cfgSeg = url.pathname.split('/').filter(Boolean)[0];
      if (/mpegurl/i.test(ct) || /\.m3u8(\?|$)/i.test(target)) {
        let text = await upstream.text();
        text = text.split('\n').map((line) => {
          const t = line.trim();
          if (!t) return line;
          if (t.startsWith('#')) {
            return line.replace(/URI="([^"]+)"/g, (m, u) => `URI="https://${req.headers.host}/${cfgSeg}/seg?u=${encodeURIComponent(new URL(u, target).toString())}"`);
          }
          return `https://${req.headers.host}/${cfgSeg}/seg?u=${encodeURIComponent(new URL(t, target).toString())}`;
        }).join('\n');
        res.writeHead(upstream.status, { 'Content-Type': 'application/vnd.apple.mpegurl', 'Access-Control-Allow-Origin': '*' });
        return res.end(text);
      }
      const headers = { 'Access-Control-Allow-Origin': '*' };
      for (const h of ['content-type','content-length','content-range','accept-ranges']) { const v = upstream.headers.get(h); if (v) headers[h] = v; }
      res.writeHead(upstream.status, headers);
      if (!upstream.body) return res.end();
      const reader = upstream.body.getReader();
      req.on('close', () => reader.cancel().catch(() => {}));
      for (;;) { const { done, value } = await reader.read(); if (done) break; res.write(Buffer.from(value)); }
      return res.end();
    }
    if (parts[0] === 'play' && parts[1] && parts[2]) {
      const kind = parts[1];
      const prov = cfg.providers[Number(url.searchParams.get('p') || 0)] || cfg;
      let item = await findItem(prov, kind, decodeURIComponent(parts[2]));
      if (!item) item = { id: decodeURIComponent(parts[2]), name: 'IPTV', cmd: kind === 'vod' ? `/media/${decodeURIComponent(parts[2])}.mpg` : '' };
      const stream = await createStream(prov, kind, item);
      global.__pd = { urlScheme: stream.url.split(':')[0], len: stream.url.length };
      const upstream = await fetch(stream.url, { headers: { 'User-Agent': UA, ...(req.headers.range ? { Range: req.headers.range } : {}) }, redirect: 'follow' });
      const headers = { 'Access-Control-Allow-Origin': '*' };
      for (const h of ['content-type','content-length','content-range','accept-ranges']) {
        const v = upstream.headers.get(h); if (v) headers[h] = v;
      }
      global.__pd = { ...global.__pd, status: upstream.status, ct: upstream.headers.get('content-type'), cl: upstream.headers.get('content-length') };
      if (/mpegurl/i.test(headers['content-type'] || '')) {
        let text = await upstream.text();
        const cfgSeg = url.pathname.split('/').filter(Boolean)[0];
        text = text.split('\n').map((line) => {
          const t = line.trim();
          if (!t) return line;
          if (t.startsWith('#')) return line.replace(/URI="([^"]+)"/g, (m, u) => `URI="https://${req.headers.host}/${cfgSeg}/seg?u=${encodeURIComponent(new URL(u, stream.url).toString())}"`);
          return `https://${req.headers.host}/${cfgSeg}/seg?u=${encodeURIComponent(new URL(t, stream.url).toString())}`;
        }).join('\n');
        res.writeHead(upstream.status, { 'Content-Type': 'application/vnd.apple.mpegurl', 'Access-Control-Allow-Origin': '*' });
        return res.end(text);
      }
      res.writeHead(upstream.status, headers);
      if (!upstream.body) return res.end();
      const reader = upstream.body.getReader();
      req.on('close', () => reader.cancel().catch(() => {}));
      for (;;) { const { done, value } = await reader.read(); if (done) break; res.write(Buffer.from(value)); }
      return res.end();
    }
    if (parts[0] === 'catalog' && parts[2]) {
      const catalogId = decodeURIComponent(parts[2]).replace(/\.json$/, '');
      const catMatch = catalogId.match(/^iptv-(?:p(\d+)-)?(live|vod|series)-cat-(.+)$/);
      const baseMatch = catalogId.match(/^iptv-(?:p(\d+)-)?(live|vod|series)$/);
      const pidx = catMatch ? Number(catMatch[1] || 0) : baseMatch ? Number(baseMatch[1] || 0) : 0;
      const prov = cfg.providers[pidx] || cfg;
      const kind = catMatch ? catMatch[2] : baseMatch ? baseMatch[2] : kindByCatalog[catalogId];
      if (!kind) return sendJson(res, { metas: [] });
      const extra = parts[3] ? decodeURIComponent(parts[3]).replace(/\.json$/, '') : '';
      const extraParams = new URLSearchParams(extra);
      const search = (extraParams.get('search') || '').toLowerCase();
      const skip = Number(extraParams.get('skip') || 0);
      const genre = extraParams.get('genre') || '';
      let items;
      if (search && kind !== 'live') {
        try {
          const data = await portalCall(prov, { type: kind, action: 'get_ordered_list', category: '*', sortby: 'added', hd: '0', not_ended: '0', p: '1', search });
          items = asArray(data);
          global.__searchDiag = 'search:' + items.length;
        } catch (e) { global.__searchDiag = 'search err ' + e.message.slice(0,60); items = await fetchList(prov, kind); }
        if (!items.length) items = await fetchList(prov, kind);
      } else {
        items = catMatch ? await fetchList(prov, kind, catMatch[3]) : await fetchList(prov, kind);
      }
      if (genre) {
        const cats = await fetchCategories(prov, kind);
        const cat = cats.find((c) => c.title === genre);
        if (cat) items = items.filter((it) => String(it.tv_genre_id || it.genre_id || it.category_id || '') === cat.id || (it.genres_str || '') === genre);
      }
      const metas = items
        .filter((it) => !search || kind === 'live' ? (!search || (it.name || '').toLowerCase().includes(search)) : true)
        .slice(skip, skip + 100)
        .map((it) => toMeta(prov, kind, it));
      return sendJson(res, { metas });
    }

    if ((parts[0] === 'meta' || parts[0] === 'stream') && parts[2]) {
      const id = decodeURIComponent(parts[2]).replace(/\.json$/, '');
      if (parts[0] === 'stream' && /^tt\d+/.test(id)) {
        const tt = id.split(':')[0];
        const type = parts[1] === 'series' ? 'series' : 'movie';
        const cm = await fetch(`https://v3-cinemeta.strem.io/meta/${type}/${tt}.json`).then((r) => r.json()).catch(() => null);
        const title = cm && cm.meta && cm.meta.name;
        if (!title) return sendJson(res, { streams: [] });
        const kind = type === 'series' ? 'vod' : 'vod';
        let rows = [];
        for (const params of [
          { type: 'vod', action: 'get_ordered_list', category: '*', sortby: 'added', hd: '0', not_ended: '0', p: '1', search: title },
          { type: 'vod', action: 'get_ordered_list', sortby: 'added', hd: '0', not_ended: '0', p: '1', search: title },
          { type: 'vod', action: 'get_ordered_list', category: '*', sortby: 'name', hd: '0', not_ended: '0', p: '1', abc: title[0].toLowerCase(), search: title },
        ]) {
          const data = await portalCall(cfg, params).catch(() => null);
          rows = asArray(data);
          if (rows.length) break;
        }
        const norm = (x) => String(x || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
        const match = rows.find((r) => norm(r.name) === norm(title)) || rows.find((r) => norm(r.name).includes(norm(title)));
        global.__ttDiag = { title, rows: rows.length, match: !!match };
        if (!match) return sendJson(res, { streams: [] });
        const direct = await createStream(cfg, kind, match);
        const cfgSeg = url.pathname.split('/').filter(Boolean)[0];
        return sendJson(res, { streams: [{ name: 'IPTV', title: match.name, url: `https://${req.headers.host}/${cfgSeg}/play/vod/${encodeURIComponent(match.id)}?p=0` }, { name: 'IPTV direct', title: match.name, url: direct.url }] });
      }
      const m = id.match(/^iptv:(?:p(\d+):)?(live|vod|series):(.+)$/);
      if (!m) return sendJson(res, parts[0] === 'meta' ? { meta: null } : { streams: [{ name: 'IPTV error', title: 'bad id: ' + id.slice(0,60), url: 'https://iptv-mac-stremio.onrender.com/configure' }] });
      const kind = m[2]; const itemId = m[3]; const prov = cfg.providers[Number(m[1] || 0)] || cfg;
      let item = await findItem(prov, kind, itemId);
      if (!item) item = { id: itemId, name: 'IPTV', cmd: kind === 'vod' ? `/media/${itemId}.mpg` : '' };
      if (parts[0] === 'meta') {
        const meta = toMeta(prov, kind, item);
        if (kind === 'series' || kind === 'live') {
          meta.videos = [
            {
              id,
              title: item.name || 'Play',
              season: 1,
              episode: 1,
              released: new Date().toISOString(),
            },
          ];
        }
        return sendJson(res, { meta });
      }
      const direct = await createStream(prov, kind, item);
      const cfgSeg = url.pathname.split('/').filter(Boolean)[0];
      const proxied = { name: 'IPTV', title: direct.title, url: `https://${req.headers.host}/${cfgSeg}/play/${kind}/${encodeURIComponent(itemId)}?p=${prov.pidx}` };
      return sendJson(res, { streams: [proxied, { name: 'IPTV direct', title: direct.title, url: direct.url }] });
    }

    return sendJson(res, { error: 'not found' }, 404);
  } catch (err) {
    console.error('request failed:', err.message);
    const path = (req.url || '').split('?')[0];
    if (path.includes('/catalog/')) return sendJson(res, { metas: [] });
    if (path.includes('/stream/')) return sendJson(res, { streams: [{ name: 'IPTV error', title: String(err.message).slice(0,120), url: 'https://iptv-mac-stremio.onrender.com/configure' }] });
    if (path.includes('/meta/')) return sendJson(res, { meta: null });
    return sendJson(res, { error: String((err && err.message) || err) }, 500);
  }
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`IPTV MAC Portal addon listening on http://127.0.0.1:${PORT}/configure`);
  });
}
module.exports = { parseConfig, endpointCandidates };
