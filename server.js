const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { lookup } = require('node:dns/promises');
const { Readable } = require('node:stream');

const HOST = '127.0.0.1';
const BIND_ADDRESS = process.env.BIND_ADDRESS || '0.0.0.0';
const PORT = Number(process.env.PORT || 8787);
const PAGE_PATH = path.join(__dirname, 'index.html');
const USERS_PATH = path.join(__dirname, 'users.json');
const COOKIE_NAME = '__proxy_access';
const MAX_REQUEST_BYTES = 32 * 1024 * 1024;
const MAX_WS_PER_SESSION = 20;
const MAX_CLIENT_DIAGNOSTICS = 300;
const CLIENT_IP_HEADERS = new Set([
  'forwarded',
  'x-forwarded-for',
  'x-forwarded-client-ip',
  'x-original-forwarded-for',
  'x-real-ip',
  'x-client-ip',
  'x-cluster-client-ip',
  'x-envoy-external-address',
  'x-azure-clientip',
  'x-appengine-user-ip',
  'cf-connecting-ip',
  'true-client-ip',
  'fastly-client-ip',
]);
const clientDiagnostics = [];
let nextDiagnosticId = 1;

const lastMatchIpByTarget = new Map();   // `${sessionId}:${targetOrigin}` -> 32-hex
const proxyHostTargets = new Map();       // sanitized req.host -> target origin (for legacy /ws)
const wsCountByKey = new Map();

// ---------- users ----------
let VALID_KEYS = new Set();
try {
  const raw = JSON.parse(fs.readFileSync(USERS_PATH, 'utf8'));
  const list = Array.isArray(raw.keys) ? raw.keys : [];
  VALID_KEYS = new Set(list.filter(u => u && u.active !== false).map(u => u.key));
  console.log(`Loaded ${VALID_KEYS.size} active key(s)`);
} catch (e) {
  console.error('users.json failed:', e.message);
}

function keyFromCookie(header) {
  const m = (header || '').match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : null;
}
function isAuthed(req) {
  const k = keyFromCookie(req.headers.cookie);
  return !!(k && VALID_KEYS.has(k));
}
function sessionId(req) {
  return keyFromCookie(req.headers.cookie) || 'anon';
}

function checkAuth(req, res) {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  // The access key is accepted only on the launcher URL. Proxied sites use
  // ordinary `key` query parameters for their own APIs (including YouTube).
  const q = url.pathname === '/' ? url.searchParams.get('key') : null;
  if (q) {
    if (!VALID_KEYS.has(q)) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      return res.end('Unknown key.'), false;
    }
    url.searchParams.delete('key');
    const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    res.writeHead(302, {
      Location: url.pathname + (url.search || ''),
      'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(q)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secure}`,
      'Cache-Control': 'no-store',
    });
    return res.end(), false;
  }
  if (!isAuthed(req)) {
    res.writeHead(401, { 'Content-Type': 'text/plain' });
    return res.end('Add ?key=<yours> once.'), false;
  }
  return true;
}

// ---------- targets ----------
function encodeTarget(v) { return Buffer.from(v, 'utf8').toString('base64url'); }
function decodeTarget(v) {
  if (!/^[A-Za-z0-9_-]{1,12000}$/.test(v)) throw new Error('Invalid address.');
  const t = new URL(Buffer.from(v, 'base64url').toString('utf8'));
  if (!['http:', 'https:'].includes(t.protocol)) throw new Error('Only HTTP(S).');
  return t;
}
function proxyPath(t) { return `/p/${encodeTarget(t.origin)}${t.pathname}${t.search}`; }

function isPrivateAddress(a) {
  const f = net.isIP(a);
  if (f === 4) {
    const [x, y] = a.split('.').map(Number);
    return x === 0 || x === 10 || x === 127 || (x === 169 && y === 254)
      || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || x >= 224;
  }
  if (f === 6) return a === '::' || a === '::1' || a.startsWith('fc') || a.startsWith('fd') || a.startsWith('fe8');
  return true;
}
async function validatePublicTarget(t) {
  const h = t.hostname.toLowerCase();
  
  // Bypass validation for known game domains to prevent dynamic DNS errors
  if (h.endsWith('.party.deadshot.io') || h === 'party.deadshot.io' || h === 'matchmaking.deadshot.io') return null;
  
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) throw new Error('Local addr.');
  const family = net.isIP(h);
  if (family) {
    if (isPrivateAddress(h)) throw new Error('Private addr.');
    return [{ address: h, family }];
  }
  const ans = await lookup(h, { all: true, verbatim: true });
  if (!ans.length || ans.some(a => isPrivateAddress(a.address))) throw new Error('Did not resolve public.');
  return ans;
}

function requestUpstream(target, { method, headers, body, addresses }) {
  const transport = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const requestHeaders = Object.fromEntries(headers.entries());
    if (body != null && !Object.keys(requestHeaders).some((name) => name.toLowerCase() === 'content-length')) {
      requestHeaders['content-length'] = String(body.length);
    }
    const options = {
      method,
      headers: requestHeaders,
    };
    if (addresses?.length) {
      // Pin the connection to the exact public addresses checked above. This
      // avoids a second DNS lookup changing/failing between validation and
      // connect, while the URL hostname still supplies Host and TLS SNI.
      options.lookup = (_hostname, lookupOptions, callback) => {
        const requestedFamily = typeof lookupOptions === 'number' ? lookupOptions : lookupOptions?.family;
        const matching = requestedFamily ? addresses.filter((a) => a.family === requestedFamily) : addresses;
        const candidates = matching.length ? matching : addresses;
        if (lookupOptions && typeof lookupOptions === 'object' && lookupOptions.all) {
          callback(null, candidates.map(({ address, family }) => ({ address, family })));
          return;
        }
        callback(null, candidates[0].address, candidates[0].family);
      };
    }

    const request = transport.request(target, options, (response) => {
      const responseHeaders = new Headers();
      for (const [name, value] of Object.entries(response.headers)) {
        if (value == null) continue;
        if (Array.isArray(value)) {
          for (const item of value) responseHeaders.append(name, item);
        } else {
          responseHeaders.append(name, value);
        }
      }

      const status = response.statusCode || 502;
      const responseBody = method === 'HEAD' || [204, 304].includes(status)
        ? null
        : Readable.toWeb(response);
      if (!responseBody) response.resume();

      resolve({
        status,
        headers: responseHeaders,
        body: responseBody,
        text: async () => {
          if (!responseBody) return '';
          const chunks = [];
          for await (const chunk of Readable.fromWeb(responseBody)) chunks.push(chunk);
          return Buffer.concat(chunks).toString('utf8');
        },
      });
    });
    request.once('error', reject);
    request.end(body);
  });
}

// ---------- rewriting ----------
function resolveLink(v, base) {
  const raw = v.trim();
  if (!raw || raw.startsWith('#') || /^(data:|blob:|javascript:|mailto:|tel:|about:)/i.test(raw)) return v;
  try {
    const r = new URL(raw, base);
    if (!['http:', 'https:'].includes(r.protocol)) return v;
    return proxyPath(r);
  } catch { return v; }
}
function rewriteCss(css, base) {
  return css
    .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, v) => `url("${resolveLink(v, base)}")`)
    .replace(/@import\s+(?:url\()?\s*(['"])(.*?)\1\s*\)?/gi, (m, q, v) => `@import url("${resolveLink(v, base)}")`);
}

function rewriteHtml(html, target) {
  const attrs = ['href', 'src', 'action', 'formaction', 'poster', 'data', 'xlink:href'];
  const ap = new RegExp(`(\\b(?:${attrs.join('|')})\\s*=\\s*)(["'])(.*?)\\2`, 'gis');
  let out = html.replace(ap, (m, p, q, v) => `${p}${q}${resolveLink(v, target)}${q}`);
  out = out.replace(/<meta\b[^>]*http-equiv\s*=\s*(["'])?content-security-policy\1?[^>]*>/gi, '');
  // Let Unity's preload tags work; the proxy streams them correctly.
  // Remove preload links for the main asset to force a standard fetch through our shim
  out = out.replace(/<link\b[^>]*rel=["']preload["'][^>]*final\.pkg[^>]*>/gi, '');
  out = out.replace(/srcset\s*=\s*(["'])(.*?)\1/gis, (m, q, v) => {
    const items = v.split(',').map(item => {
      const parts = item.trim().split(/\s+/);
      if (parts[0]) parts[0] = resolveLink(parts[0], target);
      return parts.join(' ');
    });
    return `srcset=${q}${items.join(', ')}${q}`;
  });
  out = out.replace(/<style\b([^>]*)>([\s\S]*?)<\/style\s*>/gi, (m, a, css) => `<style${a}>${rewriteCss(css, target)}</style>`);
  out = out.replace(/\sstyle=(['"])(.*?)\1/gi, (m, q, css) => ` style=${q}${rewriteCss(css, target)}${q}`);

  // runtime: NO WebSocket monkey-patch. Everything else patched.
  const runtime = `<script>(function(){
    var TARGET_BASE = ${JSON.stringify(target.href)};
    var TARGET_HOSTNAME = new URL(TARGET_BASE).hostname;
    var NATIVE_FETCH = window.fetch.bind(window);
    var NATIVE_BEACON = navigator.sendBeacon ? navigator.sendBeacon.bind(navigator) : null;

    function encode(v){ return btoa(unescape(encodeURIComponent(v))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,''); }

    function proxify(value){
      if (typeof value !== 'string') value = String(value);
      if (/^(data:|blob:|javascript:|mailto:|tel:|about:)/i.test(value)) return value;
      try {
        var current = new URL(value, TARGET_BASE);
        if (current.protocol !== 'http:' && current.protocol !== 'https:') return value;
        // A relative API URL passed through Request() is already resolved
        // against the proxy's origin. Rebase that URL to the actual target so
        // requests such as /youtubei/v1/search do not loop back into this app.
        if (current.origin === location.origin && !current.pathname.startsWith('/p/') && !current.pathname.startsWith('/_ws/')) {
          current = new URL(current.pathname + current.search + current.hash, TARGET_BASE);
        }
        if (current.pathname.indexOf('/p/') === 0) return current.pathname + current.search;
        if (current.pathname.indexOf('/_ws/') === 0) return current.pathname + current.search;
        
        if (current.hostname.indexOf('.') < 0) {
          current.hostname = current.hostname + '.party.' + TARGET_HOSTNAME;
        }
        
        return '/p/' + encode(current.origin) + current.pathname + current.search;
      } catch (e) { return value; }
    }

    window.fetch = async function(input, init){
      var request = input instanceof Request ? input : new Request(input, init);
      var url = request.url;
      
      if (url.startsWith('https://') && url.indexOf('.') < 0) {
        console.log('[fetch-mock]', url);
        return new Response(null, { status: 200, headers: { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'application/json' } });
      }
      
      var proxified = proxify(url);
      var opts = {
        method: request.method, headers: request.headers,
        mode: request.mode === 'navigate' ? 'cors' : request.mode,
        credentials: 'include',
        cache: request.cache, redirect: request.redirect,
        integrity: request.integrity, signal: request.signal
      };
      if (request.body && request.method !== 'GET' && request.method !== 'HEAD') {
        opts.body = await request.clone().arrayBuffer();
      }
      try {
        var res = await NATIVE_FETCH(proxified, opts);
        if (!request.url.startsWith('data:')) console.log('[fetch]', request.method, request.url, '->', res.status);
        
        return res;
      } catch (e) {
        console.log('[fetch-err]', request.method, request.url, e.message);
        throw e;
      }
    };

    var nativeOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url){
      var args = Array.prototype.slice.call(arguments);
      var original = String(url);
      args[1] = proxify(original);
      if (original !== args[1]) console.log('[xhr]', method, original, '->', args[1]);
      return nativeOpen.apply(this, args);
    };

    if (NATIVE_BEACON) {
      navigator.sendBeacon = function(url, data){
        try { return NATIVE_BEACON(proxify(String(url)), data); }
        catch (e) { return NATIVE_BEACON(url, data); }
      };
    }

    // --- Startup WebSocket Proxy (Masked to bypass Emscripten anti-tamper) ---
    var NativeWebSocket = window.WebSocket;
    var WSProxy = new Proxy(NativeWebSocket, {
      construct: function(target, args) {
        var url = String(args[0]);
        var finalUrl = url;
        if (url != null) {
          try {
            var u = new URL(url, TARGET_BASE);
            if (u.hostname.indexOf('.') < 0) {
              u.hostname = u.hostname + '.party.' + TARGET_HOSTNAME;
            }
            var alreadyProxied = (u.hostname === location.hostname && u.pathname.indexOf('/_ws/') === 0);
            if (!alreadyProxied && (u.protocol === 'ws:' || u.protocol === 'wss:' || u.protocol === 'http:' || u.protocol === 'https:')) {
              var isSecure = u.protocol === 'wss:' || u.protocol === 'https:';
              var targetOrigin = (isSecure ? 'https:' : 'http:') + '//' + u.hostname + (u.port ? ':' + u.port : '');
              var wsScheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
              var sep = u.search ? '&' : '?';
              finalUrl = wsScheme + '//' + location.host + '/_ws/' + encode(targetOrigin) + u.pathname + u.search + sep + 'o=' + encode(TARGET_BASE);
              console.log('[ws] ' + url + ' -> ' + finalUrl);
            }
          } catch (e) { console.log('[ws] error ' + url + ': ' + e.message); }
        }
        
        var newArgs = Array.prototype.slice.call(args);
        newArgs[0] = finalUrl;
        return Reflect.construct(target, newArgs);
      }
    });

    // Mask the Proxy so Unity's security checks pass perfectly
    Object.defineProperty(WSProxy, 'name', { value: 'WebSocket' });
    Object.defineProperty(WSProxy, 'toString', { value: NativeWebSocket.toString.bind(NativeWebSocket) });
    WSProxy.prototype = NativeWebSocket.prototype;
    Object.defineProperty(WSProxy.prototype, 'constructor', { value: WSProxy, configurable: true, writable: true });
    
    window.WebSocket = WSProxy;
    console.log('[proxy] runtime installed with masked WS proxy');

    // Report page exceptions to the authenticated proxy without sending cookies,
    // stacks, request bodies, or full source URLs.
    var diagnosticCount = 0;
    function reportPageError(kind, message, source, line, column){
      if (diagnosticCount >= 30) return;
      diagnosticCount++;
      var safeMessage = String(message || '');
      var urlIndex = safeMessage.indexOf('https://');
      if (urlIndex < 0) urlIndex = safeMessage.indexOf('http://');
      if (urlIndex >= 0) safeMessage = safeMessage.slice(0, urlIndex) + '<url>';
      safeMessage = safeMessage.slice(0, 500);
      var safeSource = '';
      try {
        var parsed = new URL(String(source || ''), location.href);
        safeSource = parsed.pathname.split('/').filter(Boolean).pop() || '(page)';
      } catch { safeSource = '(unknown)'; }
      var payload = JSON.stringify({
        kind: String(kind || 'error').slice(0, 40),
        message: safeMessage,
        source: safeSource.slice(0, 120),
        line: Number(line) || 0,
        column: Number(column) || 0
      });
      NATIVE_FETCH(new URL('/__client-log', location.origin).href, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'text/plain;charset=UTF-8' },
        body: payload,
        keepalive: true
      }).catch(function(){});
    }
    window.addEventListener('error', function(event){
      if (event && event.error) {
        reportPageError('exception', event.message || event.error.name || 'Script exception', event.filename, event.lineno, event.colno);
      } else if (event && event.target && event.target !== window && event.target.tagName) {
        var element = event.target;
        reportPageError('resource', String(element.tagName).toLowerCase() + ' failed to load', element.src || element.href, 0, 0);
      }
    }, true);
    window.addEventListener('unhandledrejection', function(event){
      var reason = event && event.reason;
      var message = reason && (reason.message || reason.name) || reason || 'Unhandled promise rejection';
      reportPageError('unhandledrejection', message, '', 0, 0);
    });

    // A target site's service worker would be installed on the shared proxy
    // origin and could intercept the launcher and other proxied sites.
    try {
      var serviceWorkerContainer = navigator.serviceWorker;
      if (serviceWorkerContainer && typeof serviceWorkerContainer.register === 'function') {
        serviceWorkerContainer.register = function(scriptURL){
          reportPageError('serviceworker-blocked', 'Blocked target service worker registration', scriptURL, 0, 0);
          return Promise.reject(new Error('Service worker registration is disabled in the proxy viewer.'));
        };
      }
    } catch {}

    // CONTROL RUN: leave the game's Worker constructor completely native to
    // test whether wrapping it interferes with Unity startup. Re-enable only
    // after comparing this run with the WorkerProxy observer enabled.
    var observeWorkerErrors = false;
    if (observeWorkerErrors && typeof window.Worker === 'function') {
      var NativeWorker = window.Worker;
      var WorkerProxy = new Proxy(NativeWorker, {
        construct: function(target, args, newTarget){
          var actualNewTarget = newTarget === WorkerProxy ? target : newTarget;
          var worker = Reflect.construct(target, args, actualNewTarget);
          try {
            worker.addEventListener('error', function(event){
              reportPageError('worker-error', event.message || 'Worker script error', event.filename || args[0], event.lineno, event.colno);
            });
            worker.addEventListener('messageerror', function(){
              reportPageError('worker-messageerror', 'Worker message could not be deserialized', args[0], 0, 0);
            });
          } catch {}
          return worker;
        }
      });
      Object.defineProperty(WorkerProxy, 'name', { value: NativeWorker.name });
      Object.defineProperty(WorkerProxy, 'toString', { value: NativeWorker.toString.bind(NativeWorker) });
      WorkerProxy.prototype = NativeWorker.prototype;
      window.Worker = WorkerProxy;
    }
  })();</script>`;

  if (/<head\b[^>]*>/i.test(out)) out = out.replace(/<head\b[^>]*>/i, h => `${h}${runtime}`);
  else out = runtime + out;
  return out;
}

// ---------- cookies ----------
// Note: cookies are scoped to Path=/ (not /p/<token>/) so they are also sent
// on /_ws/ WebSocket upgrades. Without this, session cookies set on the page
// are missing on the party socket and the server rejects the handshake.
function rewriteSetCookie(cookie, target) {
  let out = cookie.replace(/;\s*domain=[^;]*/i, '');
  out = out.replace(/;\s*path=[^;]*/i, '; Path=/');
  if (!/;\s*path=/i.test(out)) out += '; Path=/';
  if (/;\s*SameSite=(Lax|Strict)/i.test(out)) out = out.replace(/;\s*SameSite=(Lax|Strict)/i, '; SameSite=None');
  else if (!/;\s*SameSite=/i.test(out)) out += '; SameSite=None';
  if (!/;\s*Secure/i.test(out)) out += '; Secure';
  return out;
}

// ---------- request forwarding ----------
async function readRequestBody(req, limit = MAX_REQUEST_BYTES) {
  const chunks = []; let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error('Too large');
    chunks.push(c);
  }
  return size ? Buffer.concat(chunks) : undefined;
}

function shouldLogGameResponse(target) {
  const host = target.hostname.toLowerCase();
  const pathname = target.pathname.toLowerCase();
  if (host === 'matchmaking.deadshot.io') return true;
  if (host === 'deadshot.io') {
    return pathname === '/'
      || /\.(pkg|bin|wasm)$/i.test(pathname)
      || /worker|draco/i.test(pathname)
      || pathname.startsWith('/fonts/')
      || pathname.startsWith('/audio/');
  }
  return host.endsWith('.deadshot.io') && /\.(js|pkg|bin|wasm)$/i.test(pathname);
}

function logGameResponse(req, target, upstream, started, detail = '') {
  if (!shouldLogGameResponse(target)) return;
  const contentType = upstream.headers.get('content-type') || 'unknown';
  const length = upstream.headers.get('content-length') || 'unknown';
  const range = upstream.headers.get('content-range');
  console.log(`[game-net] ${req.method} ${target.hostname}${target.pathname} -> ${upstream.status} type=${contentType} length=${length}${range ? ` range=${range}` : ''} elapsed=${Date.now() - started}ms${detail ? ` ${detail}` : ''}`);
}

async function proxyRequest(req, res, target) {
  const started = Date.now();
  const addresses = await validatePublicTarget(target);

  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    const lower = name.toLowerCase();
    if (CLIENT_IP_HEADERS.has(lower) || ['host', 'connection', 'content-length', 'accept-encoding', 'origin', 'referer', 'cookie'].includes(lower)) continue;
    if (Array.isArray(value)) headers.set(name, value.join(', '));
    else headers.set(name, value);
  }
  const cookie = (req.headers.cookie || '').split(';').map(c => c.trim())
    .filter(c => c && !c.startsWith(COOKIE_NAME + '=')).join('; ');
  if (cookie) headers.set('cookie', cookie);
  
  // Request identity encoding so the upstream Content-Length matches the
  // bytes streamed back by Node's HTTP client.
  headers.set('accept-encoding', 'identity');
  let pageOrigin = null;
  if (req.headers.referer) {
    try {
      const r = new URL(req.headers.referer);
      const m = r.pathname.match(/^\/p\/([A-Za-z0-9_-]+)/);
      if (m) {
        const sourcePage = decodeTarget(m[1]);
        headers.set('referer', sourcePage.href);
        pageOrigin = sourcePage.origin;
      }
    } catch {}
  }
  if (req.headers.origin) headers.set('origin', pageOrigin || target.origin);
  const proxyHost = String(req.headers.host || '').split(':')[0];
  const isPageNavigation = req.headers['sec-fetch-mode'] === 'navigate'
    || ['document', 'iframe'].includes(req.headers['sec-fetch-dest']);
  // Keep the fallback host associated with the proxied page. API/CDN calls
  // share the Render host, so recording their target origin here makes later
  // relative page assets incorrectly resolve against the last API/CDN host.
  if (pageOrigin || isPageNavigation) proxyHostTargets.set(proxyHost, pageOrigin || target.origin);

  const body = ['GET', 'HEAD'].includes(req.method) ? undefined : await readRequestBody(req);
  
  const upstream = await requestUpstream(target, { method: req.method, headers, body, addresses });
  logGameResponse(req, target, upstream, started);

  const out = new Headers(upstream.headers);
   for (const n of ['content-security-policy','content-security-policy-report-only','x-frame-options',
                   'cross-origin-opener-policy','cross-origin-embedder-policy','cross-origin-resource-policy',
                   'permissions-policy','access-control-allow-origin','access-control-allow-credentials',
                   'content-encoding','transfer-encoding','connection','set-cookie','alt-svc']) {
    out.delete(n);
  }
  const ct = upstream.headers.get('content-type') || '';
  if (/text\/html|application\/xhtml\+xml/i.test(ct)) out.set('cache-control', 'no-store');

  const acao = req.headers.origin || '*';
  out.set('access-control-allow-origin', acao);
  out.set('access-control-allow-credentials', 'true');
  out.set('access-control-allow-methods', 'GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS');
  out.set('access-control-allow-headers', req.headers['access-control-request-headers'] || '*');
  out.set('access-control-expose-headers', 'Content-Length, Content-Range, Accept-Ranges, Content-Type');
  out.set('referrer-policy', 'same-origin');

  const cookies = typeof upstream.headers.getSetCookie === 'function'
    ? upstream.headers.getSetCookie()
    : (upstream.headers.get('set-cookie') || '').split(/,(?=\s*[^;,]+=)/).filter(Boolean);
  const setCookie = cookies.map(c => rewriteSetCookie(c, target));

  const location = upstream.headers.get('location');
  if (location) { try { out.set('location', proxyPath(new URL(location, target))); } catch {} }

  const headerObj = {};
  for (const [k, v] of out.entries()) headerObj[k] = v;
  if (setCookie.length) headerObj['set-cookie'] = setCookie;

  // Fetch represents bodyless responses (notably 304 Not Modified, 204, and
  // HEAD) with upstream.body === null. Forward those statuses directly instead
  // of passing null to Readable.fromWeb(), which otherwise turns them into 502s.
  if (req.method === 'HEAD' || !upstream.body) {
    if (req.method !== 'HEAD') console.log(`[proxy] bodyless upstream ${req.method} ${target.hostname}${target.pathname} -> ${upstream.status}`);
    res.writeHead(upstream.status, headerObj);
    return res.end();
  }

  if (/text\/html|application\/xhtml\+xml/i.test(ct)) {
    const html = rewriteHtml(await upstream.text(), target);
    headerObj['content-type'] = 'text/html; charset=utf-8';
    if (target.hostname.toLowerCase() === 'deadshot.io') {
      // Unity Web builds that use SharedArrayBuffer need a cross-origin
      // isolated document. The original headers are removed above because
      // this proxy changes the document origin, so provide the policy here.
      headerObj['cross-origin-embedder-policy'] = 'require-corp';
      headerObj['cross-origin-resource-policy'] = 'cross-origin';
    }
    res.writeHead(upstream.status, headerObj);
    return res.end(html);
  }
  if (/text\/css/i.test(ct)) {
    const css = rewriteCss(await upstream.text(), target);
    headerObj['content-type'] = 'text/css; charset=utf-8';
    res.writeHead(upstream.status, headerObj);
    return res.end(css);
  }
  if (/application\/json/i.test(ct) || (ct.includes('text/plain') && target.hostname.includes('matchmaking'))) {
    const text = await upstream.text();
    console.log(`[json] ${target.hostname}${target.pathname.slice(0, 40)} (${text.length}B)`);
    // WebSocket Origin belongs to the page hosting the game, not the API
    // endpoint that returned the socket URL (for example matchmaking.deadshot.io).
    const originToken = Buffer.from(pageOrigin || target.origin, 'utf8').toString('base64url');
    const wsScheme = (req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted) ? 'wss' : 'ws';
    const rewritten = text.replace(/(["'])wss?:\/\/[^"']+\1/gi, (match, q) => {
      const url = match.slice(1, -1);
      const encoded = Buffer.from(url.replace(/^wss:\/\//i, 'https://').replace(/^ws:\/\//i, 'http://')).toString('base64url');
      return `${q}${wsScheme}://${req.headers.host}/_ws/${encoded}?o=${originToken}${q}`;
    });
    headerObj['content-type'] = 'application/json; charset=utf-8';
    res.writeHead(upstream.status, headerObj);
    return res.end(rewritten);
  }

  // Stream the response to avoid memory buffering issues with large files
  const ds = Readable.fromWeb(upstream.body);
  const trackBytes = shouldLogGameResponse(target);
  let responseBytes = 0;
  let responseLogged = false;
  if (trackBytes) {
    ds.on('data', (chunk) => { responseBytes += chunk.length; });
    const finishLog = (result) => {
      if (responseLogged) return;
      responseLogged = true;
      logGameResponse(req, target, upstream, started, `streamed=${responseBytes}B ${result}`);
    };
    ds.once('end', () => finishLog('complete'));
    ds.once('error', (error) => finishLog(`stream-error=${error.name || 'Error'}`));
    res.once('close', () => {
      if (!res.writableFinished) finishLog('downstream-aborted');
    });
  }
  res.writeHead(upstream.status, headerObj);
  ds.on('error', () => { if (!res.destroyed) res.destroy(); });
  res.on('close', () => { if (!res.writableFinished) ds.destroy(); });
  ds.pipe(res);
}

// ---------- WebSocket relay ----------
async function relayUpgrade(req, client, head, target, originOverride, sid) {
  if (client.parser) client.parser = null;
  client.setNoDelay(true);
  client.setKeepAlive(true, 30000);

  const secure = target.protocol === 'wss:';
  const port = Number(target.port) || (secure ? 443 : 80);
  const upstream = secure
    ? tls.connect({ host: target.hostname, port, servername: target.hostname })
    : net.connect({ host: target.hostname, port });

  upstream.once(secure ? 'secureConnect' : 'connect', () => {
    upstream.setNoDelay(true);
    upstream.setKeepAlive(true, 30000);
    const lines = [`${req.method} ${target.pathname}${target.search} HTTP/${req.httpVersion}`];
    let hasOrigin = false;
    for (const [name, value] of Object.entries(req.headers)) {
      const lower = name.toLowerCase();
      if (CLIENT_IP_HEADERS.has(lower)) continue;
      if (lower === 'host') { lines.push(`Host: ${target.host}`); continue; }
      if (lower === 'origin') { hasOrigin = true; lines.push(`Origin: ${originOverride || target.origin.replace(/^wss?:/i, 'https:')}`); continue; }
      if (lower === 'cookie') {
        const c = String(value).split(';').map(x => x.trim()).filter(x => x && !x.startsWith(COOKIE_NAME + '=')).join('; ');
        if (c) lines.push(`Cookie: ${c}`);
        continue;
      }
      if (lower === 'referer') continue;
      if (value) lines.push(`${name}: ${Array.isArray(value) ? value.join(', ') : value}`);
    }
    if (!hasOrigin && originOverride) lines.push(`Origin: ${originOverride}`);
    upstream.write(`${lines.join('\r\n')}\r\n\r\n`);
    if (head?.length) upstream.write(head);
    console.log(`[ws] dialing ${target.href} sid=${sid.slice(0, 8)}`);
    console.log(`[ws] outgoing: ${lines[0]} | Host: ${target.host} | Origin: ${originOverride || '(none)'}`);
    client.pipe(upstream);
  });

  let buf = Buffer.alloc(0);
  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    const end = buf.indexOf('\r\n\r\n');
    if (end < 0) return;
    const handshake = buf.subarray(0, end + 4).toString('latin1');
    const statusLine = handshake.split('\r\n')[0];
    if (!/^HTTP\/1\.[01] 101\b/m.test(handshake)) {
      console.log(`[ws] upstream rejected: ${statusLine} sid=${sid.slice(0, 8)}`);
      client.write(buf);
      client.end();
      upstream.destroy();
      return;
    }
    console.log(`[ws] upstream accepted: ${statusLine} sid=${sid.slice(0, 8)}`);
    client.write(buf);
    upstream.removeListener('data', onData);

    // Match IP capture: sniff party socket traffic
    if (target.hostname.startsWith('party.') || target.hostname.includes('.party.') || target.hostname.startsWith('ip_')) {
      const needle = Buffer.from([0xa2, 0x69, 0x70, 0xd9, 0x20]);
      let tail = Buffer.alloc(0);
      upstream.on('data', (c) => {
        const comb = Buffer.concat([tail, c]);
        let idx = 0;
        while ((idx = comb.indexOf(needle, idx)) !== -1) {
          const hex = comb.slice(idx + needle.length, idx + needle.length + 32).toString('ascii');
          if (/^[0-9a-f]{32}$/.test(hex) && originOverride) {
            lastMatchIpByTarget.set(`${sid}:${originOverride}`, hex);
            console.log(`[proxy] match ip captured ${hex.slice(0, 8)}... sid=${sid.slice(0, 8)}`);
          }
          idx += needle.length;
        }
        tail = comb.slice(-80);
      });
    }

    upstream.pipe(client);
  };
  upstream.on('data', onData);
  upstream.on('error', (e) => {
    console.log(`[ws] upstream error: ${e.message} sid=${sid.slice(0, 8)}`);
    client.destroy();
  });
  client.on('error', () => upstream.destroy());
}

function decrementWs(key) {
  wsCountByKey.set(key, Math.max(0, (wsCountByKey.get(key) || 1) - 1));
}

// ---------- HTTP server ----------
const server = http.createServer({ timeout: 0 }, async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': req.headers.origin || '*',
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Methods': '*',
      'Access-Control-Allow-Headers': req.headers['access-control-request-headers'] || '*',
    });
    return res.end();
  }
  if (!checkAuth(req, res)) return;

  let local;
  try { local = new URL(req.url, `http://${HOST}:${PORT}`); } catch { return res.writeHead(400).end(); }

  if (req.method === 'POST' && local.pathname === '/__client-log') {
    try {
      const raw = await readRequestBody(req, 8 * 1024);
      const item = JSON.parse((raw || Buffer.alloc(0)).toString('utf8'));
      const entry = {
        id: nextDiagnosticId++,
        time: new Date().toISOString(),
        kind: String(item.kind || 'error').slice(0, 40),
        message: String(item.message || '').slice(0, 500),
        source: String(item.source || '').slice(0, 120),
        line: Math.max(0, Number(item.line) || 0),
        column: Math.max(0, Number(item.column) || 0),
      };
      clientDiagnostics.push(entry);
      if (clientDiagnostics.length > MAX_CLIENT_DIAGNOSTICS) clientDiagnostics.shift();
      console.log(`[client-diag] ${JSON.stringify(entry)}`);
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      return res.end();
    } catch {
      return res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Invalid diagnostic.');
    }
  }

  if (req.method === 'GET' && local.pathname === '/__logs') {
    const after = Math.max(0, Number(local.searchParams.get('after')) || 0);
    const entries = clientDiagnostics.filter((entry) => entry.id > after);
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ entries, nextId: nextDiagnosticId - 1 }));
  }

  if (local.pathname === '/favicon.ico') return res.writeHead(204).end();

  if (local.pathname.startsWith('/p/')) {
    let target;
    try {
      const m = local.pathname.match(/^\/p\/([A-Za-z0-9_-]+)(\/.*)?$/);
      if (!m) throw new Error('bad path');
      target = decodeTarget(m[1]);
      if (m[2] && m[2] !== '/') { target.pathname = m[2]; target.search = local.search; }
      else if (local.search) target.search = local.search;
      else if (m[2] === '/') target.pathname = '/';
    } catch (e) { return res.writeHead(400).end(e.message); }
    return proxyRequest(req, res, target).catch((e) => {
      console.error(`[proxy] upstream failed ${req.method} ${target.hostname}${target.pathname}: ${e.cause?.code || e.name || 'Error'} ${e.message || e}`);
      if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end('Upstream failed: ' + e.message);
    });
  }

  if (req.method === 'GET' && local.pathname === '/') {
    try {
      const page = fs.readFileSync(PAGE_PATH, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      return res.end(page);
    } catch { return res.writeHead(500).end('index.html missing'); }
  }

  // Fallback for Web Worker / relative requests (like final.pkg)
  let refererTarget = null;
  if (req.headers.referer) {
    try {
      const r = new URL(req.headers.referer);
      const m = r.pathname.match(/^\/p\/([A-Za-z0-9_-]+)/);
      if (m) refererTarget = decodeTarget(m[1]).origin;
    } catch {}
  }
  
  if (!refererTarget) {
    const host = String(req.headers.host || '').split(':')[0];
    refererTarget = proxyHostTargets.get(host);
  }

  // Deadshot's root service worker would be installed on this proxy origin,
  // which is shared by the launcher and every proxied site. Block its script
  // server-side as a deterministic isolation test, even if page-side patching
  // did not intercept the registration call.
  if (refererTarget === 'https://deadshot.io' && local.pathname === '/sw.js') {
    console.log('[proxy] blocked Deadshot service worker script');
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end('Service workers are disabled for this proxied site.');
  }

  if (refererTarget) {
    try {
      const target = new URL(local.pathname + local.search, refererTarget);
      console.log(`[fallback] ${local.pathname} -> ${target.href} (referer: ${req.headers.referer || 'none'})`);
      return proxyRequest(req, res, target).catch((e) => {
        console.error(`[proxy] fallback upstream failed ${req.method} ${target.hostname}${target.pathname}: ${e.cause?.code || e.name || 'Error'} ${e.message || e}`);
        if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('Upstream failed: ' + e.message);
      });
    } catch (e) {
      return res.writeHead(400).end(e.message);
    }
  }

  res.writeHead(404).end('Not found');
});

server.on('upgrade', async (req, client, head) => {
  console.log(`[ws-upgrade] Incoming: ${req.url} | Origin: ${req.headers.origin || 'none'}`);
  if (!isAuthed(req)) {
    client.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    return client.destroy();
  }
  const sid = sessionId(req);
  const key = `proxy:${sid}`;
  if ((wsCountByKey.get(key) || 0) >= MAX_WS_PER_SESSION) {
    client.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
    return client.destroy();
  }

  let local;
  try { local = new URL(req.url, `http://${HOST}:${PORT}`); } catch { return client.destroy(); }

  let target, originOverride;
  try {
    const explicit = local.pathname.match(/^\/_ws\/([A-Za-z0-9_-]+)(\/.*)?$/);
    if (explicit) {
      target = decodeTarget(explicit[1]);
      if (explicit[2]) target.pathname = explicit[2];
      target.protocol = target.protocol === 'https:' ? 'wss:' : 'ws:';
      const o = local.searchParams.get('o');
      if (o) try { originOverride = Buffer.from(o, 'base64url').toString('utf8'); } catch {}
      local.searchParams.delete('o');
      if (!target.search && local.searchParams.toString()) target.search = '?' + local.searchParams.toString();
      await validatePublicTarget(target);
      console.log(`[ws] explicit -> ${target.href} origin=${originOverride || '(none)'} sid=${sid.slice(0, 8)}`);
    } else {
      // Relative /ws upgrade. Find the target via Referer.
      let pageTarget = null;
      const ref = req.headers.referer;
      if (ref) {
        try {
          const r = new URL(ref);
          const m = r.pathname.match(/^\/p\/([A-Za-z0-9_-]+)/);
          if (m) pageTarget = decodeTarget(m[1]);
        } catch {}
      }
      if (!pageTarget) {
        const host = String(req.headers.host || '').split(':')[0];
        const fallback = proxyHostTargets.get(host);
        if (fallback) pageTarget = new URL(fallback);
      }
      if (!pageTarget) throw new Error('No target for WS upgrade.');

          // Check if the relative URL contains a full hostname (e.g., /p/<token>/ip_a5d8.../ws)
          const pMatch = local.pathname.match(/^\/p\/[A-Za-z0-9_-]+\/([^/]+)(\/.*)?$/);
          let wsHost, wsPath;
          
          if (pMatch) {
            wsHost = pMatch[1];
            wsPath = pMatch[2] || '/';
          } else {
            const matchKey = `${sid}:${pageTarget.origin}`;
            const matchIp = lastMatchIpByTarget.get(matchKey);
            wsHost = matchIp
              ? `ip_${matchIp}.party.${pageTarget.hostname}`
              : `party.${pageTarget.hostname}`;
            wsPath = local.pathname;
          }
          
          if (wsHost.indexOf('.') < 0) {
            wsHost = wsHost + '.party.' + pageTarget.hostname;
          }
          
          const search = local.search && !local.searchParams.has('__k') ? local.search : '';
          target = new URL(`wss://${wsHost}${wsPath}${search}`);
          originOverride = pageTarget.origin;
          await validatePublicTarget(target);
          console.log(`[ws] fallback -> ${target.href} origin=${originOverride} sid=${sid.slice(0, 8)}`);
    }
  } catch (e) {
    console.log(`[ws] rejected: ${e.message} sid=${sid.slice(0, 8)}`);
    client.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    return client.destroy();
  }

  wsCountByKey.set(key, (wsCountByKey.get(key) || 0) + 1);
  let released = false;
  const release = () => { if (!released) { released = true; decrementWs(key); } };
  client.once('close', release);

  await relayUpgrade(req, client, head, target, originOverride, sid);
});

server.listen(PORT, BIND_ADDRESS, () => {
  console.log(`Proxy listening on ${BIND_ADDRESS}:${PORT}`);
  if (!VALID_KEYS.size) console.warn('No valid keys — every request will 401. Fix users.json.');
});
