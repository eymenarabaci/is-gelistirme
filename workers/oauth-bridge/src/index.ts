/**
 * Hyperbee OAuth Bridge — Ücretsiz Cloudflare Worker (günde 100.000 istek ücretsiz)
 *
 * Görevleri:
 *  1) GitHub Device Flow proxy (/github/device/start, /github/device/poll) — CORS engeli olmadan tek tık GitHub bağlantısı
 *  2) Google Drive OAuth 2.0 (/google/start, /google/callback, /google/token) — non-sensitive `drive.file` kapsamı,
 *     refresh_token AES-GCM ile şifrelenir, 500 MB videolar bile doğrudan Google Drive API v3'e gider.
 */

export interface Env {
  BRIDGE_SECRET?: string;
  TOKEN_ENCRYPTION_KEY?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
}

function getBridgeSecret(env: Env): string {
  return (env.BRIDGE_SECRET || env.TOKEN_ENCRYPTION_KEY || '').trim();
}

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
    },
  });
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str: string): Uint8Array {
  let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesKey(secret: string): Promise<CryptoKey> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret));
  return crypto.subtle.importKey('raw', hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function encryptToken(plain: string, secret: string): Promise<string> {
  const key = await deriveAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain))
  );
  const combined = new Uint8Array(iv.length + cipher.length);
  combined.set(iv, 0);
  combined.set(cipher, iv.length);
  return toBase64Url(combined);
}

async function decryptToken(enc: string, secret: string): Promise<string> {
  const key = await deriveAesKey(secret);
  const combined = fromBase64Url(enc);
  const iv = combined.slice(0, 12);
  const cipher = combined.slice(12);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plain);
}

function callbackHtml(payload: Record<string, unknown>): Response {
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const html = `<!doctype html>
<html lang="tr">
<head><meta charset="utf-8"><title>Hyperbee OAuth</title>
<style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;background:#f8fafc;color:#0f172a;margin:0;padding:16px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:24px;max-width:420px;text-align:center;box-shadow:0 8px 24px rgba(15,23,42,.08)}h2{margin:0 0 8px;font-size:18px}p{margin:0;font-size:13px;color:#475569}</style>
</head>
<body>
<div class="card">
  <h2>${payload.ok ? 'Google Drive Bağlandı!' : 'Bağlantı Tamamlanamadı'}</h2>
  <p>${payload.ok ? 'Bu pencere otomatik kapanacak; uygulamaya dönebilirsiniz.' : String(payload.error || 'Lütfen tekrar deneyin.')}</p>
</div>
<script>
(function(){
  var data = ${safeJson};
  try { if (window.opener) window.opener.postMessage({ type: 'HYPERBEE_GOOGLE_OAUTH', payload: data }, '*'); } catch (e) {}
  setTimeout(function(){ try { window.close(); } catch (e) {} }, 1200);
})();
</script>
</body></html>`;
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/' || path === '/health') {
      return jsonResponse({
        ok: true,
        service: 'hyperbee-oauth-bridge',
        googleConfigured: Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && getBridgeSecret(env)),
        githubConfigured: Boolean(env.GITHUB_CLIENT_ID),
      });
    }

    // 1) GitHub Device Flow — Başlat
    if (path === '/github/device/start' && request.method === 'POST') {
      const body = (await request.json().catch(() => ({}))) as { clientId?: string; scope?: string };
      const clientId = (body.clientId || env.GITHUB_CLIENT_ID || '').trim();
      if (!clientId) {
        return jsonResponse({ ok: false, error: 'GitHub OAuth Client ID tanımlı değil (GITHUB_CLIENT_ID).' }, 400);
      }
      const formParams = new URLSearchParams({ client_id: clientId });
      // GitHub Apps (Iv...) kendi ayarlı izinlerini kullanır; yalnızca klasik OAuth App'lerde scope gönderilir.
      if (!clientId.startsWith('Iv')) {
        formParams.set('scope', body.scope || 'repo read:user');
      }
      const res = await fetch('https://github.com/login/device/code', {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formParams,
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok || !data.device_code) {
        const rawErr = String(data.error_description || data.error || 'GitHub kodu alınamadı.');
        const friendlyErr =
          data.error === 'unauthorized_client' || /device[_ ]flow/i.test(rawErr)
            ? 'GitHub uygulamanızda "Enable Device Flow" seçeneği kapalı. GitHub App ayarlarından "Enable Device Flow" kutucuğunu işaretleyip kaydedin.'
            : rawErr;
        return jsonResponse({ ok: false, error: friendlyErr }, 400);
      }
      return jsonResponse({ ok: true, ...data });
    }

    // 2) GitHub Device Flow — Onay Kontrolü (Poll)
    if (path === '/github/device/poll' && request.method === 'POST') {
      const body = (await request.json().catch(() => ({}))) as { clientId?: string; deviceCode?: string };
      const clientId = (body.clientId || env.GITHUB_CLIENT_ID || '').trim();
      const deviceCode = (body.deviceCode || '').trim();
      if (!clientId || !deviceCode) {
        return jsonResponse({ ok: false, error: 'clientId ve deviceCode zorunludur.' }, 400);
      }
      const res = await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: clientId,
          device_code: deviceCode,
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        }),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (data.access_token) {
        let login = '';
        try {
          const uRes = await fetch('https://api.github.com/user', {
            headers: {
              Authorization: `Bearer ${data.access_token}`,
              Accept: 'application/vnd.github+json',
              'User-Agent': 'hyperbee-oauth-bridge',
            },
          });
          if (uRes.ok) {
            const uData = (await uRes.json()) as { login?: string };
            login = uData.login || '';
          }
        } catch {}
        return jsonResponse({ ok: true, status: 'complete', access_token: data.access_token, user: login });
      }
      const err = String(data.error || '');
      if (err === 'authorization_pending' || err === 'slow_down') {
        return jsonResponse({ ok: true, status: 'pending', error: err });
      }
      return jsonResponse({ ok: false, status: 'error', error: String(data.error_description || err || 'Yetkilendirme başarısız.') }, 400);
    }

    // 3) Google Drive OAuth — Başlat (mevcut tüm Drive ekip/görev klasörleri dahil tam erişim)
    if (path === '/google/start' && request.method === 'GET') {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !getBridgeSecret(env)) {
        return callbackHtml({ ok: false, error: 'Worker üzerinde GOOGLE_CLIENT_ID / SECRET / BRIDGE_SECRET eksik.' });
      }
      const redirectUri = `${url.origin}/google/callback`;
      const state = url.searchParams.get('state') || 'hyperbee';
      const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      authUrl.searchParams.set('client_id', env.GOOGLE_CLIENT_ID);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/userinfo.email');
      authUrl.searchParams.set('access_type', 'offline');
      authUrl.searchParams.set('prompt', 'consent');
      authUrl.searchParams.set('state', state);
      return Response.redirect(authUrl.toString(), 302);
    }

    // 4) Google Drive OAuth — Callback
    if (path === '/google/callback' && request.method === 'GET') {
      const code = url.searchParams.get('code');
      const err = url.searchParams.get('error');
      if (err || !code) {
        return callbackHtml({ ok: false, error: err || 'Google yetkilendirme kodu gelmedi.' });
      }
      const bridgeSecret = getBridgeSecret(env);
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !bridgeSecret) {
        return callbackHtml({ ok: false, error: 'Worker gizli anahtarları eksik.' });
      }
      const redirectUri = `${url.origin}/google/callback`;
      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: redirectUri,
          grant_type: 'authorization_code',
        }),
      });
      const tokenData = (await tokenRes.json().catch(() => ({}))) as {
        access_token?: string;
        refresh_token?: string;
        error_description?: string;
        error?: string;
      };
      if (!tokenRes.ok || !tokenData.refresh_token) {
        return callbackHtml({
          ok: false,
          error: tokenData.error_description || tokenData.error || 'Refresh token alınamadı (Google hesabından izni kaldırıp tekrar deneyin).',
        });
      }
      let email = '';
      if (tokenData.access_token) {
        try {
          const infoRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
            headers: { Authorization: `Bearer ${tokenData.access_token}` },
          });
          if (infoRes.ok) {
            const info = (await infoRes.json()) as { email?: string };
            email = info.email || '';
          }
        } catch {}
      }
      const encryptedRefreshToken = await encryptToken(tokenData.refresh_token, bridgeSecret);
      return callbackHtml({
        ok: true,
        email,
        encryptedRefreshToken,
        accessToken: tokenData.access_token || '',
      });
    }

    // 5) Google Drive OAuth — Taze 1 saatlik Access Token üret
    if (path === '/google/token' && request.method === 'POST') {
      const bridgeSecret = getBridgeSecret(env);
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !bridgeSecret) {
        return jsonResponse({ ok: false, error: 'Worker Google OAuth gizli anahtarları tanımlı değil.' }, 500);
      }
      const body = (await request.json().catch(() => ({}))) as { encryptedRefreshToken?: string };
      if (!body.encryptedRefreshToken) {
        return jsonResponse({ ok: false, error: 'encryptedRefreshToken zorunludur.' }, 400);
      }
      try {
        const refreshToken = await decryptToken(body.encryptedRefreshToken, bridgeSecret);
        const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            refresh_token: refreshToken,
            grant_type: 'refresh_token',
          }),
        });
        const tokenData = (await tokenRes.json().catch(() => ({}))) as {
          access_token?: string;
          expires_in?: number;
          error_description?: string;
          error?: string;
        };
        if (!tokenRes.ok || !tokenData.access_token) {
          return jsonResponse({ ok: false, error: tokenData.error_description || tokenData.error || 'Token yenilenemedi.' }, 401);
        }
        return jsonResponse({
          ok: true,
          access_token: tokenData.access_token,
          expires_in: tokenData.expires_in || 3600,
        });
      } catch {
        return jsonResponse({ ok: false, error: 'Şifreli token çözülemedi.' }, 400);
      }
    }

    return jsonResponse({ ok: false, error: 'Bilinmeyen uç nokta.' }, 404);
  },
};
