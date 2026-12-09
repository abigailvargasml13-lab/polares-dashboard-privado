const { createHash, createHmac, timingSafeEqual } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const login = require('../private/login.cjs');
const dashboard = readFileSync(join(process.cwd(), 'private', 'dashboard.html'), 'utf8');

const COOKIE = '__Host-polares_session';
const SESSION_SECONDS = 8 * 60 * 60;
const cookieOptions = 'Path=/; HttpOnly; Secure; SameSite=Strict';

function equal(a, b) {
  const digest = value => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(a), digest(b));
}

function signature(expiration, username, password, secret) {
  return createHmac('sha256', secret)
    .update(JSON.stringify([expiration, username, password]))
    .digest('base64url');
}

function authenticated(req, username, password, secret) {
  const cookie = (req.headers.cookie || '').split(';').map(part => part.trim())
    .find(part => part.startsWith(COOKIE + '='));
  const [expiration, token] = (cookie?.slice(COOKIE.length + 1) || '').split('.');
  return /^\d{10}$/.test(expiration) && Number(expiration) > Date.now() / 1000 &&
    typeof token === 'string' && equal(token, signature(expiration, username, password, secret));
}

function redirect(res, location) {
  res.setHeader('Location', location);
  res.statusCode = 303;
  res.end();
}

function send(res, html, status = 200) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(html);
}

async function form(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return new URLSearchParams(req.body);
  }
  if (req.body) return new URLSearchParams(String(req.body));
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 4096) throw new Error('Formulario demasiado largo');
  }
  return new URLSearchParams(body);
}

module.exports = async (req, res) => {
  const { POLARES_USER: username, POLARES_PASSWORD: password, POLARES_SESSION_SECRET: secret } = process.env;
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  const configErrors = [
    !username?.trim() && 'POLARES_USER falta o está vacío.',
    !password?.trim() ? 'POLARES_PASSWORD falta o está vacía.' :
      password.length < 16 && 'POLARES_PASSWORD necesita al menos 16 caracteres.',
    !secret?.trim() ? 'POLARES_SESSION_SECRET falta o está vacío.' :
      secret.length < 32 && 'POLARES_SESSION_SECRET necesita al menos 32 caracteres.'
  ].filter(Boolean);
  if (configErrors.length) {
    res.statusCode = 503;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.end(['Configuración de acceso de Polares', ...configErrors].join('\n'));
  }

  if (req.method === 'GET' || req.method === 'HEAD') {
    if (authenticated(req, username, password, secret)) return send(res, dashboard);
    const logout = new URL(req.url, 'https://polares.invalid').searchParams.has('salida');
    return send(res, login.replace('<!-- STATUS -->', logout ? '<p role="status">Sesión cerrada.</p>' : ''));
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, HEAD, POST');
    return send(res, 'Método no permitido.', 405);
  }

  // Browsers set Sec-Fetch-Site against the visible URL, even behind a proxy.
  const fetchSite = req.headers['sec-fetch-site'];
  const origin = req.headers.origin;
  const sameOrigin = fetchSite !== undefined
    ? fetchSite === 'same-origin'
    : Boolean(req.headers.host && origin === 'https://' + req.headers.host);
  if (!sameOrigin) {
    return send(res, 'Abre la URL de Polares directamente y vuelve a enviar el formulario.', 403);
  }
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/x-www-form-urlencoded' ||
      Number(req.headers['content-length'] || 0) > 4096) {
    return send(res, 'El formulario de acceso llegó con un formato no válido.', 400);
  }

  let fields;
  try { fields = await form(req); }
  catch { return send(res, 'Formulario no válido.', 400); }

  if (fields.get('action') === 'logout') {
    res.setHeader('Set-Cookie', COOKIE + '=; Max-Age=0; ' + cookieOptions);
    return redirect(res, '/?salida=1');
  }

  const userMatches = equal(fields.get('username') || '', username);
  const passwordMatches = equal(fields.get('password') || '', password);
  if (!(userMatches && passwordMatches)) {
    return send(res, login.replace('<!-- STATUS -->', '<p role="alert">Usuario o contraseña incorrectos.</p>'), 401);
  }

  const expiration = String(Math.floor(Date.now() / 1000) + SESSION_SECONDS);
  const token = signature(expiration, username, password, secret);
  res.setHeader('Set-Cookie', COOKIE + '=' + expiration + '.' + token + '; Max-Age=' + SESSION_SECONDS + '; ' + cookieOptions);
  return redirect(res, '/');
};
