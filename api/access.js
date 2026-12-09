const { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const login = require('../private/login.cjs');
const dashboard = readFileSync(join(process.cwd(), 'private', 'dashboard.html'), 'utf8');

const COOKIE = '__Host-polares_session';
const LOGIN_COOKIE = '__Host-polares_login';
const VERSION = 'Acceso Polares v3';
let signingKey;
let signingInputs;
const SESSION_SECONDS = 8 * 60 * 60;
const cookieOptions = 'Path=/; HttpOnly; Secure; SameSite=Strict';

function equal(a, b) {
  const digest = value => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(a), digest(b));
}

function sessionKey(username, password, secret) {
  const inputs = JSON.stringify([username, password, secret || '']);
  if (inputs !== signingInputs) {
    signingKey = scryptSync(inputs, 'polares-dashboard-session-v3', 32);
    signingInputs = inputs;
  }
  return signingKey;
}

function signature(expiration, key) {
  return createHmac('sha256', key).update('session:' + expiration).digest('base64url');
}

function requestCookie(req, name) {
  return (req.headers.cookie || '').split(';').map(part => part.trim())
    .find(part => part.startsWith(name + '='))?.slice(name.length + 1) || '';
}

function authenticated(req, key) {
  const [expiration, token] = requestCookie(req, COOKIE).split('.');
  return /^\d{10}$/.test(expiration) && Number(expiration) > Date.now() / 1000 &&
    typeof token === 'string' && equal(token, signature(expiration, key));
}

function loginPage(res, message = '', status = 200) {
  const nonce = randomBytes(32).toString('hex');
  res.setHeader('Set-Cookie', LOGIN_COOKIE + '=' + nonce + '; Max-Age=600; ' + cookieOptions);
  return send(res, login
    .replace('<!-- STATUS -->', message)
    .replace('<form method="post" action="/">', '<form method="post" action="/"><input type="hidden" name="loginToken" value="' + nonce + '">')
    .replace('</section>', '<p><small>' + VERSION + '</small></p></section>'), status);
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
  res.setHeader('X-Polares-Access-Version', '3');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  const configErrors = [
    !username?.trim() && 'POLARES_USER falta o está vacío.',
    !password?.trim() ? 'POLARES_PASSWORD falta o está vacía.' :
      password.length < 16 && 'POLARES_PASSWORD necesita al menos 16 caracteres.'
  ].filter(Boolean);
  if (configErrors.length) {
    res.statusCode = 503;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.end(['Configuración de acceso de Polares', ...configErrors].join('\n'));
  }

  const key = sessionKey(username, password, secret);
  if (req.method === 'GET' || req.method === 'HEAD') {
    if (authenticated(req, key)) return send(res, dashboard);
    const logout = new URL(req.url, 'https://polares.invalid').searchParams.has('salida');
    return loginPage(res, logout ? '<p role="status">Sesión cerrada.</p>' : '');
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, HEAD, POST');
    return send(res, 'Método no permitido.', 405);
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
    const fetchSite = req.headers['sec-fetch-site'];
    const sameOrigin = fetchSite === 'same-origin' ||
      (fetchSite === undefined && req.headers.host && req.headers.origin === 'https://' + req.headers.host);
    if (!sameOrigin) return send(res, 'Abre la URL de Polares directamente para cerrar sesión.', 403);
    res.setHeader('Set-Cookie', COOKIE + '=; Max-Age=0; ' + cookieOptions);
    return redirect(res, '/?salida=1');
  }

  const tokenFromPage = fields.get('loginToken') || '';
  const tokenFromCookie = requestCookie(req, LOGIN_COOKIE);
  if (!/^[a-f0-9]{64}$/.test(tokenFromCookie) || !equal(tokenFromPage, tokenFromCookie)) {
    return loginPage(res, '<p role="alert">El formulario venció o las cookies están bloqueadas. Vuelve a ingresar tus datos.</p>', 403);
  }
  const userMatches = equal(fields.get('username') || '', username);
  const passwordMatches = equal(fields.get('password') || '', password);
  if (!(userMatches && passwordMatches)) {
    return loginPage(res, '<p role="alert">Usuario o contraseña incorrectos.</p>', 401);
  }

  const expiration = String(Math.floor(Date.now() / 1000) + SESSION_SECONDS);
  const token = signature(expiration, key);
  res.setHeader('Set-Cookie', [COOKIE + '=' + expiration + '.' + token + '; Max-Age=' + SESSION_SECONDS + '; ' + cookieOptions, LOGIN_COOKIE + '=; Max-Age=0; ' + cookieOptions]);
  return redirect(res, '/');
};
