// netlify/functions/api.mjs
// 站点后端：访问计数 / 留言板 / 注册登录
// 数据存 Netlify Blobs（键值存储），无需另外申请数据库，也无需手动配置环境变量
// （会话签名密钥会在首次使用时自动生成并保存在 Blobs 里）

import { getStore } from "@netlify/blobs";
import {
  randomBytes,
  scrypt as scryptCb,
  timingSafeEqual,
  createHmac,
  createHash,
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb);

// 所有 /api/* 的请求都交给这个函数
export const config = { path: "/api/*" };

const STORE_NAME = "web-data";
const SESSION_COOKIE = "session";
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000; // 7 天
const MAX_MESSAGES = 200;
const MAX_EMAIL = 254;
const MAX_PASSWORD = 200;

/* ---------------- 小工具 ---------------- */

const store = () => getStore({ name: STORE_NAME, consistency: "strong" });

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

const fail = (error, status = 400) => json({ ok: false, error }, status);

const nowIso = () => new Date().toISOString();

async function readJson(key) {
  const value = await store().get(key, { type: "json" });
  return value ?? null;
}

async function writeJson(key, value) {
  await store().set(key, JSON.stringify(value));
}

const str = (v) => (typeof v === "string" ? v : "");

/* ---------------- 会话密钥（自动生成） ---------------- */

let cachedSecret = null;

async function getSecret() {
  const fromEnv = process.env.SESSION_SECRET;
  if (typeof fromEnv === "string" && fromEnv.length >= 16) return fromEnv;
  if (cachedSecret) return cachedSecret;

  const s = store();
  let value = null;
  try {
    value = await s.get("session-secret", { type: "text" });
  } catch (err) {
    console.error("[getSecret] 读取失败", err);
  }

  if (!value) {
    const fresh = randomBytes(32).toString("hex");
    try {
      await s.set("session-secret", fresh);
      // 再读一次：并发首次请求时以存储里的值为准，保证大家用同一个密钥
      const again = await s.get("session-secret", { type: "text" });
      value = again || fresh;
    } catch (err) {
      console.error("[getSecret] 写入失败", err);
      value = fresh;
    }
  }

  cachedSecret = value;
  return value;
}

/* ---------------- 口令与登录态 ---------------- */

function emailHash(email) {
  return createHash("sha256").update(email.trim().toLowerCase()).digest("hex");
}

function b64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function unb64url(text) {
  return Buffer.from(String(text).replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

async function makeToken(email) {
  const secret = await getSecret();
  const body = b64url(JSON.stringify({ email, exp: Date.now() + SESSION_TTL }));
  const sig = b64url(createHmac("sha256", secret).update(body).digest());
  return body + "." + sig;
}

async function readToken(token) {
  if (!token || !token.includes(".")) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const body = parts[0];
  const sig = parts[1];

  let secret;
  try {
    secret = await getSecret();
  } catch (err) {
    console.error("[readToken] 取密钥失败", err);
    return null;
  }

  const expected = b64url(createHmac("sha256", secret).update(body).digest());
  const a = Buffer.from(String(sig), "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return null;
  if (!timingSafeEqual(a, b)) return null;

  try {
    const payload = JSON.parse(unb64url(body).toString("utf8"));
    if (!payload || typeof payload.email !== "string") return null;
    if (typeof payload.exp !== "number" || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function cookieValue(req, name) {
  const raw = req.headers.get("cookie") || "";
  const chunks = raw.split(";");
  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i];
    const pos = chunk.indexOf("=");
    if (pos < 0) continue;
    if (chunk.slice(0, pos).trim() === name) {
      try {
        return decodeURIComponent(chunk.slice(pos + 1).trim());
      } catch {
        return null; // 畸形 cookie 当作未登录
      }
    }
  }
  return null;
}

async function currentUser(req) {
  return await readToken(cookieValue(req, SESSION_COOKIE));
}

function sessionCookie(token) {
  const maxAge = Math.floor(SESSION_TTL / 1000);
  return (
    SESSION_COOKIE + "=" + token + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + maxAge + "; Secure"
  );
}

function clearCookie() {
  return SESSION_COOKIE + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure";
}

async function readBody(req) {
  try {
    const data = await req.json();
    if (!data || typeof data !== "object" || Array.isArray(data)) return {};
    return data;
  } catch {
    return {};
  }
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

/* ---------------- 访问计数 ---------------- */

async function statsGet() {
  const doc = await readJson("stats");
  const views = doc && typeof doc.views === "number" ? doc.views : 0;
  return json({ ok: true, views });
}

async function statsBump() {
  const doc = (await readJson("stats")) || { views: 0 };
  const views = (typeof doc.views === "number" ? doc.views : 0) + 1;
  await writeJson("stats", { views, updatedAt: nowIso() });
  return json({ ok: true, views });
}

/* ---------------- 留言板 ---------------- */

async function messagesGet() {
  const doc = (await readJson("messages")) || { items: [] };
  const items = Array.isArray(doc.items) ? doc.items : [];
  return json({ ok: true, items: items.slice().reverse() });
}

async function messagesPost(req) {
  const body = await readBody(req);
  const text = str(body.text).trim();
  if (text.length < 1) return fail("留言内容不能为空");
  if (text.length > 500) return fail("留言最多 500 字");

  const me = await currentUser(req);
  let name = me ? me.email.split("@")[0] : str(body.name).trim();
  if (!name) name = "匿名访客";
  if (name.length > 20) name = name.slice(0, 20);

  const doc = (await readJson("messages")) || { items: [] };
  const items = Array.isArray(doc.items) ? doc.items : [];
  items.push({
    id: randomBytes(6).toString("hex"),
    name: name,
    text: text,
    at: nowIso(),
  });

  await writeJson("messages", { items: items.slice(-MAX_MESSAGES) });
  return json({ ok: true });
}

/* ---------------- 注册 / 登录 ---------------- */

async function signup(req) {
  const body = await readBody(req);
  const email = str(body.email).trim().toLowerCase();
  const password = body.password;

  if (email.length > MAX_EMAIL) return fail("邮箱太长");
  if (!EMAIL_RE.test(email)) return fail("邮箱格式不正确");
  if (typeof password !== "string" || password.length < 8) return fail("密码至少 8 位");
  if (password.length > MAX_PASSWORD) return fail("密码太长");

  const key = "user:" + emailHash(email);
  const exists = await readJson(key);
  if (exists) return fail("这个邮箱已经注册过了", 409);

  const salt = randomBytes(16).toString("hex");
  const hash = (await scrypt(password, salt, 64)).toString("hex");
  await writeJson(key, { email, salt, hash, createdAt: nowIso() });

  const token = await makeToken(email);
  return json({ ok: true, email }, 200, { "set-cookie": sessionCookie(token) });
}

async function login(req) {
  const body = await readBody(req);
  const email = str(body.email).trim().toLowerCase();
  const password = str(body.password);

  if (email.length > MAX_EMAIL || password.length > MAX_PASSWORD) {
    return fail("邮箱或密码不正确", 401);
  }

  const user = await readJson("user:" + emailHash(email));
  if (!user || typeof user.salt !== "string" || typeof user.hash !== "string") {
    return fail("邮箱或密码不正确", 401);
  }

  const attempt = Buffer.from((await scrypt(password, user.salt, 64)).toString("hex"), "utf8");
  const stored = Buffer.from(user.hash, "utf8");
  if (attempt.length !== stored.length) return fail("邮箱或密码不正确", 401);
  if (!timingSafeEqual(attempt, stored)) return fail("邮箱或密码不正确", 401);

  const token = await makeToken(user.email);
  return json({ ok: true, email: user.email }, 200, { "set-cookie": sessionCookie(token) });
}

async function me(req) {
  const payload = await currentUser(req);
  return json({ ok: true, user: payload ? { email: payload.email } : null });
}

function logout() {
  return json({ ok: true }, 200, { "set-cookie": clearCookie() });
}

/* ---------------- 路由 ---------------- */

export default async function handler(req) {
  try {
    let path = new URL(req.url).pathname;
    path = path
      .replace(/^\/\.netlify\/functions\/api(?=\/|$)/, "")
      .replace(/^\/api(?=\/|$)/, "");
    if (!path.startsWith("/")) path = "/" + path;
    path = path.replace(/\/+$/, "") || "/";

    const method = String(req.method || "GET").toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { allow: "GET, POST, OPTIONS" } });
    }

    if (path === "/stats") {
      if (method === "POST") return await statsBump();
      if (method === "GET") return await statsGet();
      return fail("不支持的请求方法", 405);
    }

    if (path === "/messages") {
      if (method === "GET") return await messagesGet();
      if (method === "POST") return await messagesPost(req);
      return fail("不支持的请求方法", 405);
    }

    if (path === "/auth/signup") {
      if (method !== "POST") return fail("不支持的请求方法", 405);
      return await signup(req);
    }
    if (path === "/auth/login") {
      if (method !== "POST") return fail("不支持的请求方法", 405);
      return await login(req);
    }
    if (path === "/auth/logout") {
      if (method !== "POST") return fail("不支持的请求方法", 405);
      return logout();
    }
    if (path === "/auth/me") {
      if (method !== "GET") return fail("不支持的请求方法", 405);
      return await me(req);
    }

    return fail("接口不存在", 404);
  } catch (err) {
    console.error("[api] 未处理异常", err);
    return json({ ok: false, error: "服务器内部错误，请查看 Netlify Functions 日志" }, 500);
  }
}
