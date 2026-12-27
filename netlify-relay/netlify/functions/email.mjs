// CGImporter 云存档邮箱验证码中转（Netlify Functions 版）
// 接口与 Cloudflare Worker 版完全一致，App 不用改，只热更新 relayUrl：
//   POST /email/send   {email}       -> {ok:true}
//   POST /email/verify {email,code}  -> {ok:true, identity:"EMAIL-..."}
//   POST /save/upload  {email,identity,gameId,data} -> {ok:true,name,savedAt,size}
//   POST /save/list    {email,identity,gameId}      -> {ok:true,items:[{name,savedAt,size}]}
//   POST /save/download{email,identity,gameId,name?}-> {ok:true,name,savedAt,data}
//   GET  /                           -> ok（连通性测试）
// /save/* 鉴权：服务端用 ACCOUNT_SECRET 对 email 重算 identity 并与提交值
// 常量时间比对，光知道邮箱拿不到 identity（要先过验证码）进不来。
// 存档 data 是客户端 AES-GCM 密文（MIGULU1: 前缀，与手机版同格式），
// 服务端只存密文（Netlify Blobs "cloud-saves"），按 sha256(identity)/gameId 隔离。
// 环境变量（Netlify 控制台 Site settings -> Environment variables，只填控制台，
// 绝不进仓库/APK/热配置/聊天）：
//   SMTP_USER      发信 QQ 邮箱（数字别名那个，英文别名认证会 535）
//   SMTP_AUTH_CODE QQ 邮箱 SMTP 授权码
//   ACCOUNT_SECRET 账号身份派生密钥。重要：必须与 Cloudflare 版同一个值，
//                  换值等于所有邮箱账号身份变化、旧云存档找不回。
// 验证码只存哈希（Netlify Blobs），10 分钟有效、一次性、5 次错作废；
// 限频：同邮箱 60 秒 1 次、24 小时最多 10 次；同 IP 1 小时最多 20 次。
// 发信：原生 tls 连 smtp.qq.com:465 隐式 TLS，AUTH LOGIN + 授权码，
// 不依赖 nodemailer。错误 detail 只含 SMTP 阶段名+返回码，不含账号/授权码。
import tls from "node:tls";
import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";

const json = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "Content-Type": "application/json" },
  });
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

export default async (req, context) => {
  const url = new URL(req.url);
  if (req.method !== "POST") return new Response("ok");
  const body = await req.json().catch(() => null);
  if (url.pathname.startsWith("/save/")) return saveApi(url.pathname, body);
  const action = url.pathname.endsWith("/verify") ? "verify" : "send";

  const email = String(body?.email || "").replace(/[\s　]/g, "").toLowerCase();
  if (!/^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(email) || email.length > 254)
    return json({ error: "bad email" }, 400);

  const env = process.env;
  if (!env.SMTP_USER || !env.SMTP_AUTH_CODE || !env.ACCOUNT_SECRET)
    return json({ error: "email channel not configured" }, 503);

  // 强一致：默认最终一致时更新要 60 秒才传播，刚发的验证码校验会读到旧哈希报不对
  const store = getStore({ name: "email-codes", consistency: "strong" });
  const key = "email/" + sha256(email);
  const codeHash = (code) =>
    sha256(env.ACCOUNT_SECRET + ":email:" + email + ":" + code);
  const load = async () => {
    try {
      return await store.get(key, { type: "json" });
    } catch {
      return null;
    }
  };
  const save = (rec) => store.setJSON(key, rec);

  if (action === "send") {
    const now = Date.now();
    // 同 IP 限次：1 小时最多 20 次发码
    const ip =
      context?.ip ||
      req.headers.get("x-nf-client-connection-ip") ||
      req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
      "unknown";
    const ipKey = "ip/" + sha256(ip);
    let ipRec = null;
    try {
      ipRec = await store.get(ipKey, { type: "json" });
    } catch {}
    if (ipRec && now - ipRec.windowStart < 3600000 && ipRec.count >= 20)
      return json({ error: "too frequent" }, 429);

    const rec = await load();
    if (rec && now - (rec.lastSent || 0) < 60000)
      return json({ error: "too frequent" }, 429);
    const dayWindow = rec && now - (rec.windowStart || 0) < 86400000;
    if (dayWindow && (rec.sentCount || 0) >= 10)
      return json({ error: "too frequent" }, 429);

    const code = String(crypto.randomInt(100000, 1000000));
    // 验证码只存哈希、10 分钟有效、一次性；明文只进邮件不落盘不进日志
    await save({
      h: codeHash(code),
      exp: now + 600000,
      attempts: 0,
      lastSent: now,
      windowStart: dayWindow ? rec.windowStart : now,
      sentCount: (dayWindow ? rec.sentCount || 0 : 0) + 1,
    });
    await store.setJSON(
      ipKey,
      ipRec && now - ipRec.windowStart < 3600000
        ? { windowStart: ipRec.windowStart, count: ipRec.count + 1 }
        : { windowStart: now, count: 1 }
    );
    try {
      await smtpSend(env, email, code);
    } catch (e) {
      const r2 = await load();
      if (r2) {
        r2.h = null;
        await save(r2);
      }
      const m = String((e && e.message) || "").match(
        /^smtp (greeting|ehlo|auth|auth-user|auth-code|mail|rcpt|data|body|quit|connect) (\d{3}|closed|timeout)$/
      );
      return json(
        { error: "email send failed", detail: m ? m[0] : "smtp unknown" },
        502
      );
    }
    return json({ ok: true });
  }

  // verify
  const rec = await load();
  if (!rec || !rec.h || Date.now() > rec.exp)
    return json({ error: "code expired" }, 400);
  if ((rec.attempts || 0) >= 5) {
    rec.h = null;
    await save(rec);
    return json({ error: "bad code" }, 400);
  }
  const given = codeHash(String(body?.code || "").trim());
  const a = Buffer.from(rec.h);
  const b = Buffer.from(given);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    rec.attempts = (rec.attempts || 0) + 1;
    await save(rec);
    return json({ error: "bad code" }, 400);
  }
  rec.h = null;
  await save(rec); // 一次性：验过即作废，保留限频记录
  const identity =
    "EMAIL-" +
    sha256(env.ACCOUNT_SECRET + ":identity:email:" + email).toUpperCase();
  return json({ ok: true, identity });
};

// 路径：/email/send、/email/verify、/save/upload、/save/list、/save/download，
// 根路径作连通性测试。
export const config = {
  path: ["/", "/email/send", "/email/verify", "/save/upload", "/save/list", "/save/download"],
};

// ---- 云存档存储（AB 插件 / 手机版共用，密文落 Netlify Blobs）----
const SAVE_GAMES = ["amakano3", "cafestella", "hamidashi", "riddlejoker", "shinaiyuri", "subahibi"];
const SAVE_MAX_BYTES = 2 * 1024 * 1024; // 密文上限，正常存档远小于此
const SAVE_KEEP = 20; // 每款游戏每账号保留最近 20 份，超了删最旧

async function saveApi(pathname, body) {
  const env = process.env;
  if (!env.ACCOUNT_SECRET) return json({ error: "not configured" }, 503);
  const email = String(body?.email || "").replace(/[\s　]/g, "").toLowerCase();
  if (!/^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(email) || email.length > 254)
    return json({ error: "bad email" }, 400);
  // identity 必须与服务端对该邮箱派生的值一致（验码登录后才拿得到）
  const expect =
    "EMAIL-" + sha256(env.ACCOUNT_SECRET + ":identity:email:" + email).toUpperCase();
  const given = String(body?.identity || "");
  const a = Buffer.from(expect);
  const b = Buffer.from(given);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
    return json({ error: "bad identity" }, 401);
  const gameId = String(body?.gameId || "");
  if (!SAVE_GAMES.includes(gameId)) return json({ error: "bad game" }, 400);

  const store = getStore({ name: "cloud-saves", consistency: "strong" });
  const dir = sha256(expect) + "/" + gameId;
  const indexKey = dir + "/index.json";
  const loadIndex = async () => {
    try {
      const v = await store.get(indexKey, { type: "json" });
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  };

  if (pathname === "/save/upload") {
    const data = String(body?.data || "");
    if (!data.startsWith("MIGULU1:") || data.length > SAVE_MAX_BYTES)
      return json({ error: "bad data" }, 400);
    const savedAt = Date.now();
    const name = "save-" + savedAt + ".json";
    await store.set(dir + "/" + name, data);
    const items = await loadIndex();
    items.unshift({ name, savedAt, size: data.length });
    const drop = items.splice(SAVE_KEEP);
    await store.setJSON(indexKey, items);
    for (const old of drop) {
      try { await store.delete(dir + "/" + old.name); } catch {}
    }
    return json({ ok: true, name, savedAt, size: data.length });
  }

  if (pathname === "/save/list") {
    return json({ ok: true, items: await loadIndex() });
  }

  if (pathname === "/save/download") {
    const items = await loadIndex();
    if (!items.length) return json({ error: "no save" }, 404);
    const want = String(body?.name || "");
    const item = want ? items.find((i) => i.name === want) : items[0];
    if (!item) return json({ error: "no save" }, 404);
    const data = await store.get(dir + "/" + item.name, { type: "text" }).catch(() => null);
    if (!data) return json({ error: "no save" }, 404);
    return json({ ok: true, name: item.name, savedAt: item.savedAt, data });
  }

  return json({ error: "bad path" }, 404);
}

// QQ 邮箱 SMTP（465 隐式 TLS）：最小客户端，AUTH LOGIN + 授权码。
// SMTP_USER/SMTP_AUTH_CODE 只从环境变量读，不写日志、不回显。
function smtpSend(env, to, code) {
  const host = env.SMTP_HOST || "smtp.qq.com";
  const port = Number(env.SMTP_PORT || 465);
  return new Promise((resolve, reject) => {
    let stage = "connect";
    let buf = "";
    let settled = false;
    const socket = tls.connect(
      { host, port, servername: host },
      () => {}
    );
    socket.setEncoding("utf8");
    const timer = setTimeout(() => fail(new Error("smtp " + stage + " timeout")), 20000);
    function fail(e) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {}
      reject(e);
    }
    function done() {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.end(); } catch {}
      resolve();
    }
    socket.on("error", () => fail(new Error("smtp " + stage + " closed")));
    socket.on("close", () => {
      if (!settled && stage !== "quit")
        fail(new Error("smtp " + stage + " closed"));
    });

    // 串行命令队列：每步等服务器回复码符合预期再走下一步
    const subject =
      "=?UTF-8?B?" +
      Buffer.from("CGImporter 云存档验证码", "utf8").toString("base64") +
      "?=";
    const text =
      "你的 CGImporter 云存档验证码是：" + code +
      "\r\n10 分钟内有效，不要告诉任何人。不是你本人操作就忽略这封邮件。";
    const msg =
      "From: CGImporter <" + env.SMTP_USER + ">\r\nTo: <" + to +
      ">\r\nSubject: " + subject +
      "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" +
      text.replace(/\r\n\./g, "\r\n..") + "\r\n.";
    const steps = [
      [null, [220], "greeting"],
      ["EHLO cgimporter.local", [250], "ehlo"],
      ["AUTH LOGIN", [334], "auth"],
      [Buffer.from(env.SMTP_USER).toString("base64"), [334], "auth-user"],
      [Buffer.from(env.SMTP_AUTH_CODE).toString("base64"), [235], "auth-code"],
      ["MAIL FROM:<" + env.SMTP_USER + ">", [250], "mail"],
      ["RCPT TO:<" + to + ">", [250, 251], "rcpt"],
      ["DATA", [354], "data"],
      [msg, [250], "body"],
      ["QUIT", [221], "quit"],
    ];
    let i = 0;
    function advance(replyCode) {
      const step = steps[i];
      if (!step) return done();
      const [line, expect, name] = step;
      if (replyCode !== null) {
        // replyCode 是上一步（steps[i-1]）的回复，在发送本步前校验
        const prev = steps[i - 1];
        if (prev && !prev[1].includes(replyCode)) {
          stage = prev[2];
          return fail(new Error("smtp " + stage + " " + replyCode));
        }
      }
      stage = name;
      i++;
      if (line) socket.write(line + "\r\n");
      if (name === "quit") {
        // QUIT 回复不强等，发出即算成功（与 Worker 版一致）
        setTimeout(done, 300);
      }
    }
    socket.on("data", (chunk) => {
      buf += chunk;
      for (;;) {
        const lines = buf.split("\r\n");
        let consumed = false;
        for (let j = 0; j < lines.length - 1; j++) {
          const m = lines[j].match(/^(\d{3})([ ])/);
          if (m) {
            buf = lines.slice(j + 1).join("\r\n");
            consumed = true;
            advance(Number(m[1]));
            break;
          }
        }
        if (!consumed) break;
        if (settled) break;
      }
    });
    // 第一步 greeting 不发送、只等 220：i 先指向 greeting 并等回复校验
    stage = "greeting";
    i = 1;
  });
}
