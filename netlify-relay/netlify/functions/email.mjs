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
import net from "node:net";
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
  if (["/save", "/list", "/load"].includes(url.pathname))
    return legacySaveApi(url.pathname, body);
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
  path: ["/", "/email/send", "/email/verify", "/save/upload", "/save/list", "/save/download", "/save", "/list", "/load"],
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

// ---- 手机版兼容层（热更新把 cloudSaveGithub.relayUrl 指到本中转即互通）----
// 手机版旧协议：POST /save {inviteCode:identity,gameId,name,content:明文JSON}
//               POST /list {inviteCode,gameId} -> [{name,size}]
//               POST /load {inviteCode,gameId,name} -> 明文JSON
// 这里把明文按手机版同算法 AES-GCM 加密成 MIGULU1: 存进与插件相同的
// Blobs 目录 sha256(identity)/gameId，插件 /save/list 立刻能看到；
// 插件上传的密文手机版 /list /load 也能读。identity 本身是长随机串，
// 知道它才进得来（与旧 MQTT 通道同一信任模型）。
// 旧 MQTT retained 存档首次 /list 时自动迁移进 Blobs（密文原样搬，
// 同密钥同格式），迁移标记落盘后不再连 MQTT。
function saveKey(identity) {
  return crypto.createHash("sha256")
    .update("migulu-cloudsave:" + identity.trim().toUpperCase()).digest();
}
function encryptSave(identity, plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", saveKey(identity), iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return "MIGULU1:" + Buffer.concat([iv, ct, c.getAuthTag()]).toString("base64");
}
function decryptSave(identity, data) {
  const raw = Buffer.from(String(data).slice(8), "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", saveKey(identity), raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]).toString("utf8");
}
// 最小 MQTT 3.1.1 订阅客户端：收 retained 消息（旧手机版存档通道）
function mqttCollect(filter, waitMs = 4500) {
  const brokers = ["broker.emqx.io", "broker.hivemq.com", "test.mosquitto.org"];
  const attempt = (host) => new Promise((resolve, reject) => {
    const sock = net.connect(1883, host);
    const got = new Map();
    let buf = Buffer.alloc(0), done = false, timer = null, idle = null;
    const finish = (err) => {
      if (done) return; done = true;
      clearTimeout(timer); clearTimeout(idle);
      try { sock.destroy(); } catch {}
      err ? reject(err) : resolve(got);
    };
    timer = setTimeout(() => finish(got.size ? null : new Error("mqtt timeout")), waitMs);
    sock.on("error", (e) => finish(got.size ? null : e));
    const send = (type, payload) => {
      let n = payload.length; const head = [type];
      do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 128; head.push(b); } while (n > 0);
      sock.write(Buffer.concat([Buffer.from(head), payload]));
    };
    const str = (s) => { const b = Buffer.from(s); return Buffer.concat([Buffer.from([b.length >> 8, b.length & 255]), b]); };
    sock.on("connect", () => {
      const cid = "migulu-mig-" + Date.now().toString(36);
      send(0x10, Buffer.concat([str("MQTT"), Buffer.from([4, 2, 0, 60]), str(cid)]));
    });
    let subscribed = false;
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        let len = 0, mult = 1, i = 1, b;
        do { if (i >= buf.length) return; b = buf[i++]; len += (b & 127) * mult; mult *= 128; } while (b & 128);
        if (buf.length < i + len) return;
        const type = buf[0], body = buf.subarray(i, i + len);
        buf = buf.subarray(i + len);
        if ((type & 0xf0) === 0x20) { // CONNACK -> SUBSCRIBE
          if (body[1] !== 0) return finish(new Error("mqtt refused"));
          send(0x82, Buffer.concat([Buffer.from([0, 1]), str(filter), Buffer.from([1])]));
          subscribed = true;
          idle = setTimeout(() => finish(null), 2200);
        } else if ((type & 0xf0) === 0x30 && body.length > 2) { // PUBLISH
          const tl = (body[0] << 8) | body[1];
          const topic = body.subarray(2, 2 + tl).toString();
          const off = 2 + tl + (((type >> 1) & 3) > 0 ? 2 : 0);
          const payload = body.subarray(off).toString();
          if (payload) got.set(topic, payload); else got.delete(topic);
          clearTimeout(idle); idle = setTimeout(() => finish(null), 1500);
        }
      }
    });
  });
  return (async () => {
    let last;
    for (const h of brokers) {
      try { const g = await attempt(h); if (g.size) return g; last = new Error("empty"); }
      catch (e) { last = e; }
    }
    throw last || new Error("mqtt empty");
  })();
}
async function legacySaveApi(pathname, body) {
  const identity = String(body?.inviteCode || "").trim();
  const gameId = String(body?.gameId || "");
  if (!/^(EMAIL|ACCT)-[0-9A-Fa-f]{32,}$/.test(identity))
    return json({ error: "bad identity" }, 401);
  if (!SAVE_GAMES.includes(gameId)) return json({ error: "bad game" }, 400);
  const store = getStore({ name: "cloud-saves", consistency: "strong" });
  const dir = sha256(identity) + "/" + gameId;
  const indexKey = dir + "/index.json";
  const loadIndex = async () => {
    try { const v = await store.get(indexKey, { type: "json" }); return Array.isArray(v) ? v : []; }
    catch { return []; }
  };
  // 旧 MQTT 存档迁移（每账号每游戏只跑一次，失败下次重试）
  const migrate = async (items) => {
    const marker = dir + "/migrated.json";
    try { if (await store.get(marker, { type: "json" })) return items; } catch {}
    try {
      const inviteDir = sha256(identity.trim().toUpperCase());
      const got = await mqttCollect(`migulu/cloudsave/v1/${inviteDir}/${gameId}/#`);
      const names = new Set(items.map((i) => i.name));
      for (const [topic, payload] of got) {
        const name = topic.slice(topic.lastIndexOf("/") + 1);
        if (!name.endsWith(".json") || names.has(name)) continue;
        if (!payload.startsWith("MIGULU1:")) continue;
        try { decryptSave(identity, payload); } catch { continue; }
        await store.set(dir + "/" + name, payload);
        items.push({ name, savedAt: Date.now(), size: payload.length, legacy: true });
      }
      items.sort((a, b) => (b.savedAt || 0) - (a.savedAt || 0));
      await store.setJSON(indexKey, items.slice(0, SAVE_KEEP));
      await store.setJSON(marker, { at: Date.now(), count: got.size });
      return items.slice(0, SAVE_KEEP);
    } catch { return items; }
  };
  if (pathname === "/save") {
    const name = String(body?.name || "");
    if (!/^[\w.\-]+\.json$/.test(name)) return json({ error: "bad name" }, 400);
    const plain = typeof body?.content === "string" ? body.content : JSON.stringify(body?.content || {});
    if (!plain.includes('"gameId"') || plain.length > SAVE_MAX_BYTES)
      return json({ error: "bad data" }, 400);
    const data = encryptSave(identity, plain);
    const savedAt = Date.now();
    await store.set(dir + "/" + name, data);
    let items = (await loadIndex()).filter((i) => i.name !== name);
    items.unshift({ name, savedAt, size: data.length });
    const drop = items.splice(SAVE_KEEP);
    await store.setJSON(indexKey, items);
    for (const old of drop) { try { await store.delete(dir + "/" + old.name); } catch {} }
    return json({ ok: true, name, savedAt, size: data.length });
  }
  if (pathname === "/list") {
    const items = await migrate(await loadIndex());
    return json(items.map((i) => ({ name: i.name, size: i.size })));
  }
  // /load
  const want = String(body?.name || "latest.json");
  let items = await migrate(await loadIndex());
  let item = items.find((i) => i.name === want) || (want === "latest.json" ? items[0] : null);
  if (!item) return json({ error: "no save" }, 404);
  const data = await store.get(dir + "/" + item.name, { type: "text" }).catch(() => null);
  if (!data) return json({ error: "no save" }, 404);
  try {
    return new Response(decryptSave(identity, data),
      { headers: { "Content-Type": "application/json" } });
  } catch { return json({ error: "decrypt failed" }, 500); }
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
