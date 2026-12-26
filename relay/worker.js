// CGImporter 云存档中转（Cloudflare Worker）
// 邮箱验证码：POST /email/send {email}、/email/verify {email,code}；
//   发信走 QQ 邮箱 SMTP（smtp.qq.com:465 SSL，cloudflare:sockets 出站 TCP，
//   Workers 只禁 25 端口，465 可用）。Secrets：SMTP_USER（发信邮箱）、
//   SMTP_AUTH_CODE（QQ 邮箱 SMTP 授权码）、ACCOUNT_SECRET（账号身份派生密钥）。
//   授权码只在 Worker Secret 里，绝不进 APK、热配置、仓库明文或日志。
// 手机号验证码：POST /sms/send {phone}、/sms/verify {phone,code}；
//   Secrets 另加 SMS_WEBHOOK_URL、SMS_WEBHOOK_TOKEN（可选）。
// 存档：POST /save /list /load /claim；Secrets：GH_TOKEN=只给 migulu-cloudsave
//   私有仓 Contents 读写的 fine-grained PAT，INVITE_HASHES=邀请码 sha256 逗号分隔，
//   GITEE_TOKEN/GITEE_REPO 可选双存。账号身份串（ACCT-/PHONE-/EMAIL- 前缀，
//   由密码或服务端密钥派生、本身即凭据）也可作 inviteCode 字段存取自己的存档。
// 部署：wrangler deploy 后把 Worker 地址热更新填进 emailLogin.relayUrl
//   （及 cloudSaveGithub.relayUrl），不用再装新版。
// 限频说明：验证码/限频记录存 Cache API（按机房、尽力而为）；要强一致限频
//   再绑 KV 或 Durable Object，接口不用改。
import { connect } from "cloudflare:sockets";

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method !== "POST") return new Response("ok");
    const body = await req.json().catch(() => null);
    // 邮箱验证码登录（不用实名；发信 QQ 邮箱 SMTP，授权码只在 Secret）
    if (url.pathname === "/email/send" || url.pathname === "/email/verify") {
      const email = String(body?.email || "").replace(/[\s　]/g, "").toLowerCase();
      if (!/^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(email) || email.length > 254)
        return json({error:"bad email"},400);
      if (!env.SMTP_USER || !env.SMTP_AUTH_CODE || !env.ACCOUNT_SECRET)
        return json({error:"email channel not configured"},503);
      const key = new Request("https://email.local/" + await sha256(email));
      const codeHash = async code => sha256(env.ACCOUNT_SECRET + ":email:" + email + ":" + code);
      const load = async () => { const hit = await caches.default.match(key);
        return hit ? await hit.json().catch(() => null) : null; };
      const store = async rec => caches.default.put(key,
        new Response(JSON.stringify(rec), {headers:{"Cache-Control":"max-age=86400"}}));
      if (url.pathname === "/email/send") {
        const now = Date.now();
        // 同 IP 限次：1 小时最多 20 次发码
        const ip = req.headers.get("cf-connecting-ip") || "unknown";
        const ipKey = new Request("https://email-ip.local/" + await sha256(ip));
        const ipHit = await caches.default.match(ipKey);
        const ipRec = ipHit ? await ipHit.json().catch(() => null) : null;
        if (ipRec && now - ipRec.windowStart < 3600000 && ipRec.count >= 20)
          return json({error:"too frequent"},429);
        const rec = await load();
        if (rec && now - (rec.lastSent || 0) < 60000)
          return json({error:"too frequent"},429);
        const dayWindow = rec && now - (rec.windowStart || 0) < 86400000;
        if (dayWindow && (rec.sentCount || 0) >= 10)
          return json({error:"too frequent"},429);
        const code = String(Math.floor(100000 + Math.random() * 900000));
        // 验证码只存哈希、10 分钟有效、一次性；明文只进邮件不落盘不进日志
        await store({h: await codeHash(code), exp: now + 600000, attempts: 0,
          lastSent: now, windowStart: dayWindow ? rec.windowStart : now,
          sentCount: (dayWindow ? (rec.sentCount || 0) : 0) + 1});
        await caches.default.put(ipKey, new Response(JSON.stringify(
          ipRec && now - ipRec.windowStart < 3600000
            ? {windowStart: ipRec.windowStart, count: ipRec.count + 1}
            : {windowStart: now, count: 1}),
          {headers:{"Cache-Control":"max-age=3600"}}));
        try { await smtpSend(env, email, code); }
        catch (e) {
          const r2 = await load(); if (r2) { r2.h = null; await store(r2); }
          // detail 只含 SMTP 阶段名+返回码（如 "smtp auth-code 535"），
          // 绝不含授权码/账号；非预期错误一律归一化，不回显原文。
          const m = String(e && e.message || "").match(
            /^smtp (greeting|ehlo|auth|auth-user|auth-code|mail|rcpt|data|body|quit|connect) (\d{3}|closed|timeout)$/);
          return json({error:"email send failed",
            detail: m ? m[0] : "smtp unknown"},502);
        }
        return json({ok:true});
      }
      const rec = await load();
      if (!rec || !rec.h || Date.now() > rec.exp) return json({error:"code expired"},400);
      if ((rec.attempts || 0) >= 5) { rec.h = null; await store(rec);
        return json({error:"bad code"},400); }
      if (rec.h !== await codeHash(String(body.code || "").trim())) {
        rec.attempts = (rec.attempts || 0) + 1; await store(rec);
        return json({error:"bad code"},400);
      }
      rec.h = null; await store(rec); // 一次性：验过即作废，保留限频记录
      const identity = "EMAIL-" +
        (await sha256(env.ACCOUNT_SECRET + ":identity:email:" + email)).toUpperCase();
      return json({ok:true, identity});
    }
    // 手机号验证码登录（不用 QQ 互联/成年实名开应用；发短信走服务商 webhook）
    if (url.pathname === "/sms/send" || url.pathname === "/sms/verify") {
      const phone = String(body?.phone||"").replace(/[\s-]/g,"").replace(/^\+?86(?=1\d{10}$)/,"");
      if (!/^1[3-9]\d{9}$/.test(phone)) return json({error:"bad phone"},400);
      if (!env.SMS_WEBHOOK_URL || !env.ACCOUNT_SECRET)
        return json({error:"sms channel not configured"},503);
      const codeHash = async code => sha256(env.ACCOUNT_SECRET+":"+phone+":"+code);
      if (url.pathname === "/sms/send") {
        const code = String(Math.floor(100000+Math.random()*900000));
        await caches.default.put(new Request("https://sms.local/"+phone),
          new Response(JSON.stringify({h:await codeHash(code),exp:Date.now()+300000}),
            {headers:{"Cache-Control":"max-age=300"}}));
        const r = await fetch(env.SMS_WEBHOOK_URL,{method:"POST",
          headers:{"Content-Type":"application/json",
            ...(env.SMS_WEBHOOK_TOKEN?{Authorization:"Bearer "+env.SMS_WEBHOOK_TOKEN}:{})},
          body:JSON.stringify({phone,code})});
        return r.ok ? json({ok:true}) : json({error:"sms send failed"},502);
      }
      const hit = await caches.default.match(new Request("https://sms.local/"+phone));
      if (!hit) return json({error:"code expired"},400);
      const rec = await hit.json();
      if (Date.now() > rec.exp || rec.h !== await codeHash(String(body.code||"")))
        return json({error:"bad code"},400);
      await caches.default.delete(new Request("https://sms.local/"+phone));
      const identity = "PHONE-" + (await sha256(env.ACCOUNT_SECRET+":identity:"+phone)).toUpperCase();
      return json({ok:true,identity});
    }
    if (!body || !body.inviteCode) return json({error:"bad request"},400);
    const credential = String(body.inviteCode).trim();
    const hash = await sha256(credential.toUpperCase());
    const allowed = (env.INVITE_HASHES||"").split(",").map(s=>s.trim());
    // 账号身份串本身即凭据（密码/服务端密钥派生，猜不出来），可存取自己的存档；
    // /claim 一次性激活仍只认邀请码。
    const isAccount = /^(ACCT|PHONE|EMAIL)-[0-9A-F]{32,}$/.test(credential);
    if (!allowed.includes(hash) && !(isAccount && url.pathname !== "/claim"))
      return json({error:"invite code invalid"},403);
    if (url.pathname !== "/claim" && !/^[a-z0-9]+$/.test(body.gameId||"")) return json({error:"bad game"},400);
    const repo = env.GH_REPO || "hdhdhdhdh1551/migulu-cloudsave";
    const gh = (m,path,payload)=>fetch(`https://api.github.com/repos/${repo}/contents/${path}`,{
      method:m,headers:{Authorization:`Bearer ${env.GH_TOKEN}`,Accept:"application/vnd.github+json","User-Agent":"cgimporter-relay"},
      body:payload?JSON.stringify(payload):undefined});
    const claimPath = `claims/${hash}.json`;
    const claimCur = await gh("GET", claimPath);
    if (claimCur.ok) {
      const d = await claimCur.json();
      const claim = JSON.parse(decodeURIComponent(escape(atob(d.content.replace(/\n/g,"")))));
      if (body.deviceId && claim.deviceId && claim.deviceId !== body.deviceId)
        return json({error:"code already used"},403);
      if (url.pathname === "/claim") return json({ok:true,already:true});
    } else if (url.pathname === "/claim") {
      const content = btoa(unescape(encodeURIComponent(JSON.stringify(
        {deviceId: body.deviceId||"", claimedAt: Date.now()}))));
      const r = await gh("PUT", claimPath, {message:"claim invite code", content});
      return r.ok ? json({ok:true}) : json({error:"claim failed"},502);
    }
    if (url.pathname === "/save") {
      const content = btoa(unescape(encodeURIComponent(JSON.stringify(body.content))));
      const names = ["latest.json", (body.name||"save.json").replace(/[^A-Za-z0-9_.-]/g,"")];
      let ghOk=false, giteeOk=false;
      for (const name of names) {
        const path = `saves/${hash}/${body.gameId}/${name}`;
        let sha; const cur = await gh("GET",path);
        if (cur.ok) sha = (await cur.json()).sha;
        const r = await gh("PUT",path,{message:`cloudsave ${body.gameId}`,content,...(sha?{sha}:{})});
        ghOk = r.ok;
        if (env.GITEE_TOKEN) {
          const gr = env.GITEE_REPO || "dengwoshuagemeigulu/migulu-cloudsave";
          const api = `https://gitee.com/api/v5/repos/${gr}/contents/${path}`;
          let gsha; const gcur = await fetch(`${api}?access_token=${env.GITEE_TOKEN}`);
          if (gcur.ok) gsha = (await gcur.json()).sha;
          const gr2 = await fetch(api,{method:gsha?"PUT":"POST",headers:{"Content-Type":"application/json"},
            body:JSON.stringify({access_token:env.GITEE_TOKEN,content,message:`cloudsave ${body.gameId}`,...(gsha?{sha:gsha}:{})})});
          giteeOk = gr2.ok;
        }
      }
      if (!ghOk && !giteeOk) return json({error:"both failed"},502);
      return json({ok:true,github:ghOk,gitee:giteeOk});
    }
    if (url.pathname === "/list") {
      const r = await gh("GET",`saves/${hash}/${body.gameId}`);
      if (!r.ok) return json({items:[]});
      const arr = await r.json();
      return json({items: arr.filter(x=>x.type==="file").map(x=>({name:x.name,size:x.size}))});
    }
    if (url.pathname === "/load") {
      const name = (body.name||"latest.json").replace(/[^A-Za-z0-9_.-]/g,"");
      const r = await gh("GET",`saves/${hash}/${body.gameId}/${name}`);
      if (!r.ok) return json({error:"no save"},404);
      const d = await r.json();
      return new Response(decodeURIComponent(escape(atob(d.content.replace(/\n/g,"")))),
        {headers:{"Content-Type":"application/json"}});
    }
    return json({error:"not found"},404);
  }
};

// QQ 邮箱 SMTP（465 隐式 TLS）：最小客户端，AUTH LOGIN + 授权码。
// SMTP_USER/SMTP_AUTH_CODE 只从 env Secret 读，不写日志、不回显。
async function smtpSend(env, to, code) {
  const host = env.SMTP_HOST || "smtp.qq.com";
  const port = Number(env.SMTP_PORT || 465);
  const socket = connect({hostname: host, port},
    {secureTransport: "on", allowHalfOpen: false});
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  const enc = new TextEncoder(), dec = new TextDecoder();
  let buf = "", stage = "connect";
  async function readReply() {
    for (;;) {
      const lines = buf.split("\r\n");
      for (let i = 0; i < lines.length - 1; i++) {
        const m = lines[i].match(/^(\d{3})([ ])/);
        if (m) { buf = lines.slice(i + 1).join("\r\n"); return Number(m[1]); }
      }
      const {value, done} = await reader.read();
      if (done) throw new Error("smtp " + stage + " closed");
      buf += dec.decode(value, {stream: true});
    }
  }
  async function cmd(line, expect, name) {
    stage = name;
    if (line) await writer.write(enc.encode(line + "\r\n"));
    const c = await readReply();
    if (expect && !expect.includes(c))
      throw new Error("smtp " + stage + " " + c);
    return c;
  }
  const work = (async () => {
    await cmd(null, [220], "greeting");
    await cmd("EHLO cgimporter.local", [250], "ehlo");
    await cmd("AUTH LOGIN", [334], "auth");
    await cmd(btoa(env.SMTP_USER), [334], "auth-user");
    await cmd(btoa(env.SMTP_AUTH_CODE), [235], "auth-code");
    await cmd("MAIL FROM:<" + env.SMTP_USER + ">", [250], "mail");
    await cmd("RCPT TO:<" + to + ">", [250, 251], "rcpt");
    await cmd("DATA", [354], "data");
    const subject = "=?UTF-8?B?" +
      btoa(unescape(encodeURIComponent("CGImporter 云存档验证码"))) + "?=";
    const text = "你的 CGImporter 云存档验证码是：" + code +
      "\r\n10 分钟内有效，不要告诉任何人。不是你本人操作就忽略这封邮件。";
    const msg = "From: CGImporter <" + env.SMTP_USER + ">\r\nTo: <" + to +
      ">\r\nSubject: " + subject +
      "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" +
      text.replace(/\r\n\./g, "\r\n..") + "\r\n.";
    await cmd(msg, [250], "body");
    try { await cmd("QUIT", [221], "quit"); } catch (e) {}
  })();
  try {
    await Promise.race([work,
      new Promise((_, rej) => setTimeout(
        () => rej(new Error("smtp " + stage + " timeout")), 20000))]);
  } finally {
    try { await writer.close(); } catch (e) {}
    try { socket.close(); } catch (e) {}
  }
}
const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{"Content-Type":"application/json"}});
async function sha256(s){const h=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,"0")).join("");}
