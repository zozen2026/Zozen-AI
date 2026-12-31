const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

const TTL_SECONDS = 4 * 24 * 60 * 60; // 4 أيام

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS }
  });
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  const hexSalt = [...salt].map((b) => b.toString(16).padStart(2, "0")).join("");
  const hexHash = [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hexSalt}:${hexHash}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, hashHex] = String(stored || "").split(":");
  if (!saltHex || !hashHex) return false;
  const computed = await hashPassword(password, saltHex);
  return computed.split(":")[1] === hashHex;
}

async function getSessionUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  const sessionRaw = await env.ZOZEN_KV.get(`session:${token}`);
  if (!sessionRaw) return null;
  try {
    return JSON.parse(sessionRaw);
  } catch {
    return null;
  }
}

function pruneExpiredMessages(messages) {
  const now = Date.now();
  return (Array.isArray(messages) ? messages : []).filter((m) => {
    const exp = Date.parse(m?.expires_at || "");
    return Number.isFinite(exp) ? exp > now : true;
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (!env.ZOZEN_KV) {
      return jsonRes({ error: "Missing ZOZEN_KV binding in Worker." }, 500);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // إنشاء حساب
      if (request.method === "POST" && path === "/api/auth/register") {
        const { email, password, displayName } = await request.json();
        const cleanEmail = String(email || "").trim().toLowerCase();
        if (!cleanEmail || String(password || "").length < 6) {
          return jsonRes({ error: "بريد إلكتروني صحيح وكلمة مرور 6 أحرف أو أكثر." }, 400);
        }
        const userKey = `user:${cleanEmail}`;
        if (await env.ZOZEN_KV.get(userKey)) {
          return jsonRes({ error: "هذا الحساب مسجل مسبقاً." }, 409);
        }
        const user = {
          id: crypto.randomUUID(),
          email: cleanEmail,
          displayName: String(displayName || cleanEmail.split("@")[0]).slice(0, 40),
          passwordHash: await hashPassword(password),
          createdAt: new Date().toISOString()
        };
        await env.ZOZEN_KV.put(userKey, JSON.stringify(user));

        const token = crypto.randomUUID();
        await env.ZOZEN_KV.put(
          `session:${token}`,
          JSON.stringify({ id: user.id, email: user.email, displayName: user.displayName }),
          { expirationTtl: TTL_SECONDS }
        );
        return jsonRes({ token, user: { id: user.id, email: user.email, displayName: user.displayName } });
      }

      // تسجيل دخول
      if (request.method === "POST" && path === "/api/auth/login") {
        const { email, password } = await request.json();
        const cleanEmail = String(email || "").trim().toLowerCase();
        const userRaw = await env.ZOZEN_KV.get(`user:${cleanEmail}`);
        if (!userRaw) return jsonRes({ error: "بيانات الدخول غير صحيحة." }, 401);
        const user = JSON.parse(userRaw);
        const ok = await verifyPassword(password, user.passwordHash);
        if (!ok) return jsonRes({ error: "بيانات الدخول غير صحيحة." }, 401);

        const token = crypto.randomUUID();
        await env.ZOZEN_KV.put(
          `session:${token}`,
          JSON.stringify({ id: user.id, email: user.email, displayName: user.displayName }),
          { expirationTtl: TTL_SECONDS }
        );
        return jsonRes({ token, user: { id: user.id, email: user.email, displayName: user.displayName } });
      }

      // تسجيل خروج
      if (request.method === "POST" && path === "/api/auth/logout") {
        const auth = request.headers.get("Authorization") || "";
        const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
        if (token) await env.ZOZEN_KV.delete(`session:${token}`);
        return jsonRes({ ok: true });
      }

      // التحقق من الجلسة
      const sessionUser = await getSessionUser(request, env);
      if (!sessionUser) {
        return jsonRes({ error: "Unauthorized" }, 401);
      }

      const indexKey = `chats_index:${sessionUser.id}`;
      const loadIndex = async () => {
        const raw = await env.ZOZEN_KV.get(indexKey);
        return raw ? JSON.parse(raw) : [];
      };

      // جلب كل الدردشات
      if (request.method === "GET" && path === "/api/chats") {
        const ids = await loadIndex();
        const chats = [];
        const aliveIds = [];
        for (const id of ids) {
          const raw = await env.ZOZEN_KV.get(`chat:${sessionUser.id}:${id}`);
          if (!raw) continue;
          const chat = JSON.parse(raw);
          chat.messages = pruneExpiredMessages(chat.messages);
          chats.push(chat);
          aliveIds.push(id);
        }
        if (aliveIds.length !== ids.length) {
          await env.ZOZEN_KV.put(indexKey, JSON.stringify(aliveIds));
        }
        chats.sort((a, b) => Date.parse(b.updated_at || 0) - Date.parse(a.updated_at || 0));
        return jsonRes({ chats });
      }

      // إنشاء أو تحديث دردشة
      if (request.method === "POST" && path === "/api/chats") {
        const body = await request.json();
        const id = String(body?.id || crypto.randomUUID());
        const chatKey = `chat:${sessionUser.id}:${id}`;
        const chat = {
          id,
          title: String(body?.title || "دردشة جديدة").slice(0, 80),
          updated_at: new Date().toISOString(),
          messages: pruneExpiredMessages(body?.messages || [])
        };
        await env.ZOZEN_KV.put(chatKey, JSON.stringify(chat), { expirationTtl: TTL_SECONDS });

        const ids = await loadIndex();
        const nextIds = [id, ...ids.filter((x) => x !== id)].slice(0, 100);
        await env.ZOZEN_KV.put(indexKey, JSON.stringify(nextIds));
        return jsonRes({ chat });
      }

      // حذف دردشة
      if (request.method === "DELETE" && path.startsWith("/api/chats/")) {
        const id = path.replace("/api/chats/", "").trim();
        if (!id) return jsonRes({ error: "Missing chat id" }, 400);
        await env.ZOZEN_KV.delete(`chat:${sessionUser.id}:${id}`);
        const ids = await loadIndex();
        await env.ZOZEN_KV.put(indexKey, JSON.stringify(ids.filter((x) => x !== id)));
        return jsonRes({ ok: true });
      }

      return jsonRes({ error: "Not found" }, 404);
    } catch (err) {
      return jsonRes({ error: err?.message || "Worker error" }, 500);
    }
  }
};