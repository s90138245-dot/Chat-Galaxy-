
const ALLOWED_ORIGIN = "https://s90138245-dot.github.io";
const ITERATIONS = 100000;
const SESSION_DAYS = 30;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...headers
    }
  });

function cors(request) {
  const origin = request.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin":
      origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function randomId(bytes = 16) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) {
    throw new Error("Invalid hash");
  }

  const result = new Uint8Array(hex.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return result;
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  return bytesToHex(await crypto.subtle.digest("SHA-256", data));
}

async function derivePassword(password, salt, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(salt),
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return bytesToHex(bits);
}

async function hashPassword(password) {
  const salt = randomId(16);
  const hash = await derivePassword(password, salt, ITERATIONS);
  return `pbkdf2$${ITERATIONS}$${salt}$${hash}`;
}

async function verifyPassword(password, stored) {
  try {
    if (!stored) return false;

    const parts = stored.split("$");

    if (parts.length === 4 && parts[0] === "pbkdf2") {
      const iterations = Number(parts[1]);
      if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1000000) {
        return false;
      }

      const actual = await derivePassword(password, parts[2], iterations);
      return actual === parts[3];
    }

    if (parts.length === 3 && parts[0] === "pbkdf2-100000") {
      const actual = await derivePassword(password, parts[1], 100000);
      return actual === parts[2];
    }

    return false;
  } catch {
    return false;
  }
}

async function readBody(request) {
  const text = await request.text();

  if (text.length > 100000) {
    throw new Error("حجم درخواست بیش از حد مجاز است.");
  }

  if (!text) return {};

  try {
    return JSON.parse(text);
  } catch {
    throw new Error("فرمت اطلاعات ارسالی معتبر نیست.");
  }
}

function getToken(request) {
  const header = request.headers.get("Authorization") || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}

let profileSchemaPromise = null;
let reactionSchemaPromise = null;
async function ensureReactionSchema(env) {
  if (!reactionSchemaPromise) {
    reactionSchemaPromise = env.DB.prepare(`CREATE TABLE IF NOT EXISTS message_reactions (
      message_id TEXT NOT NULL, user_id TEXT NOT NULL, reaction TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (message_id, user_id)
    )`).run().catch(error => { reactionSchemaPromise = null; throw error; });
  }
  await reactionSchemaPromise;
}

async function ensureProfileSchema(env) {
  if (!profileSchemaPromise) {
    profileSchemaPromise = (async () => {
      const columns = await env.DB.prepare("PRAGMA table_info(users)").all();
      const hasDisplayName = (columns.results || []).some(column => column.name === "display_name");
      if (!hasDisplayName) {
        await env.DB.prepare(
          "ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''"
        ).run();
      }
    })().catch(error => {
      profileSchemaPromise = null;
      throw error;
    });
  }
  await profileSchemaPromise;
}

async function getUser(request, env) {
  const token = getToken(request);
  if (!token) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT user_id
    FROM sessions
    WHERE token_hash = ? AND expires_at > ?
  `).bind(tokenHash, Math.floor(Date.now() / 1000)).first();

  if (!session) return null;

  const user = await env.DB.prepare(`
    SELECT id, username, display_name, avatar_url, bio, role, created_at
    FROM users
    WHERE id = ?
  `).bind(session.user_id).first();

  if (!user) return null;

  const ban = await env.DB.prepare(`
    SELECT id FROM bans WHERE user_id = ? LIMIT 1
  `).bind(user.id).first();

  if (ban) return null;

  return user;
}

function isOwner(user) {
  return user && user.role === "owner";
}

async function requireUser(request, env) {
  const user = await getUser(request, env);
  return user || null;
}

async function requireOwner(request, env) {
  const user = await getUser(request, env);
  return isOwner(user) ? user : null;
}

async function createSession(user, env) {
  const token = randomId(32);
  const tokenHash = await sha256(token);
  const expires = Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400;

  await env.DB.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(randomId(), user.id, tokenHash, expires).run();

  return token;
}

async function ownerExists(env) {
  const result = await env.DB.prepare(`
    SELECT id FROM users WHERE role = 'owner' LIMIT 1
  `).first();

  return Boolean(result);
}

async function isChatMember(env, chatId, userId) {
  return Boolean(await env.DB.prepare(`
    SELECT chat_id FROM memberships
    WHERE chat_id = ? AND user_id = ?
  `).bind(chatId, userId).first());
}

async function getChat(env, chatId) {
  return await env.DB.prepare(`
    SELECT * FROM chats WHERE id = ?
  `).bind(chatId).first();
}

async function canManageChat(env, chatId, user) {
  if (isOwner(user)) return true;

  const membership = await env.DB.prepare(`
    SELECT role FROM memberships
    WHERE chat_id = ? AND user_id = ?
  `).bind(chatId, user.id).first();

  return membership && ["owner", "admin"].includes(membership.role);
}

async function isBanned(env, userId) {
  return Boolean(await env.DB.prepare(`
    SELECT id FROM bans WHERE user_id = ? LIMIT 1
  `).bind(userId).first());
}

export default {
  async fetch(request, env) {
    const headers = cors(request);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    try {
      if (!env.DB) {
        return json({ error: "اتصال دیتابیس برقرار نیست." }, 500, headers);
      }

      await ensureProfileSchema(env);
      await ensureReactionSchema(env);

      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const method = request.method;

      // سلامت سرویس
      if (path === "/" || path === "/health") {
        return json({
          status: "ok",
          service: "Galaxy Chat API",
          version: "galaxy-chat-v5",
          database: true
        }, 200, headers);
      }

      // اطلاعات عیب‌یابی
      if (path === "/debug" && method === "GET") {
        return json({
          status: "ok",
          service: "galaxy-chat-api",
          version: "galaxy-chat-v5",
          method,
          path,
          database: Boolean(env.DB),
          ownerExists: await ownerExists(env),
          ownerKeyConfigured: Boolean(env.OWNER_SETUP_KEY)
        }, 200, headers);
      }

      // ثبت‌نام
      if (path === "/auth/register" && method === "POST") {
        const body = await readBody(request);
        const username = String(body.username || "").trim();
        const password = String(body.password || "");

        if (username.length < 3 || username.length > 30) {
          return json({ error: "نام کاربری باید بین ۳ تا ۳۰ کاراکتر باشد." }, 400, headers);
        }

        if (!/^[a-zA-Z0-9_]+$/.test(username)) {
          return json({ error: "نام کاربری فقط می‌تواند شامل حروف انگلیسی، عدد و زیرخط باشد." }, 400, headers);
        }

        if (password.length < 6 || password.length > 200) {
          return json({ error: "رمز عبور باید حداقل ۶ کاراکتر باشد." }, 400, headers);
        }

        const exists = await env.DB.prepare(`
          SELECT id FROM users WHERE username = ?
        `).bind(username).first();

        if (exists) {
          return json({ error: "این نام کاربری قبلاً ثبت شده است." }, 409, headers);
        }

        const id = randomId();
        const passwordHash = await hashPassword(password);

        await env.DB.prepare(`
          INSERT INTO users (id, username, password_hash, role)
          VALUES (?, ?, ?, 'user')
        `).bind(id, username, passwordHash).run();

        const user = await env.DB.prepare(`
          SELECT id, username, display_name, avatar_url, bio, role, created_at
          FROM users WHERE id = ?
        `).bind(id).first();

        const token = await createSession(user, env);

        return json({
          status: "ok",
          token,
          user
        }, 201, headers);
      }

      // ورود
      if (path === "/auth/login" && method === "POST") {
        const body = await readBody(request);
        const username = String(body.username || "").trim();
        const password = String(body.password || "");

        const userRecord = await env.DB.prepare(`
          SELECT * FROM users WHERE username = ?
        `).bind(username).first();

        if (!userRecord || !(await verifyPassword(password, userRecord.password_hash))) {
          return json({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401, headers);
        }

        if (await isBanned(env, userRecord.id)) {
          return json({ error: "حساب کاربری شما مسدود شده است." }, 403, headers);
        }

        const user = {
          id: userRecord.id,
          username: userRecord.username,
          display_name: userRecord.display_name || userRecord.username,
          avatar_url: userRecord.avatar_url,
          bio: userRecord.bio,
          role: userRecord.role,
          created_at: userRecord.created_at
        };

        const token = await createSession(user, env);

        return json({ status: "ok", token, user }, 200, headers);
      }

      // اطلاعات حساب واردشده
      if (path === "/auth/me" && method === "GET") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "نشست معتبر نیست." }, 401, headers);

        return json({ status: "ok", user }, 200, headers);
      }

      // دریافت و ذخیره پروفایل کاربر
      if (path === "/profile" && method === "GET") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        const profile = await env.DB.prepare(`
          SELECT id, username, display_name, avatar_url, bio, role, created_at
          FROM users WHERE id = ?
        `).bind(user.id).first();
        return json({ status: "ok", user: profile }, 200, headers);
      }

      if (path === "/profile" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        const body = await readBody(request);
        const displayName = String(body.display_name || "").trim();
        const username = String(body.username || "").trim().replace(/^@/, "");
        const bio = String(body.bio || "").trim();

        if (!displayName || displayName.length > 40) {
          return json({ error: "نام نمایشی باید بین ۱ تا ۴۰ نویسه باشد." }, 400, headers);
        }
        if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
          return json({ error: "آیدی باید ۳ تا ۳۰ نویسه و فقط شامل حروف انگلیسی، عدد یا زیرخط باشد." }, 400, headers);
        }
        if (bio.length > 300) {
          return json({ error: "بیوگرافی نمی‌تواند بیشتر از ۳۰۰ نویسه باشد." }, 400, headers);
        }

        const duplicate = await env.DB.prepare(
          "SELECT id FROM users WHERE username = ? AND id != ? LIMIT 1"
        ).bind(username, user.id).first();
        if (duplicate) return json({ error: "این آیدی قبلاً توسط کاربر دیگری انتخاب شده است." }, 409, headers);

        await env.DB.prepare(
          "UPDATE users SET username = ?, display_name = ?, bio = ? WHERE id = ?"
        ).bind(username, displayName, bio, user.id).run();

        const saved = await env.DB.prepare(
          "SELECT id, username, display_name, avatar_url, bio, role, created_at FROM users WHERE id = ?"
        ).bind(user.id).first();
        return json({ status: "ok", user: saved }, 200, headers);
      }

      // آپلود تصویر پروفایل در Appwrite
      if (path === "/profile/avatar" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        if (!env.APPWRITE_ENDPOINT || !env.APPWRITE_PROJECT_ID || !env.APPWRITE_API_KEY) {
          return json({ error: "تنظیمات Appwrite در Worker کامل نیست." }, 500, headers);
        }
        const form = await request.formData();
        const file = form.get("file");
        if (!file || typeof file.arrayBuffer !== "function") {
          return json({ error: "تصویر ارسال نشده است." }, 400, headers);
        }
        if (!file.size || file.size > 4.5 * 1024 * 1024) {
          return json({ error: "حجم تصویر باید بیشتر از صفر و حداکثر ۴.۵ مگابایت باشد." }, 413, headers);
        }
        const mime = String(file.type || "").toLowerCase();
        if (!["image/png", "image/jpeg", "image/webp"].includes(mime)) {
          return json({ error: "فقط تصویر PNG، JPG یا WEBP مجاز است." }, 415, headers);
        }
        const fileName = String(file.name || "avatar").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100);
        const fileId = randomId();
        const endpoint = String(env.APPWRITE_ENDPOINT).replace(/\/+$/, "");
        const bucketId = "6b22c3e300204dd1e2d0";
        const uploadForm = new FormData();
        uploadForm.append("fileId", fileId);
        uploadForm.append("file", file, fileName);
        const upload = await fetch(endpoint + "/storage/buckets/" + bucketId + "/files", {
          method: "POST",
          headers: {
            "X-Appwrite-Project": env.APPWRITE_PROJECT_ID,
            "X-Appwrite-Key": env.APPWRITE_API_KEY
          },
          body: uploadForm
        });
        if (!upload.ok) {
          const detail = (await upload.text()).slice(0, 300);
          return json({ error: "بارگذاری تصویر در Appwrite ناموفق بود.", detail }, 502, headers);
        }
        const avatarUrl = "https://galaxy-chat-api.s90138245.workers.dev/profile/avatar/" + fileId;
        await env.DB.prepare("UPDATE users SET avatar_url = ? WHERE id = ?")
          .bind(avatarUrl, user.id).run();
        return json({ status: "ok", avatar_url: avatarUrl }, 201, headers);
      }

      // نمایش تصویر پروفایل ذخیره‌شده
      const profileAvatarMatch = path.match(/^\/profile\/avatar\/([a-fA-F0-9]{32})$/);
      if (profileAvatarMatch && method === "GET") {
        if (!env.APPWRITE_ENDPOINT || !env.APPWRITE_PROJECT_ID || !env.APPWRITE_API_KEY) {
          return json({ error: "تنظیمات Appwrite در Worker کامل نیست." }, 500, headers);
        }
        const fileId = profileAvatarMatch[1];
        const exists = await env.DB.prepare(
          "SELECT id FROM users WHERE avatar_url LIKE ? LIMIT 1"
        ).bind("%/profile/avatar/" + fileId).first();
        if (!exists) return json({ error: "تصویر پروفایل پیدا نشد." }, 404, headers);
        const endpoint = String(env.APPWRITE_ENDPOINT).replace(/\/+$/, "");
        const bucketId = "6b22c3e300204dd1e2d0";
        const imageResponse = await fetch(
          endpoint + "/storage/buckets/" + bucketId + "/files/" + fileId + "/view",
          { headers: { "X-Appwrite-Project": env.APPWRITE_PROJECT_ID, "X-Appwrite-Key": env.APPWRITE_API_KEY } }
        );
        if (!imageResponse.ok) return json({ error: "دریافت تصویر ناموفق بود." }, 502, headers);
        return new Response(imageResponse.body, {
          status: 200,
          headers: { ...headers, "Content-Type": imageResponse.headers.get("Content-Type") || "image/jpeg", "Cache-Control": "public, max-age=3600" }
        });
      }

      // نمایش پروفایل عمومی کاربران
      const publicUserMatch = path.match(/^\/users\/([^/]+)$/);
      if (publicUserMatch && method === "GET") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        const targetId = decodeURIComponent(publicUserMatch[1]);
        const profile = await env.DB.prepare(
          "SELECT id, username, display_name, avatar_url, bio, created_at FROM users WHERE id = ?"
        ).bind(targetId).first();
        if (!profile) return json({ error: "پروفایل پیدا نشد." }, 404, headers);
        return json({ status: "ok", user: { ...profile, display_name: profile.display_name || profile.username } }, 200, headers);
      }

      // خروج
      if (path === "/auth/logout" && method === "POST") {
        const token = getToken(request);

        if (token) {
          await env.DB.prepare(`
            DELETE FROM sessions WHERE token_hash = ?
          `).bind(await sha256(token)).run();
        }

        return json({ status: "ok" }, 200, headers);
      }

      // وضعیت مالک
      if (path === "/owner/status" && method === "GET") {
        const user = await requireUser(request, env);
        const exists = await ownerExists(env);

        return json({
          status: "ok",
          is_owner: isOwner(user),
          claim_available: !exists,
          ownerExists: exists
        }, 200, headers);
      }

      // ثبت مالک اولیه
      if (path === "/owner/register" && method === "POST") {
        const body = await readBody(request);

        if (!env.OWNER_SETUP_KEY) {
          return json({ error: "کلید راه‌اندازی مالک در تنظیمات سرور ثبت نشده است." }, 500, headers);
        }

        if (String(body.key || "") !== env.OWNER_SETUP_KEY) {
          return json({ error: "کلید مالک اشتباه است." }, 403, headers);
        }

        if (await ownerExists(env)) {
          return json({ error: "حساب مالک قبلاً ساخته شده است." }, 409, headers);
        }

        const username = String(body.username || "").trim();
        const password = String(body.password || "");

        if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
          return json({ error: "نام کاربری معتبر نیست." }, 400, headers);
        }

        if (password.length < 6 || password.length > 200) {
          return json({ error: "رمز عبور باید حداقل ۶ کاراکتر باشد." }, 400, headers);
        }

        const exists = await env.DB.prepare(`
          SELECT id FROM users WHERE username = ?
        `).bind(username).first();

        if (exists) {
          return json({ error: "این نام کاربری قبلاً ثبت شده است." }, 409, headers);
        }

        const id = randomId();
        const passwordHash = await hashPassword(password);

        await env.DB.prepare(`
          INSERT INTO users (id, username, password_hash, role)
          VALUES (?, ?, ?, 'owner')
        `).bind(id, username, passwordHash).run();

        const user = await env.DB.prepare(`
          SELECT id, username, display_name, avatar_url, bio, role, created_at
          FROM users WHERE id = ?
        `).bind(id).first();

        const token = await createSession(user, env);

        return json({ status: "ok", token, user }, 201, headers);
      }

      // دریافت فهرست گروه‌ها و کانال‌ها
      if (path === "/chats" && method === "GET") {
        const user = await requireUser(request, env);

        let result;

        if (user) {
          result = await env.DB.prepare(`
            SELECT c.*,
              m.role AS member_role,
              (SELECT COUNT(*) FROM memberships x WHERE x.chat_id = c.id) AS member_count
            FROM chats c
            LEFT JOIN memberships m
              ON m.chat_id = c.id AND m.user_id = ?
            WHERE c.type != 'private' OR m.user_id IS NOT NULL
            ORDER BY c.created_at DESC
          `).bind(user.id).all();
        } else {
          result = await env.DB.prepare(`
            SELECT c.*,
              NULL AS member_role,
              (SELECT COUNT(*) FROM memberships x WHERE x.chat_id = c.id) AS member_count
            FROM chats c
            WHERE c.type IN ('group', 'channel')
            ORDER BY c.created_at DESC
          `).all();
        }

        return json({ status: "ok", chats: result.results || [] }, 200, headers);
      }

      // ساخت گروه یا کانال
      if (path === "/chats" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const body = await readBody(request);
        const name = String(body.name || body.title || "").trim();
        const type = String(body.type || "group");

        if (name.length < 2 || name.length > 80) {
          return json({ error: "نام گروه یا کانال باید بین ۲ تا ۸۰ کاراکتر باشد." }, 400, headers);
        }

        if (!["group", "channel", "private"].includes(type)) {
          return json({ error: "نوع گفتگو معتبر نیست." }, 400, headers);
        }

        const id = randomId();

        await env.DB.prepare(`
          INSERT INTO chats (id, name, type, owner_id, avatar_url, bio)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(
          id,
          name,
          type,
          user.id,
          body.avatar_url || null,
          String(body.bio || "")
        ).run();

        await env.DB.prepare(`
          INSERT INTO memberships (chat_id, user_id, role)
          VALUES (?, ?, 'owner')
        `).bind(id, user.id).run();

        const chat = await getChat(env, id);

        return json({ status: "ok", chat }, 201, headers);
      }

      // عضویت در گروه یا کانال
      let match = path.match(/^\/chats\/([^/]+)\/join$/);

      if (match && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const chatId = decodeURIComponent(match[1]);
        const chat = await getChat(env, chatId);

        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);

        await env.DB.prepare(`
          INSERT OR IGNORE INTO memberships (chat_id, user_id, role)
          VALUES (?, ?, 'member')
        `).bind(chatId, user.id).run();

        return json({ status: "ok", joined: true }, 200, headers);
      }

      // ویرایش مشخصات گروه
      match = path.match(/^\/chats\/([^/]+)\/edit$/);

      if (match && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const chatId = decodeURIComponent(match[1]);
        const chat = await getChat(env, chatId);

        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);
        if (!(await canManageChat(env, chatId, user))) {
          return json({ error: "اجازه ویرایش این گفتگو را ندارید." }, 403, headers);
        }

        const body = await readBody(request);
        const name = String(body.name || body.title || chat.name).trim();
        const bio = body.bio === undefined ? chat.bio : String(body.bio);
        const avatar = body.avatar_url === undefined ? chat.avatar_url : body.avatar_url;

        await env.DB.prepare(`
          UPDATE chats SET name = ?, bio = ?, avatar_url = ?
          WHERE id = ?
        `).bind(name, bio, avatar, chatId).run();

        return json({ status: "ok", chat: await getChat(env, chatId) }, 200, headers);
      }

      // حذف گروه؛ پشتیبانی از POST و DELETE
      match = path.match(/^\/chats\/([^/]+)\/delete$/);

      if (match && (method === "POST" || method === "DELETE")) {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const chatId = decodeURIComponent(match[1]);
        const chat = await getChat(env, chatId);

        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);
        if (!(await canManageChat(env, chatId, user))) {
          return json({ error: "اجازه حذف این گفتگو را ندارید." }, 403, headers);
        }

        await env.DB.batch([
          env.DB.prepare("DELETE FROM messages WHERE chat_id = ?").bind(chatId),
          env.DB.prepare("DELETE FROM memberships WHERE chat_id = ?").bind(chatId),
          env.DB.prepare("DELETE FROM join_requests WHERE chat_id = ?").bind(chatId),
          env.DB.prepare("DELETE FROM pins WHERE chat_id = ?").bind(chatId),
          env.DB.prepare("DELETE FROM reports WHERE chat_id = ?").bind(chatId),
          env.DB.prepare("DELETE FROM chats WHERE id = ?").bind(chatId)
        ]);

        return json({ status: "ok" }, 200, headers);
      }

      // آپلود فایل در Appwrite Storage با سقف ۵۰ مگابایت
      if (path === "/media" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        if (!env.APPWRITE_ENDPOINT || !env.APPWRITE_PROJECT_ID || !env.APPWRITE_API_KEY) {
          return json({ error: "تنظیمات Appwrite در Worker کامل نیست." }, 500, headers);
        }

        const form = await request.formData();
        const chatId = String(form.get("chat_id") || "");
        const requestedKind = String(form.get("kind") || "");
        const file = form.get("file");
        if (!chatId || !file || typeof file.arrayBuffer !== "function") {
          return json({ error: "فایل یا شناسه گفتگو ارسال نشده است." }, 400, headers);
        }
        if (!file.size || file.size > 50 * 1024 * 1024) {
          return json({ error: "حجم فایل باید بیشتر از صفر و حداکثر ۵۰ مگابایت باشد." }, 413, headers);
        }

        const chat = await getChat(env, chatId);
        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);
        const member = await isChatMember(env, chatId, user.id);
        if (!member) return json({ error: "ابتدا باید عضو این گفتگو شوید." }, 403, headers);
        if (chat.type === "channel" && !(await canManageChat(env, chatId, user))) {
          return json({ error: "ارسال فایل در کانال فقط برای مالک و مدیران مجاز است." }, 403, headers);
        }
        const fileName = String(file.name || "upload").replaceAll("/", "_").replaceAll("\\", "_").replaceAll("\r", "_").replaceAll("\n", "_").slice(0, 180);
        const extension = (fileName.split(".").pop() || "").toLowerCase();
        const allowedExtensions = new Set([
          "jpg","jpeg","png","gif","webp","pdf","txt","doc","docx","xls","xlsx",
          "ppt","pptx","zip","mp4","mov","webm","mp3","wav","m4a","ogg"
        ]);
        if (!allowedExtensions.has(extension)) {
          return json({ error: "پسوند این فایل پشتیبانی نمی‌شود." }, 415, headers);
        }

        const mime = String(file.type || "application/octet-stream").slice(0, 120);
        const kind = requestedKind === "image" || mime.startsWith("image/") ? "image"
          : requestedKind === "audio" || mime.startsWith("audio/") ? "audio"
          : mime.startsWith("video/") || ["mp4","mov","webm"].includes(extension) ? "video"
          : "file";

        const endpoint = String(env.APPWRITE_ENDPOINT).replace(/\/+$/, "");
        const bucketId = "6b22c3e300204dd1e2d0";
        const fileId = randomId();
        const uploadUrl = endpoint + "/storage/buckets/" + bucketId + "/files";
        const baseHeaders = {
          "X-Appwrite-Project": env.APPWRITE_PROJECT_ID,
          "X-Appwrite-Key": env.APPWRITE_API_KEY
        };
        const chunkSize = 5 * 1024 * 1024;
        let appwriteResponse;

        if (file.size <= chunkSize) {
          const part = new FormData();
          part.append("fileId", fileId);
          part.append("file", file, fileName);
          appwriteResponse = await fetch(uploadUrl, {
            method: "POST", headers: baseHeaders, body: part
          });
        } else {
          for (let offset = 0; offset < file.size; offset += chunkSize) {
            const end = Math.min(offset + chunkSize, file.size);
            const part = new FormData();
            if (offset === 0) part.append("fileId", fileId);
            part.append("file", file.slice(offset, end, mime), fileName);
            const chunkHeaders = {
              ...baseHeaders,
              "Content-Range": "bytes " + offset + "-" + (end - 1) + "/" + file.size
            };
            if (offset > 0) chunkHeaders["X-Appwrite-ID"] = fileId;
            appwriteResponse = await fetch(uploadUrl, {
              method: "POST", headers: chunkHeaders, body: part
            });
            if (!appwriteResponse.ok) break;
          }
        }

        if (!appwriteResponse || !appwriteResponse.ok) {
          const detail = appwriteResponse ? (await appwriteResponse.text()).slice(0, 400) : "";
          return json({ error: "بارگذاری در فضای فایل ناموفق بود.", detail: detail || "Appwrite upload failed" }, 502, headers);
        }

        const messageId = randomId();
        const mediaContent = JSON.stringify({
          galaxy_media: 1, file_id: fileId, name: fileName, mime, size: file.size, kind
        });
        await env.DB.prepare("INSERT INTO messages (id, chat_id, sender_id, content, reply_to) VALUES (?, ?, ?, ?, NULL)")
          .bind(messageId, chatId, user.id, mediaContent).run();

        return json({ status: "ok", file_id: fileId, message_id: messageId }, 201, headers);
      }

      // دانلود فایل فقط برای اعضای همان گفتگو
      const mediaMatch = path.match(/^\/media\/([a-fA-F0-9]{32})$/);
      if (mediaMatch && method === "GET") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        if (!env.APPWRITE_ENDPOINT || !env.APPWRITE_PROJECT_ID || !env.APPWRITE_API_KEY) {
          return json({ error: "تنظیمات Appwrite در Worker کامل نیست." }, 500, headers);
        }

        const fileId = mediaMatch[1];
        const chatId = String(url.searchParams.get("chat_id") || "");
        if (!chatId) return json({ error: "شناسه گفتگو ارسال نشده است." }, 400, headers);
        const chat = await getChat(env, chatId);
        if (!chat || !(await isChatMember(env, chatId, user.id))) {
          return json({ error: "اجازه دریافت این فایل را ندارید." }, 403, headers);
        }

        const row = await env.DB.prepare(
          "SELECT content FROM messages WHERE chat_id = ? AND content LIKE ? LIMIT 1"
        ).bind(chatId, "%" + fileId + "%").first();
        if (!row) return json({ error: "فایل در این گفتگو پیدا نشد." }, 404, headers);

        let media;
        try { media = JSON.parse(row.content); } catch { media = null; }
        if (!media || media.galaxy_media !== 1 || media.file_id !== fileId) {
          return json({ error: "اطلاعات فایل معتبر نیست." }, 404, headers);
        }

        const endpoint = String(env.APPWRITE_ENDPOINT).replace(/\/+$/, "");
        const bucketId = "6b22c3e300204dd1e2d0";
        const downloadUrl = endpoint + "/storage/buckets/" + bucketId + "/files/" + fileId + "/download";
        const fileResponse = await fetch(downloadUrl, {
          headers: {
            "X-Appwrite-Project": env.APPWRITE_PROJECT_ID,
            "X-Appwrite-Key": env.APPWRITE_API_KEY
          }
        });
        if (!fileResponse.ok) {
          return json({ error: "دریافت فایل ناموفق بود.", detail: "HTTP " + fileResponse.status }, 502, headers);
        }
        return new Response(fileResponse.body, {
          status: 200,
          headers: {
            ...headers,
            "Content-Type": media.mime || "application/octet-stream",
            "Cache-Control": "private, no-store",
            "Content-Disposition": "inline; filename*=UTF-8''" + encodeURIComponent(media.name || "download")
          }
        });
      }

      // دریافت پیام‌های یک گفتگو
      if (path === "/messages" && method === "GET") {
        const user = await requireUser(request, env);
        const chatId = url.searchParams.get("chat_id");

        if (!chatId) return json({ error: "شناسه گفتگو ارسال نشده است." }, 400, headers);

        const chat = await getChat(env, chatId);
        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);

        if (chat.type === "private" && (!user || !(await isChatMember(env, chatId, user.id)))) {
          return json({ error: "اجازه مشاهده این گفتگو را ندارید." }, 403, headers);
        }

        const result = await env.DB.prepare(`
          SELECT
            m.*,
            u.username,
            u.username AS sender_name,
            u.avatar_url AS sender_avatar,
            EXISTS (SELECT 1 FROM pins p WHERE p.message_id = m.id) AS is_pinned
          FROM messages m
          LEFT JOIN users u ON u.id = m.sender_id
          WHERE m.chat_id = ?
          ORDER BY m.created_at ASC
          LIMIT 200
        `).bind(chatId).all();

        const reactionRows = await env.DB.prepare(`
          SELECT r.message_id, r.user_id, r.reaction, u.username
          FROM message_reactions r
          LEFT JOIN users u ON u.id = r.user_id
          INNER JOIN messages m ON m.id = r.message_id
          WHERE m.chat_id = ?
        `).bind(chatId).all();
        const reactionsByMessage = {};
        for (const row of reactionRows.results || []) {
          (reactionsByMessage[row.message_id] ||= []).push({
            user_id: row.user_id, username: row.username || "کاربر",
            reaction: row.reaction, mine: Boolean(user && row.user_id === user.id)
          });
        }
        const messages = (result.results || []).map(message => ({
          ...message, text: message.content, reactions: reactionsByMessage[message.id] || []
        }));
        return json({ status: "ok", messages }, 200, headers);
      }

      // ارسال پیام
      if (path === "/messages" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const body = await readBody(request);
        const chatId = String(body.chat_id || "");
        const content = String(body.content ?? body.text ?? "").trim();

        if (!chatId) return json({ error: "شناسه گفتگو ارسال نشده است." }, 400, headers);
        if (!content || content.length > 10000) {
          return json({ error: "متن پیام خالی یا بیش از حد طولانی است." }, 400, headers);
        }

        const chat = await getChat(env, chatId);
        if (!chat) return json({ error: "گفتگو پیدا نشد." }, 404, headers);

        const member = await isChatMember(env, chatId, user.id);

        if (!member) {
          return json({ error: "ابتدا باید عضو این گفتگو شوید." }, 403, headers);
        }
        if (chat.type === "channel" && !(await canManageChat(env, chatId, user))) {
          return json({ error: "ارسال پیام در کانال فقط برای مالک و مدیران مجاز است." }, 403, headers);
        }

        let replyTo = body.reply_to ?? null;

        if (replyTo && typeof replyTo === "object") {
          replyTo = replyTo.id || replyTo.message_id || null;
        }

        const id = randomId();

        await env.DB.prepare(`
          INSERT INTO messages (id, chat_id, sender_id, content, reply_to)
          VALUES (?, ?, ?, ?, ?)
        `).bind(id, chatId, user.id, content, replyTo ? String(replyTo) : null).run();

        const message = await env.DB.prepare(`
          SELECT m.*, u.username, u.username AS sender_name,
                 u.avatar_url AS sender_avatar
          FROM messages m
          LEFT JOIN users u ON u.id = m.sender_id
          WHERE m.id = ?
        `).bind(id).first();

        return json({
          status: "ok",
          message: { ...message, text: message.content }
        }, 201, headers);
      }

      // افزودن یا برداشتن ری‌اکشن پیام
      match = path.match(/^\\/messages\\/([^/]+)\\/reaction$/);
      if (match && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);
        const messageId = decodeURIComponent(match[1]);
        const message = await env.DB.prepare("SELECT id, chat_id FROM messages WHERE id = ?").bind(messageId).first();
        if (!message) return json({ error: "پیام پیدا نشد." }, 404, headers);
        if (!(await isChatMember(env, message.chat_id, user.id))) return json({ error: "اجازه واکنش به این پیام را ندارید." }, 403, headers);
        const body = await readBody(request);
        const reaction = String(body.reaction || "");
        if (!["👍","❤️","😂","😮","😢","😡"].includes(reaction)) return json({ error: "ری‌اکشن معتبر نیست." }, 400, headers);
        const existing = await env.DB.prepare("SELECT reaction FROM message_reactions WHERE message_id = ? AND user_id = ?").bind(messageId, user.id).first();
        if (existing && existing.reaction === reaction) {
          await env.DB.prepare("DELETE FROM message_reactions WHERE message_id = ? AND user_id = ?").bind(messageId, user.id).run();
        } else {
          await env.DB.prepare(`INSERT INTO message_reactions (message_id, user_id, reaction) VALUES (?, ?, ?)
            ON CONFLICT(message_id, user_id) DO UPDATE SET reaction = excluded.reaction, created_at = CURRENT_TIMESTAMP`).bind(messageId, user.id, reaction).run();
        }
        return json({ status: "ok" }, 200, headers);
      }

      // ویرایش پیام
      match = path.match(/^\/messages\/([^/]+)\/edit$/);

      if (match && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const messageId = decodeURIComponent(match[1]);
        const message = await env.DB.prepare(`
          SELECT * FROM messages WHERE id = ?
        `).bind(messageId).first();

        if (!message) return json({ error: "پیام پیدا نشد." }, 404, headers);

        if (message.sender_id !== user.id && !isOwner(user)) {
          return json({ error: "اجازه ویرایش این پیام را ندارید." }, 403, headers);
        }

        const body = await readBody(request);
        const content = String(body.content ?? body.text ?? "").trim();

        if (!content || content.length > 10000) {
          return json({ error: "متن پیام معتبر نیست." }, 400, headers);
        }

        await env.DB.prepare(`
          UPDATE messages
          SET content = ?, edited_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).bind(content, messageId).run();

        return json({ status: "ok", content, text: content }, 200, headers);
      }

      // حذف پیام
      match = path.match(/^\/messages\/([^/]+)\/delete$/);

      if (match && (method === "POST" || method === "DELETE")) {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const messageId = decodeURIComponent(match[1]);
        const message = await env.DB.prepare(`
          SELECT * FROM messages WHERE id = ?
        `).bind(messageId).first();

        if (!message) return json({ error: "پیام پیدا نشد." }, 404, headers);

        const manager = await canManageChat(env, message.chat_id, user);

        if (message.sender_id !== user.id && !manager) {
          return json({ error: "اجازه حذف این پیام را ندارید." }, 403, headers);
        }

        await env.DB.prepare(`
          DELETE FROM messages WHERE id = ?
        `).bind(messageId).run();

        await env.DB.prepare(`
          DELETE FROM pins WHERE message_id = ?
        `).bind(messageId).run();

        return json({ status: "ok" }, 200, headers);
      }

      // سنجاق کردن پیام
      match = path.match(/^\/messages\/([^/]+)\/pin$/);

      if (match && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const messageId = decodeURIComponent(match[1]);
        const message = await env.DB.prepare(`
          SELECT * FROM messages WHERE id = ?
        `).bind(messageId).first();

        if (!message) return json({ error: "پیام پیدا نشد." }, 404, headers);

        if (!(await canManageChat(env, message.chat_id, user))) {
          return json({ error: "فقط مدیر گفتگو می‌تواند پیام را سنجاق کند." }, 403, headers);
        }

        await env.DB.prepare(`
          INSERT INTO pins (id, chat_id, message_id, pinned_by)
          VALUES (?, ?, ?, ?)
        `).bind(randomId(), message.chat_id, messageId, user.id).run();

        return json({ status: "ok" }, 200, headers);
      }

      // ثبت گزارش
      if (path === "/reports" && method === "POST") {
        const user = await requireUser(request, env);
        if (!user) return json({ error: "ابتدا وارد حساب شوید." }, 401, headers);

        const body = await readBody(request);
        const reason = String(body.reason || "").trim();

        if (!reason) return json({ error: "دلیل گزارش را وارد کنید." }, 400, headers);

        const reportId = randomId();
        await env.DB.prepare(`
          INSERT INTO reports
            (id, reporter_id, target_user_id, chat_id, message_id, reason, status)
          VALUES (?, ?, ?, ?, ?, ?, 'pending')
        `).bind(
          reportId,
          user.id,
          body.target_user_id || null,
          body.chat_id || null,
          body.message_id || null,
          reason
        ).run();

        return json({ status: "ok", report_id: reportId }, 201, headers);
      }

      // فهرست گزارش‌ها برای مالک
      if (path === "/owner/reports" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const result = await env.DB.prepare(`
          SELECT r.*,
            reporter.username AS reporter_username,
            target.username AS target_username
          FROM reports r
          LEFT JOIN users reporter ON reporter.id = r.reporter_id
          LEFT JOIN users target ON target.id = r.target_user_id
          ORDER BY r.created_at DESC
        `).all();

        return json({ status: "ok", reports: result.results || [] }, 200, headers);
      }

      // تغییر وضعیت گزارش
      match = path.match(/^\/owner\/reports\/([^/]+)$/);

      if (match && method === "POST") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const reportId = decodeURIComponent(match[1]);
        const body = await readBody(request);
        let status = String(body.status || "resolved");

        if (status === "open") status = "pending";
        if (status === "closed") status = "resolved";

        if (!["pending", "resolved", "rejected", "open", "closed"].includes(status)) {
          return json({ error: "وضعیت گزارش معتبر نیست." }, 400, headers);
        }

        await env.DB.prepare(`
          UPDATE reports SET status = ? WHERE id = ?
        `).bind(status, reportId).run();

        return json({ status: "ok" }, 200, headers);
      }

      // فهرست کاربران برای مالک
      if (path === "/owner/users" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const result = await env.DB.prepare(`
          SELECT
            u.id, u.username, u.avatar_url, u.bio, u.role, u.created_at,
            CASE WHEN b.id IS NULL THEN 0 ELSE 1 END AS banned
          FROM users u
          LEFT JOIN bans b ON b.user_id = u.id
          ORDER BY u.created_at DESC
        `).all();

        return json({ status: "ok", users: result.results || [] }, 200, headers);
      }

      // مسدود یا آزاد کردن کاربر
      if (path === "/owner/ban" && method === "POST") {
        const owner = await requireOwner(request, env);
        if (!owner) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const body = await readBody(request);
        const userId = String(body.user_id || "");

        if (!userId) return json({ error: "شناسه کاربر ارسال نشده است." }, 400, headers);
        if (userId === owner.id) return json({ error: "نمی‌توانید حساب خودتان را مسدود کنید." }, 400, headers);

        const target = await env.DB.prepare(`
          SELECT id, role FROM users WHERE id = ?
        `).bind(userId).first();

        if (!target) return json({ error: "کاربر پیدا نشد." }, 404, headers);
        if (target.role === "owner") return json({ error: "امکان مسدود کردن مالک وجود ندارد." }, 403, headers);

        if (body.banned === false) {
          await env.DB.prepare(`
            DELETE FROM bans WHERE user_id = ?
          `).bind(userId).run();
        } else {
          await env.DB.prepare(`
            INSERT INTO bans (id, user_id, reason)
            VALUES (?, ?, ?)
          `).bind(randomId(), userId, String(body.reason || "مسدود شده توسط مالک")).run();
        }

        return json({ status: "ok" }, 200, headers);
      }

      // فهرست گروه‌ها برای مالک
      if (path === "/owner/chats" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const result = await env.DB.prepare(`
          SELECT c.*,
            (SELECT COUNT(*) FROM memberships m WHERE m.chat_id = c.id) AS member_count,
            u.username AS owner_username
          FROM chats c
          LEFT JOIN users u ON u.id = c.owner_id
          ORDER BY c.created_at DESC
        `).all();

        return json({ status: "ok", chats: result.results || [] }, 200, headers);
      }

      // آمار پنل مالک
      if (path === "/owner/stats" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const users = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
        const chats = await env.DB.prepare("SELECT COUNT(*) AS count FROM chats").first();
        const messages = await env.DB.prepare("SELECT COUNT(*) AS count FROM messages").first();
        const reports = await env.DB.prepare("SELECT COUNT(*) AS count FROM reports WHERE status = 'pending'").first();
        const bans = await env.DB.prepare("SELECT COUNT(*) AS count FROM bans").first();

        return json({
          status: "ok",
          stats: {
            users: users?.count || 0,
            chats: chats?.count || 0,
            messages: messages?.count || 0,
            reports: reports?.count || 0,
            bans: bans?.count || 0
          }
        }, 200, headers);
      }

      // پیام‌های سنجاق‌شده برای پنل مالک
      if (path === "/owner/pinned" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        const result = await env.DB.prepare(`
          SELECT p.*, m.content, m.sender_id, c.name AS chat_name,
                 u.username
          FROM pins p
          LEFT JOIN messages m ON m.id = p.message_id
          LEFT JOIN chats c ON c.id = p.chat_id
          LEFT JOIN users u ON u.id = m.sender_id
          ORDER BY p.created_at DESC
        `).all();

        return json({ status: "ok", pins: result.results || [] }, 200, headers);
      }

      // مجوزهای پنل مالک
      if (path === "/owner/permissions" && method === "GET") {
        const user = await requireOwner(request, env);
        if (!user) return json({ error: "دسترسی مالک لازم است." }, 403, headers);

        return json({
          status: "ok",
          role: "owner",
          permissions: [
            "manage_users",
            "manage_chats",
            "manage_messages",
            "manage_reports",
            "manage_bans",
            "view_stats"
          ]
        }, 200, headers);
      }

      return json({
        error: "مسیر موردنظر پیدا نشد.",
        path,
        method
      }, 404, headers);

    } catch (error) {
      return json({
        error: "خطای داخلی سرور",
        detail: error?.message || "Unknown error"
      }, 500, headers);
    }
  }
};
