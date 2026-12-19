
const APPWRITE_ENDPOINT = "https://fra.cloud.appwrite.io/v1";
const APPWRITE_PROJECT_ID = "6b2222c500253d304963";
const APPWRITE_DATABASE_ID = "6b2226f00014b1458908";
const REQUIRED_TABLES = ["profiles", "chats", "messages", "memberships", "reports", "sessions", "pins"];
const ITERATIONS = 310000;
const SESSION_DAYS = 30;
const ALLOWED_ORIGIN = "https://s90138245-dot.github.io";

const json = (res, data, status, headers) => res.json(data, status || 200, headers);
const nowIso = () => new Date().toISOString();
const randomId = (bytes) => {
  const data = crypto.getRandomValues(new Uint8Array(bytes || 16));
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
};
const bytesToHex = bytes => Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, "0")).join("");

async function sha256(value) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}
async function derivePassword(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: iterations, hash: "SHA-256"
  }, key, 256);
  return bytesToHex(bits);
}
async function hashPassword(password) {
  const salt = randomId(16);
  return "pbkdf2$" + ITERATIONS + "$" + salt + "$" + await derivePassword(password, salt, ITERATIONS);
}
async function verifyPassword(password, stored) {
  try {
    if (!stored) return false;
    const parts = stored.split("$");
    if (parts.length === 4 && parts[0] === "pbkdf2") {
      const iterations = Number(parts[1]);
      if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1000000) return false;
      return (await derivePassword(password, parts[2], iterations)) === parts[3];
    }
    if (parts.length === 3 && parts[0] === "pbkdf2-100000") {
      return (await derivePassword(password, parts[1], 100000)) === parts[2];
    }
    return false;
  } catch (_) { return false; }
}
async function readBody(req) {
  // Appwrite Functions expose parsed request data on req.bodyJson;
  // unlike the Web Request API, req.text() is not available here.
  if (req && req.bodyJson !== undefined && req.bodyJson !== null) {
    const parsed = req.bodyJson;
    const size = JSON.stringify(parsed).length;
    if (size > 100000) throw new Error("حجم درخواست بیش از حد مجاز است.");
    if (typeof parsed === "object") return parsed;
    if (typeof parsed === "string") {
      try { return JSON.parse(parsed); }
      catch (_) { throw new Error("فرمت اطلاعات ارسالی معتبر نیست."); }
    }
  }

  const rawValue = req && (
    req.bodyRaw !== undefined ? req.bodyRaw :
    req.bodyText !== undefined ? req.bodyText :
    req.body !== undefined ? req.body : ""
  );
  if (rawValue && typeof rawValue === "object") {
    if (JSON.stringify(rawValue).length > 100000) throw new Error("حجم درخواست بیش از حد مجاز است.");
    return rawValue;
  }

  const raw = rawValue == null ? "" : String(rawValue);
  if (raw.length > 100000) throw new Error("حجم درخواست بیش از حد مجاز است.");
  if (!raw) return {};
  try { return JSON.parse(raw); }
  catch (_) { throw new Error("فرمت اطلاعات ارسالی معتبر نیست."); }
}
function queryEqual(attribute, value) {
  return JSON.stringify({ method: "equal", attribute: attribute, values: Array.isArray(value) ? value : [value] });
}
function queryGreater(attribute, value) {
  return JSON.stringify({ method: "greaterThan", attribute: attribute, values: [value] });
}
function queryOrder(attribute, direction) {
  return JSON.stringify({ method: direction === "asc" ? "orderAsc" : "orderDesc", attribute: attribute });
}
function queryLimit(limit) {
  return JSON.stringify({ method: "limit", values: [limit] });
}

async function appwrite(path, method, body) {
  const key = process.env.APPWRITE_API_KEY;
  if (!key) throw new Error("APPWRITE_API_KEY تنظیم نشده است.");
  const response = await fetch(APPWRITE_ENDPOINT + path, {
    method: method || "GET",
    headers: {
      "X-Appwrite-Project": APPWRITE_PROJECT_ID,
      "X-Appwrite-Key": key,
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const raw = await response.text();
  let data = {};
  if (raw) {
    try { data = JSON.parse(raw); }
    catch (_) { data = { message: raw.slice(0, 400) }; }
  }
  if (!response.ok) {
    const err = new Error(data.message || data.error || ("Appwrite HTTP " + response.status));
    err.status = response.status;
    err.type = data.type || null;
    err.code = data.code || response.status;
    throw err;
  }
  return data;
}
const tablePath = table => "/tablesdb/" + encodeURIComponent(APPWRITE_DATABASE_ID) + "/tables/" + encodeURIComponent(table) + "/rows";
async function listRows(table, queries) {
  const data = await appwrite(tablePath(table) + "/query", "POST", { queries: queries || [], total: true });
  return Array.isArray(data.rows) ? data.rows : [];
}
function isValidRowId(id) {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,35}$/.test(String(id == null ? "" : id));
}
async function getRow(table, id) {
  // Never send an invalid legacy/external identifier to an Appwrite rowId path.
  if (!isValidRowId(id)) return null;
  try {
    return await appwrite(tablePath(table) + "/" + encodeURIComponent(String(id)), "GET");
  } catch (e) {
    if (e.status === 404) return null;
    throw e;
  }
}
async function createRow(table, data, id) {
  // Appwrite rowId is a UID: 1-36 ASCII letters, digits, dot, hyphen or underscore.
  // Normalize unexpected IDs before sending them to Appwrite.
  const rawId = id == null ? randomId(16) : String(id);
  const rowId = isValidRowId(rawId) ? rawId : (await sha256(rawId)).slice(0, 32);
  return appwrite(tablePath(table), "POST", { rowId: rowId, data: data });
}
async function updateRow(table, id, data) {
  if (!isValidRowId(id)) throw new Error("شناسه رکورد برای ویرایش معتبر نیست.");
  return appwrite(tablePath(table) + "/" + encodeURIComponent(String(id)), "PATCH", { data: data });
}
async function deleteRow(table, id) {
  if (!isValidRowId(id)) return;
  try { await appwrite(tablePath(table) + "/" + encodeURIComponent(String(id)), "DELETE"); }
  catch (e) { if (e.status !== 404) throw e; }
}
async function findOne(table, attribute, value) {
  const rows = await listRows(table, [queryEqual(attribute, value), queryLimit(1)]);
  return rows[0] || null;
}
function publicUser(row) {
  if (!row) return null;
  return {
    id: row.$id,
    username: row.username,
    display_name: row.display_name || row.username,
    avatar_url: row.avatar_url || "👽",
    bio: row.bio || "",
    role: row.role || "user",
    created_at: row.$createdAt
  };
}
function normalizedChatType(chat) {
  return String(chat && chat.type || "group").trim().toLowerCase();
}
function isChannelChat(chat) {
  return normalizedChatType(chat) === "channel";
}
function publicChat(row, memberRole, memberCount) {
  if (!row) return null;
  return {
    id: row.$id,
    name: row.name,
    title: row.name,
    type: row.type || "group",
    owner_id: row.owner_id,
    avatar_url: row.avatar_url || (row.type === "channel" ? "📢" : "👥"),
    bio: row.description || "",
    description: row.description || "",
    is_private: Boolean(row.is_private),
    member_role: memberRole || null,
    is_member: Boolean(memberRole),
    member_count: memberCount || 0,
    created_at: row.$createdAt
  };
}
function getToken(req) {
  const header = req.headers.authorization || req.headers.Authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}
async function getUser(req) {
  const token = getToken(req);
  if (!token) return null;
  const session = await findOne("sessions", "token_hash", await sha256(token));
  if (!session || !session.expires_at || new Date(session.expires_at).getTime() <= Date.now()) return null;
  const profile = await getRow("profiles", session.user_id);
  if (!profile || profile.is_banned) return null;
  return publicUser(profile);
}
async function createSession(user) {
  const token = randomId(32);
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await createRow("sessions", { user_id: user.id, token_hash: await sha256(token), expires_at: expires });
  return token;
}
async function ownerExists() {
  const owners = await listRows("profiles", [queryEqual("role", "owner"), queryLimit(1)]);
  return owners.length > 0;
}
async function isMember(chatId, userId) {
  return Boolean(await findOne("memberships", "chat_id", chatId).then(async first => {
    if (!first) return false;
    const rows = await listRows("memberships", [queryEqual("chat_id", chatId), queryEqual("user_id", userId), queryLimit(1)]);
    return rows.length > 0;
  }));
}
async function membership(chatId, userId) {
  const rows = await listRows("memberships", [queryEqual("chat_id", chatId), queryEqual("user_id", userId), queryLimit(1)]);
  return rows[0] || null;
}
async function canManageChat(chatId, user) {
  if (user && user.role === "owner") return true;
  const member = user ? await membership(chatId, user.id) : null;
  return Boolean(member && ["owner", "admin"].includes(String(member.role || "").trim().toLowerCase()));
}
async function requireUser(req, res, headers) {
  const user = await getUser(req);
  if (!user) json(res, { error: "ابتدا وارد حساب کاربری شوید." }, 401, headers);
  return user;
}
async function requireOwner(req, res, headers) {
  const user = await getUser(req);
  if (!user || user.role !== "owner") json(res, { error: "دسترسی مالک لازم است." }, 403, headers);
  return user && user.role === "owner" ? user : null;
}
async function getChat(id) { return getRow("chats", id); }
async function ensureGuestProfile(guestId, displayName) {
  const id = String(guestId || "");
  if (!/^guest_[a-f0-9]{24}$/.test(id)) throw new Error("شناسه مهمان معتبر نیست.");
  const existing = await getRow("profiles", id);
  if (existing) return existing;
  const name = String(displayName || "مهمان").trim().slice(0, 30) || "مهمان";
  const username = "guest" + id.slice(6);
  try {
    return await createRow("profiles", {
      username, display_name: name, bio: "", avatar_url: "👽",
      role: "guest", is_banned: false, ban_reason: "", password_hash: ""
    }, id);
  } catch (e) {
    const raced = await getRow("profiles", id);
    if (raced) return raced;
    throw e;
  }
}

async function getMessageWithSender(row) {
  const sender = row ? await getRow("profiles", row.sender_id) : null;
  const content = row && row.is_deleted ? "این پیام برای همه حذف شده است." : (row ? row.content : "");
  const senderId = String(row?.sender_id || "");
  let guestName = "مهمان";
  if (senderId.startsWith("guest_")) {
    const separator = senderId.indexOf("_", 6);
    const suffix = separator >= 0 ? senderId.slice(separator + 1) : "";
    if (suffix) {
      try { guestName = decodeURIComponent(suffix).slice(0, 30) || "مهمان"; } catch (_) {}
    }
  }
  const displayName = sender ? (sender.display_name || sender.username) : (senderId.startsWith("guest_") ? guestName : "کاربر حذف‌شده");
  const displayUsername = sender ? sender.username : (senderId.startsWith("guest_") ? guestName : "");
  return {
    ...row,
    id: row.$id,
    text: content,
    content: content,
    username: displayUsername,
    name: displayName,
    sender_name: displayName,
    sender_username: displayUsername,
    avatar: sender ? (sender.avatar_url || "👽") : "👽",
    sender_avatar: sender ? (sender.avatar_url || "👽") : "👽",
    role: sender ? (sender.role || "user") : "user",
    created_at: row.$createdAt
  };
}

export default async ({ req, res, log, error }) => {
  // This API uses Bearer tokens rather than browser cookies, so wildcard CORS is
  // appropriate and avoids origin-header normalization differences in Appwrite.
  const headers = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Accept, Content-Type, Authorization, X-Requested-With",
    "Access-Control-Max-Age": "86400"
  };
  if (req.method === "OPTIONS") {
    return res.text("", 204, headers);
  }

  try {
    const path = (req.path || "/").replace(/\/+$/, "") || "/";
    const method = req.method;
    let match = null;
    const url = new URL(req.url);
    const respond = (data, status) => json(res, data, status || 200, headers);

    if ((path === "/" || path === "/health") && method === "GET") {
      const keyPresent = Boolean(process.env.APPWRITE_API_KEY);
      if (!keyPresent) return respond({ status: "error", database: false, reason: "APPWRITE_API_KEY missing" }, 500);
      const data = await appwrite("/tablesdb/" + APPWRITE_DATABASE_ID + "/tables", "GET");
      const tables = Array.isArray(data.tables) ? data.tables : [];
      const ids = tables.map(t => t.$id);
      const missingTables = REQUIRED_TABLES.filter(id => !ids.includes(id));
      return respond({
        status: missingTables.length ? "error" : "ok",
        service: "Galaxy Chat API",
        platform: "Appwrite Functions",
        stage: "chat-api-v1",
        database: missingTables.length === 0,
        databaseId: APPWRITE_DATABASE_ID,
        tables: REQUIRED_TABLES.map(id => ({ id: id, exists: ids.includes(id) })),
        missingTables: missingTables
      }, missingTables.length ? 503 : 200);
    }

    if (path === "/debug" && method === "GET") {
      return respond({
        status: "ok",
        service: "Galaxy Chat API",
        stage: "chat-api-v1",
        database: true,
        ownerExists: await ownerExists(),
        ownerKeyConfigured: Boolean(process.env.OWNER_SECRET)
      });
    }

    if (path === "/auth/register" && method === "POST") {
      const body = await readBody(req);
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[a-z0-9_]{3,20}$/.test(username)) return respond({ error: "نام کاربری باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد." }, 400);
      if (password.length < 10 || password.length > 128) return respond({ error: "رمز عبور باید بین ۱۰ تا ۱۲۸ نویسه باشد." }, 400);
      if (await findOne("profiles", "username", username)) return respond({ error: "این نام کاربری قبلاً ثبت شده است." }, 409);
      const id = randomId(16);
      const password_hash = await hashPassword(password);
      const createdProfile = await createRow("profiles", {
        username: username, display_name: username, bio: "", avatar_url: "👽",
        role: "user", ban_reason: "", is_banned: false, password_hash: password_hash
      }, id);
      // The create-row response already contains the new profile; avoid an extra
      // Appwrite round trip during signup.
      const user = publicUser(createdProfile);
      return respond({ status: "ok", token: await createSession(user), user: user }, 201);
    }

    if (path === "/auth/login" && method === "POST") {
      const body = await readBody(req);
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      const record = await findOne("profiles", "username", username);
      if (!record || !(await verifyPassword(password, record.password_hash))) return respond({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401);
      if (record.is_banned) return respond({ error: "حساب کاربری شما مسدود شده است." }, 403);
      const user = publicUser(record);
      return respond({ status: "ok", token: await createSession(user), user: user });
    }

    if (path === "/auth/me" && method === "GET") {
      const user = await getUser(req);
      if (!user) return respond({ error: "نشست معتبر نیست." }, 401);
      return respond({ status: "ok", user: user });
    }

    if (path === "/profile" && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const body = await readBody(req);
      const changes = {};
      if (body.display_name !== undefined) {
        const value = String(body.display_name || "").trim();
        if (value.length < 1 || value.length > 40) return respond({ error: "نام نمایشی باید بین ۱ تا ۴۰ نویسه باشد." }, 400);
        changes.display_name = value;
      }
      if (body.bio !== undefined) {
        const value = String(body.bio || "").trim();
        if (value.length > 300) return respond({ error: "بیوگرافی حداکثر ۳۰۰ نویسه باشد." }, 400);
        changes.bio = value;
      }
      if (body.username !== undefined) {
        const value = String(body.username || "").trim().replace(/^@/, "").toLowerCase();
        if (!/^[a-z0-9_]{3,20}$/.test(value)) return respond({ error: "آیدی باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد." }, 400);
        const existing = await findOne("profiles", "username", value);
        if (existing && existing.$id !== user.id) return respond({ error: "این آیدی قبلاً استفاده شده است." }, 409);
        changes.username = value;
      }
      if (!Object.keys(changes).length) return respond({ error: "تغییری برای ذخیره ارسال نشده است." }, 400);
      await updateRow("profiles", user.id, changes);
      return respond({ status: "ok", user: publicUser(await getRow("profiles", user.id)) });
    }

    match = path.match(/^\/users\/([^/]+)$/);
    if (match && method === "GET") {
      const viewer = await getUser(req);
      if (!viewer) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const target = await getRow("profiles", decodeURIComponent(match[1]));
      if (!target || target.is_banned) return respond({ error: "این پروفایل پیدا نشد." }, 404);
      return respond({ status: "ok", user: publicUser(target) });
    }

    if (path === "/auth/logout" && method === "POST") {
      const token = getToken(req);
      if (token) {
        const session = await findOne("sessions", "token_hash", await sha256(token));
        if (session) await deleteRow("sessions", session.$id);
      }
      return respond({ status: "ok" });
    }

    if (path === "/owner/status" && method === "GET") {
      const user = await getUser(req);
      const exists = await ownerExists();
      return respond({ status: "ok", is_owner: Boolean(user && user.role === "owner"), claim_available: !exists, ownerExists: exists });
    }

    if (path === "/owner/claim" && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب کاربری شوید." }, 401);
      const body = await readBody(req);
      const secret = process.env.OWNER_SECRET || "";
      if (!secret) return respond({ error: "OWNER_SECRET در تنظیمات تابع ثبت نشده است." }, 500);
      if (String(body.key || "") !== secret) return respond({ error: "کلید مالک اشتباه است." }, 403);
      const current = await getRow("profiles", user.id);
      if (!current) return respond({ error: "پروفایل حساب پیدا نشد." }, 404);
      if (current.role === "owner") return respond({ status: "ok", role: "owner", user: publicUser(current) });
      if (await ownerExists()) return respond({ error: "حساب مالک قبلاً ساخته شده است." }, 409);
      await updateRow("profiles", user.id, { role: "owner" });
      const promoted = await getRow("profiles", user.id);
      return respond({ status: "ok", role: "owner", user: publicUser(promoted) });
    }

    if (path === "/owner/register" && method === "POST") {
      const body = await readBody(req);
      const secret = process.env.OWNER_SECRET || "";
      if (!secret) return respond({ error: "OWNER_SECRET در تنظیمات تابع ثبت نشده است." }, 500);
      if (String(body.key || "") !== secret) return respond({ error: "کلید مالک اشتباه است." }, 403);
      if (await ownerExists()) return respond({ error: "حساب مالک قبلاً ساخته شده است." }, 409);
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[a-z0-9_]{3,20}$/.test(username)) return respond({ error: "نام کاربری معتبر نیست." }, 400);
      if (password.length < 10 || password.length > 128) return respond({ error: "رمز عبور باید بین ۱۰ تا ۱۲۸ نویسه باشد." }, 400);
      if (await findOne("profiles", "username", username)) return respond({ error: "این نام کاربری قبلاً ثبت شده است." }, 409);
      const id = randomId(16);
      await createRow("profiles", {
        username: username, display_name: username, bio: "", avatar_url: "👽",
        role: "owner", ban_reason: "", is_banned: false, password_hash: await hashPassword(password)
      }, id);
      const user = publicUser(await getRow("profiles", id));
      return respond({ status: "ok", token: await createSession(user), user: user }, 201);
    }

    match = path.match(/^\/dm\/([^/]+)$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const targetId = decodeURIComponent(match[1]);
      if (!targetId || targetId === user.id) return respond({ error: "نمی‌توانید به خودتان پیام خصوصی بدهید." }, 400);
      const target = await getRow("profiles", targetId);
      if (!target || target.is_banned) return respond({ error: "کاربر موردنظر پیدا نشد." }, 404);
      const mine = await listRows("memberships", [queryEqual("user_id", user.id), queryLimit(1000)]);
      const theirs = await listRows("memberships", [queryEqual("user_id", targetId), queryLimit(1000)]);
      const theirsSet = new Set(theirs.map(row => row.chat_id));
      let chat = null;
      for (const membershipRow of mine) {
        if (!theirsSet.has(membershipRow.chat_id)) continue;
        const candidate = await getChat(membershipRow.chat_id);
        if (!candidate || candidate.type !== "private") continue;
        const participants = await listRows("memberships", [queryEqual("chat_id", candidate.$id), queryLimit(10)]);
        const participantIds = new Set(participants.map(item => item.user_id));
        if (participants.length === 2 && participantIds.has(user.id) && participantIds.has(targetId)) {
          chat = candidate;
          break;
        }
      }
      if (!chat) {
        const id = randomId(16);
        chat = await createRow("chats", { type: "private", name: ((user.username || "کاربر") + " و " + (target.username || "کاربر")).slice(0, 80), owner_id: user.id, description: "", is_private: true }, id);
        await createRow("memberships", { chat_id: id, user_id: user.id, role: "member", joined_at: nowIso() });
        await createRow("memberships", { chat_id: id, user_id: targetId, role: "member", joined_at: nowIso() });
        chat = await getChat(id);
      }
      return respond({ status: "ok", chat: { ...publicChat(chat, "member", 2), type: "private", peer: publicUser(target) } }, 201);
    }

    if (path === "/chats" && method === "GET") {
      const user = await getUser(req);
      const guestId = String(url.searchParams.get("guest_id") || "");
      const guest = !user && /^guest_[a-f0-9]{24}$/.test(guestId) ? { id: guestId } : null;
      const viewer = user || guest;
      const rows = await listRows("chats", [queryOrder("$createdAt", "desc"), queryLimit(100)]);
      const chats = [];
      for (const row of rows) {
        if (row.type === "private" && (!viewer || !(await membership(row.$id, viewer.id)))) continue;
        const member = viewer ? await membership(row.$id, viewer.id) : null;
        const members = await listRows("memberships", [queryEqual("chat_id", row.$id), queryLimit(1000)]);
        let item = publicChat(row, member && member.role, members.length);
        if (row.type === "private" && user) {
          const peerMembership = members.find(m => m.user_id !== user.id);
          const peer = peerMembership ? await getRow("profiles", peerMembership.user_id) : null;
          if (peer) item = { ...item, name: peer.display_name || peer.username, title: peer.display_name || peer.username, avatar_url: peer.avatar_url || "👽", peer: publicUser(peer) };
        }
        chats.push(item);
      }
      return respond({ status: "ok", chats: chats });
    }

    if (path === "/chats" && method === "POST") {
      let user = await getUser(req);
      const body = await readBody(req);
      const guestId = String(body.guest_id || "");
      const isGuest = !user && /^guest_[a-f0-9]{24}$/.test(guestId);
      const guestName = String(body.guest_name || "مهمان").trim().slice(0, 30) || "مهمان";
      if (!user && isGuest) {
        await ensureGuestProfile(guestId, guestName);
        user = { id: guestId, username: "guest" + guestId.slice(6), display_name: guestName, role: "guest" };
      }
      if (!user) return respond({ error: "برای ساخت گفتگو، ابتدا یک نام مهمان انتخاب کنید." }, 401);
      const name = String(body.name || body.title || "").trim();
      const type = String(body.type || "group");
      if (name.length < 2 || name.length > 80) return respond({ error: "نام گروه یا کانال باید بین ۲ تا ۸۰ کاراکتر باشد." }, 400);
      if (!["group", "channel", "private"].includes(type)) return respond({ error: "نوع گفتگو معتبر نیست." }, 400);
      if (isGuest && type !== "group") return respond({ error: "مهمان فقط می‌تواند گروه عمومی بسازد." }, 403);
      const id = randomId(16);
      await createRow("chats", {
        type: type, name: name, owner_id: user.id,
        description: String(body.bio || body.description || ""),
        is_private: type === "private"
      }, id);
      await createRow("memberships", { chat_id: id, user_id: user.id, role: "owner", joined_at: nowIso() });
      return respond({ status: "ok", chat: publicChat(await getRow("chats", id), "owner", 1) }, 201);
    }

    match = path.match(/^\/chats\/([^/]+)\/join$/);
    if (match && method === "POST") {
      let user = await getUser(req);
      const body = await readBody(req);
      const guestId = String(body.guest_id || "");
      const isGuest = !user && /^guest_[a-f0-9]{24}$/.test(guestId);
      const guestName = String(body.guest_name || "مهمان").trim().slice(0, 30) || "مهمان";
      if (!user && isGuest) {
        await ensureGuestProfile(guestId, guestName);
        user = { id: guestId, username: "guest" + guestId.slice(6), display_name: guestName, role: "guest" };
      }
      if (!user) return respond({ error: "برای عضویت، ابتدا یک نام مهمان انتخاب کنید." }, 401);
      const chatId = decodeURIComponent(match[1]);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      if (isGuest && (chat.type !== "group" || chat.is_private)) return respond({ error: "مهمان فقط می‌تواند به گروه‌های عمومی بپیوندد." }, 403);
      let member = await membership(chatId, user.id);
      if (!member) member = await createRow("memberships", { chat_id: chatId, user_id: user.id, role: "member", joined_at: nowIso() });
      const members = await listRows("memberships", [queryEqual("chat_id", chatId), queryLimit(1000)]);
      return respond({ status: "ok", joined: true, chat: publicChat(chat, member.role, members.length) });
    }

    match = path.match(/^\/chats\/([^/]+)\/edit$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const chatId = decodeURIComponent(match[1]);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      if (!(await canManageChat(chatId, user))) return respond({ error: "اجازه ویرایش این گفتگو را ندارید." }, 403);
      const body = await readBody(req);
      const changes = {};
      if (body.name !== undefined || body.title !== undefined) changes.name = String(body.name || body.title).trim();
      if (body.bio !== undefined || body.description !== undefined) changes.description = String(body.bio ?? body.description);
      if (body.type !== undefined) changes.type = String(body.type);
      await updateRow("chats", chatId, changes);
      return respond({ status: "ok", chat: publicChat(await getChat(chatId)) });
    }

    match = path.match(/^\/chats\/([^/]+)\/delete$/);
    if (match && (method === "POST" || method === "DELETE")) {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const chatId = decodeURIComponent(match[1]);
      if (!(await getChat(chatId))) return respond({ error: "گفتگو پیدا نشد." }, 404);
      if (!(await canManageChat(chatId, user))) return respond({ error: "اجازه حذف این گفتگو را ندارید." }, 403);
      const related = ["messages", "memberships", "pins", "reports"];
      for (const table of related) {
        const rows = await listRows(table, [queryEqual("chat_id", chatId), queryLimit(5000)]);
        for (const row of rows) await deleteRow(table, row.$id);
      }
      await deleteRow("chats", chatId);
      return respond({ status: "ok" });
    }

    // بارگذاری تصویر پروفایل کاربر
    if (path === "/profile/avatar" && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      if (!req.raw || typeof req.raw.formData !== "function") return respond({ error: "دریافت فایل پشتیبانی نمی‌شود." }, 501);
      const form = await req.raw.formData();
      const file = form.get("file");
      if (!file || typeof file.arrayBuffer !== "function") return respond({ error: "تصویری انتخاب نشده است." }, 400);
      const mime = String(file.type || "").toLowerCase();
      if (!["image/jpeg", "image/png", "image/webp"].includes(mime)) return respond({ error: "فقط تصویر JPG، PNG یا WEBP مجاز است." }, 415);
      if (file.size < 1 || file.size > 50 * 1024 * 1024) return respond({ error: "حجم تصویر باید کمتر از ۵۰ مگابایت باشد." }, 413);
      const bucketId = "6b22c3e300204dd1e2d0";
      const fileId = randomId(16);
      const uploadForm = new FormData();
      uploadForm.append("fileId", fileId);
      uploadForm.append("file", new Blob([await file.arrayBuffer()], { type: mime }), String(file.name || "avatar").replace(/[\\/\r\n]/g, "_").slice(0, 100));
      const key = process.env.APPWRITE_API_KEY;
      if (!key) return respond({ error: "کلید دسترسی فایل‌های سرور تنظیم نشده است." }, 500);
      const uploaded = await fetch(APPWRITE_ENDPOINT + "/storage/buckets/" + encodeURIComponent(bucketId) + "/files", {
        method: "POST",
        headers: { "X-Appwrite-Project": APPWRITE_PROJECT_ID, "X-Appwrite-Key": key, "Accept": "application/json" },
        body: uploadForm
      });
      const uploadText = await uploaded.text();
      let uploadData = {};
      try { uploadData = uploadText ? JSON.parse(uploadText) : {}; } catch (_) {}
      if (!uploaded.ok) return respond({ error: uploadData.message || "بارگذاری تصویر ناموفق بود." }, uploaded.status);
      const avatarUrl = "https://chat-galaxy-api.fra.appwrite.run/avatars/" + encodeURIComponent(fileId);
      await updateRow("profiles", user.id, { avatar_url: avatarUrl });
      return respond({ status: "ok", avatar_url: avatarUrl });
    }

    // بارگذاری تصویر گروه یا کانال؛ ستون avatar_url باید در جدول chats ساخته شده باشد.
    match = path.match(/^\/chats\/([^/]+)\/avatar$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const chatId = decodeURIComponent(match[1]);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گروه پیدا نشد." }, 404);
      if (!(await canManageChat(chatId, user))) return respond({ error: "فقط مدیر یا مالک گروه می‌تواند عکس آن را تغییر دهد." }, 403);
      if (!req.raw || typeof req.raw.formData !== "function") return respond({ error: "دریافت فایل پشتیبانی نمی‌شود." }, 501);
      const form = await req.raw.formData();
      const file = form.get("file");
      if (!file || typeof file.arrayBuffer !== "function") return respond({ error: "تصویری انتخاب نشده است." }, 400);
      const mime = String(file.type || "").toLowerCase();
      if (!["image/jpeg", "image/png", "image/webp"].includes(mime)) return respond({ error: "فقط تصویر JPG، PNG یا WEBP مجاز است." }, 415);
      if (file.size < 1 || file.size > 50 * 1024 * 1024) return respond({ error: "حجم تصویر باید کمتر از ۵۰ مگابایت باشد." }, 413);
      const bucketId = "6b22c3e300204dd1e2d0";
      const fileId = randomId(16);
      const uploadForm = new FormData();
      uploadForm.append("fileId", fileId);
      uploadForm.append("file", new Blob([await file.arrayBuffer()], { type: mime }), String(file.name || "group-avatar").replace(/[\\/\r\n]/g, "_").slice(0, 100));
      const key = process.env.APPWRITE_API_KEY;
      if (!key) return respond({ error: "کلید دسترسی فایل‌های سرور تنظیم نشده است." }, 500);
      const uploaded = await fetch(APPWRITE_ENDPOINT + "/storage/buckets/" + encodeURIComponent(bucketId) + "/files", {
        method: "POST",
        headers: { "X-Appwrite-Project": APPWRITE_PROJECT_ID, "X-Appwrite-Key": key, "Accept": "application/json" },
        body: uploadForm
      });
      const uploadText = await uploaded.text();
      let uploadData = {};
      try { uploadData = uploadText ? JSON.parse(uploadText) : {}; } catch (_) {}
      if (!uploaded.ok) return respond({ error: uploadData.message || "بارگذاری تصویر ناموفق بود." }, uploaded.status);
      const avatarUrl = "https://chat-galaxy-api.fra.appwrite.run/avatars/" + encodeURIComponent(fileId);
      await updateRow("chats", chatId, { avatar_url: avatarUrl });
      return respond({ status: "ok", avatar_url: avatarUrl });
    }

    // ارائه امن و یکپارچه تصاویر پروفایل و گروه از Appwrite Storage
    match = path.match(/^\/avatars\/([^/]+)$/);
    if (match && method === "GET") {
      const fileId = decodeURIComponent(match[1]);
      if (!/^[a-f0-9]{32}$/.test(fileId)) return respond({ error: "شناسه تصویر معتبر نیست." }, 400);
      const bucketId = "6b22c3e300204dd1e2d0";
      const key = process.env.APPWRITE_API_KEY;
      if (!key) return respond({ error: "کلید دسترسی فایل‌های سرور تنظیم نشده است." }, 500);
      const fileResponse = await fetch(APPWRITE_ENDPOINT + "/storage/buckets/" + encodeURIComponent(bucketId) + "/files/" + encodeURIComponent(fileId) + "/view", {
        headers: { "X-Appwrite-Project": APPWRITE_PROJECT_ID, "X-Appwrite-Key": key }
      });
      if (!fileResponse.ok) {
        const detail = await fileResponse.text();
        return respond({ error: "دریافت تصویر از فضای ذخیره‌سازی ناموفق بود.", detail: detail.slice(0, 300) }, fileResponse.status);
      }
      const bytes = await fileResponse.arrayBuffer();
      const contentType = fileResponse.headers.get("content-type") || "application/octet-stream";
      if (!/^image\/(jpeg|png|webp)$/i.test(contentType)) return respond({ error: "نوع فایل ذخیره‌شده تصویر معتبر نیست." }, 415);
      return new Response(bytes, { status: 200, headers: {
        ...headers,
        "Content-Type": contentType,
        "Content-Length": String(bytes.byteLength),
        "Cache-Control": "public, max-age=86400",
        "X-Content-Type-Options": "nosniff"
      }});
    }

    if (path === "/media" && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      if (!req.raw || typeof req.raw.formData !== "function") return respond({ error: "دریافت فایل در این نسخه از Runtime پشتیبانی نمی‌شود." }, 501);
      const form = await req.raw.formData();
      const chatId = String(form.get("chat_id") || "");
      const kind = String(form.get("kind") || "file");
      const file = form.get("file");
      if (!chatId || !file || typeof file.arrayBuffer !== "function") return respond({ error: "فایل یا شناسه گفتگو ارسال نشده است." }, 400);
      if (file.size < 1 || file.size > 50 * 1024 * 1024) return respond({ error: "حجم فایل باید کمتر از ۵۰ مگابایت باشد." }, 413);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      const member = await membership(chatId, user.id);
      if (chat.type === "private" && !member) return respond({ error: "عضو این گفتگو نیستید." }, 403);
      if (isChannelChat(chat) && !(await canManageChat(chatId, user))) return respond({ error: "فقط مالک و مدیران کانال می‌توانند فایل ارسال کنند." }, 403);
      const mime = String(file.type || "application/octet-stream").toLowerCase();
      const allowed = /^(image\/(jpeg|png|gif|webp)|audio\/(webm|ogg|mpeg|mp4|wav|x-wav)|video\/(mp4|webm|quicktime|ogg|x-matroska|x-msvideo|mpeg|3gpp|3gpp2)|application\/pdf|text\/plain|application\/(zip|vnd\.openxmlformats-officedocument\.[a-z0-9.-]+|msword|vnd\.ms-excel|vnd\.ms-powerpoint))$/;
      if (!allowed.test(mime)) return respond({ error: "این نوع فایل پشتیبانی نمی‌شود." }, 415);
      if (!["image", "audio", "video", "file"].includes(kind)) return respond({ error: "نوع رسانه معتبر نیست." }, 400);
      if (kind === "image" && !mime.startsWith("image/")) return respond({ error: "فایل انتخاب‌شده تصویر نیست." }, 400);
      if (kind === "audio" && !mime.startsWith("audio/")) return respond({ error: "فایل انتخاب‌شده صوتی نیست." }, 400);
      if (kind === "video" && !mime.startsWith("video/")) return respond({ error: "فایل انتخاب‌شده ویدیو نیست." }, 400);
      const bucketId = "6b22c3e300204dd1e2d0";
      const fileId = randomId(16);
      const uploadForm = new FormData();
      uploadForm.append("fileId", fileId);
      uploadForm.append("file", new Blob([await file.arrayBuffer()], { type: mime }), String(file.name || "upload").replace(/[\\/\r\n]/g, "_").slice(0, 120));
      const key = process.env.APPWRITE_API_KEY;
      if (!key) return respond({ error: "کلید دسترسی سرور تنظیم نشده است." }, 500);
      const uploaded = await fetch(APPWRITE_ENDPOINT + "/storage/buckets/" + encodeURIComponent(bucketId) + "/files", {
        method: "POST",
        headers: { "X-Appwrite-Project": APPWRITE_PROJECT_ID, "X-Appwrite-Key": key, "Accept": "application/json" },
        body: uploadForm
      });
      const uploadText = await uploaded.text();
      let uploadData = {};
      try { uploadData = uploadText ? JSON.parse(uploadText) : {}; } catch (_) {}
      if (!uploaded.ok) {
        const err = new Error(uploadData.message || "بارگذاری در فضای ذخیره‌سازی ناموفق بود.");
        err.status = uploaded.status; throw err;
      }
      const mediaData = {
        galaxy_media: 1, kind: kind, bucket_id: bucketId, file_id: fileId,
        name: String(file.name || "فایل").slice(0, 120), mime_type: mime, size: file.size
      };
      const row = await createRow("messages", {
        chat_id: chatId, sender_id: user.id, content: JSON.stringify(mediaData),
        reply_to: "", edited: false, is_deleted: false
      }, randomId(16));
      return respond({ status: "ok", message: await getMessageWithSender(row) }, 201);
    }

    const mediaMatch = path.match(/^\/media\/([^/]+)$/);
    if (mediaMatch && method === "GET") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const fileId = decodeURIComponent(mediaMatch[1]);
      const chatId = String(url.searchParams.get("chat_id") || "");
      const chat = chatId ? await getChat(chatId) : null;
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      if (chat.type === "private" && !(await membership(chatId, user.id))) return respond({ error: "اجازه مشاهده این گفتگو را ندارید." }, 403);
      const rows = await listRows("messages", [queryEqual("chat_id", chatId), queryLimit(200)]);
      let media = null;
      for (const row of rows) {
        if (row.is_deleted) continue;
        try {
          const parsed = JSON.parse(row.content || "");
          if (parsed && parsed.galaxy_media === 1 && parsed.file_id === fileId) { media = parsed; break; }
        } catch (_) {}
      }
      if (!media) return respond({ error: "فایل در این گفتگو پیدا نشد." }, 404);
      const key = process.env.APPWRITE_API_KEY;
      const fileResponse = await fetch(APPWRITE_ENDPOINT + "/storage/buckets/" + encodeURIComponent(media.bucket_id) + "/files/" + encodeURIComponent(fileId) + "/view", {
        headers: { "X-Appwrite-Project": APPWRITE_PROJECT_ID, "X-Appwrite-Key": key }
      });
      if (!fileResponse.ok) return respond({ error: "دریافت فایل از فضای ذخیره‌سازی ناموفق بود." }, fileResponse.status);
      const bytes = await fileResponse.arrayBuffer();
      const contentType = media.mime_type || "application/octet-stream";
      return new Response(bytes, { status: 200, headers: {
        ...headers, "Content-Type": contentType, "Content-Length": String(bytes.byteLength),
        "Content-Disposition": "inline", "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff"
      }});
    }

    if (path === "/messages" && method === "GET") {
      const chatId = url.searchParams.get("chat_id");
      if (!chatId) return respond({ error: "شناسه گفتگو ارسال نشده است." }, 400);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      const user = await getUser(req);
      const member = user ? await membership(chatId, user.id) : null;
      if (chat.type === "private" && !member) return respond({ error: "اجازه مشاهده این گفتگو را ندارید." }, 403);
      const rows = await listRows("messages", [queryEqual("chat_id", chatId), queryOrder("$createdAt", "asc"), queryLimit(200)]);
      const pinRows = await listRows("pins", [queryEqual("chat_id", chatId), queryLimit(1000)]);
      const pinnedMessageIds = new Set(pinRows.map(pin => String(pin.message_id || "")));
      const messages = [];
      for (const row of rows) {
        const message = await getMessageWithSender(row);
        messages.push({ ...message, is_pinned: pinnedMessageIds.has(String(row.$id)) });
      }
      return respond({ status: "ok", messages: messages });
    }

    if (path === "/messages" && method === "POST") {
      const body = await readBody(req);
      let user = await getUser(req);
      const guestId = String(body.guest_id || "");
      const isGuest = !user && /^guest_[a-f0-9]{24}$/.test(guestId);
      const guestName = String(body.guest_name || "مهمان").trim().slice(0, 30) || "مهمان";
      if (!user && isGuest) {
        await ensureGuestProfile(guestId, guestName);
        user = { id: guestId, username: "guest" + guestId.slice(6), display_name: guestName, role: "guest" };
      }
      if (!user) return respond({ error: "برای ارسال پیام، حساب بسازید یا به‌صورت مهمان وارد شوید." }, 401);
      const chatId = String(body.chat_id || "");
      const content = String(body.content ?? body.text ?? "").trim();
      if (!chatId) return respond({ error: "شناسه گفتگو ارسال نشده است." }, 400);
      if (!content || content.length > (isGuest ? 2000 : 10000)) return respond({ error: "متن پیام خالی یا بیش از حد مجاز است." }, 400);
      const chat = await getChat(chatId);
      if (!chat) return respond({ error: "گفتگو پیدا نشد." }, 404);
      if (isGuest && (chat.type === "private" || chat.type === "channel" || chat.is_private)) {
        return respond({ error: "مهمان فقط می‌تواند در گروه‌های عمومی پیام بفرستد." }, 403);
      }
      // Enforce channel permissions before creating any membership or message.
      // Normalize the stored type so casing/whitespace cannot bypass the rule.
      if (isChannelChat(chat) && !(await canManageChat(chatId, user))) {
        return respond({ error: "فقط مالک و مدیران کانال می‌توانند پیام ارسال کنند." }, 403);
      }
      let member = await membership(chatId, user.id);
      if (!member && normalizedChatType(chat) === "private") return respond({ error: "عضو این گفتگو نیستید." }, 403);
      if (!member) {
        member = await createRow("memberships", { chat_id: chatId, user_id: user.id, role: "member", joined_at: nowIso() });
      }
      let replyTo = body.reply_to ?? null;
      if (replyTo && typeof replyTo === "object") replyTo = replyTo.id || replyTo.message_id || null;
      const id = randomId(16);
      const row = await createRow("messages", {
        chat_id: chatId, sender_id: user.id, content: content,
        reply_to: replyTo ? String(replyTo) : "",
        edited: false, is_deleted: false
      }, id);
      return respond({ status: "ok", message: await getMessageWithSender(row) }, 201);
    }

    match = path.match(/^\/messages\/([^/]+)\/edit$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const id = decodeURIComponent(match[1]);
      const row = await getRow("messages", id);
      if (!row) return respond({ error: "پیام پیدا نشد." }, 404);
      if (row.sender_id !== user.id && !(await canManageChat(row.chat_id, user))) return respond({ error: "اجازه ویرایش این پیام را ندارید." }, 403);
      const body = await readBody(req);
      const content = String(body.content ?? body.text ?? "").trim();
      if (!content || content.length > 10000) return respond({ error: "متن پیام معتبر نیست." }, 400);
      await updateRow("messages", id, { content: content, edited: true });
      return respond({ status: "ok", content: content, text: content });
    }

    match = path.match(/^\/messages\/([^/]+)\/delete$/);
    if (match && (method === "POST" || method === "DELETE")) {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const id = decodeURIComponent(match[1]);
      const row = await getRow("messages", id);
      if (!row) return respond({ error: "پیام پیدا نشد." }, 404);
      if (row.sender_id !== user.id && !(await canManageChat(row.chat_id, user))) return respond({ error: "اجازه حذف این پیام را ندارید." }, 403);
      await updateRow("messages", id, { is_deleted: true, content: "این پیام حذف شده است." });
      const pins = await listRows("pins", [queryEqual("message_id", id), queryLimit(100)]);
      for (const pin of pins) await deleteRow("pins", pin.$id);
      return respond({ status: "ok" });
    }

    match = path.match(/^\/messages\/([^/]+)\/pin$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const id = decodeURIComponent(match[1]);
      const message = await getRow("messages", id);
      if (!message) return respond({ error: "پیام پیدا نشد." }, 404);
      if (!(await canManageChat(message.chat_id, user))) return respond({ error: "فقط مدیر گفتگو می‌تواند پیام را سنجاق کند." }, 403);
      const existing = await listRows("pins", [queryEqual("message_id", id), queryLimit(1)]);
      if (existing.length) {
        await deleteRow("pins", existing[0].$id);
        return respond({ status: "ok", pinned: false });
      }
      await createRow("pins", { chat_id: message.chat_id, message_id: id, pinned_by: user.id });
      return respond({ status: "ok", pinned: true });
    }

    if (path === "/reports" && method === "POST") {
      const user = await getUser(req);
      if (!user) return respond({ error: "ابتدا وارد حساب شوید." }, 401);
      const body = await readBody(req);
      const reason = String(body.reason || "").trim();
      if (!reason) return respond({ error: "دلیل گزارش را وارد کنید." }, 400);
      const messageId = String(body.message_id || "");
      const chatId = String(body.chat_id || "");
      if (!messageId || !chatId) return respond({ error: "شناسه پیام یا گفتگو ارسال نشده است." }, 400);
      const message = await getRow("messages", messageId);
      if (!message || message.chat_id !== chatId) return respond({ error: "پیام موردنظر پیدا نشد." }, 404);
      const reportId = randomId(16);
      await createRow("reports", {
        reporter_id: user.id, target_user_id: String(body.target_user_id || message.sender_id || ""),
        chat_id: chatId, message_id: messageId,
        reason: reason, status: "pending", created_at: nowIso()
      }, reportId);
      return respond({ status: "ok", report_id: reportId }, 201);
    }

    if (path === "/owner/reports" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const rows = await listRows("reports", [queryOrder("$createdAt", "desc"), queryLimit(1000)]);
      const reports = [];
      for (const row of rows) {
        const reporter = row.reporter_id ? await getRow("profiles", row.reporter_id) : null;
        const target = row.target_user_id ? await getRow("profiles", row.target_user_id) : null;
        reports.push({ ...row, id: row.$id, reporter_username: reporter ? reporter.username : "", target_username: target ? target.username : "", created_at: row.$createdAt });
      }
      return respond({ status: "ok", reports: reports });
    }

    match = path.match(/^\/owner\/reports\/([^/]+)$/);
    if (match && method === "POST") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const id = decodeURIComponent(match[1]);
      const body = await readBody(req);
      let status = String(body.status || "resolved");
      if (status === "open") status = "pending";
      if (status === "closed") status = "resolved";
      if (!["pending", "reviewed", "resolved", "rejected"].includes(status)) return respond({ error: "وضعیت گزارش معتبر نیست." }, 400);
      if (!(await getRow("reports", id))) return respond({ error: "گزارش پیدا نشد." }, 404);
      await updateRow("reports", id, { status: status });
      return respond({ status: "ok" });
    }

    if (path === "/owner/users" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const rows = await listRows("profiles", [queryOrder("$createdAt", "desc"), queryLimit(1000)]);
      return respond({ status: "ok", users: rows.map(row => ({
        id: row.$id, username: row.username, avatar_url: row.avatar_url || "👽",
        bio: row.bio || "", role: row.role || "user", created_at: row.$createdAt,
        banned: row.is_banned ? 1 : 0, ban_reason: row.ban_reason || ""
      })) });
    }

    if (path === "/owner/ban" && method === "POST") {
      const owner = await getUser(req);
      if (!owner || owner.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const body = await readBody(req);
      const userId = String(body.user_id || "");
      if (!userId) return respond({ error: "شناسه کاربر ارسال نشده است." }, 400);
      if (userId === owner.id) return respond({ error: "نمی‌توانید حساب خودتان را مسدود کنید." }, 400);
      const target = await getRow("profiles", userId);
      if (!target) return respond({ error: "کاربر پیدا نشد." }, 404);
      if (target.role === "owner") return respond({ error: "امکان مسدود کردن مالک وجود ندارد." }, 403);
      await updateRow("profiles", userId, {
        is_banned: body.banned === false ? false : true,
        ban_reason: body.banned === false ? "" : String(body.reason || "مسدود شده توسط مالک")
      });
      return respond({ status: "ok" });
    }

    if (path === "/owner/chats" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const rows = await listRows("chats", [queryOrder("$createdAt", "desc"), queryLimit(1000)]);
      const chats = [];
      for (const row of rows) {
        const members = await listRows("memberships", [queryEqual("chat_id", row.$id), queryLimit(1000)]);
        const owner = row.owner_id ? await getRow("profiles", row.owner_id) : null;
        chats.push({ ...publicChat(row, null, members.length), owner_username: owner ? owner.username : "" });
      }
      return respond({ status: "ok", chats: chats });
    }

    if (path === "/owner/stats" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const tables = await Promise.all(["profiles", "chats", "messages", "reports"].map(t => listRows(t, [queryLimit(5000)])));
      const bans = tables[0].filter(row => row.is_banned).length;
      return respond({ status: "ok", stats: {
        users: tables[0].length, chats: tables[1].length, messages: tables[2].length,
        reports: tables[3].filter(row => row.status === "pending").length, bans: bans
      } });
    }

    if (path === "/owner/pinned" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      const rows = await listRows("pins", [queryLimit(1000)]);
      const pins = [];
      for (const row of rows) {
        const message = await getRow("messages", row.message_id);
        const chat = await getRow("chats", row.chat_id);
        const sender = message ? await getRow("profiles", message.sender_id) : null;
        pins.push({ ...row, id: row.$id, content: message ? message.content : "", sender_id: message ? message.sender_id : "", chat_name: chat ? chat.name : "", username: sender ? sender.username : "" });
      }
      return respond({ status: "ok", pins: pins });
    }

    if (path === "/owner/permissions" && method === "GET") {
      const user = await getUser(req);
      if (!user || user.role !== "owner") return respond({ error: "دسترسی مالک لازم است." }, 403);
      return respond({ status: "ok", role: "owner", permissions: [
        "manage_users", "manage_chats", "manage_messages", "manage_reports", "manage_bans", "view_stats"
      ] });
    }

    return respond({ error: "مسیر موردنظر پیدا نشد.", path: path, method: method }, 404);
  } catch (e) {
    const errorId = randomId(6);
    const status = e && e.status >= 400 && e.status < 500 ? e.status : 500;
    const diagnostic = {
      errorId,
      method: req.method || "",
      path: req.path || "",
      status,
      message: String(e && e.message ? e.message : e),
      type: e && e.type ? e.type : null,
      code: e && e.code ? e.code : null,
      stack: e && e.stack ? String(e.stack).slice(0, 5000) : null
    };
    if (error) error("Galaxy Chat API diagnostic: " + JSON.stringify(diagnostic));
    return res.json({
      error: status === 500 ? "خطای داخلی سرور" : (e.message || "درخواست نامعتبر است."),
      detail: status === 500 ? "درخواست در سرور پردازش نشد. شناسه خطا: " + errorId : (e.message || ""),
      errorId
    }, status, headers);
  }
};
