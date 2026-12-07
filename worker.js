// ============================================================================
// SceneForge License Server — Cloudflare Worker (1 file, không phụ thuộc ngoài)
// ----------------------------------------------------------------------------
// - Cấp & kiểm tra license key cho extension SceneForge.
// - Định dạng phản hồi của /v1/licenses/* BẮT CHƯỚC Lemon Squeezy License API
//   để extension chỉ cần đổi base URL là dùng được.
// - Nhận webhook PayOS (khách trả VietQR) → thanh toán thành công thì sinh key.
// - Dữ liệu lưu trong KV namespace binding tên LICENSE_KEYS.
// - Secrets cần đặt (wrangler secret put): PAYOS_CHECKSUM_KEY, ADMIN_SECRET,
//   ORDER_LOOKUP_SECRET.
// ============================================================================

// --- Cấu hình gói cước: số tiền (VNĐ) → số ngày sử dụng ---------------------
// Có thể chỉnh trực tiếp tại đây trước khi deploy.
const PLANS = {
  199000: 30, // 199.000đ → 30 ngày
  1499000: 365, // 1.499.000đ → 365 ngày
};
const DEFAULT_MAX_INSTANCES = 3; // tối đa 3 máy/thiết bị cho mỗi key
const KEY_PREFIX = "SF";

// ============================================================================
// Tiện ích chung
// ============================================================================

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

// Đọc body hỗ trợ cả JSON lẫn form-urlencoded (Lemon Squeezy dùng form).
async function readBody(request) {
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  try {
    if (ct.includes("application/json")) {
      return await request.json();
    }
    if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
      const form = await request.formData();
      const obj = {};
      for (const [k, v] of form.entries()) obj[k] = v;
      return obj;
    }
    // Không rõ content-type: thử JSON trước, rồi tới form.
    const text = await request.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      const params = new URLSearchParams(text);
      const obj = {};
      for (const [k, v] of params.entries()) obj[k] = v;
      return obj;
    }
  } catch {
    return {};
  }
}

const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // bỏ ký tự dễ nhầm (I, O, 0, 1)

function randomSegment(len) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const b of bytes) out += KEY_ALPHABET[b % KEY_ALPHABET.length];
  return out;
}

// Định dạng key: SF-XXXXXX-XXXXXX-XXXXXX
function generateLicenseKey() {
  return `${KEY_PREFIX}-${randomSegment(6)}-${randomSegment(6)}-${randomSegment(6)}`;
}

function newInstanceId() {
  return crypto.randomUUID();
}

function nowIso() {
  return new Date().toISOString();
}

function addDaysIso(days) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function isExpired(record) {
  if (!record || !record.expires_at) return false;
  return new Date(record.expires_at).getTime() <= Date.now();
}

// So sánh chuỗi an toàn (tránh rò rỉ qua thời gian phản hồi ở mức cơ bản).
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Hex(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ============================================================================
// Truy cập KV — bản ghi key lưu theo chính chuỗi key; thêm index theo orderCode
// để webhook idempotent và tra cứu key theo đơn hàng.
// ============================================================================

async function getKeyRecord(env, licenseKey) {
  if (!licenseKey) return null;
  const raw = await env.LICENSE_KEYS.get(licenseKey);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function saveKeyRecord(env, record) {
  await env.LICENSE_KEYS.put(record.key, JSON.stringify(record));
  if (record.orderCode !== undefined && record.orderCode !== null && record.orderCode !== "") {
    await env.LICENSE_KEYS.put(`order:${record.orderCode}`, record.key);
  }
}

async function findKeyByOrderCode(env, orderCode) {
  if (orderCode === undefined || orderCode === null || orderCode === "") return null;
  const licenseKey = await env.LICENSE_KEYS.get(`order:${orderCode}`);
  if (!licenseKey) return null;
  return getKeyRecord(env, licenseKey);
}

// Hình dạng license_key / meta giống Lemon Squeezy.
function lsLicenseKey(record) {
  return {
    id: null,
    store_id: null,
    order_id: null,
    order_item_id: null,
    product_id: null,
    product_name: "SceneForge",
    variant_id: null,
    variant_name: null,
    customer_id: null,
    customer_name: "",
    customer_email: record.customer_email || "",
    status: isExpired(record) ? "expired" : record.status,
    status_formatted: isExpired(record) ? "Expired" : record.status === "active" ? "Active" : "Disabled",
    key: record.key,
    key_short: record.key,
    activation_limit: record.maxInstances || DEFAULT_MAX_INSTANCES,
    activation_usage: Array.isArray(record.instances) ? record.instances.length : 0,
    instances_count: Array.isArray(record.instances) ? record.instances.length : 0,
    disabled: record.status !== "active" ? 1 : 0,
    created_at: record.createdAt || null,
    updated_at: record.updatedAt || record.createdAt || null,
    expires_at: record.expires_at || null,
  };
}

function lsMeta(record) {
  return {
    test_mode: false,
    product_name: "SceneForge",
    variant_name: null,
    customer_name: "",
    customer_email: record.customer_email || "",
  };
}

// ============================================================================
// POST /v1/licenses/activate — {license_key, instance_name}
// ============================================================================

async function handleActivate(request, env) {
  const body = await readBody(request);
  const licenseKey = String(body.license_key || "").trim();
  const instanceName = String(body.instance_name || "SceneForge").trim() || "SceneForge";

  if (!licenseKey) {
    return jsonResponse({ activated: false, error: "Thiếu mã bản quyền (license key)." }, 400);
  }

  const record = await getKeyRecord(env, licenseKey);
  if (!record) {
    return jsonResponse({ activated: false, error: "Mã bản quyền không tồn tại." }, 404);
  }
  if (record.status !== "active") {
    return jsonResponse({ activated: false, error: "Mã bản quyền đã bị vô hiệu hoá." }, 403);
  }
  if (isExpired(record)) {
    return jsonResponse(
      { activated: false, error: "Mã bản quyền đã hết hạn sử dụng.", license_key: lsLicenseKey(record), meta: lsMeta(record) },
      403
    );
  }

  if (!Array.isArray(record.instances)) record.instances = [];
  const maxInstances = record.maxInstances || DEFAULT_MAX_INSTANCES;
  if (record.instances.length >= maxInstances) {
    return jsonResponse(
      {
        activated: false,
        error: `Mã bản quyền đã đạt giới hạn ${maxInstances} thiết bị. Hãy huỷ kích hoạt ở thiết bị cũ trước khi dùng thiết bị mới.`,
        license_key: lsLicenseKey(record),
        meta: lsMeta(record),
      },
      403
    );
  }

  const instance = { id: newInstanceId(), name: instanceName, created_at: nowIso() };
  record.instances.push(instance);
  record.updatedAt = nowIso();
  await saveKeyRecord(env, record);

  return jsonResponse({
    activated: true,
    error: null,
    license_key: lsLicenseKey(record),
    instance: { id: instance.id, license_key_id: null, name: instance.name, created_at: instance.created_at, updated_at: instance.created_at },
    meta: lsMeta(record),
  });
}

// ============================================================================
// POST /v1/licenses/validate — {license_key, instance_id}
// ============================================================================

async function handleValidate(request, env) {
  const body = await readBody(request);
  const licenseKey = String(body.license_key || "").trim();
  const instanceId = String(body.instance_id || "").trim();

  if (!licenseKey) {
    return jsonResponse({ valid: false, error: "Thiếu mã bản quyền (license key)." }, 400);
  }

  const record = await getKeyRecord(env, licenseKey);
  if (!record) {
    return jsonResponse({ valid: false, error: "Mã bản quyền không tồn tại." }, 404);
  }

  const instance = Array.isArray(record.instances)
    ? record.instances.find((i) => i.id === instanceId) || null
    : null;

  const valid = record.status === "active" && !isExpired(record) && (instanceId === "" || instance !== null);
  const error = valid
    ? null
    : record.status !== "active"
      ? "Mã bản quyền đã bị vô hiệu hoá."
      : isExpired(record)
        ? "Mã bản quyền đã hết hạn sử dụng."
        : "Thiết bị này chưa được kích hoạt bằng mã bản quyền.";

  return jsonResponse(
    {
      valid,
      error,
      license_key: lsLicenseKey(record),
      instance: instance
        ? { id: instance.id, license_key_id: null, name: instance.name, created_at: instance.created_at, updated_at: instance.created_at }
        : null,
      meta: lsMeta(record),
    },
    valid ? 200 : 400
  );
}

// ============================================================================
// POST /v1/licenses/deactivate — {license_key, instance_id}
// ============================================================================

async function handleDeactivate(request, env) {
  const body = await readBody(request);
  const licenseKey = String(body.license_key || "").trim();
  const instanceId = String(body.instance_id || "").trim();

  if (!licenseKey || !instanceId) {
    return jsonResponse({ deactivated: false, error: "Thiếu mã bản quyền hoặc mã thiết bị (instance_id)." }, 400);
  }

  const record = await getKeyRecord(env, licenseKey);
  if (!record) {
    return jsonResponse({ deactivated: false, error: "Mã bản quyền không tồn tại." }, 404);
  }

  const before = Array.isArray(record.instances) ? record.instances.length : 0;
  record.instances = (record.instances || []).filter((i) => i.id !== instanceId);
  if (record.instances.length === before) {
    return jsonResponse(
      { deactivated: false, error: "Không tìm thấy thiết bị cần huỷ kích hoạt.", license_key: lsLicenseKey(record), meta: lsMeta(record) },
      404
    );
  }
  record.updatedAt = nowIso();
  await saveKeyRecord(env, record);

  return jsonResponse({ deactivated: true, error: null, license_key: lsLicenseKey(record), meta: lsMeta(record) });
}

// ============================================================================
// POST /v1/bridge-pack — cấp gói cấu hình cầu nối (các selector nhận diện
// trang Muse cho muse-bridge.js) cho extension đã kích hoạt khoá.
// Gói lưu trong KV ở khoá "config:bridge-pack" (chuỗi JSON, trả nguyên
// văn). Chỉ cấp khi: key tồn tại, status "active", chưa hết hạn, và
// instance_id nằm trong danh sách thiết bị đã kích hoạt của key đó.
// ============================================================================

async function handleBridgePack(request, env) {
  const body = await readBody(request);
  const licenseKey = String(body.license_key || "").trim();
  const instanceId = String(body.instance_id || "").trim();

  if (!licenseKey || !instanceId) {
    return jsonResponse({ error: "Thiếu mã bản quyền hoặc mã thiết bị (instance_id)." }, 400);
  }

  const record = await getKeyRecord(env, licenseKey);
  if (!record) {
    return jsonResponse({ error: "Mã bản quyền không tồn tại." }, 404);
  }
  if (record.status !== "active") {
    return jsonResponse({ error: "Mã bản quyền đã bị vô hiệu hoá." }, 403);
  }
  if (isExpired(record)) {
    return jsonResponse({ error: "Mã bản quyền đã hết hạn sử dụng." }, 403);
  }
  const instance = Array.isArray(record.instances)
    ? record.instances.find((i) => i.id === instanceId) || null
    : null;
  if (!instance) {
    return jsonResponse({ error: "Thiết bị này chưa được kích hoạt bằng mã bản quyền." }, 403);
  }

  const raw = await env.LICENSE_KEYS.get("config:bridge-pack");
  if (!raw) {
    return jsonResponse({ error: "Máy chủ chưa có gói cấu hình cầu nối." }, 404);
  }
  return new Response(raw, {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

// ============================================================================
// POST /webhooks/payos — PayOS báo thanh toán thành công → sinh license key
// ----------------------------------------------------------------------------
// TODO (QUAN TRỌNG — phải kiểm chứng lại khi tích hợp thật):
//   Hàm verifyPayosSignature() dưới đây viết theo tài liệu webhook công khai
//   của PayOS: lấy các trường trong object `data`, sắp xếp theo tên trường
//   (a→z), nối thành chuỗi "key=value" ngăn cách bởi "&" (giá trị null/
//   undefined → chuỗi rỗng), rồi HMAC-SHA256 bằng checksum key, dạng hex,
//   so sánh với trường `signature` ở cấp ngoài cùng của payload.
//   PHẢI test lại bằng webhook thật (sandbox hoặc giao dịch thật nhỏ) trước
//   khi bán — nếu PayOS thay đổi cách ký, sửa duy nhất hàm này.
// ============================================================================

async function verifyPayosSignature(payload, checksumKey) {
  if (!payload || typeof payload !== "object") return false;
  const data = payload.data;
  const signature = payload.signature;
  if (!data || typeof data !== "object" || !signature || !checksumKey) return false;

  const keys = Object.keys(data).sort();
  const parts = keys.map((k) => {
    const v = data[k];
    const value = v === null || v === undefined ? "" : String(v);
    return `${k}=${value}`;
  });
  const signData = parts.join("&");
  const expected = await hmacSha256Hex(checksumKey, signData);
  return safeEqual(expected.toLowerCase(), String(signature).toLowerCase());
}

async function handlePayosWebhook(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ success: false, error: "Payload không phải JSON hợp lệ." }, 400);
  }

  const okSignature = await verifyPayosSignature(payload, env.PAYOS_CHECKSUM_KEY || "");
  if (!okSignature) {
    return jsonResponse({ success: false, error: "Chữ ký webhook không hợp lệ." }, 401);
  }

  const data = payload.data || {};
  const isSuccess = payload.success === true && String(payload.code) === "00" && String(data.code ?? "00") === "00";
  if (!isSuccess) {
    // Không phải thông báo thanh toán thành công — xác nhận đã nhận, không sinh key.
    return jsonResponse({ success: true, message: "Đã nhận webhook (không phải thanh toán thành công), bỏ qua." });
  }

  const orderCode = data.orderCode;
  const amount = Number(data.amount);
  if (orderCode === undefined || orderCode === null || !amount) {
    return jsonResponse({ success: false, error: "Webhook thiếu mã đơn hàng hoặc số tiền." }, 400);
  }

  // Idempotent: đơn này đã có key rồi thì trả về thành công, không sinh key mới.
  const existing = await findKeyByOrderCode(env, orderCode);
  if (existing) {
    return jsonResponse({ success: true, message: "Đơn hàng đã được cấp key trước đó.", key: existing.key });
  }

  const days = PLANS[amount];
  if (!days) {
    return jsonResponse(
      { success: false, error: `Số tiền ${amount} không khớp gói cước nào. Cần cấu hình thêm trong PLANS (worker.js).` },
      400
    );
  }

  const record = {
    key: generateLicenseKey(),
    status: "active",
    expires_at: addDaysIso(days),
    customer_email: data.customerEmail || data.email || "",
    instances: [],
    maxInstances: DEFAULT_MAX_INSTANCES,
    orderCode,
    amount,
    planDays: days,
    source: "payos",
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
  await saveKeyRecord(env, record);

  return jsonResponse({ success: true, message: "Đã cấp license key.", key: record.key });
}

// ============================================================================
// GET /key-for-order?orderCode=...&token=... — trang khách xem key sau khi trả
// token = SHA-256(orderCode + ORDER_LOOKUP_SECRET) dạng hex.
// ============================================================================

function pageShell(title, bodyHtml) {
  return `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #0c0c0e; color: #f2f2f2; margin: 0; padding: 24px; }
  .card { max-width: 560px; margin: 40px auto; background: #17171b; border: 1px solid #2a2a31; border-radius: 14px; padding: 28px; }
  h1 { font-size: 20px; margin: 0 0 12px; }
  p { line-height: 1.55; color: #c9c9cf; }
  .key { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 20px; letter-spacing: 1px; background: #101014; border: 1px dashed #4b4b55; border-radius: 10px; padding: 14px; text-align: center; color: #fff; word-break: break-all; }
  .muted { font-size: 13px; color: #8b8b93; }
</style>
</head>
<body><div class="card">${bodyHtml}</div></body>
</html>`;
}

async function handleKeyForOrder(request, env) {
  const url = new URL(request.url);
  const orderCode = url.searchParams.get("orderCode") || "";
  const token = url.searchParams.get("token") || "";

  if (!orderCode || !token || !env.ORDER_LOOKUP_SECRET) {
    return htmlResponse(
      pageShell("SceneForge — Tra cứu bản quyền", `<h1>Không tra cứu được</h1><p>Đường link tra cứu thiếu thông tin. Vui lòng dùng đúng đường link được gửi sau khi thanh toán, hoặc liên hệ hỗ trợ.</p>`),
      400
    );
  }

  const expected = await sha256Hex(orderCode + env.ORDER_LOOKUP_SECRET);
  if (!safeEqual(expected.toLowerCase(), token.toLowerCase())) {
    return htmlResponse(
      pageShell("SceneForge — Tra cứu bản quyền", `<h1>Đường link không hợp lệ</h1><p>Mã kiểm tra (token) không đúng. Vui lòng dùng đúng đường link được gửi sau khi thanh toán.</p>`),
      403
    );
  }

  const record = await findKeyByOrderCode(env, orderCode);
  if (!record) {
    return htmlResponse(
      pageShell(
        "SceneForge — Đang chờ xác nhận thanh toán",
        `<h1>Đang chờ xác nhận thanh toán</h1>
         <p>Hệ thống chưa ghi nhận thanh toán thành công cho đơn hàng <strong>${escapeHtml(orderCode)}</strong>.</p>
         <p>Nếu bạn vừa chuyển khoản, vui lòng đợi 1–2 phút rồi tải lại trang này. Nếu đã quá 15 phút mà vẫn chưa có key, hãy liên hệ hỗ trợ kèm mã đơn hàng.</p>
         <p class="muted">Mã đơn hàng: ${escapeHtml(orderCode)}</p>`
      )
    );
  }

  const expiresText = record.expires_at
    ? new Date(record.expires_at).toLocaleDateString("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric" })
    : "Không giới hạn";

  return htmlResponse(
    pageShell(
      "SceneForge — Mã bản quyền của bạn",
      `<h1>Cảm ơn bạn đã mua SceneForge!</h1>
       <p>Đây là mã bản quyền (license key) của bạn. Mở extension SceneForge → mục <strong>Bản quyền</strong> → dán mã này vào và bấm Kích hoạt.</p>
       <div class="key">${escapeHtml(record.key)}</div>
       <p>Hạn sử dụng: <strong>${expiresText}</strong> · Kích hoạt tối đa ${record.maxInstances || DEFAULT_MAX_INSTANCES} thiết bị.</p>
       <p class="muted">Vui lòng lưu lại mã này cẩn thận. Mã đơn hàng: ${escapeHtml(String(record.orderCode ?? orderCode))}</p>`
    )
  );
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ============================================================================
// POST /admin/keys — chủ shop tự tạo key (bán tay / test)
// Header bắt buộc: X-Admin-Secret: <ADMIN_SECRET>
// Body JSON: {days, email, maxInstances?}
// ============================================================================

async function handleAdminCreateKey(request, env) {
  const secret = request.headers.get("X-Admin-Secret") || "";
  if (!env.ADMIN_SECRET || !safeEqual(secret, env.ADMIN_SECRET)) {
    return jsonResponse({ success: false, error: "Không có quyền truy cập (sai hoặc thiếu X-Admin-Secret)." }, 401);
  }

  const body = await readBody(request);
  const days = Number(body.days);
  if (!days || days <= 0) {
    return jsonResponse({ success: false, error: "Thiếu hoặc sai số ngày sử dụng (days)." }, 400);
  }
  const maxInstances = Number(body.maxInstances) > 0 ? Number(body.maxInstances) : DEFAULT_MAX_INSTANCES;

  const record = {
    key: generateLicenseKey(),
    status: "active",
    expires_at: addDaysIso(days),
    customer_email: String(body.email || ""),
    instances: [],
    maxInstances,
    orderCode: null,
    source: "admin",
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
  await saveKeyRecord(env, record);

  return jsonResponse({
    success: true,
    key: record.key,
    expires_at: record.expires_at,
    customer_email: record.customer_email,
    maxInstances: record.maxInstances,
  });
}

// ============================================================================
// Router chính
// ============================================================================

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const method = request.method.toUpperCase();

      if (method === "GET" && path === "/") {
        return new Response("SceneForge License Server OK", {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      if (method === "POST" && path === "/v1/licenses/activate") return await handleActivate(request, env);
      if (method === "POST" && path === "/v1/licenses/validate") return await handleValidate(request, env);
      if (method === "POST" && path === "/v1/bridge-pack") return await handleBridgePack(request, env);
      if (method === "POST" && path === "/v1/licenses/deactivate") return await handleDeactivate(request, env);
      if (method === "POST" && path === "/webhooks/payos") return await handlePayosWebhook(request, env);
      if (method === "GET" && path === "/key-for-order") return await handleKeyForOrder(request, env);
      if (method === "POST" && path === "/admin/keys") return await handleAdminCreateKey(request, env);

      return jsonResponse({ error: "Không tìm thấy đường dẫn (404)." }, 404);
    } catch (err) {
      // Không để lỗi nào văng ra ngoài không kiểm soát.
      return jsonResponse({ error: "Lỗi máy chủ nội bộ. Vui lòng thử lại sau." }, 500);
    }
  },
};
