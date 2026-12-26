javascript
alert("VERSION TEST 2026-12-26");
const $ = id => document.getElementById(id);
const enc = new TextEncoder();
const KS = "sayna_key_v1";
const HS = "sayna_hist_v1";


let stored = JSON.parse(localStorage.getItem(KS) || "null");
let key = null;
let last = "";

const types = {
  trial: 30,
  "6month": 180,
  "1year": 365,
  "5year": 1825,
  lifetime: null
};

const b64u = b => {
  let s = "";
  for (const x of new Uint8Array(b)) {
    s += String.fromCharCode(x);
  }
  return btoa(s)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
};

const un64 = s => {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
};

const pemBytes = s => {
  const x = s
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");
  return un64(x);
};

async function aesKey(pass, salt) {
  const m = await crypto.subtle.importKey(
    "raw",
    enc.encode(pass),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 310000,
      hash: "SHA-256"
    },
    m,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function importKey(buf) {
  return crypto.subtle.importKey(
    "pkcs8",
    buf,
    {
      name: "RSA-PSS",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );
}

$("issueDate").value = new Date(
  Date.now() - new Date().getTimezoneOffset() * 60000
).toISOString().slice(0, 10);

$("keyStatus").textContent = stored
  ? "کلید رمزگذاری‌شده در این گوشی موجود است."
  : "کلید راه‌اندازی نشده است.";


// ذخیره کلید خصوصی
$("saveKey").onclick = async () => {
  try {
    const f = $("keyFile").files[0];
    const p = $("passphrase").value;

    if (!f) {
      throw Error("فایل کلید را انتخاب کنید.");
    }

    if (p.length < 8) {
      throw Error("رمز باید حداقل ۸ نویسه باشد.");
    }

    const pem = await f.text();

    if (!pem.includes("BEGIN PRIVATE KEY")) {
      throw Error(
        "کلید باید از نوع PKCS#8 با عنوان BEGIN PRIVATE KEY باشد."
      );
    }

    const raw = pemBytes(pem);
    const test = await importKey(raw.buffer);

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const a = await aesKey(p, salt);

    const cipher = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv
      },
      a,
      raw
    );

    stored = {
      salt: b64u(salt),
      iv: b64u(iv),
      cipher: b64u(cipher)
    };

    localStorage.setItem(KS, JSON.stringify(stored));

    key = test;

    $("keyStatus").textContent =
      "کلید با موفقیت رمزگذاری و در مرورگر ذخیره شد.";

  } catch (e) {
    $("keyStatus").textContent =
      "خطا: " + e.name + " | " + e.message;
  }
};


// حذف کلید ذخیره‌شده
$("removeKey").onclick = () => {
  localStorage.removeItem(KS);
  stored = null;
  key = null;

  $("keyStatus").textContent = "کلید پاک شد.";
};


// بازیابی و رمزگشایی کلید خصوصی
async function getKey() {
  if (!stored) {
    throw Error("ابتدا کلید خصوصی را راه‌اندازی کنید.");
  }

  if (key) {
    return key;
  }

  const p = $("passphrase").value;

  if (!p) {
    throw Error("رمز عبور کلید را وارد کنید.");
  }

  let stage = "ساخت کلید رمزگشایی";

  try {
    const a = await aesKey(p, un64(stored.salt));

    stage = "رمزگشایی کلید خصوصی";

    const raw = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: un64(stored.iv)
      },
      a,
      un64(stored.cipher)
    );

    stage = "واردکردن کلید RSA";

    key = await importKey(raw);

    return key;

  } catch (e) {
    throw Error(
      stage + " | " + e.name + " | " + e.message
    );
  }
}


// محاسبه تاریخ انقضا
function addDays(s, n) {
  let d = new Date(s + "T00:00:00");

  d.setDate(d.getDate() + n);

  return [
    d.getFullYear(),
    String(d.getMonth() + 1).padStart(2, "0"),
    String(d.getDate()).padStart(2, "0")
  ].join("-");
}


// فشرده‌سازی اطلاعات مجوز
async function compress(s) {
  if (!window.CompressionStream) {
    throw Error(
      "Safari این نسخه از فشرده‌سازی لازم پشتیبانی نمی‌کند؛ iOS را به‌روز کنید."
    );
  }

  const c = new CompressionStream("deflate");
  const w = c.writable.getWriter();

  w.write(enc.encode(s));
  w.close();

  return new Uint8Array(
    await new Response(c.readable).arrayBuffer()
  );
}


// تولید امضای دیجیتال و کد مجوز
async function issue(data) {
  const z = await compress(JSON.stringify(data));

  let signingKey;

  try {
    signingKey = await getKey();
  } catch (e) {
    throw Error("بازیابی کلید: " + e.message);
  }

  let signature;

  try {
    signature = await crypto.subtle.sign(
      {
        name: "RSA-PSS",
        saltLength: 222
      },
      signingKey,
      z
    );
  } catch (e) {
    throw Error(
      "امضای دیجیتال RSA-PSS | " +
      e.name + " | " + e.message
    );
  }

  const sig = new Uint8Array(signature);

  const all = new Uint8Array(
    sig.length + z.length
  );

  all.set(sig);
  all.set(z, sig.length);

  return b64u(all);
}


// صدور مجوز
$("generate").onclick = async () => {
  try {
    const customer = $("customer").value.trim();
    const phone = $("phone").value.trim();
    const fp = $("fingerprint").value.trim().toUpperCase();
    const type = $("licenseType").value;
    const issueDate = $("issueDate").value;
    const notes = $("notes").value.trim();

    if (!customer || !issueDate || fp.length < 10) {
      throw Error(
        "نام مشتری، تاریخ و اثر انگشت حداقل ۱۰ نویسه‌ای لازم است."
      );
    }

    const days = types[type];

    const expire = days === null
      ? null
      : addDays(issueDate, days);

    const data = {
      version: "1",
      hardware_fingerprint: fp,
      license_type: type,
      customer_name: customer,
      customer_phone: phone,
      issue_date: issueDate,
      expire_date: expire,
      duration_days: days,
      notes
    };

    last = await issue(data);

    $("licenseCode").value = last;
    $("resultArea").hidden = false;

    $("resultStatus").textContent = expire
      ? "مجوز تولید شد؛ انقضا: " + expire
      : "مجوز مادام‌العمر تولید شد.";

    const h = JSON.parse(
      localStorage.getItem(HS) || "[]"
    );

    h.unshift({
      customer,
      type,
      issueDate,
      expire,
      code: last
    });

    localStorage.setItem(
      HS,
      JSON.stringify(h.slice(0, 100))
    );

    render();

    } catch (e) {
    $("resultArea").hidden = false;

    $("resultStatus").textContent =
      "آزمایش نسخه جدید کد اجرا شد: " +
      e.name + " | " + e.message;
  }
};


// کپی کد مجوز
$("copyCode").onclick = async () => {
  try {
    await navigator.clipboard.writeText(last);
    $("resultStatus").textContent = "کد کپی شد.";

  } catch {
    $("licenseCode").select();
    document.execCommand("copy");
  }
};


// ذخیره فایل license.dat
$("saveFile").onclick = () => {
  const u = URL.createObjectURL(
    new Blob([last], {
      type: "text/plain"
    })
  );

  const a = document.createElement("a");

  a.href = u;
  a.download = "license.dat";
  a.click();

  setTimeout(() => URL.revokeObjectURL(u), 1000);
};


// نمایش سوابق صدور
function render() {
  const h = JSON.parse(
    localStorage.getItem(HS) || "[]"
  );

  $("history").innerHTML = h.length
    ? h.map((x, i) => `
        <div class="historyItem">
          <b>${safe(x.customer)}</b>
          — ${safe(x.type)}
          | ${safe(x.issueDate)}
          <br>
          <button class="secondary" data-i="${i}">
            نمایش کد
          </button>
        </div>
      `).join("")
    : "هنوز مجوزی صادر نشده است.";

  document.querySelectorAll("[data-i]").forEach(b => {
    b.onclick = () => {
      last = h[+b.dataset.i].code;
      $("licenseCode").value = last;
      $("resultArea").hidden = false;
    };
  });
}


// جلوگیری از تزریق HTML در سوابق
function safe(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}


// پاک‌کردن سوابق
$("clearHistory").onclick = () => {
  if (confirm("سوابق پاک شود؟")) {
    localStorage.removeItem(HS);
    render();
  }
};


// نمایش سوابق هنگام بازشدن صفحه
render();


// ثبت Service Worker
if (
  "serviceWorker" in navigator &&
  location.protocol.startsWith("http")
) {
  addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js");
  });
}

