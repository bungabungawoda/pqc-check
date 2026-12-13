const form = document.querySelector("#check-form");
const input = document.querySelector("#host");
const statusEl = document.querySelector("#status");
const resultEl = document.querySelector("#result");
const submitButton = form.querySelector("button");
const langSelect = document.querySelector("#lang");

const STORAGE_KEY = "pqc-check-lang";
const SUPPORTED_LANGUAGES = ["en", "zh-Hans", "zh-Hant"];
const LOCALE_TAGS = {
  en: "en-US",
  "zh-Hans": "zh-CN",
  "zh-Hant": "zh-TW",
};

const I18N = {
  en: {
    page_title: "PQC Check — Post-Quantum Key Exchange Test",
    language: "Language",
    lang_auto: "Auto (system)",
    lede: "Check whether a website enables post-quantum key exchange and whether the server prefers PQC.",
    label_host: "Website hostname",
    placeholder_host: "example.com",
    button_check: "Check",
    status_checking: "Checking…",
    status_failed: "Failed: {message}",
    how_title: "How it works",
    how_body:
      'The checker starts a TLS 1.3 handshake, offers both <code>X25519MLKEM768</code> and <code>X25519</code> key shares, then reads the group the server actually selects in its ServerHello.',
    how_a: "A: PQC first, both shares offered.",
    how_b: "B: X25519 first, both shares offered.",
    how_c: "C: only the PQC share, to confirm the server accepts PQC.",
    how_d:
      "D: only the X25519 share, to see whether the server uses HRR to request PQC.",
    footer_handshake:
      "Only the TLS handshake is performed; no HTTP request is sent. Results reflect CDN edge behavior, not the origin server.",
    footer_cloudflare:
      'Outbound TCP from a Cloudflare Worker cannot connect to Cloudflare IP ranges, so sites such as <code>cloudflare.com</code>, <code>example.com</code>, and <code>github.com</code> show “blocked”. This does not mean they lack PQC support.',
    footer_github: "View source on GitHub",
    verdict_pqc_preferred: "PQC enabled (server-preferred)",
    verdict_pqc_order_dependent: "PQC enabled (client order dependent)",
    verdict_pqc_supported: "PQC supported, order inconclusive",
    verdict_pqc_supported_not_preferred: "PQC supported, not preferred",
    verdict_classical_only: "Classical key exchange only",
    verdict_tls13_unsupported: "TLS 1.3 unsupported, so no PQC",
    verdict_blocked: "Blocked (target is inside Cloudflare)",
    verdict_probe_failed: "Probe failed",
    field_pqc: "PQC support",
    field_strict: "Strict PQC preference",
    field_hrr: "HRR when PQC share is missing",
    field_tls13: "TLS 1.3",
    field_latency: "Latency",
    field_checked: "Checked at",
    yes: "Yes",
    no: "No",
    probes_title: "Probe results",
    th_probe: "Probe",
    th_order: "Offered order",
    th_selected: "Server selection",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "PQC only",
    probe_d: "PQC, X25519, P-256 (share: X25519)",
    probe_e: "X25519, PQC, P-256 (share: X25519)",
    outcome_blocked: "blocked",
    outcome_timeout: "timeout",
    outcome_closed: "closed",
    outcome_error: "error",
    unknown: "unknown",
    note_blocked:
      "Outbound TCP from a Cloudflare Worker cannot connect to Cloudflare IP ranges. This is not “PQC unsupported”; this checker simply cannot probe it.",
    note_probe_failed:
      "The probe timed out or was dropped by the server. Retry later; do not conclude that PQC is unsupported.",
    note_tls13:
      "The server only negotiated TLS 1.2. PQC key exchange requires TLS 1.3, so this is treated as no PQC.",
    note_hrr:
      "The client offered only an X25519 share and listed PQC last in supported_groups, yet the server still used HRR to request PQC. This indicates a strict server preference rather than following the client order.",
  },
  "zh-Hans": {
    page_title: "PQC Check — 后量子密钥交换检测",
    language: "语言",
    lang_auto: "跟随系统",
    lede: "检查网站是否启用了后量子密钥交换，以及服务器是否优先选择 PQC。",
    label_host: "网站域名",
    placeholder_host: "example.com",
    button_check: "检查",
    status_checking: "探测中…",
    status_failed: "失败：{message}",
    how_title: "它怎么判断",
    how_body:
      '对目标发起 TLS 1.3 握手，分别提供 <code>X25519MLKEM768</code> 和 <code>X25519</code> 的 key share，读取 ServerHello 中服务器实际选择的 group。',
    how_a: "A：PQC 在前，两个 share 都提供。",
    how_b: "B：X25519 在前，两个 share 都提供。",
    how_c: "C：只提供 PQC share，确认服务器是否接受 PQC。",
    how_d: "D：只提供 X25519 share，观察服务器是否用 HRR 要求 PQC。",
    footer_handshake:
      "只做 TLS 握手，不发 HTTP 请求；结果是 CDN 边缘的行为，不是源站。",
    footer_cloudflare:
      'Cloudflare Worker 的出站 TCP 不能连接 Cloudflare IP 段，因此 <code>cloudflare.com</code>、<code>example.com</code>、<code>github.com</code> 这类站点会显示“无法探测”，这不代表它们不支持 PQC。',
    footer_github: "在 GitHub 上查看源码",
    verdict_pqc_preferred: "PQC 已启用（服务器优先）",
    verdict_pqc_order_dependent: "PQC 已启用（取决于客户端顺序）",
    verdict_pqc_supported: "支持 PQC，但顺序无法判定",
    verdict_pqc_supported_not_preferred: "支持 PQC，但未优先选择",
    verdict_classical_only: "仅经典密钥交换",
    verdict_tls13_unsupported: "不支持 TLS 1.3，因此没有 PQC",
    verdict_blocked: "无法探测（目标在 Cloudflare 网络内）",
    verdict_probe_failed: "探测失败",
    field_pqc: "PQC 支持",
    field_strict: "严格 PQC 优先",
    field_hrr: "缺 PQC share 时 HRR",
    field_tls13: "TLS 1.3",
    field_latency: "探测耗时",
    field_checked: "检查时间",
    yes: "是",
    no: "否",
    probes_title: "探针结果",
    th_probe: "探针",
    th_order: "发送顺序",
    th_selected: "服务器选择",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "仅 PQC",
    probe_d: "PQC, X25519, P-256（share: X25519）",
    probe_e: "X25519, PQC, P-256（share: X25519）",
    outcome_blocked: "无法探测",
    outcome_timeout: "超时",
    outcome_closed: "连接关闭",
    outcome_error: "错误",
    unknown: "未知",
    note_blocked:
      "Cloudflare Worker 的出站 TCP 不能连接 Cloudflare IP 段。这不是“不支持 PQC”，而是本方案无法探测。",
    note_probe_failed:
      "探测超时或被服务器丢弃。可以稍后重试；不要据此判断“不支持 PQC”。",
    note_tls13:
      "服务器只协商到 TLS 1.2。PQC 密钥交换依赖 TLS 1.3，因此这里判为不支持 PQC。",
    note_hrr:
      "客户端只发了 X25519 share、且 PQC 在 supported_groups 里排最后，服务器仍通过 HRR 要求 PQC。这说明它是严格的服务器优先，而不是跟随客户端顺序。",
  },
  "zh-Hant": {
    page_title: "PQC Check — 後量子金鑰交換檢測",
    language: "語言",
    lang_auto: "跟隨系統",
    lede: "檢查網站是否啟用後量子金鑰交換，以及伺服器是否優先選擇 PQC。",
    label_host: "網站網域",
    placeholder_host: "example.com",
    button_check: "檢查",
    status_checking: "偵測中…",
    status_failed: "失敗：{message}",
    how_title: "它怎麼判斷",
    how_body:
      '對目標發起 TLS 1.3 握手，分別提供 <code>X25519MLKEM768</code> 和 <code>X25519</code> 的 key share，讀取 ServerHello 中伺服器實際選擇的 group。',
    how_a: "A：PQC 在前，兩個 share 都提供。",
    how_b: "B：X25519 在前，兩個 share 都提供。",
    how_c: "C：只提供 PQC share，確認伺服器是否接受 PQC。",
    how_d: "D：只提供 X25519 share，觀察伺服器是否用 HRR 要求 PQC。",
    footer_handshake:
      "只做 TLS 握手，不發 HTTP 請求；結果是 CDN 邊緣的行為，不是來源站。",
    footer_cloudflare:
      'Cloudflare Worker 的出站 TCP 不能連線 Cloudflare IP 段，因此 <code>cloudflare.com</code>、<code>example.com</code>、<code>github.com</code> 這類網站會顯示「無法偵測」，這不代表它們不支援 PQC。',
    footer_github: "在 GitHub 上檢視原始碼",
    verdict_pqc_preferred: "PQC 已啟用（伺服器優先）",
    verdict_pqc_order_dependent: "PQC 已啟用（取決於客戶端順序）",
    verdict_pqc_supported: "支援 PQC，但順序無法判定",
    verdict_pqc_supported_not_preferred: "支援 PQC，但未優先選擇",
    verdict_classical_only: "僅經典金鑰交換",
    verdict_tls13_unsupported: "不支援 TLS 1.3，因此沒有 PQC",
    verdict_blocked: "無法偵測（目標在 Cloudflare 網路內）",
    verdict_probe_failed: "偵測失敗",
    field_pqc: "PQC 支援",
    field_strict: "嚴格 PQC 優先",
    field_hrr: "缺少 PQC share 時 HRR",
    field_tls13: "TLS 1.3",
    field_latency: "偵測耗時",
    field_checked: "檢查時間",
    yes: "是",
    no: "否",
    probes_title: "探針結果",
    th_probe: "探針",
    th_order: "發送順序",
    th_selected: "伺服器選擇",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "僅 PQC",
    probe_d: "PQC, X25519, P-256（share: X25519）",
    probe_e: "X25519, PQC, P-256（share: X25519）",
    outcome_blocked: "無法偵測",
    outcome_timeout: "逾時",
    outcome_closed: "連線關閉",
    outcome_error: "錯誤",
    unknown: "未知",
    note_blocked:
      "Cloudflare Worker 的出站 TCP 不能連線 Cloudflare IP 段。這不是「不支援 PQC」，而是本方案無法偵測。",
    note_probe_failed:
      "偵測逾時或被伺服器丟棄。可以稍後重試；不要據此判斷「不支援 PQC」。",
    note_tls13:
      "伺服器只協商到 TLS 1.2。PQC 金鑰交換依賴 TLS 1.3，因此這裡判為不支援 PQC。",
    note_hrr:
      "客戶端只發了 X25519 share、且 PQC 在 supported_groups 裡排最後，伺服器仍透過 HRR 要求 PQC。這說明它是嚴格的伺服器優先，而不是跟隨客戶端順序。",
  },
};

const VERDICTS = {
  pqc_preferred: { key: "verdict_pqc_preferred", tone: "good" },
  pqc_order_dependent: {
    key: "verdict_pqc_order_dependent",
    tone: "warn",
  },
  pqc_supported: { key: "verdict_pqc_supported", tone: "warn" },
  pqc_supported_not_preferred: {
    key: "verdict_pqc_supported_not_preferred",
    tone: "warn",
  },
  classical_only: { key: "verdict_classical_only", tone: "bad" },
  tls13_unsupported: { key: "verdict_tls13_unsupported", tone: "bad" },
  blocked: { key: "verdict_blocked", tone: "muted" },
  probe_failed: { key: "verdict_probe_failed", tone: "muted" },
};

let currentLang = "en";
let lastData = null;
let lastStatus = null;

function normalizeLanguage(tag) {
  const value = String(tag || "").toLowerCase();
  if (!value) return null;
  if (value.startsWith("zh")) {
    if (
      value.includes("hant") ||
      value.includes("tw") ||
      value.includes("hk") ||
      value.includes("mo")
    ) {
      return "zh-Hant";
    }
    return "zh-Hans";
  }
  if (value.startsWith("en")) return "en";
  return null;
}

function detectLanguage(languages) {
  for (const tag of languages) {
    const language = normalizeLanguage(tag);
    if (language) return language;
  }
  return "en";
}

function resolveLanguage(choice, languages) {
  if (SUPPORTED_LANGUAGES.includes(choice)) return choice;
  return detectLanguage(languages);
}

function t(key, vars = {}) {
  const dictionary = I18N[currentLang] || I18N.en;
  const template = dictionary[key] ?? I18N.en[key] ?? key;
  return template.replace(/\{(\w+)\}/g, (_, name) =>
    vars[name] === undefined ? `{${name}}` : String(vars[name]),
  );
}

function setStatus(key, vars) {
  if (!key) {
    lastStatus = null;
    statusEl.textContent = "";
    return;
  }
  lastStatus = { key, vars };
  statusEl.textContent = t(key, vars);
}

function readStoredChoice() {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === "auto" || SUPPORTED_LANGUAGES.includes(value)
      ? value
      : "auto";
  } catch {
    return "auto";
  }
}

function storeChoice(choice) {
  try {
    if (choice === "auto") {
      localStorage.removeItem(STORAGE_KEY);
    } else {
      localStorage.setItem(STORAGE_KEY, choice);
    }
  } catch {
    // Private browsing can reject localStorage writes; the page still works.
  }
}

function applyLanguage(choice) {
  const languages =
    navigator.languages && navigator.languages.length
      ? navigator.languages
      : [navigator.language];
  currentLang = resolveLanguage(choice, languages);
  document.documentElement.lang = LOCALE_TAGS[currentLang];

  document.querySelectorAll("[data-i18n]").forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-html]").forEach((element) => {
    element.innerHTML = t(element.dataset.i18nHtml);
  });
  document
    .querySelectorAll("[data-i18n-placeholder]")
    .forEach((element) => {
      element.placeholder = t(element.dataset.i18nPlaceholder);
    });

  if (langSelect.value !== choice) langSelect.value = choice;
  if (lastStatus) setStatus(lastStatus.key, lastStatus.vars);
  if (lastData) render(lastData);
}

langSelect.addEventListener("change", () => {
  const choice = langSelect.value;
  storeChoice(choice);
  applyLanguage(choice);
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const host = input.value.trim();
  if (!host) return;

  submitButton.disabled = true;
  lastData = null;
  resultEl.hidden = true;
  setStatus("status_checking");

  try {
    const response = await fetch(
      `/api/check?host=${encodeURIComponent(host)}`,
    );
    const text = await response.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      const snippet = text
        .replace(/<[^>]*>/g, " ")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 160);
      throw new Error(
        `HTTP ${response.status}${snippet ? `: ${snippet}` : ""}`,
      );
    }
    if (!response.ok) {
      throw new Error(
        data.error
          ? `${data.error}${data.message ? `: ${data.message}` : ""}`
          : `HTTP ${response.status}`,
      );
    }
    lastData = data;
    render(data);
    setStatus(null);
  } catch (error) {
    setStatus("status_failed", { message: error.message });
  } finally {
    submitButton.disabled = false;
  }
});

function render(data) {
  const verdict = VERDICTS[data.verdict] ?? {
    label: data.verdict,
    tone: "muted",
  };
  const verdictLabel = verdict.key ? t(verdict.key) : verdict.label;

  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div class="card">
      <span class="badge ${verdict.tone}">${escapeHtml(verdictLabel)}</span>
      <h2>${escapeHtml(data.host)}</h2>
      <dl>
        <div><dt>${t("field_pqc")}</dt><dd>${data.pqc_supported ? t("yes") : t("no")}</dd></div>
        <div><dt>${t("field_strict")}</dt><dd>${data.strict_pqc_preference ? t("yes") : t("no")}</dd></div>
        <div><dt>${t("field_hrr")}</dt><dd>${data.hrr_prefers_pqc ? t("yes") : t("no")}</dd></div>
        <div><dt>${t("field_tls13")}</dt><dd>${data.tls13 ? t("yes") : t("no")}</dd></div>
        <div><dt>${t("field_latency")}</dt><dd>${data.latency_ms} ms</dd></div>
        <div><dt>${t("field_checked")}</dt><dd>${escapeHtml(formatTime(data.checked_at))}</dd></div>
      </dl>
      <h3>${t("probes_title")}</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>${t("th_probe")}</th><th>${t("th_order")}</th><th>${t("th_selected")}</th></tr>
          </thead>
          <tbody>${renderProbes(data)}</tbody>
        </table>
      </div>
      ${noteFor(data)}
    </div>
  `;
}

function renderProbes(data) {
  return ["A", "B", "C", "D", "E"]
    .map((key) => {
      const outcome = data.probes[key];
      return `<tr><td>${key}</td><td>${t(`probe_${key.toLowerCase()}`)}</td><td>${escapeHtml(
        describe(outcome),
      )}</td></tr>`;
    })
    .join("");
}

function describe(outcome) {
  if (outcome.kind === "server_hello") {
    return groupLabel(outcome.selectedGroup);
  }
  if (outcome.kind === "hrr") {
    return `HRR: ${groupLabel(outcome.selectedGroup)}`;
  }
  if (outcome.kind === "tls12") return "TLS 1.2";
  if (outcome.kind === "alert") return `alert ${outcome.alertDescription}`;
  if (outcome.kind === "blocked") return t("outcome_blocked");
  if (outcome.kind === "timeout") return t("outcome_timeout");
  if (outcome.kind === "closed") return t("outcome_closed");
  return outcome.message || t("outcome_error");
}

function groupLabel(group) {
  if (group === 0x11ec) return "X25519MLKEM768";
  if (group === 0x11eb) return "SecP256r1MLKEM768";
  if (group === 0x001d) return "X25519";
  if (group === 0x0017) return "secp256r1";
  if (group === undefined || group === null) return t("unknown");
  return `0x${Number(group).toString(16)}`;
}

function noteFor(data) {
  if (data.verdict === "blocked") {
    return `<p class="note">${t("note_blocked")}</p>`;
  }
  if (data.verdict === "probe_failed") {
    return `<p class="note">${t("note_probe_failed")}</p>`;
  }
  if (data.verdict === "tls13_unsupported") {
    return `<p class="note">${t("note_tls13")}</p>`;
  }
  if (data.hrr_prefers_pqc) {
    return `<p class="note">${t("note_hrr")}</p>`;
  }
  return "";
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(LOCALE_TAGS[currentLang]);
}

function escapeHtml(value) {
  return String(value).replace(
    /[&<>"']/g,
    (ch) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[ch],
  );
}

applyLanguage(readStoredChoice());
