const form = document.querySelector("#check-form");
const input = document.querySelector("#host");
const statusEl = document.querySelector("#status");
const resultEl = document.querySelector("#result");
const submitButton = form.querySelector("button");

const VERDICTS = {
  pqc_preferred: { label: "PQC 已启用（服务器优先）", tone: "good" },
  pqc_order_dependent: {
    label: "PQC 已启用（取决于客户端顺序）",
    tone: "warn",
  },
  pqc_supported: {
    label: "支持 PQC，但顺序无法判定",
    tone: "warn",
  },
  pqc_supported_not_preferred: {
    label: "支持 PQC，但未优先选择",
    tone: "warn",
  },
  classical_only: { label: "仅经典密钥交换", tone: "bad" },
  tls13_unsupported: {
    label: "不支持 TLS 1.3，因此没有 PQC",
    tone: "bad",
  },
  blocked: {
    label: "无法探测（目标在 Cloudflare 网络内）",
    tone: "muted",
  },
  probe_failed: { label: "探测失败", tone: "muted" },
};

const PROBE_LABELS = {
  A: "PQC, X25519, P-256",
  B: "X25519, PQC, P-256",
  C: "仅 PQC",
  D: "PQC, X25519, P-256（share: X25519）",
  E: "X25519, PQC, P-256（share: X25519）",
};

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const host = input.value.trim();
  if (!host) return;

  submitButton.disabled = true;
  statusEl.textContent = "探测中…";
  resultEl.hidden = true;

  try {
    const response = await fetch(
      `/api/check?host=${encodeURIComponent(host)}`,
    );
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `HTTP ${response.status}`);
    }
    render(data);
    statusEl.textContent = "";
  } catch (error) {
    statusEl.textContent = `失败：${error.message}`;
  } finally {
    submitButton.disabled = false;
  }
});

function render(data) {
  const verdict = VERDICTS[data.verdict] ?? {
    label: data.verdict,
    tone: "muted",
  };

  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div class="card">
      <span class="badge ${verdict.tone}">${escapeHtml(verdict.label)}</span>
      <h2>${escapeHtml(data.host)}</h2>
      <dl>
        <div><dt>PQC 支持</dt><dd>${data.pqc_supported ? "是" : "否"}</dd></div>
        <div><dt>严格 PQC 优先</dt><dd>${data.strict_pqc_preference ? "是" : "否"}</dd></div>
        <div><dt>缺 PQC share 时 HRR</dt><dd>${data.hrr_prefers_pqc ? "是" : "否"}</dd></div>
        <div><dt>TLS 1.3</dt><dd>${data.tls13 ? "是" : "否"}</dd></div>
        <div><dt>探测耗时</dt><dd>${data.latency_ms} ms</dd></div>
        <div><dt>检查时间</dt><dd>${escapeHtml(data.checked_at)}</dd></div>
      </dl>
      <h3>探针结果</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>探针</th><th>发送顺序</th><th>服务器选择</th></tr>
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
      return `<tr><td>${key}</td><td>${PROBE_LABELS[key]}</td><td>${escapeHtml(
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
  if (outcome.kind === "blocked") return "blocked";
  if (outcome.kind === "timeout") return "timeout";
  if (outcome.kind === "closed") return "closed";
  return outcome.message || "error";
}

function groupLabel(group) {
  if (group === 0x11ec) return "X25519MLKEM768";
  if (group === 0x11eb) return "SecP256r1MLKEM768";
  if (group === 0x001d) return "X25519";
  if (group === 0x0017) return "secp256r1";
  if (group === undefined || group === null) return "unknown";
  return `0x${Number(group).toString(16)}`;
}

function noteFor(data) {
  if (data.verdict === "blocked") {
    return `<p class="note">Cloudflare Worker 的出站 TCP 不能连接 Cloudflare IP 段。这不是“不支持 PQC”，而是本方案无法探测。</p>`;
  }
  if (data.verdict === "probe_failed") {
    return `<p class="note">探测超时或被服务器丢弃。可以稍后重试；不要据此判断“不支持 PQC”。</p>`;
  }
  if (data.verdict === "tls13_unsupported") {
    return `<p class="note">服务器只协商到 TLS 1.2。PQC 密钥交换依赖 TLS 1.3，因此这里判为不支持 PQC。</p>`;
  }
  if (data.hrr_prefers_pqc) {
    return `<p class="note">客户端只发了 X25519 share、且 PQC 在 supported_groups 里排最后，服务器仍通过 HRR 要求 PQC。这说明它是严格的服务器优先，而不是跟随客户端顺序。</p>`;
  }
  return "";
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
