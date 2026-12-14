const form = document.querySelector("#check-form");
const input = document.querySelector("#host");
const statusEl = document.querySelector("#status");
const resultEl = document.querySelector("#result");
const submitButton = form.querySelector('button[type="submit"]');
const langSelect = document.querySelector("#lang");
const groupRowsEl = document.querySelector("#group-rows");
const advancedStatusEl = document.querySelector("#advanced-status");
const customCheckButton = document.querySelector("#custom-check");
const advancedResetButton = document.querySelector("#advanced-reset");

const STORAGE_KEY = "pqc-check-lang";
const SUPPORTED_LANGUAGES = [
  "en",
  "zh-Hans",
  "zh-Hant",
  "fr",
  "es",
  "it",
  "de",
  "ru",
  "ja",
  "ko",
];
const LOCALE_TAGS = {
  en: "en-US",
  "zh-Hans": "zh-CN",
  "zh-Hant": "zh-TW",
  fr: "fr-FR",
  es: "es-ES",
  it: "it-IT",
  de: "de-DE",
  ru: "ru-RU",
  ja: "ja-JP",
  ko: "ko-KR",
};

const GROUP_OPTIONS = [
  { id: 0x11ec, name: "X25519MLKEM768", size: 1216, key: true },
  { id: 0x11eb, name: "SecP256r1MLKEM768", size: 1249, key: false },
  { id: 0x11e9, name: "SecP256r1MLKEM512", size: 865, key: false },
  { id: 0x11ea, name: "MLKEM512X25519", size: 832, key: false },
  { id: 0x11ed, name: "SecP384r1MLKEM1024", size: 1665, key: false },
  { id: 0x11ee, name: "curveSM2MLKEM768", size: 1249, key: false },
  { id: 0x11ef, name: "MLKEM1024X448", size: 1624, key: false },
  { id: 0x0200, name: "MLKEM512", size: 800, key: false },
  { id: 0x0201, name: "MLKEM768", size: 1184, key: false },
  { id: 0x0202, name: "MLKEM1024", size: 1568, key: false },
  { id: 0x001d, name: "X25519", size: 32, key: true },
  { id: 0x0017, name: "secp256r1", size: 65, key: true },
  { id: 0x0018, name: "secp384r1", size: 97, key: false },
  { id: 0x0019, name: "secp521r1", size: 133, key: false },
  { id: 0x001e, name: "X448", size: 56, key: false },
  { id: 0x0100, name: "ffdhe2048", size: 256, key: false },
];

const DEFAULT_GROUPS = [0x11ec, 0x001d, 0x0017];
const DEFAULT_SHARES = [0x11ec, 0x001d];
const MAX_GROUPS = 8;
const MAX_SHARES = 4;
const MAX_HELLO_BYTES = 8192;

const I18N = {
  en: {
    page_title: "PQC Check — Post-Quantum Key Exchange Test",
    language: "Language",
    lang_auto: "Auto (system)",
    lede: "Check whether a website enables post-quantum key exchange and whether the server prefers PQC.",
    label_host: "Website hostname",
    placeholder_host: "example.com",
    button_check: "Check",
    advanced_title: "Advanced",
    advanced_help:
      "Choose supported_groups in priority order and which groups pre-send a key share. The main Check button still runs the standard A-E probes.",
    th_supported: "Supported",
    th_group: "Group",
    th_share: "Key share",
    th_priority: "Priority",
    th_size: "Share size",
    drag_handle: "Drag to reorder",
    button_reset: "Reset",
    button_custom_check: "Run custom probe",
    advanced_status:
      "Groups {groups}/{maxGroups} · Shares {shares}/{maxShares} · ≈ {bytes}/{maxBytes} B",
    advanced_need_group: "Select at least one group.",
    advanced_limit_groups: "At most {max} groups.",
    advanced_limit_shares: "At most {max} key shares.",
    advanced_limit_size:
      "ClientHello would be about {bytes} B; limit is {max} B.",
    advanced_no_key: "advertise only",
    custom_title: "Custom probe",
    field_groups: "Supported groups",
    field_shares: "Key shares",
    field_first: "First response",
    field_retry: "After retry",
    field_hello_bytes: "ClientHello size",
    none: "—",
    custom_note:
      "The first response is the raw result. If it is HRR, the retry sends a fresh ClientHello with only the requested group; it does not echo HRR cookies.",
    custom_hrr_note:
      "The server requested {group} via HRR, so that group was not in key_share.",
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
    advanced_title: "高级",
    advanced_help:
      "自定义 supported_groups 顺序，以及哪些 group 预发 key share。主按钮仍运行标准 A~E 检查。",
    th_supported: "支持",
    th_group: "Group",
    th_share: "Key share",
    th_priority: "优先级",
    th_size: "Share 大小",
    drag_handle: "拖动调整顺序",
    button_reset: "重置",
    button_custom_check: "运行自定义探测",
    advanced_status:
      "Groups {groups}/{maxGroups} · Shares {shares}/{maxShares} · ≈ {bytes}/{maxBytes} B",
    advanced_need_group: "至少选择一个 group。",
    advanced_limit_groups: "最多选择 {max} 个 group。",
    advanced_limit_shares: "最多选择 {max} 个 key share。",
    advanced_limit_size:
      "ClientHello 约 {bytes} B，超过上限 {max} B。",
    advanced_no_key: "仅声明",
    custom_title: "自定义探测",
    field_groups: "支持的 group",
    field_shares: "Key share",
    field_first: "首次响应",
    field_retry: "重试后",
    field_hello_bytes: "ClientHello 大小",
    none: "—",
    custom_note:
      "首次响应是原始结果。如果是 HRR，重试会只带服务器要求的 group 重新发一个 ClientHello；不会回显 HRR 的 cookie。",
    custom_hrr_note:
      "服务器通过 HRR 要求 {group}，说明该 group 不在 key_share 里。",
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
    advanced_title: "進階",
    advanced_help:
      "自訂 supported_groups 順序，以及哪些 group 預先送出 key share。主按鈕仍執行標準 A~E 檢查。",
    th_supported: "支援",
    th_group: "Group",
    th_share: "Key share",
    th_priority: "優先級",
    th_size: "Share 大小",
    drag_handle: "拖動調整順序",
    button_reset: "重設",
    button_custom_check: "執行自訂偵測",
    advanced_status:
      "Groups {groups}/{maxGroups} · Shares {shares}/{maxShares} · ≈ {bytes}/{maxBytes} B",
    advanced_need_group: "至少選擇一個 group。",
    advanced_limit_groups: "最多選擇 {max} 個 group。",
    advanced_limit_shares: "最多選擇 {max} 個 key share。",
    advanced_limit_size:
      "ClientHello 約 {bytes} B，超過上限 {max} B。",
    advanced_no_key: "僅宣告",
    custom_title: "自訂偵測",
    field_groups: "支援的 group",
    field_shares: "Key share",
    field_first: "首次回應",
    field_retry: "重試後",
    field_hello_bytes: "ClientHello 大小",
    none: "—",
    custom_note:
      "首次回應是原始結果。如果是 HRR，重試會只帶伺服器要求的 group 重新送出 ClientHello；不會回顯 HRR 的 cookie。",
    custom_hrr_note:
      "伺服器透過 HRR 要求 {group}，表示該 group 不在 key_share 裡。",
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
  fr: {
    page_title: "PQC Check — Test d'échange de clés post-quantique",
    language: "Langue",
    lang_auto: "Auto (système)",
    lede: "Vérifiez si un site active l'échange de clés post-quantique et si le serveur préfère PQC.",
    label_host: "Nom de domaine",
    placeholder_host: "example.com",
    button_check: "Vérifier",
    status_checking: "Vérification…",
    status_failed: "Échec : {message}",
    how_title: "Comment ça marche",
    how_body:
      'Le vérificateur lance une poignée de main TLS 1.3, propose des key shares <code>X25519MLKEM768</code> et <code>X25519</code>, puis lit le groupe réellement choisi par le serveur dans son ServerHello.',
    how_a: "A : PQC en premier, les deux shares sont proposés.",
    how_b: "B : X25519 en premier, les deux shares sont proposés.",
    how_c:
      "C : uniquement le share PQC, pour vérifier si le serveur accepte PQC.",
    how_d:
      "D : uniquement le share X25519, pour voir si le serveur utilise HRR pour demander PQC.",
    footer_handshake:
      "Seule la poignée de main TLS est effectuée ; aucune requête HTTP n'est envoyée. Les résultats reflètent le comportement du CDN en périphérie, pas le serveur d'origine.",
    footer_cloudflare:
      'Le TCP sortant d\'un Cloudflare Worker ne peut pas se connecter aux plages IP de Cloudflare ; les sites comme <code>cloudflare.com</code>, <code>example.com</code> et <code>github.com</code> affichent donc « bloqué ». Cela ne signifie pas qu\'ils ne prennent pas en charge PQC.',
    footer_github: "Voir le code source sur GitHub",
    verdict_pqc_preferred: "PQC activé (priorité au serveur)",
    verdict_pqc_order_dependent:
      "PQC activé (dépend de l'ordre du client)",
    verdict_pqc_supported: "PQC pris en charge, ordre indéterminé",
    verdict_pqc_supported_not_preferred:
      "PQC pris en charge, non prioritaire",
    verdict_classical_only: "Échange de clés classique uniquement",
    verdict_tls13_unsupported: "TLS 1.3 non pris en charge, donc pas de PQC",
    verdict_blocked: "Bloqué (la cible est dans Cloudflare)",
    verdict_probe_failed: "Échec de la sonde",
    field_pqc: "Prise en charge PQC",
    field_strict: "Priorité stricte à PQC",
    field_hrr: "HRR si le share PQC est absent",
    field_tls13: "TLS 1.3",
    field_latency: "Latence",
    field_checked: "Vérifié à",
    yes: "Oui",
    no: "Non",
    probes_title: "Résultats des sondes",
    th_probe: "Sonde",
    th_order: "Ordre proposé",
    th_selected: "Choix du serveur",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "PQC uniquement",
    probe_d: "PQC, X25519, P-256 (share : X25519)",
    probe_e: "X25519, PQC, P-256 (share : X25519)",
    outcome_blocked: "bloqué",
    outcome_timeout: "délai dépassé",
    outcome_closed: "fermé",
    outcome_error: "erreur",
    unknown: "inconnu",
    note_blocked:
      "Le TCP sortant d'un Cloudflare Worker ne peut pas se connecter aux plages IP de Cloudflare. Ce n'est pas « PQC non pris en charge » ; ce vérificateur ne peut tout simplement pas sonder la cible.",
    note_probe_failed:
      "La sonde a expiré ou a été abandonnée par le serveur. Réessayez plus tard ; ne concluez pas que PQC n'est pas pris en charge.",
    note_tls13:
      "Le serveur n'a négocié que TLS 1.2. L'échange de clés PQC nécessite TLS 1.3 ; ce résultat est donc traité comme absence de PQC.",
    note_hrr:
      "Le client n'a proposé qu'un share X25519 et a placé PQC en dernier dans supported_groups ; le serveur a néanmoins utilisé HRR pour demander PQC. Cela indique une préférence stricte du serveur plutôt qu'un suivi de l'ordre du client.",
  },
  es: {
    page_title: "PQC Check — Prueba de intercambio de claves poscuántico",
    language: "Idioma",
    lang_auto: "Automático (sistema)",
    lede: "Comprueba si un sitio habilita el intercambio de claves poscuántico y si el servidor prefiere PQC.",
    label_host: "Nombre de host",
    placeholder_host: "example.com",
    button_check: "Comprobar",
    status_checking: "Comprobando…",
    status_failed: "Error: {message}",
    how_title: "Cómo funciona",
    how_body:
      'El comprobador inicia un handshake TLS 1.3, ofrece key shares <code>X25519MLKEM768</code> y <code>X25519</code>, y lee el grupo que el servidor selecciona realmente en su ServerHello.',
    how_a: "A: PQC primero, se ofrecen ambos shares.",
    how_b: "B: X25519 primero, se ofrecen ambos shares.",
    how_c:
      "C: solo el share PQC, para confirmar si el servidor acepta PQC.",
    how_d:
      "D: solo el share X25519, para ver si el servidor usa HRR para solicitar PQC.",
    footer_handshake:
      "Solo se realiza el handshake TLS; no se envía ninguna solicitud HTTP. Los resultados reflejan el comportamiento del CDN en el borde, no el servidor de origen.",
    footer_cloudflare:
      'El TCP saliente de un Cloudflare Worker no puede conectarse a los rangos de IP de Cloudflare, por lo que sitios como <code>cloudflare.com</code>, <code>example.com</code> y <code>github.com</code> muestran «bloqueado». Esto no significa que no admitan PQC.',
    footer_github: "Ver el código fuente en GitHub",
    verdict_pqc_preferred: "PQC habilitado (prioridad del servidor)",
    verdict_pqc_order_dependent:
      "PQC habilitado (depende del orden del cliente)",
    verdict_pqc_supported: "PQC compatible, orden no concluyente",
    verdict_pqc_supported_not_preferred: "PQC compatible, no preferido",
    verdict_classical_only: "Solo intercambio de claves clásico",
    verdict_tls13_unsupported: "TLS 1.3 no compatible, por lo que no hay PQC",
    verdict_blocked: "Bloqueado (el destino está dentro de Cloudflare)",
    verdict_probe_failed: "Error de la sonda",
    field_pqc: "Compatibilidad PQC",
    field_strict: "Preferencia estricta por PQC",
    field_hrr: "HRR si falta el share PQC",
    field_tls13: "TLS 1.3",
    field_latency: "Latencia",
    field_checked: "Comprobado a las",
    yes: "Sí",
    no: "No",
    probes_title: "Resultados de las sondas",
    th_probe: "Sonda",
    th_order: "Orden ofrecido",
    th_selected: "Selección del servidor",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "Solo PQC",
    probe_d: "PQC, X25519, P-256 (share: X25519)",
    probe_e: "X25519, PQC, P-256 (share: X25519)",
    outcome_blocked: "bloqueado",
    outcome_timeout: "tiempo agotado",
    outcome_closed: "cerrado",
    outcome_error: "error",
    unknown: "desconocido",
    note_blocked:
      "El TCP saliente de un Cloudflare Worker no puede conectarse a los rangos de IP de Cloudflare. Esto no es «PQC no compatible»; este comprobador simplemente no puede sondearlo.",
    note_probe_failed:
      "La sonda agotó el tiempo de espera o el servidor la descartó. Vuelve a intentarlo más tarde; no concluyas que PQC no es compatible.",
    note_tls13:
      "El servidor solo negoció TLS 1.2. El intercambio de claves PQC requiere TLS 1.3, por lo que se considera que no hay PQC.",
    note_hrr:
      "El cliente solo ofreció un share X25519 y colocó PQC al final de supported_groups; aun así, el servidor usó HRR para solicitar PQC. Esto indica una preferencia estricta del servidor en lugar de seguir el orden del cliente.",
  },
  it: {
    page_title: "PQC Check — Test di scambio di chiavi post-quantistico",
    language: "Lingua",
    lang_auto: "Automatico (sistema)",
    lede: "Verifica se un sito abilita lo scambio di chiavi post-quantistico e se il server preferisce PQC.",
    label_host: "Nome host",
    placeholder_host: "example.com",
    button_check: "Verifica",
    status_checking: "Verifica in corso…",
    status_failed: "Errore: {message}",
    how_title: "Come funziona",
    how_body:
      'Il verificatore avvia un handshake TLS 1.3, offre key share <code>X25519MLKEM768</code> e <code>X25519</code>, quindi legge il gruppo che il server seleziona realmente nel suo ServerHello.',
    how_a: "A: PQC per primo, entrambi gli share vengono offerti.",
    how_b: "B: X25519 per primo, entrambi gli share vengono offerti.",
    how_c:
      "C: solo lo share PQC, per confermare se il server accetta PQC.",
    how_d:
      "D: solo lo share X25519, per vedere se il server usa HRR per richiedere PQC.",
    footer_handshake:
      "Viene eseguito solo l'handshake TLS; non viene inviata alcuna richiesta HTTP. I risultati riflettono il comportamento del CDN edge, non del server di origine.",
    footer_cloudflare:
      'Il TCP in uscita da un Cloudflare Worker non può connettersi agli intervalli IP di Cloudflare, quindi siti come <code>cloudflare.com</code>, <code>example.com</code> e <code>github.com</code> mostrano «bloccato». Ciò non significa che non supportino PQC.',
    footer_github: "Vedi il codice sorgente su GitHub",
    verdict_pqc_preferred: "PQC abilitato (priorità al server)",
    verdict_pqc_order_dependent:
      "PQC abilitato (dipende dall'ordine del client)",
    verdict_pqc_supported: "PQC supportato, ordine non conclusivo",
    verdict_pqc_supported_not_preferred: "PQC supportato, non preferito",
    verdict_classical_only: "Solo scambio di chiavi classico",
    verdict_tls13_unsupported: "TLS 1.3 non supportato, quindi niente PQC",
    verdict_blocked: "Bloccato (il target è dentro Cloudflare)",
    verdict_probe_failed: "Sonda non riuscita",
    field_pqc: "Supporto PQC",
    field_strict: "Preferenza rigorosa per PQC",
    field_hrr: "HRR se manca lo share PQC",
    field_tls13: "TLS 1.3",
    field_latency: "Latenza",
    field_checked: "Verificato alle",
    yes: "Sì",
    no: "No",
    probes_title: "Risultati delle sonde",
    th_probe: "Sonda",
    th_order: "Ordine offerto",
    th_selected: "Scelta del server",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "Solo PQC",
    probe_d: "PQC, X25519, P-256 (share: X25519)",
    probe_e: "X25519, PQC, P-256 (share: X25519)",
    outcome_blocked: "bloccato",
    outcome_timeout: "timeout",
    outcome_closed: "chiuso",
    outcome_error: "errore",
    unknown: "sconosciuto",
    note_blocked:
      "Il TCP in uscita da un Cloudflare Worker non può connettersi agli intervalli IP di Cloudflare. Non significa «PQC non supportato»; questo verificatore semplicemente non può sondarlo.",
    note_probe_failed:
      "La sonda è scaduta o è stata scartata dal server. Riprova più tardi; non concludere che PQC non sia supportato.",
    note_tls13:
      "Il server ha negoziato solo TLS 1.2. Lo scambio di chiavi PQC richiede TLS 1.3, quindi viene considerato come assenza di PQC.",
    note_hrr:
      "Il client ha offerto solo uno share X25519 e ha inserito PQC per ultimo in supported_groups; il server ha comunque usato HRR per richiedere PQC. Ciò indica una preferenza rigorosa del server, non un adeguamento all'ordine del client.",
  },
  de: {
    page_title: "PQC Check — Post-Quanten-Schlüsselaustausch-Test",
    language: "Sprache",
    lang_auto: "Automatisch (System)",
    lede: "Prüfen Sie, ob eine Website den Post-Quanten-Schlüsselaustausch aktiviert und ob der Server PQC bevorzugt.",
    label_host: "Hostname",
    placeholder_host: "example.com",
    button_check: "Prüfen",
    status_checking: "Prüfe…",
    status_failed: "Fehlgeschlagen: {message}",
    how_title: "So funktioniert es",
    how_body:
      'Der Prüfer startet einen TLS-1.3-Handshake, bietet Key Shares für <code>X25519MLKEM768</code> und <code>X25519</code> an und liest dann die Gruppe, die der Server tatsächlich in seinem ServerHello auswählt.',
    how_a: "A: PQC zuerst, beide Shares werden angeboten.",
    how_b: "B: X25519 zuerst, beide Shares werden angeboten.",
    how_c:
      "C: nur der PQC-Share, um zu prüfen, ob der Server PQC akzeptiert.",
    how_d:
      "D: nur der X25519-Share, um zu sehen, ob der Server HRR verwendet, um PQC anzufordern.",
    footer_handshake:
      "Es wird nur der TLS-Handshake durchgeführt; es wird keine HTTP-Anfrage gesendet. Die Ergebnisse spiegeln das Verhalten des CDN-Edge wider, nicht des Ursprungsservers.",
    footer_cloudflare:
      'Ausgehendes TCP von einem Cloudflare Worker kann keine Cloudflare-IP-Bereiche erreichen. Daher zeigen Seiten wie <code>cloudflare.com</code>, <code>example.com</code> und <code>github.com</code> „blockiert“ an. Das bedeutet nicht, dass sie PQC nicht unterstützen.',
    footer_github: "Quellcode auf GitHub ansehen",
    verdict_pqc_preferred: "PQC aktiviert (Server bevorzugt)",
    verdict_pqc_order_dependent:
      "PQC aktiviert (abhängig von der Client-Reihenfolge)",
    verdict_pqc_supported: "PQC unterstützt, Reihenfolge unklar",
    verdict_pqc_supported_not_preferred:
      "PQC unterstützt, nicht bevorzugt",
    verdict_classical_only: "Nur klassischer Schlüsselaustausch",
    verdict_tls13_unsupported: "TLS 1.3 nicht unterstützt, daher kein PQC",
    verdict_blocked: "Blockiert (Ziel liegt innerhalb von Cloudflare)",
    verdict_probe_failed: "Sonde fehlgeschlagen",
    field_pqc: "PQC-Unterstützung",
    field_strict: "Strikte PQC-Bevorzugung",
    field_hrr: "HRR, wenn PQC-Share fehlt",
    field_tls13: "TLS 1.3",
    field_latency: "Latenz",
    field_checked: "Geprüft am",
    yes: "Ja",
    no: "Nein",
    probes_title: "Sondenergebnisse",
    th_probe: "Sonde",
    th_order: "Angebotene Reihenfolge",
    th_selected: "Serverauswahl",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "Nur PQC",
    probe_d: "PQC, X25519, P-256 (Share: X25519)",
    probe_e: "X25519, PQC, P-256 (Share: X25519)",
    outcome_blocked: "blockiert",
    outcome_timeout: "Zeitüberschreitung",
    outcome_closed: "geschlossen",
    outcome_error: "Fehler",
    unknown: "unbekannt",
    note_blocked:
      "Ausgehendes TCP von einem Cloudflare Worker kann keine Cloudflare-IP-Bereiche erreichen. Das bedeutet nicht „PQC nicht unterstützt“; dieser Prüfer kann das Ziel einfach nicht sondieren.",
    note_probe_failed:
      "Die Sonde ist abgelaufen oder wurde vom Server verworfen. Versuchen Sie es später erneut; schließen Sie nicht daraus, dass PQC nicht unterstützt wird.",
    note_tls13:
      "Der Server hat nur TLS 1.2 ausgehandelt. PQC-Schlüsselaustausch erfordert TLS 1.3, daher wird dies als kein PQC gewertet.",
    note_hrr:
      "Der Client bot nur einen X25519-Share an und listete PQC in supported_groups zuletzt; dennoch forderte der Server PQC per HRR an. Das deutet auf eine strikte Serverpräferenz hin, nicht auf ein Befolgen der Client-Reihenfolge.",
  },
  ru: {
    page_title: "PQC Check — Проверка постквантового обмена ключами",
    language: "Язык",
    lang_auto: "Авто (система)",
    lede: "Проверьте, включает ли сайт постквантовый обмен ключами и предпочитает ли сервер PQC.",
    label_host: "Имя хоста",
    placeholder_host: "example.com",
    button_check: "Проверить",
    status_checking: "Проверка…",
    status_failed: "Ошибка: {message}",
    how_title: "Как это работает",
    how_body:
      'Проверяющий запускает рукопожатие TLS 1.3, предлагает key share для <code>X25519MLKEM768</code> и <code>X25519</code>, затем читает группу, которую сервер фактически выбирает в ServerHello.',
    how_a: "A: PQC первым, предлагаются оба share.",
    how_b: "B: X25519 первым, предлагаются оба share.",
    how_c:
      "C: только PQC share, чтобы проверить, принимает ли сервер PQC.",
    how_d:
      "D: только X25519 share, чтобы увидеть, использует ли сервер HRR для запроса PQC.",
    footer_handshake:
      "Выполняется только рукопожатие TLS; HTTP-запрос не отправляется. Результаты отражают поведение CDN на периферии, а не исходного сервера.",
    footer_cloudflare:
      'Исходящий TCP из Cloudflare Worker не может подключаться к диапазонам IP Cloudflare, поэтому сайты вроде <code>cloudflare.com</code>, <code>example.com</code> и <code>github.com</code> показывают «заблокировано». Это не значит, что они не поддерживают PQC.',
    footer_github: "Посмотреть исходный код на GitHub",
    verdict_pqc_preferred: "PQC включён (приоритет сервера)",
    verdict_pqc_order_dependent:
      "PQC включён (зависит от порядка клиента)",
    verdict_pqc_supported: "PQC поддерживается, порядок не определён",
    verdict_pqc_supported_not_preferred:
      "PQC поддерживается, но не предпочтителен",
    verdict_classical_only: "Только классический обмен ключами",
    verdict_tls13_unsupported:
      "TLS 1.3 не поддерживается, поэтому PQC отсутствует",
    verdict_blocked: "Заблокировано (цель внутри Cloudflare)",
    verdict_probe_failed: "Ошибка зонда",
    field_pqc: "Поддержка PQC",
    field_strict: "Строгий приоритет PQC",
    field_hrr: "HRR при отсутствии PQC share",
    field_tls13: "TLS 1.3",
    field_latency: "Задержка",
    field_checked: "Проверено",
    yes: "Да",
    no: "Нет",
    probes_title: "Результаты зондов",
    th_probe: "Зонд",
    th_order: "Предложенный порядок",
    th_selected: "Выбор сервера",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "Только PQC",
    probe_d: "PQC, X25519, P-256 (share: X25519)",
    probe_e: "X25519, PQC, P-256 (share: X25519)",
    outcome_blocked: "заблокировано",
    outcome_timeout: "тайм-аут",
    outcome_closed: "закрыто",
    outcome_error: "ошибка",
    unknown: "неизвестно",
    note_blocked:
      "Исходящий TCP из Cloudflare Worker не может подключаться к диапазонам IP Cloudflare. Это не означает «PQC не поддерживается»; этот проверяющий просто не может выполнить зондирование.",
    note_probe_failed:
      "Зонд завершился по тайм-ауту или был отброшен сервером. Повторите попытку позже; не делайте вывод, что PQC не поддерживается.",
    note_tls13:
      "Сервер согласовал только TLS 1.2. Постквантовый обмен ключами требует TLS 1.3, поэтому это считается отсутствием PQC.",
    note_hrr:
      "Клиент предложил только X25519 share и указал PQC последним в supported_groups, но сервер всё равно запросил PQC через HRR. Это указывает на строгий приоритет сервера, а не на следование порядку клиента.",
  },
  ja: {
    page_title: "PQC Check — 耐量子鍵交換チェッカー",
    language: "言語",
    lang_auto: "自動（システム）",
    lede: "Web サイトが耐量子鍵交換を有効にしているか、サーバーが PQC を優先しているかを確認します。",
    label_host: "ホスト名",
    placeholder_host: "example.com",
    button_check: "確認",
    status_checking: "確認中…",
    status_failed: "失敗: {message}",
    how_title: "仕組み",
    how_body:
      'チェッカーは TLS 1.3 ハンドシェイクを開始し、<code>X25519MLKEM768</code> と <code>X25519</code> の key share を提示して、ServerHello でサーバーが実際に選択したグループを読み取ります。',
    how_a: "A: PQC を先頭にし、両方の share を提示。",
    how_b: "B: X25519 を先頭にし、両方の share を提示。",
    how_c:
      "C: PQC share のみを提示し、サーバーが PQC を受け入れるか確認。",
    how_d:
      "D: X25519 share のみを提示し、サーバーが HRR で PQC を要求するか確認。",
    footer_handshake:
      "TLS ハンドシェイクのみを行い、HTTP リクエストは送信しません。結果は CDN エッジの動作であり、オリジンサーバーの動作ではありません。",
    footer_cloudflare:
      'Cloudflare Worker の外向き TCP は Cloudflare の IP 範囲に接続できないため、<code>cloudflare.com</code>、<code>example.com</code>、<code>github.com</code> などのサイトは「ブロック」と表示されます。これは PQC 非対応を意味しません。',
    footer_github: "GitHub でソースコードを見る",
    verdict_pqc_preferred: "PQC 有効（サーバー優先）",
    verdict_pqc_order_dependent:
      "PQC 有効（クライアントの順序に依存）",
    verdict_pqc_supported: "PQC 対応、順序は判定不能",
    verdict_pqc_supported_not_preferred: "PQC 対応、優先されず",
    verdict_classical_only: "古典的な鍵交換のみ",
    verdict_tls13_unsupported: "TLS 1.3 非対応のため PQC なし",
    verdict_blocked: "ブロック（対象は Cloudflare 内）",
    verdict_probe_failed: "プローブ失敗",
    field_pqc: "PQC 対応",
    field_strict: "厳密な PQC 優先",
    field_hrr: "PQC share がない場合の HRR",
    field_tls13: "TLS 1.3",
    field_latency: "レイテンシ",
    field_checked: "確認日時",
    yes: "はい",
    no: "いいえ",
    probes_title: "プローブ結果",
    th_probe: "プローブ",
    th_order: "提示順",
    th_selected: "サーバーの選択",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "PQC のみ",
    probe_d: "PQC, X25519, P-256（share: X25519）",
    probe_e: "X25519, PQC, P-256（share: X25519）",
    outcome_blocked: "ブロック",
    outcome_timeout: "タイムアウト",
    outcome_closed: "切断",
    outcome_error: "エラー",
    unknown: "不明",
    note_blocked:
      "Cloudflare Worker の外向き TCP は Cloudflare の IP 範囲に接続できません。これは「PQC 非対応」ではなく、このチェッカーが対象をプローブできないだけです。",
    note_probe_failed:
      "プローブがタイムアウトしたか、サーバーに破棄されました。後で再試行してください。PQC 非対応と判断しないでください。",
    note_tls13:
      "サーバーは TLS 1.2 のみをネゴシエートしました。PQC 鍵交換には TLS 1.3 が必要なため、PQC なしとして扱います。",
    note_hrr:
      "クライアントは X25519 share のみを提示し、supported_groups では PQC を最後に並べましたが、サーバーは HRR で PQC を要求しました。これはクライアントの順序に従うのではなく、サーバーが厳密に優先していることを示します。",
  },
  ko: {
    page_title: "PQC Check — 양자 내성 키 교환 검사기",
    language: "언어",
    lang_auto: "자동(시스템)",
    lede: "웹사이트가 양자 내성 키 교환을 사용하도록 설정되어 있는지, 서버가 PQC를 우선하는지 확인합니다.",
    label_host: "호스트 이름",
    placeholder_host: "example.com",
    button_check: "확인",
    status_checking: "확인 중…",
    status_failed: "실패: {message}",
    how_title: "작동 방식",
    how_body:
      '검사기는 TLS 1.3 핸드셰이크를 시작하고 <code>X25519MLKEM768</code> 및 <code>X25519</code> key share를 제공한 뒤, ServerHello에서 서버가 실제로 선택한 그룹을 읽습니다.',
    how_a: "A: PQC를 먼저 두고 두 share를 모두 제공.",
    how_b: "B: X25519를 먼저 두고 두 share를 모두 제공.",
    how_c:
      "C: PQC share만 제공하여 서버가 PQC를 수락하는지 확인.",
    how_d:
      "D: X25519 share만 제공하여 서버가 HRR로 PQC를 요청하는지 확인.",
    footer_handshake:
      "TLS 핸드셰이크만 수행하며 HTTP 요청은 보내지 않습니다. 결과는 CDN 엣지의 동작이며 원본 서버의 동작이 아닙니다.",
    footer_cloudflare:
      'Cloudflare Worker의 아웃바운드 TCP는 Cloudflare IP 대역에 연결할 수 없으므로 <code>cloudflare.com</code>, <code>example.com</code>, <code>github.com</code> 같은 사이트는 "차단됨"으로 표시됩니다. 이는 PQC를 지원하지 않는다는 뜻이 아닙니다.',
    footer_github: "GitHub에서 소스 보기",
    verdict_pqc_preferred: "PQC 활성화됨(서버 우선)",
    verdict_pqc_order_dependent:
      "PQC 활성화됨(클라이언트 순서에 따라 다름)",
    verdict_pqc_supported: "PQC 지원됨, 순서 판단 불가",
    verdict_pqc_supported_not_preferred: "PQC 지원됨, 우선되지 않음",
    verdict_classical_only: "고전적 키 교환만 사용",
    verdict_tls13_unsupported: "TLS 1.3 미지원, 따라서 PQC 없음",
    verdict_blocked: "차단됨(대상이 Cloudflare 내부에 있음)",
    verdict_probe_failed: "프로브 실패",
    field_pqc: "PQC 지원",
    field_strict: "엄격한 PQC 우선",
    field_hrr: "PQC share가 없을 때 HRR",
    field_tls13: "TLS 1.3",
    field_latency: "지연 시간",
    field_checked: "확인 시각",
    yes: "예",
    no: "아니요",
    probes_title: "프로브 결과",
    th_probe: "프로브",
    th_order: "제공 순서",
    th_selected: "서버 선택",
    probe_a: "PQC, X25519, P-256",
    probe_b: "X25519, PQC, P-256",
    probe_c: "PQC만",
    probe_d: "PQC, X25519, P-256 (share: X25519)",
    probe_e: "X25519, PQC, P-256 (share: X25519)",
    outcome_blocked: "차단됨",
    outcome_timeout: "시간 초과",
    outcome_closed: "닫힘",
    outcome_error: "오류",
    unknown: "알 수 없음",
    note_blocked:
      "Cloudflare Worker의 아웃바운드 TCP는 Cloudflare IP 대역에 연결할 수 없습니다. 이는 'PQC 미지원'이 아니라 이 검사기가 대상을 프로브할 수 없다는 뜻입니다.",
    note_probe_failed:
      "프로브가 시간 초과되었거나 서버에서 삭제되었습니다. 나중에 다시 시도하세요. PQC를 지원하지 않는다고 단정하지 마세요.",
    note_tls13:
      "서버가 TLS 1.2만 협상했습니다. PQC 키 교환에는 TLS 1.3이 필요하므로 PQC 없음으로 처리합니다.",
    note_hrr:
      "클라이언트가 X25519 share만 제공하고 supported_groups에서 PQC를 마지막에 나열했지만, 서버는 여전히 HRR로 PQC를 요청했습니다. 이는 클라이언트 순서를 따르는 것이 아니라 서버가 엄격하게 우선한다는 뜻입니다.",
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
let checking = false;
let draggingRow = null;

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
  const base = value.split("-")[0];
  if (SUPPORTED_LANGUAGES.includes(base)) return base;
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
  document.querySelectorAll(".no-key").forEach((element) => {
    element.textContent = t("advanced_no_key");
  });
  document.querySelectorAll("[data-i18n-title]").forEach((element) => {
    element.title = t(element.dataset.i18nTitle);
  });
  document.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
    element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
  });

  if (langSelect.value !== choice) langSelect.value = choice;
  if (lastStatus) setStatus(lastStatus.key, lastStatus.vars);
  if (lastData) render(lastData);
  updateAdvancedStatus();
}

function toHexGroup(id) {
  return id.toString(16).padStart(4, "0");
}

function buildGroupRows() {
  groupRowsEl.innerHTML = GROUP_OPTIONS.map((group) => {
    const enabled = DEFAULT_GROUPS.includes(group.id);
    const shared = DEFAULT_SHARES.includes(group.id);
    return `
      <tr data-group="${group.id}">
        <td><input type="checkbox" class="group-enabled" ${enabled ? "checked" : ""}></td>
        <td><code>0x${toHexGroup(group.id)}</code> ${escapeHtml(group.name)}</td>
        <td>
          <input type="checkbox" class="group-share" ${shared ? "checked" : ""} ${group.key ? "" : "disabled"}>
          ${group.key ? "" : `<span class="no-key">${escapeHtml(t("advanced_no_key"))}</span>`}
        </td>
        <td>
          <span
            class="drag-handle"
            draggable="true"
            data-drag-handle
            title="${escapeHtml(t("drag_handle"))}"
            aria-label="${escapeHtml(t("drag_handle"))}"
            data-i18n-title="drag_handle"
            data-i18n-aria-label="drag_handle"
          >⋮⋮</span>
        </td>
        <td>${group.size} B</td>
      </tr>
    `;
  }).join("");
}

function getCustomSpec() {
  const rows = Array.from(groupRowsEl.querySelectorAll("tr"));
  const groups = rows
    .filter((row) => row.querySelector(".group-enabled").checked)
    .map((row) => Number(row.dataset.group));
  const shares = rows
    .filter((row) => row.querySelector(".group-share").checked)
    .map((row) => Number(row.dataset.group));
  return { groups, shares };
}

function estimateClientHelloSize(host, groups, shares) {
  const shareBytes = shares.reduce((total, id) => {
    const option = GROUP_OPTIONS.find((group) => group.id === id);
    return total + 4 + (option ? option.size : 0);
  }, 0);
  return 350 + host.length + groups.length * 2 + shareBytes;
}

function validateAdvanced(spec) {
  if (spec.groups.length === 0) return t("advanced_need_group");
  if (spec.groups.length > MAX_GROUPS) {
    return t("advanced_limit_groups", { max: MAX_GROUPS });
  }
  if (spec.shares.length > MAX_SHARES) {
    return t("advanced_limit_shares", { max: MAX_SHARES });
  }

  const bytes = estimateClientHelloSize(
    input.value.trim(),
    spec.groups,
    spec.shares,
  );
  if (bytes > MAX_HELLO_BYTES) {
    return t("advanced_limit_size", { bytes, max: MAX_HELLO_BYTES });
  }
  return null;
}

function updateAdvancedStatus() {
  const spec = getCustomSpec();
  const bytes = estimateClientHelloSize(
    input.value.trim(),
    spec.groups,
    spec.shares,
  );
  const error = validateAdvanced(spec);
  advancedStatusEl.textContent = error
    ? error
    : t("advanced_status", {
        groups: spec.groups.length,
        maxGroups: MAX_GROUPS,
        shares: spec.shares.length,
        maxShares: MAX_SHARES,
        bytes,
        maxBytes: MAX_HELLO_BYTES,
      });
  advancedStatusEl.classList.toggle("error", Boolean(error));
  customCheckButton.disabled = checking || Boolean(error);
}

function handleGroupChange(event) {
  const row = event.target.closest("tr");
  if (!row) return;

  const enabled = row.querySelector(".group-enabled");
  const share = row.querySelector(".group-share");

  if (event.target === enabled) {
    if (enabled.checked) {
      if (getCustomSpec().groups.length > MAX_GROUPS) {
        enabled.checked = false;
        setStatus("status_failed", {
          message: t("advanced_limit_groups", { max: MAX_GROUPS }),
        });
      }
    } else {
      share.checked = false;
    }
  }

  if (event.target === share && share.checked) {
    if (!enabled.checked) {
      share.checked = false;
    } else if (getCustomSpec().shares.length > MAX_SHARES) {
      share.checked = false;
      setStatus("status_failed", {
        message: t("advanced_limit_shares", { max: MAX_SHARES }),
      });
    }
  }

  updateAdvancedStatus();
}

function handleDragStart(event) {
  const handle = event.target.closest("[data-drag-handle]");
  if (!handle) return;

  const row = handle.closest("tr");
  if (!row) return;

  draggingRow = row;
  row.classList.add("dragging");

  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", row.dataset.group);
    event.dataTransfer.setDragImage(row, 12, 12);
  }
}

function handleDragOver(event) {
  if (!draggingRow) return;
  event.preventDefault();
  if (event.dataTransfer) event.dataTransfer.dropEffect = "move";

  const target = event.target.closest("tr");
  if (!target || target === draggingRow) return;

  const rect = target.getBoundingClientRect();
  const after = event.clientY > rect.top + rect.height / 2;
  groupRowsEl.insertBefore(
    draggingRow,
    after ? target.nextSibling : target,
  );
}

function handleDrop(event) {
  if (!draggingRow) return;
  event.preventDefault();
}

function handleDragEnd() {
  if (draggingRow) {
    draggingRow.classList.remove("dragging");
    draggingRow = null;
  }
  updateAdvancedStatus();
}

langSelect.addEventListener("change", () => {
  const choice = langSelect.value;
  storeChoice(choice);
  applyLanguage(choice);
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  runCheck();
});

customCheckButton.addEventListener("click", () => runCheck({ custom: true }));

advancedResetButton.addEventListener("click", () => {
  buildGroupRows();
  updateAdvancedStatus();
});

input.addEventListener("input", updateAdvancedStatus);
groupRowsEl.addEventListener("change", handleGroupChange);
groupRowsEl.addEventListener("dragstart", handleDragStart);
groupRowsEl.addEventListener("dragover", handleDragOver);
groupRowsEl.addEventListener("drop", handleDrop);
groupRowsEl.addEventListener("dragend", handleDragEnd);

async function runCheck({ custom = false } = {}) {

  const host = input.value.trim();
  if (!host) return;

  let spec = null;
  if (custom) {
    spec = getCustomSpec();
    const error = validateAdvanced(spec);
    if (error) {
      setStatus("status_failed", { message: error });
      return;
    }
  }

  checking = true;
  submitButton.disabled = true;
  customCheckButton.disabled = true;
  lastData = null;
  resultEl.hidden = true;
  setStatus("status_checking");

  try {
    let query = `/api/check?host=${encodeURIComponent(host)}`;
    if (custom && spec) {
      query +=
        `&mode=custom&groups=${spec.groups.map((id) => `0x${toHexGroup(id)}`).join(",")}` +
        `&shares=${spec.shares.map((id) => `0x${toHexGroup(id)}`).join(",")}`;
    }

    const response = await fetch(query);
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
    checking = false;
    submitButton.disabled = false;
    updateAdvancedStatus();
  }
}

function render(data) {
  if (data.mode === "custom") {
    renderCustom(data);
    return;
  }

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

function renderCustom(data) {
  const groups = data.groups.map(groupLabel).join(", ");
  const shares = data.shares.length
    ? data.shares.map(groupLabel).join(", ")
    : t("none");
  const first = describe(data.first);
  const retry = data.retry ? describe(data.retry) : t("none");
  const note = customNote(data);

  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div class="card">
      <span class="badge muted">${t("custom_title")}</span>
      <h2>${escapeHtml(data.host)}</h2>
      <dl>
        <div><dt>${t("field_groups")}</dt><dd>${escapeHtml(groups)}</dd></div>
        <div><dt>${t("field_shares")}</dt><dd>${escapeHtml(shares)}</dd></div>
        <div><dt>${t("field_first")}</dt><dd>${escapeHtml(first)}</dd></div>
        <div><dt>${t("field_retry")}</dt><dd>${escapeHtml(retry)}</dd></div>
        <div><dt>${t("field_hello_bytes")}</dt><dd>${data.hello_bytes ?? "—"} B</dd></div>
        <div><dt>${t("field_latency")}</dt><dd>${data.latency_ms} ms</dd></div>
        <div><dt>${t("field_checked")}</dt><dd>${escapeHtml(formatTime(data.checked_at))}</dd></div>
      </dl>
      ${note ? `<p class="note">${note}</p>` : ""}
      <p class="note">${t("custom_note")}</p>
    </div>
  `;
}

function customNote(data) {
  if (data.first?.kind === "blocked") return t("note_blocked");
  if (data.first?.kind === "tls12") return t("note_tls13");
  if (data.first?.kind === "hrr") {
    return t("custom_hrr_note", {
      group: groupLabel(data.first.selectedGroup),
    });
  }
  if (
    data.first?.kind === "timeout" ||
    data.first?.kind === "closed" ||
    data.first?.kind === "error"
  ) {
    return t("note_probe_failed");
  }
  return "";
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

const GROUP_NAMES = new Map(
  GROUP_OPTIONS.map((group) => [group.id, group.name]),
);

function groupLabel(group) {
  if (group === undefined || group === null) return t("unknown");
  const id = Number(group);
  return GROUP_NAMES.get(id) ?? `0x${id.toString(16)}`;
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

buildGroupRows();
applyLanguage(readStoredChoice());
