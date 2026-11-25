// RISCON Labs Shared Artifact Inspector Modal (CSP-strict, zero inline styles,
// zero dependencies, EN/KO auto-localized, live Web Crypto SHA-256).
(function () {
  if (typeof window === "undefined" || window.__risconArtifactViewerInit) return;
  window.__risconArtifactViewerInit = true;

  var INSPECTABLE_RE = /\.(?:json|jsonl|csv|txt|md|sarif|yml|yaml|xml|log|sha256|py|c|h|v|sv|m)$/i;
  var MAX_PREVIEW_LINES = 400;
  var MAX_TABLE_ROWS = 150;
  var MAX_TABLE_COLS = 40;
  var MAX_LINE_MARKS = 200;
  var MAX_FETCH_BYTES = 10 * 1024 * 1024;
  var MAX_PRETTY_BYTES = 2 * 1024 * 1024;
  var MAX_CACHE_ENTRIES = 12;
  var BIG_JSON_INT_RE = /(?:^|[\s,:\[])-?\d{16,}(?=[\s,\]}]|$)/;

  function isKo() {
    return String(document.documentElement.lang || "").toLowerCase().startsWith("ko");
  }

  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function escapeRegex(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function buildSearchRegex(query) {
    if (!query) return null;
    try {
      return new RegExp(escapeRegex(query), "gi");
    } catch (_) {
      return null;
    }
  }

  function safeDecodeName(raw) {
    try {
      return decodeURIComponent(raw);
    } catch (_) {
      return raw;
    }
  }

  function formatBytes(n) {
    if (n < 1024) return n.toLocaleString("en-US") + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB (" + n.toLocaleString("en-US") + " B)";
    return (n / (1024 * 1024)).toFixed(2) + " MB (" + n.toLocaleString("en-US") + " B)";
  }

  function fileBadge(pathname) {
    var lower = pathname.toLowerCase();
    if (lower.endsWith(".sarif.json") || lower.endsWith(".sarif")) return "SARIF";
    var ext = lower.split(".").pop();
    if (ext === "json") return "JSON";
    if (ext === "jsonl") return "JSONL";
    if (ext === "csv") return "CSV";
    if (ext === "md") return "MARKDOWN";
    if (ext === "yml" || ext === "yaml") return "YAML";
    if (ext === "xml") return "XML";
    if (ext === "log") return "LOG";
    if (ext === "v" || ext === "sv") return "VERILOG";
    if (ext === "py") return "PYTHON";
    if (ext === "c" || ext === "h") return "C11";
    if (ext === "m") return "MATPOWER";
    if (ext === "sha256") return "SHA-256";
    if (ext === "txt") return "TEXT";
    return ext.toUpperCase();
  }

  async function computeSha256(buf) {
    if (!window.crypto || !window.crypto.subtle) return null;
    try {
      var hash = await window.crypto.subtle.digest("SHA-256", buf);
      return Array.from(new Uint8Array(hash), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    } catch (_) {
      return null;
    }
  }

  // Highlights query inside RAW unescaped text and HTML-escapes every slice,
  // avoiding HTML entity corruption (&quot;, &amp;, &lt;, &gt;) and Unicode
  // case-folding length skew.
  function highlightPlain(text, searchRe, budget) {
    if (!searchRe) return esc(text);
    searchRe.lastIndex = 0;
    var out = "";
    var last = 0;
    var m;
    while ((m = searchRe.exec(text)) !== null) {
      if (m[0].length === 0) break;
      if (budget && budget.left <= 0) break;
      if (m.index > last) out += esc(text.slice(last, m.index));
      out += '<mark class="rav-mark">' + esc(m[0]) + "</mark>";
      if (budget) budget.left -= 1;
      last = m.index + m[0].length;
    }
    if (last < text.length) out += esc(text.slice(last));
    return out;
  }

  function highlightJsonLine(line, searchRe) {
    var re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    var out = "";
    var last = 0;
    var budget = searchRe ? { left: MAX_LINE_MARKS } : null;
    var m;
    while ((m = re.exec(line)) !== null) {
      if (m.index > last) out += highlightPlain(line.slice(last, m.index), searchRe, budget);
      if (m[1] !== undefined) {
        if (m[2]) {
          out += '<span class="rav-tok-key">' + highlightPlain(m[1], searchRe, budget) + "</span>" + highlightPlain(m[2], searchRe, budget);
        } else {
          out += '<span class="rav-tok-str">' + highlightPlain(m[1], searchRe, budget) + "</span>";
        }
      } else if (m[3] !== undefined) {
        out += '<span class="rav-tok-lit">' + highlightPlain(m[3], searchRe, budget) + "</span>";
      } else {
        out += '<span class="rav-tok-num">' + highlightPlain(m[0], searchRe, budget) + "</span>";
      }
      last = re.lastIndex;
    }
    if (last < line.length) out += highlightPlain(line.slice(last), searchRe, budget);
    return out;
  }

  async function readBoundedResponseBytes(res, maxBytes, ko) {
    var limitErr = ko ? "파일이 너무 커서(10MB 초과) 내려받기로 확인해 주세요." : "File exceeds 10 MB preview limit; use Download.";
    if (!res.body || typeof res.body.getReader !== "function") {
      var buf = await res.arrayBuffer();
      if (buf.byteLength > maxBytes) throw new Error(limitErr);
      return buf;
    }
    var reader = res.body.getReader();
    var chunks = [];
    var total = 0;
    try {
      while (true) {
        var step = await reader.read();
        if (step.done) break;
        var chunk = step.value;
        if (!chunk || chunk.byteLength === 0) continue;
        total += chunk.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          throw new Error(limitErr);
        }
        chunks.push(chunk);
      }
    } finally {
      try { reader.releaseLock(); } catch (_) {}
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (var i = 0; i < chunks.length; i++) {
      out.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return out.buffer;
  }

  function extractSummaryChips(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
    var chips = [];
    function pick(k, label) {
      if (obj[k] !== undefined && obj[k] !== null && typeof obj[k] !== "object") {
        var val = String(obj[k]);
        if (val.length <= 42) chips.push([label || k, val]);
      }
    }
    pick("schema", "schema");
    pick("version", "version");
    pick("release_id", "release");
    pick("track", "track");
    pick("agrees", "agrees");
    pick("status", "status");
    pick("verdict", "verdict");
    pick("disposition", "disposition");
    if (obj.composite_score === null) chips.push(["composite_score", "null"]);
    if (Array.isArray(obj.runs)) chips.push(["runs", String(obj.runs.length)]);
    if (obj.counts && typeof obj.counts === "object" && !Array.isArray(obj.counts)) {
      var entries = Object.entries(obj.counts).filter(function (e) {
        return typeof e[1] !== "object";
      }).slice(0, 3);
      for (var i = 0; i < entries.length; i++) {
        chips.push([entries[i][0], String(entries[i][1])]);
      }
    }
    return chips.slice(0, 6);
  }

  // RFC 4180 quoted CSV row preview parser.
  function parseCsvPreview(text) {
    var rows = [];
    var row = [];
    var cell = "";
    var inQuotes = false;
    var totalNonEmptyRows = 0;
    var maxCapture = MAX_TABLE_ROWS + 1;
    var len = text.length;

    for (var i = 0; i < len; i++) {
      var ch = text[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < len && text[i + 1] === '"') {
            cell += '"';
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          cell += ch;
        }
      } else if (ch === '"' && cell.length === 0) {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(cell);
        cell = "";
      } else if (ch === "\r" || ch === "\n") {
        if (ch === "\r" && i + 1 < len && text[i + 1] === "\n") i += 1;
        row.push(cell);
        if (row.length > 1 || row[0].length > 0) {
          totalNonEmptyRows += 1;
          if (rows.length < maxCapture) rows.push(row);
        }
        row = [];
        cell = "";
      } else {
        cell += ch;
      }
    }
    if (cell.length > 0 || row.length > 0) {
      row.push(cell);
      if (row.length > 1 || row[0].length > 0) {
        totalNonEmptyRows += 1;
        if (rows.length < maxCapture) rows.push(row);
      }
    }
    return { totalRows: Math.max(0, totalNonEmptyRows - 1), rows: rows };
  }

  var dialog = null;
  var els = null;
  var cache = new Map();
  var lastTrigger = null;
  var current = null;
  var activeReqId = 0;
  var activeController = null;
  var copyTimer = 0;
  var copyGen = 0;

  function cacheSet(key, entry) {
    if (cache.has(key)) cache.delete(key);
    cache.set(key, entry);
    if (cache.size > MAX_CACHE_ENTRIES) {
      var oldest = cache.keys().next().value;
      if (oldest !== undefined) cache.delete(oldest);
    }
  }

  function resetCopyButton() {
    copyGen += 1;
    clearTimeout(copyTimer);
    copyTimer = 0;
    if (!els || !els.copy) return;
    delete els.copy.dataset.done;
    var span = els.copy.querySelector("span") || els.copy;
    span.textContent = isKo() ? "복사" : "Copy";
  }

  function abortInFlight() {
    activeReqId += 1;
    if (activeController) {
      try {
        activeController.abort();
      } catch (_) {
        // Ignore abort errors.
      }
      activeController = null;
    }
  }

  function closeViewer() {
    document.documentElement.classList.remove("rav-scroll-lock");
    if (dialog && dialog.open) dialog.close();
  }

  function ensureDialog() {
    if (dialog) return dialog;
    dialog = document.createElement("dialog");
    dialog.id = "riscon-artifact-viewer";
    dialog.className = "rav-dialog";
    dialog.setAttribute("aria-labelledby", "rav-title");
    dialog.setAttribute("aria-describedby", "rav-meta");
    dialog.innerHTML =
      '<div class="rav-shell">' +
        '<header class="rav-head">' +
          '<div class="rav-title-row">' +
            '<span class="rav-badge" data-rav-badge>JSON</span>' +
            '<div class="rav-title-copy">' +
              '<h2 id="rav-title" data-rav-title>Artifact</h2>' +
              '<p class="rav-path" data-rav-path></p>' +
            '</div>' +
          '</div>' +
          '<div class="rav-actions">' +
            '<button type="button" class="rav-btn" data-rav-copy><span>Copy</span></button>' +
            '<a class="rav-btn" data-rav-download href="#" download>Download</a>' +
            '<a class="rav-btn" data-rav-raw href="#" target="_blank" rel="noopener noreferrer">Open raw</a>' +
            '<button type="button" class="rav-close" data-rav-close aria-label="Close">' +
              '<svg viewBox="0 0 18 18" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M4.5 4.5l9 9M13.5 4.5l-9 9"/></svg>' +
            '</button>' +
          '</div>' +
        '</header>' +
        '<div class="rav-subbar">' +
          '<p id="rav-meta" class="rav-meta" data-rav-meta></p>' +
          '<div class="rav-chips" data-rav-chips hidden></div>' +
          '<div class="rav-tools">' +
            '<label class="rav-sr" for="rav-search" data-rav-search-label>Search artifact contents</label>' +
            '<input id="rav-search" class="rav-search" type="search" data-rav-search autocomplete="off" spellcheck="false">' +
            '<span class="rav-matches" data-rav-matches aria-live="polite"></span>' +
            '<button type="button" class="rav-mode" data-rav-mode hidden></button>' +
          '</div>' +
        '</div>' +
        '<div class="rav-scroll">' +
          '<div class="rav-body" data-rav-body></div>' +
          '<div class="rav-more-wrap"><button type="button" class="rav-btn" data-rav-more hidden></button></div>' +
        '</div>' +
      '</div>';
    document.body.appendChild(dialog);

    els = {
      title: dialog.querySelector("[data-rav-title]"),
      path: dialog.querySelector("[data-rav-path]"),
      badge: dialog.querySelector("[data-rav-badge]"),
      meta: dialog.querySelector("[data-rav-meta]"),
      chips: dialog.querySelector("[data-rav-chips]"),
      search: dialog.querySelector("[data-rav-search]"),
      searchLabel: dialog.querySelector("[data-rav-search-label]"),
      matches: dialog.querySelector("[data-rav-matches]"),
      mode: dialog.querySelector("[data-rav-mode]"),
      copy: dialog.querySelector("[data-rav-copy]"),
      download: dialog.querySelector("[data-rav-download]"),
      raw: dialog.querySelector("[data-rav-raw]"),
      close: dialog.querySelector("[data-rav-close]"),
      body: dialog.querySelector("[data-rav-body]"),
      more: dialog.querySelector("[data-rav-more]"),
    };

    dialog.addEventListener("close", function () {
      abortInFlight();
      resetCopyButton();
      current = null;
      document.documentElement.classList.remove("rav-scroll-lock");
      if (lastTrigger && typeof lastTrigger.focus === "function" && lastTrigger.isConnected) {
        lastTrigger.focus();
      }
      lastTrigger = null;
    });
    dialog.addEventListener("click", function (ev) {
      if (ev.target === dialog) closeViewer();
    });
    els.close.addEventListener("click", closeViewer);

    var debounce = 0;
    els.search.addEventListener("input", function () {
      clearTimeout(debounce);
      debounce = setTimeout(renderContent, 90);
    });

    els.mode.addEventListener("click", function () {
      if (!current) return;
      if (current.isJsonKind) {
        current.mode = current.mode === "pretty" ? "raw" : "pretty";
      } else if (current.ext === "csv") {
        current.mode = current.mode === "table" ? "raw" : "table";
      }
      renderContent();
    });

    els.more.addEventListener("click", function () {
      if (!current) return;
      current.expanded = true;
      renderContent();
    });

    els.copy.addEventListener("click", async function () {
      if (!current) return;
      var myGen = ++copyGen;
      var ko = isKo();
      var span = els.copy.querySelector("span") || els.copy;
      // Always copy original lossless bytes matching displayed SHA-256.
      var text = current.rawText;
      clearTimeout(copyTimer);
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("clipboard_unavailable");
        }
        await navigator.clipboard.writeText(text);
        if (myGen !== copyGen) return;
        els.copy.dataset.done = "";
        span.textContent = ko ? "복사됨" : "Copied";
      } catch (_) {
        if (myGen !== copyGen) return;
        delete els.copy.dataset.done;
        span.textContent = ko ? "복사 실패" : "Copy failed";
      }
      copyTimer = setTimeout(function () {
        if (myGen !== copyGen) return;
        delete els.copy.dataset.done;
        span.textContent = isKo() ? "복사" : "Copy";
        copyTimer = 0;
      }, 1600);
    });

    return dialog;
  }

  function syncLocaleChrome() {
    var ko = isKo();
    var copySpan = els.copy.querySelector("span");
    if (copySpan && !els.copy.hasAttribute("data-done")) copySpan.textContent = ko ? "복사" : "Copy";
    els.download.textContent = ko ? "내려받기" : "Download";
    els.raw.textContent = ko ? "원본 새 탭" : "Open raw";
    els.close.setAttribute("aria-label", ko ? "아티팩트 창 닫기" : "Close artifact viewer");
    els.search.setAttribute("placeholder", ko ? "키, 숫자, 해시 검색..." : "Filter by key, number or hash...");
    els.searchLabel.textContent = ko ? "아티팩트 내용 검색" : "Search artifact contents";
  }

  function renderContent() {
    if (!current || !els) return;
    var ko = isKo();
    var query = (els.search.value || "").trim();
    var searchRe = buildSearchRegex(query);
    var isPrettyJson = current.isJsonKind && current.mode === "pretty" && current.prettyText !== null;
    var isCsvTable = current.ext === "csv" && current.mode === "table";

    if (current.isJsonKind && current.prettyText !== null) {
      els.mode.hidden = false;
      els.mode.textContent = current.mode === "pretty"
        ? (ko ? "원본 JSON" : "Raw JSON")
        : (ko ? "정렬된 JSON" : "Formatted JSON");
    } else if (current.ext === "csv" && !query) {
      els.mode.hidden = false;
      els.mode.textContent = current.mode === "table"
        ? (ko ? "원본 CSV" : "Raw CSV")
        : (ko ? "표로 보기" : "Table view");
    } else {
      els.mode.hidden = true;
    }

    if (isCsvTable && !query) {
      var parsed = parseCsvPreview(current.rawText);
      var rawHead = parsed.rows[0] || [];
      var colTruncated = rawHead.length > MAX_TABLE_COLS;
      var head = colTruncated ? rawHead.slice(0, MAX_TABLE_COLS) : rawHead;
      var dataRows = parsed.rows.slice(1);
      var thead = "<thead><tr>" + head.map(function (c) { return '<th scope="col">' + esc(c) + "</th>"; }).join("") + (colTruncated ? '<th scope="col">...</th>' : "") + "</tr></thead>";
      var tbody = "<tbody>" + dataRows.map(function (r) {
        var cells = colTruncated ? r.slice(0, MAX_TABLE_COLS) : r;
        return "<tr>" + cells.map(function (c) { return '<td class="rav-cell-mono">' + esc(c) + "</td>"; }).join("") + (colTruncated ? '<td class="rav-cell-mono">...</td>' : "") + "</tr>";
      }).join("") + "</tbody>";
      els.body.innerHTML = '<div class="rav-table-wrap"><table class="rav-table">' + thead + tbody + "</table></div>";
      els.matches.textContent = ko
        ? "총 " + parsed.totalRows.toLocaleString("en-US") + "행 중 " + dataRows.length.toLocaleString("en-US") + "행 표시"
        : "Showing " + dataRows.length.toLocaleString("en-US") + " of " + parsed.totalRows.toLocaleString("en-US") + " rows";
      els.more.hidden = true;
      return;
    }

    var sourceText = isPrettyJson ? current.prettyText : current.rawText;
    var allLines = sourceText.split(/\r?\n/);
    var matchCount = 0;
    var displayLines = allLines;
    var filtered = false;

    if (searchRe) {
      var matched = [];
      for (var i = 0; i < allLines.length; i++) {
        searchRe.lastIndex = 0;
        var lineHits = 0;
        var hm;
        while ((hm = searchRe.exec(allLines[i])) !== null) {
          if (hm[0].length === 0) break;
          lineHits += 1;
        }
        if (lineHits > 0) {
          matched.push({ num: i + 1, text: allLines[i] });
          matchCount += lineHits;
        }
      }
      filtered = true;
      displayLines = matched;
    }

    var limit = current.expanded ? displayLines.length : MAX_PREVIEW_LINES;
    var slice = displayLines.slice(0, limit);
    var truncated = displayLines.length > limit;

    if (filtered) {
      els.matches.textContent = ko
        ? matchCount.toLocaleString("en-US") + "건 일치 (" + displayLines.length.toLocaleString("en-US") + "행)"
        : matchCount.toLocaleString("en-US") + " matches (" + displayLines.length.toLocaleString("en-US") + " lines)";
      if (slice.length === 0) {
        els.body.innerHTML = '<p class="rav-empty">' + esc(ko ? "일치하는 내용이 없습니다." : "No matching lines found.") + "</p>";
      } else {
        els.body.innerHTML = '<pre class="rav-pre"><code>' + slice.map(function (item) {
          var rendered = isPrettyJson
            ? highlightJsonLine(item.text, searchRe)
            : highlightPlain(item.text, searchRe, { left: MAX_LINE_MARKS });
          return '<span class="rav-line"><span class="rav-ln">' + item.num + '</span><span class="rav-code">' + rendered + "</span></span>";
        }).join("") + "</code></pre>";
      }
    } else {
      els.matches.textContent = ko
        ? allLines.length.toLocaleString("en-US") + "행"
        : allLines.length.toLocaleString("en-US") + " lines";
      els.body.innerHTML = '<pre class="rav-pre"><code>' + slice.map(function (line, idx) {
        var rendered = isPrettyJson ? highlightJsonLine(line, null) : esc(line);
        return '<span class="rav-line"><span class="rav-ln">' + (idx + 1) + '</span><span class="rav-code">' + rendered + "</span></span>";
      }).join("") + "</code></pre>";
    }

    if (truncated) {
      var remain = displayLines.length - limit;
      els.more.hidden = false;
      els.more.textContent = ko
        ? "나머지 " + remain.toLocaleString("en-US") + "행 모두 보기"
        : "Show remaining " + remain.toLocaleString("en-US") + " lines";
    } else {
      els.more.hidden = true;
    }
  }

  async function openArtifact(urlObj, triggerEl) {
    ensureDialog();
    abortInFlight();
    resetCopyButton();
    syncLocaleChrome();

    var myReqId = activeReqId;
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    activeController = controller;
    current = null;
    lastTrigger = triggerEl;

    var ko = isKo();
    var pathname = urlObj.pathname;
    var rawFilename = pathname.split("/").pop() || pathname;
    var filename = safeDecodeName(rawFilename);
    var customDownload = triggerEl && triggerEl.getAttribute ? (triggerEl.getAttribute("download") || "").trim() : "";
    var ext = filename.includes(".") ? filename.split(".").pop().toLowerCase() : "txt";
    var isJsonKind = ext === "json" || ext === "sarif";

    var rawUrl = new URL(urlObj.href);
    rawUrl.searchParams.delete("download");

    els.title.textContent = filename;
    els.path.textContent = safeDecodeName(pathname);
    els.badge.textContent = fileBadge(pathname);
    els.download.href = urlObj.href;
    els.download.setAttribute("download", customDownload || filename);
    els.raw.href = rawUrl.href;
    els.search.value = "";
    els.matches.textContent = "";
    els.chips.innerHTML = "";
    els.chips.hidden = true;
    els.mode.hidden = true;
    els.more.hidden = true;
    els.meta.textContent = ko ? "아티팩트를 불러오고 SHA-256을 계산하는 중..." : "Loading artifact and computing SHA-256...";
    els.body.innerHTML = '<p class="rav-empty">' + esc(ko ? "불러오는 중..." : "Loading...") + "</p>";

    document.documentElement.classList.add("rav-scroll-lock");
    if (!dialog.open) dialog.showModal();
    els.close.focus();

    try {
      var entry = cache.get(urlObj.href);
      if (!entry) {
        var fetchOpts = { credentials: "same-origin" };
        if (controller) fetchOpts.signal = controller.signal;
        var res = await fetch(urlObj.href, fetchOpts);
        if (myReqId !== activeReqId || !dialog.open) return;
        if (!res.ok) throw new Error("HTTP " + res.status);
        if (res.url) {
          var finalUrl = new URL(res.url, location.href);
          if (finalUrl.origin !== location.origin) throw new Error(ko ? "다른 출처로 리디렉션됨" : "Unexpected cross-origin redirect");
        }
        var contentType = (res.headers.get("content-type") || "").toLowerCase();
        if (contentType.includes("text/html") || contentType.includes("application/xhtml+xml")) {
          throw new Error(ko ? "HTML 문서가 반환되어 미리보기를 중단했습니다." : "Unexpected HTML response for artifact URL.");
        }
        var declaredLen = Number(res.headers.get("content-length") || "0");
        if (Number.isFinite(declaredLen) && declaredLen > MAX_FETCH_BYTES) {
          throw new Error(ko ? "파일이 너무 커서(10MB 초과) 내려받기로 확인해 주세요." : "File exceeds 10 MB preview limit; use Download.");
        }
        var buf = await readBoundedResponseBytes(res, MAX_FETCH_BYTES, ko);
        if (myReqId !== activeReqId || !dialog.open) return;
        var sha256 = await computeSha256(buf);
        if (myReqId !== activeReqId || !dialog.open) return;
        var rawText = new TextDecoder("utf-8").decode(buf);
        var prettyText = null;
        var chips = [];
        if (isJsonKind && buf.byteLength <= MAX_PRETTY_BYTES) {
          try {
            var parsedJson = JSON.parse(rawText);
            chips = extractSummaryChips(parsedJson);
            if (!BIG_JSON_INT_RE.test(rawText)) {
              var formatted = JSON.stringify(parsedJson, null, 2);
              if (formatted.length <= MAX_PRETTY_BYTES * 2) prettyText = formatted;
            }
          } catch (_) {
            prettyText = null;
            chips = [];
          }
        }
        entry = {
          href: urlObj.href,
          filename: filename,
          ext: ext,
          isJsonKind: isJsonKind,
          rawText: rawText,
          prettyText: prettyText,
          chips: chips,
          bytes: buf.byteLength,
          sha256: sha256,
        };
        cacheSet(urlObj.href, entry);
      }

      if (myReqId !== activeReqId || !dialog.open) return;
      if (activeController === controller) activeController = null;

      current = Object.assign({}, entry, {
        mode: entry.isJsonKind ? "pretty" : entry.ext === "csv" ? "table" : "raw",
        expanded: false,
      });

      var sizeTxt = formatBytes(entry.bytes);
      els.meta.textContent = entry.sha256 ? sizeTxt + "  |  SHA-256 " + entry.sha256 : sizeTxt;

      if (entry.chips && entry.chips.length > 0) {
        els.chips.innerHTML = entry.chips.map(function (c) {
          return '<span class="rav-chip"><span class="rav-chip-k">' + esc(c[0]) + '</span><span class="rav-chip-v">' + esc(c[1]) + "</span></span>";
        }).join("");
        els.chips.hidden = false;
      }

      renderContent();
    } catch (err) {
      if (myReqId !== activeReqId || !dialog.open) return;
      if (err && err.name === "AbortError") return;
      if (activeController === controller) activeController = null;
      current = null;
      els.meta.textContent = ko ? "불러오기 실패" : "Failed to load artifact";
      els.body.innerHTML = '<p class="rav-empty">' + esc(String(err && err.message ? err.message : err)) + "</p>";
    }
  }

  document.addEventListener("click", function (ev) {
    if (!ev.isTrusted || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    if (location.origin === "null") return;
    var link = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
    if (!link) return;
    if (link.closest("#riscon-artifact-viewer")) return;
    if (
      link.hasAttribute("data-run-input") ||
      link.hasAttribute("data-receipt") ||
      link.hasAttribute("data-receipt-open") ||
      link.hasAttribute("data-no-artifact-viewer")
    ) return;

    var url;
    try {
      url = new URL(link.href, location.href);
    } catch (_) {
      return;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return;
    if (url.origin !== location.origin) return;
    if (!INSPECTABLE_RE.test(url.pathname)) return;

    ev.preventDefault();
    openArtifact(url, link);
  });
})();
