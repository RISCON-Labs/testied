/**
 * Edge SSR HTML + JSON string-bundle localization for Testied (fr, es, de, zh, ja).
 *
 * English (/) and Korean (/ko/) remain direct static assets.
 * French (/fr/), Spanish (/es/), German (/de/), Simplified Chinese (/zh/), and
 * Japanese (/ja/) are rendered deterministically from the canonical English
 * static HTML plus /i18n/{lang}.json with zero runtime external API calls.
 */

export const EDGE_LOCALES = Object.freeze({
  fr: Object.freeze({ code: "FR", nativeName: "Français", langLabel: "Langue" }),
  es: Object.freeze({ code: "ES", nativeName: "Español", langLabel: "Idioma" }),
  de: Object.freeze({ code: "DE", nativeName: "Deutsch", langLabel: "Sprache" }),
  zh: Object.freeze({ code: "ZH", nativeName: "中文", langLabel: "语言" }),
  ja: Object.freeze({ code: "JA", nativeName: "日本語", langLabel: "言語" }),
});

const SKIP_TEXT_TAGS = new Set(["script", "style", "code", "pre", "svg"]);
const TRANS_ATTRS = new Set(["aria-label", "title", "placeholder", "alt"]);
const VOID_TAGS = new Set([
  "area", "base", "br", "col", "embed", "hr", "img", "input",
  "link", "meta", "param", "source", "track", "wbr",
]);
const RESERVED_PREFIXES = [
  "/api/",
  "/assets/", "/data/", "/fonts/", "/i18n/", "/media/", "/room/",
  "/scene/", "/scripts/", "/styles/", "/vendor/", "/verify/", "/verifier/",
  "/ko/", "/fr/", "/es/", "/de/", "/zh/", "/ja/",
];
const RESERVED_EXACT = new Set([
  "/favicon.svg", "/robots.txt", "/sitemap.xml", "/404.html",
  "/verifier", "/ko", "/fr", "/es", "/de", "/zh", "/ja",
]);
const STATIC_ARTIFACT_EXT_RE = /\.(?:json|jsonl|tar|gz|tgz|zip|sha256|sha512|sig|asc|py|csv|tsv|pdf|txt|png|jpe?g|webp|svg|ico|woff2?|ttf|otf|css|m?js|map|xml|bin|wasm|ply|splat|glb|gltf|ktx2)$/i;

export function isStaticArtifactPath(pathOnly) {
  if (!pathOnly) return false;
  for (const pref of ["/assets/", "/data/", "/fonts/", "/i18n/", "/media/", "/scene/", "/scripts/", "/styles/", "/vendor/", "/verify/"]) {
    if (pathOnly.startsWith(pref)) return true;
  }
  if (pathOnly.endsWith("/") || /\.html?$/i.test(pathOnly)) return false;
  return STATIC_ARTIFACT_EXT_RE.test(pathOnly);
}

const NON_PROSE_RE = /^(?:[\d\s.,:%+\-\u2013\u2014/\u00d7\u00b7()[\]{}<>=\u00b1\u2264\u2265\u2248~|@#$€£¥₩°μµ^_]+|[0-9a-fA-F]{12,}|https?:\/\/\S+|\/[A-Za-z0-9_./\-:#?&=%]+|[A-Z0-9][A-Z0-9_.\-]{1,24}|Testied|TESTIED|GALENOS|RISCON Labs|APOSTOLUS|IATHEON|NOEMATHEON|HEBE|FreeTSA|World Labs|EN|KR|KO|FR|ES|DE|ZH|JA|PASS|HOLD|BLOCK|OK|N\/A|NA|JSON|CSV|HTTP|HTTPS|SHA-256|Ed25519|RFC 3161|CCTV|EEG|CTG)$/;

const NAMED_ENTITIES = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
  middot: "\u00b7",
  ndash: "\u2013",
  mdash: "\u2014",
  rarr: "\u2192",
  larr: "\u2190",
  times: "\u00d7",
  plusmn: "\u00b1",
  le: "\u2264",
  ge: "\u2265",
  micro: "\u00b5",
  deg: "\u00b0",
  rsquo: "\u2019",
  lsquo: "\u2018",
  rdquo: "\u201d",
  ldquo: "\u201c",
  hellip: "\u2026",
  copy: "\u00a9",
});

// Matches public/_headers verbatim (including X-Testied-Version and strict zero-inline CSP).
const SECURITY_HEADERS = Object.freeze({
  "content-security-policy":
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; worker-src 'none'; font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-testied-version": "0.3.0.0",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=31536000",
  "cross-origin-opener-policy": "same-origin",
});

// The home page alone may compile WebAssembly and start a blob worker: its 3D bench unpacks the scanned
// textures that way. Same policy as the home page rules in public/_headers.
export const HOME_CSP = SECURITY_HEADERS["content-security-policy"]
  .replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'")
  .replace("worker-src 'none'", "worker-src 'self' blob:");

const JSON_STRING_BLOCKS = new Set(["tw-strings", "ob-strings", "rooms-strings", "intake-strings"]);
const DICT_CACHE = new Map();

export function decodeHtmlEntities(input) {
  if (!input || !input.includes("&")) return input;
  return input.replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec, hex, named) => {
    if (dec) {
      const cp = Number.parseInt(dec, 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    if (hex) {
      const cp = Number.parseInt(hex, 16);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    if (named && Object.hasOwn(NAMED_ENTITIES, named)) {
      return NAMED_ENTITIES[named];
    }
    return match;
  });
}

export function escapeHtmlText(input) {
  return String(input)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

export function escapeHtmlAttr(input) {
  return escapeHtmlText(input).replace(/"/g, "&quot;");
}

export function normalizeKey(raw) {
  return decodeHtmlEntities(raw).replace(/\s+/g, " ").trim();
}

export function isTranslatableKey(norm) {
  if (!norm || norm.length < 2) return false;
  if (!/[A-Za-z]/.test(norm)) return false;
  if (NON_PROSE_RE.test(norm)) return false;
  if (/[\uAC00-\uD7A3]/.test(norm) && !/[A-Za-z]{4,}/.test(norm)) return false;
  return true;
}

function parseAttributes(attrSource) {
  const attrs = [];
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrSource)) !== null) {
    const name = m[1];
    const hasValue = m[2] !== undefined || m[3] !== undefined || m[4] !== undefined;
    const rawVal = m[2] ?? m[3] ?? m[4] ?? "";
    attrs.push({ name, lower: name.toLowerCase(), hasValue, value: rawVal });
  }
  return attrs;
}

function serializeTag(tagName, attrs, selfClosing) {
  let out = "<" + tagName;
  for (const attr of attrs) {
    if (!attr.hasValue) {
      out += " " + attr.name;
    } else {
      out += ` ${attr.name}="${escapeHtmlAttr(decodeHtmlEntities(attr.value))}"`;
    }
  }
  return out + (selfClosing ? "/>" : ">");
}

function getAttr(attrs, lowerName) {
  return attrs.find((a) => a.lower === lowerName) || null;
}

function setAttr(attrs, name, value) {
  const lower = name.toLowerCase();
  const existing = attrs.find((a) => a.lower === lower);
  if (existing) {
    existing.hasValue = true;
    existing.value = value;
  } else {
    attrs.push({ name, lower, hasValue: true, value });
  }
}

function removeAttr(attrs, lowerName) {
  const idx = attrs.findIndex((a) => a.lower === lowerName);
  if (idx >= 0) attrs.splice(idx, 1);
}

function rewriteAssetUrl(url) {
  const relMatch = /^(?:\.\.\/)+(assets|data|fonts|i18n|media|room|scene|scripts|styles|vendor|verify)\/(.*)$/.exec(url);
  if (relMatch) return `/${relMatch[1]}/${relMatch[2]}`;
  const bareMatch = /^(assets|data|fonts|i18n|media|room|scene|scripts|styles|vendor|verify)\/(.*)$/.exec(url);
  if (bareMatch) return `/${bareMatch[1]}/${bareMatch[2]}`;
  return url;
}

function rewriteLocalHref(href, lang) {
  const assetFixed = rewriteAssetUrl(href);
  if (assetFixed !== href) return assetFixed;
  if (!href.startsWith("/") || href.startsWith("//")) return href;
  const splitIdx = href.search(/[?#]/);
  const pathOnly = splitIdx === -1 ? href : href.slice(0, splitIdx);
  const suffix = splitIdx === -1 ? "" : href.slice(splitIdx);
  if (RESERVED_EXACT.has(pathOnly)) return href;
  for (const pref of RESERVED_PREFIXES) {
    if (pathOnly.startsWith(pref)) return href;
  }
  if (pathOnly === "/") return `/${lang}/${suffix}`;
  return `/${lang}${pathOnly}${suffix}`;
}

function updateActiveClasses(attrs, makeActive) {
  const clsAttr = getAttr(attrs, "class");
  const tokens = clsAttr ? clsAttr.value.split(/\s+/).filter(Boolean) : [];
  const filtered = tokens.filter((t) => t !== "is-active");
  if (makeActive) filtered.push("is-active");
  if (filtered.length) setAttr(attrs, "class", filtered.join(" "));
  if (makeActive) {
    setAttr(attrs, "aria-current", "true");
  } else {
    removeAttr(attrs, "aria-current");
  }
}

function walkStringValues(obj, fn) {
  if (typeof obj === "string") return fn(obj);
  if (Array.isArray(obj)) return obj.map((item) => walkStringValues(item, fn));
  if (obj && typeof obj === "object") {
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = walkStringValues(v, fn);
    }
    return out;
  }
  return obj;
}

function transformRoomConfig(cfg, fn) {
  if (!cfg || typeof cfg !== "object") return cfg;
  const out = { ...cfg };
  if (cfg.strings && typeof cfg.strings === "object") {
    out.strings = walkStringValues(cfg.strings, fn);
  }
  if (cfg.ledgerNames && typeof cfg.ledgerNames === "object") {
    out.ledgerNames = walkStringValues(cfg.ledgerNames, fn);
  }
  if (cfg.rooms && typeof cfg.rooms === "object") {
    const roomsOut = {};
    for (const [roomId, room] of Object.entries(cfg.rooms)) {
      if (!room || typeof room !== "object") {
        roomsOut[roomId] = room;
        continue;
      }
      const nextRoom = { ...room };
      if (typeof room.title === "string") nextRoom.title = fn(room.title);
      if (typeof room.help === "string") nextRoom.help = fn(room.help);
      if (Array.isArray(room.offRoom)) {
        nextRoom.offRoom = room.offRoom.map((item) => {
          if (item && typeof item === "object" && typeof item.label === "string") {
            return { ...item, label: fn(item.label) };
          }
          return item;
        });
      }
      roomsOut[roomId] = nextRoom;
    }
    out.rooms = roomsOut;
  }
  return out;
}

function processJsonScriptBlock(id, bodyText, mode, extracted, lookup) {
  if (!JSON_STRING_BLOCKS.has(id) && id !== "room-config") return null;
  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return null;
  }
  const transformLeaf = (val) => {
    const k = normalizeKey(val);
    if (mode === "extract") {
      if (isTranslatableKey(k)) extracted.push(k);
      return val;
    }
    const tr = lookup(k);
    return tr !== null ? tr : val;
  };
  const updated = id === "room-config"
    ? transformRoomConfig(parsed, transformLeaf)
    : walkStringValues(parsed, transformLeaf);
  if (mode === "extract") return null;
  return "\n" + JSON.stringify(updated, null, 1).replace(/<\/script/gi, "<\\/script") + "\n  ";
}

function scanHtml(html, { mode, lang, dict, enPath }) {
  const meta = lang ? EDGE_LOCALES[lang] : null;
  const extracted = mode === "extract" ? [] : null;
  const out = mode === "localize" ? [] : null;

  let pos = 0;
  const len = html.length;
  let skipDepth = 0;
  let notrDepth = 0;
  let langMenuDepth = 0;
  let inLangCode = false;

  const lookup = (norm) => {
    if (!dict) return null;
    if (dict instanceof Map) return dict.has(norm) ? dict.get(norm) : null;
    return Object.hasOwn(dict, norm) ? dict[norm] : null;
  };

  while (pos < len) {
    const lt = html.indexOf("<", pos);
    if (lt === -1) {
      const tailText = html.slice(pos);
      if (tailText) handleText(tailText);
      break;
    }

    if (lt > pos) handleText(html.slice(pos, lt));

    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      const stop = end === -1 ? len : end + 3;
      if (out) out.push(html.slice(lt, stop));
      pos = stop;
      continue;
    }

    if (html.startsWith("<!", lt) || html.startsWith("<?", lt)) {
      const gt = html.indexOf(">", lt + 2);
      const stop = gt === -1 ? len : gt + 1;
      if (out) out.push(html.slice(lt, stop));
      pos = stop;
      continue;
    }

    let gt = -1;
    let quote = "";
    for (let i = lt + 1; i < len; i += 1) {
      const ch = html[i];
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        gt = i;
        break;
      }
    }
    if (gt === -1) {
      handleText(html.slice(lt));
      break;
    }

    const rawTag = html.slice(lt, gt + 1);
    const inner = html.slice(lt + 1, gt).trim();
    pos = gt + 1;

    if (inner.startsWith("/")) {
      const closeName = inner.slice(1).trim().toLowerCase();
      if (SKIP_TEXT_TAGS.has(closeName) && skipDepth > 0) skipDepth -= 1;
      if (notrDepth > 0) notrDepth -= 1;
      if (langMenuDepth > 0) langMenuDepth -= 1;
      if (closeName === "span" && inLangCode) inLangCode = false;
      if (out) out.push(rawTag);
      continue;
    }

    const selfClosing = inner.endsWith("/");
    const cleanInner = selfClosing ? inner.slice(0, -1).trim() : inner;
    const spaceIdx = cleanInner.search(/\s/);
    const tagName = spaceIdx === -1 ? cleanInner : cleanInner.slice(0, spaceIdx);
    const lowerTag = tagName.toLowerCase();
    const attrSource = spaceIdx === -1 ? "" : cleanInner.slice(spaceIdx + 1);

    if ((lowerTag === "script" || lowerTag === "style") && !selfClosing) {
      const attrs = parseAttributes(attrSource);
      let openTagOut = rawTag;
      if (mode === "localize" && lowerTag === "script") {
        const srcAttr = getAttr(attrs, "src");
        if (srcAttr) {
          const rewritten = rewriteAssetUrl(srcAttr.value);
          if (rewritten !== srcAttr.value) {
            srcAttr.value = rewritten;
            openTagOut = serializeTag(tagName, attrs, false);
          }
        }
      }
      const closeRe = new RegExp(`<\\/${lowerTag}\\s*>`, "i");
      const rest = html.slice(pos);
      const closeMatch = closeRe.exec(rest);
      const bodyEnd = closeMatch ? pos + closeMatch.index : len;
      const endPos = closeMatch ? bodyEnd + closeMatch[0].length : len;
      const bodyText = html.slice(pos, bodyEnd);
      const closeTagText = closeMatch ? closeMatch[0] : "";

      let replacedBody = null;
      if (lowerTag === "script" && getAttr(attrs, "type")?.value?.toLowerCase() === "application/json") {
        const scriptId = getAttr(attrs, "id")?.value || "";
        if (scriptId) {
          replacedBody = processJsonScriptBlock(scriptId, bodyText, mode, extracted, lookup);
        }
      }
      if (out) {
        out.push(openTagOut);
        out.push(replacedBody !== null ? replacedBody : bodyText);
        out.push(closeTagText);
      }
      pos = endPos;
      continue;
    }

    const attrs = parseAttributes(attrSource);
    const isVoid = selfClosing || VOID_TAGS.has(lowerTag);

    if (SKIP_TEXT_TAGS.has(lowerTag) && !isVoid) {
      skipDepth += 1;
      if (out) out.push(rawTag);
      continue;
    }

    const isNotr = getAttr(attrs, "data-notr") !== null;
    const isLangMenu = getAttr(attrs, "data-lang-menu") !== null;
    const isLangCodeSpan = lowerTag === "span" && getAttr(attrs, "data-lang-code") !== null;
    const isLangTrigger = getAttr(attrs, "data-lang-trigger") !== null;
    const langOptAttr = getAttr(attrs, "data-lang-option");

    if ((isNotr || notrDepth > 0) && !isVoid) notrDepth += 1;
    if ((isLangMenu || langMenuDepth > 0) && !isVoid) langMenuDepth += 1;
    if (isLangCodeSpan && !isVoid) inLangCode = true;

    if (skipDepth > 0) {
      if (out) out.push(rawTag);
      continue;
    }

    if (mode === "extract") {
      if (lowerTag === "meta") {
        const metaName = getAttr(attrs, "name")?.value?.toLowerCase() || "";
        const metaProp = getAttr(attrs, "property")?.value?.toLowerCase() || "";
        if (metaName === "description" || metaProp === "og:title" || metaProp === "og:description") {
          const contentAttr = getAttr(attrs, "content");
          if (contentAttr) {
            const k = normalizeKey(contentAttr.value);
            if (isTranslatableKey(k)) extracted.push(k);
          }
        }
      } else if (!isLangTrigger && !langOptAttr && notrDepth === 0) {
        for (const attr of attrs) {
          if (TRANS_ATTRS.has(attr.lower) && attr.hasValue) {
            const k = normalizeKey(attr.value);
            if (isTranslatableKey(k)) extracted.push(k);
          }
        }
      }
      continue;
    }

    let modified = false;

    if (lowerTag === "html") {
      setAttr(attrs, "lang", lang);
      modified = true;
    } else if (lowerTag === "link") {
      const rel = getAttr(attrs, "rel")?.value?.toLowerCase() || "";
      const hrefAttr = getAttr(attrs, "href");
      if (rel === "canonical" && hrefAttr && enPath) {
        hrefAttr.value = `https://testied.risconlabs.com/${lang}${enPath === "/" ? "/" : enPath}`;
        modified = true;
      } else if (hrefAttr) {
        const rewritten = rewriteAssetUrl(hrefAttr.value);
        if (rewritten !== hrefAttr.value) {
          hrefAttr.value = rewritten;
          modified = true;
        }
      }
    } else if (lowerTag === "meta") {
      const metaName = getAttr(attrs, "name")?.value?.toLowerCase() || "";
      const metaProp = getAttr(attrs, "property")?.value?.toLowerCase() || "";
      if (metaName === "description" || metaProp === "og:title" || metaProp === "og:description") {
        const contentAttr = getAttr(attrs, "content");
        if (contentAttr) {
          const tr = lookup(normalizeKey(contentAttr.value));
          if (tr !== null) {
            contentAttr.value = tr;
            modified = true;
          }
        }
      }
    } else if (lowerTag === "a") {
      const hrefAttr = getAttr(attrs, "href");
      if (langOptAttr) {
        updateActiveClasses(attrs, langOptAttr.value === lang);
        modified = true;
      } else if (hrefAttr && notrDepth === 0) {
        const rewritten = rewriteLocalHref(hrefAttr.value, lang);
        if (rewritten !== hrefAttr.value) {
          hrefAttr.value = rewritten;
          modified = true;
        }
      }
    } else {
      for (const urlAttrName of ["src", "href", "poster"]) {
        const uAttr = getAttr(attrs, urlAttrName);
        if (uAttr) {
          const rewritten = rewriteAssetUrl(uAttr.value);
          if (rewritten !== uAttr.value) {
            uAttr.value = rewritten;
            modified = true;
          }
        }
      }
    }

    if (isLangTrigger && meta) {
      setAttr(attrs, "aria-label", `${meta.langLabel}: ${meta.nativeName}`);
      modified = true;
    } else if (!langOptAttr && notrDepth === 0) {
      for (const attr of attrs) {
        if (TRANS_ATTRS.has(attr.lower) && attr.hasValue) {
          const tr = lookup(normalizeKey(attr.value));
          if (tr !== null) {
            attr.value = tr;
            modified = true;
          }
        }
      }
    }

    out.push(modified ? serializeTag(tagName, attrs, selfClosing) : rawTag);
  }

  function handleText(chunk) {
    if (mode === "localize" && inLangCode && meta) {
      out.push(meta.code);
      return;
    }
    if (skipDepth > 0 || notrDepth > 0 || langMenuDepth > 0) {
      if (out) out.push(chunk);
      return;
    }
    const leadMatch = /^(\s*)/.exec(chunk);
    const tailMatch = /(\s*)$/.exec(chunk);
    const lead = leadMatch ? leadMatch[1] : "";
    const tail = tailMatch ? tailMatch[1] : "";
    const core = chunk.slice(lead.length, chunk.length - tail.length);
    if (!core) {
      if (out) out.push(chunk);
      return;
    }
    const k = normalizeKey(core);
    if (mode === "extract") {
      if (isTranslatableKey(k)) extracted.push(k);
      return;
    }
    const tr = lookup(k);
    if (tr !== null) {
      out.push(lead + escapeHtmlText(tr) + tail);
    } else {
      out.push(chunk);
    }
  }

  return mode === "extract" ? extracted : out.join("");
}

export function extractTranslatableStrings(html) {
  return scanHtml(html, { mode: "extract", lang: null, dict: null, enPath: null });
}

export function localizeHtml(html, lang, dict, enPath = "/") {
  if (!Object.hasOwn(EDGE_LOCALES, lang)) {
    throw new Error(`Unsupported edge locale: ${lang}`);
  }
  return scanHtml(html, { mode: "localize", lang, dict, enPath });
}

async function loadDictionary(requestUrl, env, lang) {
  if (DICT_CACHE.has(lang)) return DICT_CACHE.get(lang);
  const dictUrl = new URL(`/i18n/${lang}.json`, requestUrl).toString();
  const res = await env.ASSETS.fetch(new Request(dictUrl, { method: "GET" }));
  if (!res.ok) return null;
  const raw = await res.json();
  const entries = raw && typeof raw === "object" && raw.strings && typeof raw.strings === "object"
    ? raw.strings
    : raw;
  const map = new Map(Object.entries(entries || {}));
  DICT_CACHE.set(lang, map);
  return map;
}

export function clearDictionaryCache() {
  DICT_CACHE.clear();
}

export async function handleLocalizedRequest(request, env) {
  const url = new URL(request.url);
  const match = /^\/(fr|es|de|zh|ja)(\/.*)?$/.exec(url.pathname);
  if (!match) return null;

  const lang = match[1];
  const rest = match[2] || "";

  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
  }

  if (rest === "") {
    return Response.redirect(new URL(`/${lang}/${url.search}`, url.origin).toString(), 301);
  }

  if (isStaticArtifactPath(rest)) {
    return Response.redirect(new URL(`${rest}${url.search}`, url.origin).toString(), 301);
  }

  if (!env || !env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return new Response("Asset binding unavailable", { status: 503 });
  }

  const enUrl = new URL(rest + url.search, url.origin);
  let upstream = await env.ASSETS.fetch(new Request(enUrl.toString(), {
    method: "GET",
    headers: { Accept: "text/html" },
  }));

  if (upstream.status >= 300 && upstream.status < 400) {
    const loc = upstream.headers.get("location");
    if (loc) {
      const targetUrl = new URL(loc, url.origin);
      if (targetUrl.origin === url.origin) {
        const prefixed = rewriteLocalHref(targetUrl.pathname + targetUrl.search + targetUrl.hash, lang);
        return Response.redirect(new URL(prefixed, url.origin).toString(), upstream.status);
      }
      return Response.redirect(loc, upstream.status);
    }
  }

  let status = upstream.status;
  let canonicalEnPath = rest;

  if (status === 404) {
    const nfRes = await env.ASSETS.fetch(new Request(new URL("/404.html", url.origin).toString(), { method: "GET" }));
    if (nfRes.ok) {
      upstream = nfRes;
      canonicalEnPath = "/404.html";
    }
  }

  const ctype = upstream.headers.get("content-type") || "";
  if (!ctype.toLowerCase().includes("text/html")) {
    return upstream;
  }

  const [html, dict] = await Promise.all([
    upstream.text(),
    loadDictionary(request.url, env, lang),
  ]);

  const localized = dict ? localizeHtml(html, lang, dict, canonicalEnPath) : html;
  const headers = new Headers(SECURITY_HEADERS);
  if (canonicalEnPath === "/" || canonicalEnPath === "/index.html") headers.set("content-security-policy", HOME_CSP);
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("content-language", lang);
  headers.set("cache-control", status === 200 ? "public, max-age=300" : "no-store");
  headers.set("vary", "Accept-Encoding");
  if (status === 200 && (lang === "ja" || lang === "zh")) {
    const cjk = lang === "ja" ? "jp" : "zh";
    headers.set("link", [
      '</fonts/ibm-plex-sans-latin.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin',
      `</fonts/testied-${cjk}-sans-400.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin`,
      `</fonts/testied-${cjk}-sans-500.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin`,
      `</fonts/testied-${cjk}-serif-400.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin`,
    ].join(", "));
  }

  return new Response(request.method === "HEAD" ? null : localized, {
    status,
    headers,
  });
}
