const SIGNALS = ["is_vpn", "is_proxy", "is_tor", "is_datacenter"];
const FLAG_KEYS = [...SIGNALS, "is_abuser"];
const CACHE_SECONDS = 300;

function cleanText(value) {
  return typeof value === "string" ? value.trim() || null : null;
}

function countryCode(value) {
  const code = cleanText(value)?.toUpperCase();
  return /^[A-Z]{2}$/.test(code ?? "") && !["XX", "ZZ", "T1", "EU"].includes(code) ? code : null;
}

function formatLocation({ city, region, country, timezone }) {
  const places = [city, region, country].filter(Boolean);
  return places.length ? places.join(", ") + (timezone ? ` (${timezone})` : "") : null;
}

function formatAsn(number, name) {
  const value = /^(?:AS)?[0-9]+$/i.test(String(number ?? ""))
    ? `AS${String(number).replace(/^AS/i, "")}` : null;
  return [value, cleanText(name)].filter(Boolean).join(" ") || null;
}

function json(body, cacheControl = "private, no-store, max-age=0") {
  return new Response(JSON.stringify(body), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": cacheControl,
    },
  });
}

function normalizeIpapi(data) {
  if (!data || typeof data !== "object" || typeof data.ip !== "string" || data.error || data.is_bogon === true) {
    return null;
  }
  const geo = data.location && typeof data.location === "object" ? data.location : data;
  const asnObj = data.asn && typeof data.asn === "object" ? data.asn : {};
  const company = data.company && typeof data.company === "object" ? data.company : {};
  const code = countryCode(geo.country_code) || countryCode(geo.country);
  const name = cleanText(geo.country);
  const country = name && !/^(?:unknown|n[/ ]?a|xx|zz|t1|eu)$/i.test(name) ? name : code;
  return {
    country,
    countryCode: code,
    region: cleanText(geo.region),
    city: cleanText(geo.city),
    timezone: cleanText(geo.timezone),
    asn: cleanText(data.asn) || formatAsn(asnObj.asn, asnObj.org || asnObj.name || company.name) || cleanText(data.company),
    flags: Object.fromEntries(FLAG_KEYS.map(key => [key, typeof data[key] === "boolean" ? data[key] : null])),
  };
}

function compareCountries(cfCode, provider) {
  const ipapiCountry = provider?.countryCode || provider?.country;
  if (!cfCode || !ipapiCountry) return { status: "unknown" };
  if (provider.countryCode) {
    return { status: cfCode === provider.countryCode ? "match" : "mismatch", cloudflareCountry: cfCode, ipapiCountry };
  }
  // The keyless tier returns names only. Confirm a match when possible, but
  // don't label alternative English country names a mismatch without two codes.
  try {
    const name = new Intl.DisplayNames(["en"], { type: "region" }).of(cfCode);
    if (name?.toLowerCase() === ipapiCountry.toLowerCase()) {
      return { status: "match", cloudflareCountry: cfCode, ipapiCountry };
    }
  } catch {
    // Country display names are optional in some runtimes.
  }
  return { status: "unknown" };
}

function getVerdict(flags, anonymousProxy, lookup) {
  const reasons = SIGNALS.filter(key => flags[key] === true);
  if (anonymousProxy) reasons.push("cloudflare_anonymous_proxy");
  if (reasons.length) return { status: "signal", reasons };
  if (SIGNALS.every(key => flags[key] === false)) return { status: "no_known_signal", reasons: [] };
  const reason = lookup === "ok" ? "flags_unavailable" : lookup;
  return { status: "inconclusive", reasons: [reason] };
}

async function ipapiLookup(ip, apiKey) {
  const cache = globalThis.caches?.default;
  const cacheKey = new Request(`https://cache.checkmyvpn.local/ipapi/v2/${apiKey ? "keyed" : "anonymous"}/${encodeURIComponent(ip)}`);
  try {
    const hit = await cache?.match(cacheKey);
    if (hit) return { status: "ok", data: await hit.json() };
  } catch {
    // Cloudflare cache is optional, e.g. in a development runtime.
  }

  const url = new URL("https://api.ipapi.is/");
  const headers = { accept: "application/json" };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  let normalized;
  try {
    const options = { headers, signal: controller.signal };
    if (apiKey) {
      options.method = "POST";
      headers["content-type"] = "application/json";
      options.body = JSON.stringify({ q: ip, key: apiKey });
    } else {
      url.searchParams.set("q", ip);
    }
    const response = await fetch(url, options);
    if (response.status === 429) return { status: "rate_limited" };
    if (!response.ok) return { status: "lookup_unavailable" };
    normalized = normalizeIpapi(await response.json());
    if (!normalized) return { status: "lookup_unavailable" };
  } catch {
    return { status: "lookup_unavailable" };
  } finally {
    clearTimeout(timer);
  }
  try {
    // Cache only the normalized subset, without raw upstream data or the key.
    await cache?.put(cacheKey, json(normalized, `public, max-age=${CACHE_SECONDS}`));
  } catch {
    // A cache outage must not discard a valid lookup.
  }
  return { status: "ok", data: normalized };
}

export async function onRequest(context) {
  const request = context.request;
  const cf = request.cf || {};
  const ip = cleanText(request.headers.get("cf-connecting-ip"));
  const cfCountry = countryCode(cf.country);
  const fallback = {
    country: cfCountry,
    region: cleanText(cf.region),
    city: cleanText(cf.city),
    timezone: cleanText(cf.timezone),
  };
  const result = ip
    ? await ipapiLookup(ip, context.env?.IPAPI_KEY)
    : { status: "ip_unknown" };
  const provider = result.data;
  const flags = provider?.flags || Object.fromEntries(FLAG_KEYS.map(key => [key, null]));
  const countryComparison = compareCountries(cfCountry, provider);
  const verdict = getVerdict(flags, ip && cf.isAnonymousProxy === true, result.status);
  // Avoid making a location from different sources look like one record.
  const primary = provider && [provider.city, provider.region, provider.country].some(Boolean)
    ? provider : fallback;

  return json({
    ok: true,
    ip,
    source: provider ? "ipapi.is + Cloudflare" : ip ? "Cloudflare only" : null,
    ...Object.fromEntries(["country", "region", "city", "timezone"].map(key => [key, primary[key]])),
    location: formatLocation(primary),
    asn: provider?.asn || formatAsn(cf.asn, cf.asOrganization),
    flags,
    ipapi: { status: result.status, ok: result.status === "ok" },
    countryMismatch: countryComparison.status === "mismatch" ? {
      cloudflareCountry: countryComparison.cloudflareCountry,
      ipapiCountry: countryComparison.ipapiCountry,
    } : null,
    countryComparison,
    verdict: { ...verdict, vpnLikely: verdict.status === "inconclusive" ? null : verdict.status === "signal" },
  });
}
