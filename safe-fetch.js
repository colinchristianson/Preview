// Fetch a user-supplied URL without letting it reach private or internal hosts (SSRF guard).
//
// Checks happen where the attacker cannot get around them:
//   * every hop of a redirect chain is re-validated
//   * hostnames are validated at connect time (custom `lookup`), so DNS rebinding
//     cannot swap a public answer for a private one between check and use
//   * IP literals (which skip DNS) are checked explicitly
const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");

const MAX_REDIRECTS = 3;
const MAX_BYTES = 1024 * 1024;
const TIMEOUT_MS = 8000;
const ALLOWED_PORTS = new Set(["", "80", "443"]);

class BlockedUrlError extends Error {}

const blocked = new net.BlockList();
for (const [addr, prefix] of [
  ["0.0.0.0", 8], // "this network", reaches localhost on many stacks
  ["10.0.0.0", 8],
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata (169.254.169.254)
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4] // reserved + broadcast
]) {
  blocked.addSubnet(addr, prefix, "ipv4");
}
for (const [addr, prefix] of [
  ["::", 128],
  ["::1", 128], // loopback
  ["64:ff9b::", 96], // NAT64
  ["fc00::", 7], // unique local
  ["fe80::", 10], // link-local
  ["ff00::", 8] // multicast
]) {
  blocked.addSubnet(addr, prefix, "ipv6");
}

// IPv4-mapped IPv6 (::ffff:a.b.c.d) would smuggle the IPv4 ranges above past the IPv6 rules.
// Kept in its own list and only consulted for IPv6 input: Node's BlockList matches plain IPv4
// addresses against a mapped-range rule, which would block every public IPv4 address.
const mapped = new net.BlockList();
mapped.addSubnet("::ffff:0:0", 96, "ipv6");

function isBlockedAddress(address) {
  const bare = address.replace(/^\[|\]$/g, "").split("%")[0];
  const family = net.isIP(bare);
  if (!family) return true; // not an IP at all: refuse
  if (family === 4) return blocked.check(bare, "ipv4");
  return mapped.check(bare, "ipv6") || blocked.check(bare, "ipv6");
}

// Used as the socket's `lookup`, so the address that is checked is the address that is connected to.
function guardedLookup(hostname, options, callback) {
  if (typeof options === "function") {
    callback = options;
    options = {};
  }
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses.length || addresses.some((a) => isBlockedAddress(a.address))) {
      return callback(new BlockedUrlError("destination not allowed"));
    }
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
}

function validate(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new BlockedUrlError("invalid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new BlockedUrlError("scheme not allowed");
  if (url.username || url.password) throw new BlockedUrlError("credentials not allowed");
  if (!ALLOWED_PORTS.has(url.port)) throw new BlockedUrlError("port not allowed");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) && isBlockedAddress(host)) throw new BlockedUrlError("destination not allowed");
  return url;
}

function requestOnce(url) {
  const lib = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(
      url,
      {
        method: "GET",
        lookup: guardedLookup,
        headers: { "user-agent": "PreviewBot/1.0", accept: "text/html,*/*;q=0.5", "accept-encoding": "identity" },
        signal: AbortSignal.timeout(TIMEOUT_MS)
      },
      (res) => {
        const status = res.statusCode;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          return resolve({ redirect: res.headers.location });
        }
        const chunks = [];
        let size = 0;
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > MAX_BYTES) {
            res.destroy(); // enough for a title and snippet
            return;
          }
          chunks.push(chunk);
        });
        const done = () => resolve({ status, body: Buffer.concat(chunks).toString("utf8") });
        res.on("end", done);
        res.on("close", done);
        res.on("error", reject);
      }
    );
    req.on("error", reject);
    req.end();
  });
}

async function safeFetch(rawUrl) {
  let url = validate(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const result = await requestOnce(url);
    if (!result.redirect) return result;
    url = validate(new URL(result.redirect, url).href); // re-validate every hop
  }
  throw new Error("too many redirects");
}

module.exports = { safeFetch, isBlockedAddress, BlockedUrlError };
