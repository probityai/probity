// IP address and network texts, read by grammar/ip-address.json. The Python twin is probity_records.addresses: the
// same patterns, the same arithmetic. Node's net.isIP and BlockList are never asked, and no reader here holds a table
// of which addresses are globally reachable: a hand-kept copy of one CPython release's ipaddress table split url_safe
// verdicts from the Python reader, so url_safe refuses every address literal instead (verify.ts deniedHost).

/** grammar/ip-address.json productions, each anchored whole. */
export const IP_GRAMMAR = {
  ipv4: "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}",
  ipv6: "(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}"
    + "|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::",
  prefix: "0|[1-9][0-9]{0,2}",
} as const;
export const IPV6_MAX_LENGTH = 45;
const whole = (p: string): RegExp => new RegExp(`^(?:${p})$`);
const IPV4_RE = whole(IP_GRAMMAR.ipv4), IPV6_RE = whole(IP_GRAMMAR.ipv6), PREFIX_RE = whole(IP_GRAMMAR.prefix);
const DIGIT: Record<string, bigint> = Object.fromEntries([..."0123456789abcdef"].map((c, i) => [c, BigInt(i)]));
for (const [i, c] of [..."ABCDEF"].entries()) DIGIT[c] = BigInt(10 + i);

export type Address = { bits: 32 | 128; n: bigint };
export type Network = { bits: 32 | 128; n: bigint; len: number };

/** The number a run of decimal digits the grammar matched writes. */
function digits(text: string): bigint {
  let n = 0n;
  for (const ch of text) n = n * 10n + DIGIT[ch];
  return n;
}
function ipv4Value(text: string): bigint {
  return text.split(".").reduce((n, octet) => (n << 8n) | digits(octet), 0n);
}
function ipv6Value(text: string): bigint {
  const words = (part: string): bigint[] => {
    const out: bigint[] = [];
    for (const group of part === "" ? [] : part.split(":")) {
      if (group.includes(".")) { const v4 = ipv4Value(group); out.push(v4 >> 16n, v4 & 0xffffn); }
      else out.push([...group].reduce((v, ch) => (v << 4n) | DIGIT[ch], 0n));
    }
    return out;
  };
  const gap = text.indexOf("::");
  const first = words(gap < 0 ? text : text.slice(0, gap)), last = gap < 0 ? [] : words(text.slice(gap + 2));
  const groups = gap < 0 ? first : [...first, ...Array<bigint>(8 - first.length - last.length).fill(0n), ...last];
  return groups.reduce((n, word) => (n << 16n) | word, 0n);
}

/** addresses.parse_address: the address the grammar accepts, else null (for a non-string too). */
export function parseAddress(text: unknown): Address | null {
  if (typeof text !== "string") return null;
  if (IPV4_RE.test(text)) return { bits: 32, n: ipv4Value(text) };
  if (text.length <= IPV6_MAX_LENGTH && IPV6_RE.test(text)) return { bits: 128, n: ipv6Value(text) };
  return null;
}

/** addresses.parse_network: the network the grammar accepts, else null; no bit set past the prefix, no netmask. */
export function parseNetwork(text: unknown): Network | null {
  if (typeof text !== "string" || text.split("/").length > 2) return null;
  const slash = text.indexOf("/");
  const address = parseAddress(slash < 0 ? text : text.slice(0, slash));
  if (address === null) return null;
  if (slash < 0) return { ...address, len: address.bits };
  const prefix = text.slice(slash + 1);
  if (!PREFIX_RE.test(prefix)) return null;
  const len = [...prefix].reduce((n, ch) => n * 10 + "0123456789".indexOf(ch), 0);
  if (len > address.bits) return null;
  if ((address.n & ((1n << BigInt(address.bits - len)) - 1n)) !== 0n) return null;
  return { ...address, len };
}

/** addresses.EMBEDDING: the top 96 bits of the /96 prefixes whose last 32 bits are an IPv4 address a consumer
 *  reaches: IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96; :: and ::1 excepted) and NAT64 (64:ff9b::/96).
 *  Any other form is judged as plain IPv6: 64:ff9b:1::/48 and other operator NAT64 prefixes, 6to4 (2002::/16), Teredo
 *  (2001::/32) and ::ffff:0:0:0/96. A grant on a network that translates under its own prefix must refuse that prefix
 *  by name (not cidr <prefix>). */
export const EMBEDDING: readonly bigint[] = [0xffffn, 0n, 0x64ff9bn << 64n];
const V4 = 0xffffffffn;
const embeds = (top: bigint, v4: bigint): boolean => EMBEDDING.includes(top) && (top !== 0n || v4 >= 2n);

/** addresses._v4_network: the IPv4 network of the hosts every address of the network names, or null when it holds an
 *  IPv6-only address. */
function v4Network(network: Network): Network | null {
  if (network.bits === 32) return network;
  if (network.len < 96 || !embeds(network.n >> 32n, network.n & V4)) return null;
  return { bits: 32, n: network.n & V4, len: network.len - 96 };
}

/** addresses._aliases: every spelling of the host the address names. */
function aliases(address: Address): Address[] {
  let v4 = address.n;
  if (address.bits === 128) {
    if (!embeds(address.n >> 32n, address.n & V4)) return [address];
    v4 = address.n & V4;
  }
  const out: Address[] = [{ bits: 32, n: v4 }];
  for (const top of EMBEDDING) if (top !== 0n || v4 >= 2n) out.push({ bits: 128, n: (top << 32n) | v4 });
  return out;
}

function inside(address: Address, network: Network): boolean {
  if (address.bits !== network.bits || network.len < 0 || network.len > address.bits) return false;
  const shift = BigInt(address.bits - network.len);
  return address.n >> shift === network.n >> shift;
}

/** addresses.in_network: the address, or another spelling of its host (an IPv4 address and the IPv6 addresses of
 *  EMBEDDING that carry it), has the network's bits up to its prefix; a prefix length outside the family's width is
 *  no network, so nothing is inside it. */
export function inNetwork(address: Address, network: Network): boolean {
  return aliases(address).some((alias) => inside(alias, network));
}

/** addresses.network_within: every address inNetwork puts inside the child it also puts inside the parent. */
export function networkWithin(child: Network, parent: Network): boolean {
  const child4 = v4Network(child), parent4 = v4Network(parent);
  if (child4 !== null && parent4 !== null) return child4.len >= parent4.len && inside(child4, parent4);
  if (child4 === null) return parent4 === null && child.len >= parent.len && inside(child, parent);
  return EMBEDDING.some((top) => (top !== 0n || child4.n >= 2n) && child4.len + 96 >= parent.len
    && inside({ bits: 128, n: (top << 32n) | child4.n }, parent));
}
