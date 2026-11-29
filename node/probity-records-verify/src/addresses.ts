// IP address and network texts, read by grammar/ip-address.json, and whether an address is globally reachable, by
// grammar/special-addresses.json. The Python twin is probity_records.addresses: the same patterns, the same generated
// partition, the same lookup. Node's net.isIP and BlockList are never asked, and neither is a table of our own: a
// hand-kept copy of one CPython release's ipaddress table split url_safe verdicts from the Python reader.

import { IPV4 as IPV4_PARTITION, IPV6 as IPV6_PARTITION, type Reach } from "./special-addresses.ts";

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

/** addresses.in_network: the same family, and the same bits up to the prefix. */
export function inNetwork(address: Address, network: Network): boolean {
  const shift = BigInt(address.bits - network.len);
  return address.bits === network.bits && address.n >> shift === network.n >> shift;
}

/** addresses.network_within: every address of the child is one of the parent. */
export function networkWithin(child: Network, parent: Network): boolean {
  return child.len >= parent.len && inNetwork(child, parent);
}

function lookup(partition: readonly (readonly [bigint, Reach])[], n: bigint): Reach {
  let reach = partition[0][1];
  for (const [first, verdict] of partition) {
    if (first > n) break;
    reach = verdict;
  }
  return reach;
}

/** addresses.globally_reachable: the partition's verdict; an RFC 6052 address is judged by its low 32 bits. */
export function globallyReachable(address: Address): boolean {
  let reach = lookup(address.bits === 32 ? IPV4_PARTITION : IPV6_PARTITION, address.n);
  if (reach === "embedded-ipv4") reach = lookup(IPV4_PARTITION, address.n & 0xffffffffn);
  return reach === "global";
}
