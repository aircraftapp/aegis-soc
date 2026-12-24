/**
 * IPv4 / CIDR range matching helper for instant firewall policy row filtering.
 * Supports partial IP/CIDR substring matching as well as true IPv4 CIDR subnet containment
 * (both IP-in-CIDR and CIDR-in-CIDR overlap checks).
 */

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

interface ParsedCidr {
  network: number;
  mask: number;
  prefix: number;
  start: number;
  end: number;
}

export function parseIpv4Cidr(input: string): ParsedCidr | null {
  const trimmed = input.trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(trimmed);
  if (!match) return null;
  const ipVal = ipv4ToUint32(match[1]);
  const prefix = Number(match[2]);
  if (ipVal === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return null;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipVal & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return {
    network,
    mask,
    prefix,
    start: network,
    end: broadcast,
  };
}

export function isValidIpv4Cidr(input: string): boolean {
  return parseIpv4Cidr(input) !== null;
}

export function isValidIpv4Address(input: string): boolean {
  return ipv4ToUint32(input) !== null;
}

function ipInCidr(ipVal: number, cidr: ParsedCidr): boolean {
  return ((ipVal & cidr.mask) >>> 0) === cidr.network;
}

function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  return a.start <= b.end && b.start <= a.end;
}

/**
 * Returns true if the given firewall policy row's matched source IP or source CIDR subnet
 * matches the user's quick-filter query (by substring, exact IP containment, or CIDR overlap).
 */
export function matchesSourceIpOrCidrFilter(
  rawQuery: string,
  matchedSourceIp: string,
  sourceSubnet?: string
): boolean {
  const query = rawQuery.trim().toLowerCase();
  if (!query) return true;

  const ipLower = matchedSourceIp.trim().toLowerCase();
  const subnetLower = (sourceSubnet ?? '').trim().toLowerCase();

  // 1. Direct substring match on matched source IP or policy source subnet/CIDR
  if (ipLower.includes(query) || (subnetLower && subnetLower.includes(query))) {
    return true;
  }

  // 2. If query is a valid CIDR range (e.g., "10.42.10.0/24"), check IP containment & subnet overlap
  const queryCidr = parseIpv4Cidr(query);
  if (queryCidr) {
    const candidateIpVal = ipv4ToUint32(matchedSourceIp);
    if (candidateIpVal !== null && ipInCidr(candidateIpVal, queryCidr)) {
      return true;
    }
    if (sourceSubnet) {
      const candidateCidr = parseIpv4Cidr(sourceSubnet);
      if (candidateCidr && cidrsOverlap(queryCidr, candidateCidr)) {
        return true;
      }
      const candidateSubnetIp = ipv4ToUint32(sourceSubnet);
      if (candidateSubnetIp !== null && ipInCidr(candidateSubnetIp, queryCidr)) {
        return true;
      }
    }
    return false;
  }

  // 3. If query is a full IPv4 address (e.g., "10.42.10.55"), check whether policy sourceSubnet CIDR contains it
  const queryIpVal = ipv4ToUint32(query);
  if (queryIpVal !== null && sourceSubnet) {
    const candidateCidr = parseIpv4Cidr(sourceSubnet);
    if (candidateCidr && ipInCidr(queryIpVal, candidateCidr)) {
      return true;
    }
  }

  return false;
}
