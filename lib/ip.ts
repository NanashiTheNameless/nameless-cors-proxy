// IP address parsing and CIDR matching. Addresses are held as bigint so the
// same comparison works for IPv4 (32 bits) and IPv6 (128 bits).

export interface IpAddress {
  version: 4 | 6
  value: bigint
}

export interface IpRange {
  version: 4 | 6
  prefix: number
  // Network bits only: value >> (bits - prefix).
  network: bigint
}

const IPV4_MAPPED_PREFIX = 0xffffn << 32n

function bitsFor (version: 4 | 6): number {
  return version === 4 ? 32 : 128
}

function parseIpv4 (value: string): bigint | null {
  const parts = value.split('.')

  if (parts.length !== 4) {
    return null
  }

  let result = 0n

  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null
    }

    const octet = Number(part)

    if (octet > 255) {
      return null
    }

    result = (result << 8n) | BigInt(octet)
  }

  return result
}

function parseIpv6Groups (value: string): number[] | null {
  if (value === '') {
    return []
  }

  const groups: number[] = []
  const parts = value.split(':')

  for (let index = 0; index < parts.length; index++) {
    const part = parts[index]

    if (index === parts.length - 1 && part.includes('.')) {
      const ipv4 = parseIpv4(part)

      if (ipv4 === null) {
        return null
      }

      groups.push(Number(ipv4 >> 16n), Number(ipv4 & 0xffffn))
      continue
    }

    if (!/^[0-9a-f]{1,4}$/i.test(part)) {
      return null
    }

    groups.push(parseInt(part, 16))
  }

  return groups
}

function parseIpv6 (value: string): bigint | null {
  const address = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value

  if (address.includes('%')) {
    return null // zone identifiers never appear in public client addresses
  }

  const halves = address.split('::')

  if (halves.length > 2) {
    return null
  }

  const head = parseIpv6Groups(halves[0])
  const tail = halves.length === 2 ? parseIpv6Groups(halves[1]) : []

  if (head === null || tail === null) {
    return null
  }

  const missing = 8 - head.length - tail.length

  if (halves.length === 1 ? missing !== 0 : missing < 1) {
    return null
  }

  const groups = [...head, ...new Array<number>(halves.length === 2 ? missing : 0).fill(0), ...tail]
  let result = 0n

  for (const group of groups) {
    result = (result << 16n) | BigInt(group)
  }

  return result
}

export function parseIp (value: string): IpAddress | null {
  const trimmed = value.trim()

  if (trimmed.includes(':')) {
    const ipv6 = parseIpv6(trimmed)

    if (ipv6 === null) {
      return null
    }

    // ::ffff:a.b.c.d is an IPv4 client; match it against IPv4 rules.
    if (ipv6 >> 32n === IPV4_MAPPED_PREFIX >> 32n) {
      return { version: 4, value: ipv6 & 0xffffffffn }
    }

    return { version: 6, value: ipv6 }
  }

  const ipv4 = parseIpv4(trimmed)

  return ipv4 === null ? null : { version: 4, value: ipv4 }
}

// Accepts a bare address (treated as a single-address range) or address/prefix.
export function parseIpRange (value: string): IpRange | null {
  const [addressPart, prefixPart, ...rest] = value.trim().split('/')

  if (rest.length > 0) {
    return null
  }

  const address = parseIp(addressPart)

  if (address === null) {
    return null
  }

  const bits = bitsFor(address.version)
  let prefix = bits

  if (prefixPart !== undefined) {
    if (!/^\d{1,3}$/.test(prefixPart)) {
      return null
    }

    prefix = Number(prefixPart)

    // An IPv4-mapped IPv6 range was folded to IPv4 above; shift its prefix too.
    if (address.version === 4 && addressPart.includes(':')) {
      prefix -= 96
    }

    if (prefix < 0 || prefix > bits) {
      return null
    }
  }

  return {
    version: address.version,
    prefix,
    network: address.value >> BigInt(bits - prefix)
  }
}

export function ipInRange (address: IpAddress, range: IpRange): boolean {
  if (address.version !== range.version) {
    return false
  }

  return address.value >> BigInt(bitsFor(address.version) - range.prefix) === range.network
}

// Rate-limit key: one IPv4 address, or one IPv6 /64 (a single subscriber's
// allocation; keying on the full address lets a client rotate through 2^64).
export function rateLimitKey (address: IpAddress | null, raw: string): string {
  if (address === null) {
    return `raw:${raw}`
  }

  if (address.version === 4) {
    return `v4:${address.value.toString(16)}`
  }

  return `v6:${(address.value >> 64n).toString(16)}`
}
