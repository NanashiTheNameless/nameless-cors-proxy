// IP ban/allow list stored as one JSON document in Workers KV.
//
// One document (rather than one key per IP) keeps lookups to a single KV read
// per isolate per CACHE_TTL_MS instead of one read per request, and lets entries
// be CIDR ranges. Allow entries exempt an address from the automated-client
// checks (datacenter/AI/bot), e.g. for your own server; they do not bypass bans
// or rate limiting.

import { type IpAddress, type IpRange, ipInRange, parseIpRange } from './ip'

export const ACCESS_LIST_KEY = 'access-list'
const CACHE_TTL_MS = 60 * 1000
const KV_CACHE_TTL_SECONDS = 60
const MAX_REASON_LENGTH = 200

export type AccessListKind = 'ban' | 'allow'

export interface AccessListEntry {
  target: string
  reason?: string
  createdAt: string
  expiresAt?: string
}

export interface AccessListDocument {
  bans: AccessListEntry[]
  allows: AccessListEntry[]
}

interface CompiledEntry {
  entry: AccessListEntry
  range: IpRange
  expiresAtMs: number
}

interface CompiledAccessList {
  bans: CompiledEntry[]
  allows: CompiledEntry[]
}

export type AccessDecision =
  | { kind: 'banned', entry: AccessListEntry }
  | { kind: 'allowed', entry: AccessListEntry }
  | { kind: 'none' }

let cached: { list: CompiledAccessList, loadedAtMs: number } | null = null
let pendingLoad: Promise<CompiledAccessList> | null = null

function emptyDocument (): AccessListDocument {
  return { bans: [], allows: [] }
}

function expiresAtMs (entry: AccessListEntry): number {
  if (entry.expiresAt === undefined) {
    return Infinity
  }

  const value = Date.parse(entry.expiresAt)

  return Number.isNaN(value) ? Infinity : value
}

function compileEntries (entries: unknown): CompiledEntry[] {
  if (!Array.isArray(entries)) {
    return []
  }

  const compiled: CompiledEntry[] = []

  for (const entry of entries as AccessListEntry[]) {
    const range = typeof entry?.target === 'string' ? parseIpRange(entry.target) : null

    if (range !== null) {
      compiled.push({ entry, range, expiresAtMs: expiresAtMs(entry) })
    }
  }

  return compiled
}

function normalizeDocument (raw: unknown): AccessListDocument {
  if (raw === null || typeof raw !== 'object') {
    return emptyDocument()
  }

  const document = raw as Partial<AccessListDocument>

  return {
    bans: Array.isArray(document.bans) ? document.bans : [],
    allows: Array.isArray(document.allows) ? document.allows : []
  }
}

function compile (document: AccessListDocument): CompiledAccessList {
  return {
    bans: compileEntries(document.bans),
    allows: compileEntries(document.allows)
  }
}

async function readDocument (kv: KVNamespace, cacheTtl?: number): Promise<AccessListDocument> {
  const raw = await kv.get(ACCESS_LIST_KEY, cacheTtl === undefined ? { type: 'json' } : { type: 'json', cacheTtl })

  return normalizeDocument(raw)
}

async function loadAccessList (kv: KVNamespace): Promise<CompiledAccessList> {
  const now = Date.now()

  if (cached !== null && now - cached.loadedAtMs < CACHE_TTL_MS) {
    return cached.list
  }

  // Concurrent requests in one isolate share a single KV read.
  pendingLoad ??= readDocument(kv, KV_CACHE_TTL_SECONDS)
    .then((document) => {
      const list = compile(document)
      cached = { list, loadedAtMs: Date.now() }
      return list
    })
    .catch((error: unknown) => {
      console.error(JSON.stringify({ event: 'access_list_load_failed', error: String(error) }))
      // Keep enforcing the last good list rather than failing open or closed.
      return cached?.list ?? compile(emptyDocument())
    })
    .finally(() => {
      pendingLoad = null
    })

  return await pendingLoad
}

function findMatch (entries: CompiledEntry[], address: IpAddress, now: number): AccessListEntry | null {
  for (const compiled of entries) {
    if (compiled.expiresAtMs > now && ipInRange(address, compiled.range)) {
      return compiled.entry
    }
  }

  return null
}

export async function checkAccessList (
  kv: KVNamespace | undefined,
  address: IpAddress | null
): Promise<AccessDecision> {
  if (kv === undefined || address === null) {
    return { kind: 'none' }
  }

  const list = await loadAccessList(kv)

  if (list.bans.length === 0 && list.allows.length === 0) {
    return { kind: 'none' }
  }

  const now = Date.now()
  const ban = findMatch(list.bans, address, now)

  if (ban !== null) {
    return { kind: 'banned', entry: ban }
  }

  const allow = findMatch(list.allows, address, now)

  return allow !== null ? { kind: 'allowed', entry: allow } : { kind: 'none' }
}

// ---------------------------------------------------------------------------
// Admin API

export const ADMIN_PATH = '/__admin/access-list'

async function digest (value: string): Promise<ArrayBuffer> {
  return await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
}

export async function isValidAdminToken (request: Request, expected: string | undefined): Promise<boolean> {
  const header = request.headers.get('Authorization')

  if (!expected || header === null || !header.startsWith('Bearer ')) {
    return false
  }

  const [providedHash, expectedHash] = await Promise.all([digest(header.slice(7)), digest(expected)])

  return crypto.subtle.timingSafeEqual(providedHash, expectedHash)
}

function jsonResponse (body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json;charset=UTF-8'
    }
  })
}

function pruneExpired (entries: AccessListEntry[], now: number): AccessListEntry[] {
  return entries.filter((entry) => expiresAtMs(entry) > now)
}

interface AdminChange {
  action: 'ban' | 'allow' | 'unban' | 'unallow'
  target: string
  reason?: string
  ttlSeconds?: number
}

function parseChange (raw: unknown): AdminChange | string {
  if (raw === null || typeof raw !== 'object') {
    return 'Body must be a JSON object.'
  }

  const { action, target, reason, ttlSeconds } = raw as Record<string, unknown>

  if (action !== 'ban' && action !== 'allow' && action !== 'unban' && action !== 'unallow') {
    return 'action must be one of: ban, allow, unban, unallow.'
  }

  if (typeof target !== 'string' || parseIpRange(target) === null) {
    return 'target must be an IPv4/IPv6 address or CIDR range.'
  }

  if (reason !== undefined && typeof reason !== 'string') {
    return 'reason must be a string.'
  }

  if (ttlSeconds !== undefined && (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0)) {
    return 'ttlSeconds must be a positive number.'
  }

  return {
    action,
    target: target.trim(),
    reason: reason?.slice(0, MAX_REASON_LENGTH),
    ttlSeconds
  }
}

function applyChange (document: AccessListDocument, change: AdminChange, now: number): AccessListDocument {
  const kind: AccessListKind = change.action === 'ban' || change.action === 'unban' ? 'ban' : 'allow'
  const key = kind === 'ban' ? 'bans' : 'allows'
  const remaining = pruneExpired(document[key], now).filter((entry) => entry.target !== change.target)

  if (change.action === 'ban' || change.action === 'allow') {
    remaining.push({
      target: change.target,
      ...(change.reason !== undefined ? { reason: change.reason } : {}),
      createdAt: new Date(now).toISOString(),
      ...(change.ttlSeconds !== undefined
        ? { expiresAt: new Date(now + change.ttlSeconds * 1000).toISOString() }
        : {})
    })
  }

  return { ...document, [key]: remaining }
}

// GET lists entries. POST {"action","target","reason?","ttlSeconds?"} changes one.
// Writes reach other isolates within about two minutes (KV propagation plus
// the per-isolate cache).
export async function handleAdminRequest (request: Request, kv: KVNamespace | undefined): Promise<Response> {
  if (kv === undefined) {
    return jsonResponse({ error: 'ACCESS_LIST KV binding is not configured.' }, 501)
  }

  if (request.method === 'GET') {
    const document = await readDocument(kv)
    const now = Date.now()

    return jsonResponse({
      bans: pruneExpired(document.bans, now),
      allows: pruneExpired(document.allows, now)
    })
  }

  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { Allow: 'GET, POST', 'cache-control': 'no-store' } })
  }

  let body: unknown

  try {
    body = await request.json()
  } catch {
    return jsonResponse({ error: 'Body must be valid JSON.' }, 400)
  }

  const change = parseChange(body)

  if (typeof change === 'string') {
    return jsonResponse({ error: change }, 400)
  }

  const now = Date.now()
  const updated = applyChange(await readDocument(kv), change, now)

  await kv.put(ACCESS_LIST_KEY, JSON.stringify(updated))
  cached = { list: compile(updated), loadedAtMs: now }

  return jsonResponse({ ok: true, change, bans: updated.bans, allows: updated.allows })
}
