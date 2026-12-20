// One structured JSON line per request. Workers Logs indexes the fields, so
// they can be filtered in the dashboard (e.g. outcome = "banned", ip = ...).
//
// LOG_LEVEL: "all" (default) logs every request, "denied" logs only rejected
// or failed requests, "none" disables request logging.

export type LogLevel = 'all' | 'denied' | 'none'

export type RequestOutcome =
  | 'proxied'
  | 'info'
  | 'static'
  | 'admin'
  | 'admin_denied'
  | 'banned'
  | 'rate_limited'
  | 'automated_client'
  | 'origin_denied'
  | 'bad_request'
  | 'blocked_target'
  | 'browser_metadata_denied'
  | 'upstream_error'

const SUCCESS_OUTCOMES = new Set<RequestOutcome>(['proxied', 'info', 'static', 'admin'])
const MAX_FIELD_LENGTH = 300

export interface RequestLog {
  outcome: RequestOutcome
  reason?: string
  target?: string
  upstreamStatus?: number
  viaRelay?: boolean
}

export function parseLogLevel (value: string | undefined): LogLevel {
  return value === 'denied' || value === 'none' ? value : 'all'
}

function truncate (value: string | null): string | null {
  return value !== null && value.length > MAX_FIELD_LENGTH ? `${value.slice(0, MAX_FIELD_LENGTH)}…` : value
}

// Query strings are left out of target URLs: they often carry API keys and tokens.
export function describeTarget (url: URL): string {
  return truncate(`${url.origin}${url.pathname}`) ?? ''
}

export function writeRequestLog (
  level: LogLevel,
  request: Request,
  url: URL,
  ip: string,
  network: { asn: number | null, asOrganization: string | null },
  status: number,
  startedAtMs: number,
  details: RequestLog
): void {
  if (level === 'none' || (level === 'denied' && SUCCESS_OUTCOMES.has(details.outcome) && status < 500)) {
    return
  }

  const cf = request.cf as IncomingRequestCfProperties | undefined
  const entry = {
    event: 'request',
    outcome: details.outcome,
    reason: details.reason,
    status,
    method: request.method,
    path: url.pathname,
    target: details.target,
    upstreamStatus: details.upstreamStatus,
    viaRelay: details.viaRelay,
    ip,
    asn: network.asn,
    asOrganization: network.asOrganization,
    country: typeof cf?.country === 'string' ? cf.country : null,
    colo: typeof cf?.colo === 'string' ? cf.colo : null,
    origin: truncate(request.headers.get('Origin')),
    userAgent: truncate(request.headers.get('User-Agent')),
    durationMs: Date.now() - startedAtMs
  }

  if (details.outcome === 'upstream_error' || status >= 500) {
    console.error(JSON.stringify(entry))
  } else {
    console.log(JSON.stringify(entry))
  }
}
