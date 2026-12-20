// Detection of datacenter, AI and other non-browser clients.
//
// None of these signals authenticates a client: a determined script on a
// residential connection can send a browser user agent and every header below.
// They exist to turn away the bulk of automated use cheaply, before any
// upstream fetch is made.

import { proxyConfig } from '../config'

const config = proxyConfig.automatedClients
const DATACENTER_ASNS = new Set(config.datacenterAsns)
const DATACENTER_KEYWORDS = config.datacenterAsOrganizationKeywords.map((keyword) => keyword.toLowerCase())
const BLOCKED_UA_KEYWORDS = config.blockedUserAgentKeywords.map((keyword) => keyword.toLowerCase())

export type AutomatedClientReason =
  | 'datacenter_asn'
  | 'datacenter_as_organization'
  | 'cloudflare_worker'
  | 'web_bot_auth'
  | 'verified_bot'
  | 'missing_user_agent'
  | 'non_browser_user_agent'
  | 'blocked_user_agent'
  | 'missing_client_hints'

export interface ClientNetwork {
  asn: number | null
  asOrganization: string | null
}

export function getClientNetwork (request: Request): ClientNetwork {
  const cf = request.cf as IncomingRequestCfProperties | undefined

  return {
    asn: typeof cf?.asn === 'number' ? cf.asn : null,
    asOrganization: typeof cf?.asOrganization === 'string' ? cf.asOrganization : null
  }
}

function isDatacenter (network: ClientNetwork): AutomatedClientReason | null {
  if (network.asn !== null && DATACENTER_ASNS.has(network.asn)) {
    return 'datacenter_asn'
  }

  if (network.asOrganization !== null) {
    const organization = network.asOrganization.toLowerCase()

    if (DATACENTER_KEYWORDS.some((keyword) => organization.includes(keyword))) {
      return 'datacenter_as_organization'
    }
  }

  return null
}

function isVerifiedBot (request: Request): boolean {
  // Only populated on zones with Bot Management; absent elsewhere.
  const botManagement = (request.cf as { botManagement?: { verifiedBot?: unknown } } | undefined)?.botManagement

  return botManagement?.verifiedBot === true
}

function getBotReason (request: Request): AutomatedClientReason | null {
  // Every subrequest a Cloudflare Worker makes carries CF-Worker; it cannot be removed.
  if (request.headers.has('CF-Worker')) {
    return 'cloudflare_worker'
  }

  // Web Bot Auth (signed AI agents such as ChatGPT agent).
  if (request.headers.has('Signature-Agent')) {
    return 'web_bot_auth'
  }

  if (isVerifiedBot(request)) {
    return 'verified_bot'
  }

  const userAgent = request.headers.get('User-Agent')

  if (!userAgent) {
    return 'missing_user_agent'
  }

  // Every current browser's user agent starts with this token.
  if (!userAgent.startsWith('Mozilla/5.0 (')) {
    return 'non_browser_user_agent'
  }

  const normalizedUserAgent = userAgent.toLowerCase()

  if (BLOCKED_UA_KEYWORDS.some((keyword) => normalizedUserAgent.includes(keyword))) {
    return 'blocked_user_agent'
  }

  // Chromium copies User-Agent onto CORS preflights but not client hints
  // (services/network/cors/preflight_controller.cc), so preflights are exempt.
  // The actual request that follows is still checked.
  const isPreflight =
    request.method === 'OPTIONS' && request.headers.has('Access-Control-Request-Method')

  if (
    config.requireClientHintsForChromium &&
    !isPreflight &&
    normalizedUserAgent.includes('chrome/') &&
    !request.headers.has('Sec-CH-UA')
  ) {
    return 'missing_client_hints'
  }

  return null
}

export function getAutomatedClientReason (
  request: Request,
  network: ClientNetwork
): AutomatedClientReason | null {
  if (config.blockDatacenterIps) {
    const reason = isDatacenter(network)

    if (reason !== null) {
      return reason
    }
  }

  return config.blockAiAndBots ? getBotReason(request) : null
}
