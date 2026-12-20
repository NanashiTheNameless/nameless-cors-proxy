interface AutomatedClientConfig {
  // Reject requests whose source network belongs to a hosting/cloud provider.
  blockDatacenterIps: boolean
  // ASNs treated as datacenter/hosting networks.
  datacenterAsns: readonly number[]
  // Case-insensitive substrings of the ASN organization name that mark a
  // hosting network not covered by datacenterAsns.
  datacenterAsOrganizationKeywords: readonly string[]
  // Reject AI crawlers and agents (user agent, Web Bot Auth signatures,
  // Cloudflare verified bots) and other non-browser clients.
  blockAiAndBots: boolean
  // Case-insensitive user-agent substrings that mark a non-browser client.
  blockedUserAgentKeywords: readonly string[]
  // Chromium sends Sec-CH-UA on every HTTPS request; a "Chrome/" user agent
  // without it is almost always a script copying a browser user agent.
  requireClientHintsForChromium: boolean
}

interface ProxyConfig {
  publicUrl: string
  allowedOriginHostPatterns: readonly string[]
  // Upstream hops answered with one of these statuses are retried through relayUrl.
  relayUrl: string
  relayRetryStatuses: readonly number[]
  // Hostnames that needed the relay are sent straight to it for this long,
  // saving a doomed direct fetch per request.
  relayHostMemoryMs: number
  automatedClients: AutomatedClientConfig
}

export const proxyConfig: ProxyConfig = {
  publicUrl: 'https://cors.namelessnanashi.dev/',
  relayUrl: 'https://nameless-cors-relay.nanashi-s-account.workers.dev/',
  relayRetryStatuses: [525],
  relayHostMemoryMs: 10 * 60 * 1000,
  allowedOriginHostPatterns: [
    '*.namelessnanashi.dev'
  ],
  automatedClients: {
    blockDatacenterIps: true,
    // Deliberately absent: Cloudflare (13335), Akamai (20940, 36183) and Fastly
    // (54113). iCloud Private Relay and WARP egress from those networks, so
    // blocking them would block ordinary Safari and WARP users. Workers calling
    // in from Cloudflare are caught by the CF-Worker header instead.
    datacenterAsns: [
      16509, 14618, 8987, // Amazon / AWS
      15169, 396982, // Google / Google Cloud
      8075, // Microsoft / Azure
      31898, // Oracle Cloud
      14061, // DigitalOcean
      63949, // Akamai Connected Cloud (Linode)
      20473, // Vultr (Choopa)
      24940, 213230, // Hetzner
      16276, // OVH
      12876, // Scaleway
      51167, // Contabo
      197540, // netcup
      8560, // IONOS
      30633, 60781, // Leaseweb
      45102, 37963, // Alibaba Cloud
      132203, 45090, // Tencent Cloud
      136907, // Huawei Cloud
      135377, // UCloud
      21859, // Zenlayer
      9009, // M247 (common VPN/proxy host)
      60068, // Datacamp / CDN77 (common VPN/proxy host)
      36352, // ColoCrossing
      46606, // Unified Layer
      26496 // GoDaddy
    ],
    datacenterAsOrganizationKeywords: [
      'hosting',
      'datacenter',
      'data center',
      'data-center',
      'dedicated server',
      'colocation',
      'vps',
      'cloud computing',
      'server hosting'
    ],
    blockAiAndBots: true,
    blockedUserAgentKeywords: [
      // AI crawlers, fetchers and agents
      'gptbot', 'chatgpt', 'oai-searchbot', 'openai',
      'claudebot', 'claude-user', 'claude-searchbot', 'claude-web', 'anthropic',
      'perplexity', 'ccbot', 'bytespider', 'amazonbot', 'applebot',
      'meta-externalagent', 'meta-externalfetcher', 'facebookbot',
      'cohere', 'diffbot', 'youbot', 'google-extended', 'googleother',
      'google-cloudvertexbot', 'duckassistbot', 'mistralai', 'ai2bot',
      'omgili', 'imagesiftbot', 'petalbot', 'timpibot', 'pangubot',
      'iaskspider', 'tiktokspider', 'firecrawl', 'crawl4ai', 'scrapy',
      // Generic automation ("bot/", "bot;", "bot)" rather than "bot", which
      // would also match phone models such as CUBOT)
      'bot/', 'bot;', 'bot)', 'crawler', 'spider', 'scraper', 'headless', 'phantomjs',
      'selenium', 'puppeteer', 'playwright', 'electron',
      // HTTP libraries and tools
      'curl', 'wget', 'python', 'aiohttp', 'httpx', 'go-http-client',
      'okhttp', 'axios', 'node-fetch', 'undici', 'libwww', 'java/',
      'apache-httpclient', 'postman', 'insomnia', 'deno', 'bun/'
    ],
    requireClientHintsForChromium: true
  }
}
