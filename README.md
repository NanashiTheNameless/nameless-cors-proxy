# nameless-cors-proxy

## Access control

Every request (except `/robots.txt` and `/favicon.ico`) passes these checks in order:

1. **Rate limit**: 120 requests per minute per IPv4 address or IPv6 /64 (`[[ratelimits]]` in `wrangler.toml`).
2. **Ban list**: IPs or CIDR ranges in the `ACCESS_LIST` KV namespace get a 403.
3. **Automated clients**: rejected unless the IP is on the allow list:
   - datacenter/hosting/cloud networks (ASN list and AS-organization keywords in `config.ts`), which also covers most commercial VPNs;
   - Cloudflare Workers (`CF-Worker` header), signed AI agents (`Signature-Agent`), and Cloudflare verified bots where Bot Management is available;
   - user agents that are missing, are not browser-shaped, or name an AI crawler, bot, or HTTP library;
   - a Chromium user agent without `Sec-CH-UA` client hints.
4. **Origin and fetch metadata**: `Origin` must match `allowedOriginHostPatterns`, and `Sec-Fetch-*` must look like a browser `fetch()` call, consistent with that origin.

These checks reject casual and bulk automated use cheaply, but they do not authenticate anyone. A
script on a residential IP that copies every header a browser sends will pass them. To stop that,
put a Turnstile challenge or a signed token in front of the proxy.

For heavy abusers, a Cloudflare WAF custom rule (Security → WAF → IP lists) is cheaper than a ban
here: it blocks the request before the Worker runs, so it is not billed as a Worker request.

## Banning IPs

Set an admin token once:

```sh
wrangler secret put ADMIN_TOKEN
```

Then manage the list (`target` is an IP or a CIDR range; `ttlSeconds` and `reason` are optional):

```sh
# list
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://cors.namelessnanashi.dev/__admin/access-list
# ban for a day
curl -H "Authorization: Bearer $ADMIN_TOKEN" -X POST https://cors.namelessnanashi.dev/__admin/access-list \
  -d '{"action":"ban","target":"203.0.113.7","reason":"abuse","ttlSeconds":86400}'
# unban (target must match the stored string exactly)
curl -H "Authorization: Bearer $ADMIN_TOKEN" -X POST https://cors.namelessnanashi.dev/__admin/access-list \
  -d '{"action":"unban","target":"203.0.113.7"}'
# exempt your own server from the datacenter/bot checks (not from bans or rate limits)
curl -H "Authorization: Bearer $ADMIN_TOKEN" -X POST https://cors.namelessnanashi.dev/__admin/access-list \
  -d '{"action":"allow","target":"198.51.100.0/24"}'
```

Ban IPv6 clients by /64 or wider; one address is trivial to rotate. Changes take up to about two
minutes to reach every location (KV propagation plus a 60-second in-memory cache). The admin API
skips the ban check, so you can unban yourself through it. Make changes only through the API: it
writes through the `AccessListStore` Durable Object, which holds the authoritative list and would
overwrite hand edits to the KV copy on its next change.

## Logging

Each request writes one JSON line to Workers Logs with `outcome`, `reason`, `status`, `ip`, `asn`,
`asOrganization`, `country`, `origin`, `userAgent`, and `target` (origin and path only; query
strings are left out because they often carry keys). Filter on `outcome` (`banned`,
`rate_limited`, `automated_client`, `origin_denied`, `proxied`, …) in the dashboard to find IPs to
ban. Set `LOG_LEVEL` in `wrangler.toml` to `denied` to log only rejected and failed requests, or
`none` to turn request logging off.

## License

This project is source-available under a modified PolyForm Noncommercial 1.0.0.
Forks, modifications, and redistribution are allowed for noncommercial use.
Commercial use is not permitted. See [`LICENSE.md`](./LICENSE.md).
The only changes to the license are the preamble and required notice example.
Those changes do not change any terms of the license.

## Font License

The direct-visit error pages use the bundled 0xProto font from [`0xProto/`](./0xProto/).
0xProto is Copyright (c) 2026, 0xType Project Authors and is licensed under the
SIL Open Font License, Version 1.1. See [`0xProto/LICENSE`](./0xProto/LICENSE).

## Support My Work

If this project is useful to you, you can support it here:

- [<https://github.com/sponsors/NanashiTheNameless>](<https://github.com/sponsors/NanashiTheNameless>)
- [<https://buymeacoffee.com/NamelessNanashi>](<https://buymeacoffee.com/NamelessNanashi>)
- [<https://ko-fi.com/NanashiTheNameless>](<https://ko-fi.com/NanashiTheNameless>)
- [<https://liberapay.com/NamelessNanashi>](<https://liberapay.com/NamelessNanashi>)
- [<https://throne.com/NamelessNanashi>](<https://throne.com/NamelessNanashi>)
