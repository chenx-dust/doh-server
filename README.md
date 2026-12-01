# doh-server

A lightweight DNS-over-HTTPS (RFC 8484) proxy server written in Go, featuring rule-based upstream routing and transparent domain remapping.

## Features

- **RFC 8484 Compliant**: Supports both `GET` (`?dns=`) and `POST` (`application/dns-message`) DoH requests, with `Cache-Control` derived from the minimum response TTL.
- **Multiple Upstream Protocols**: Forwards queries over DoH (`https://`), DoT (`tls://`), TCP (`tcp://`), and UDP (`udp://`, with automatic TCP fallback on truncated responses).
- **Rule-Based Routing**: Routes exact, wildcard (`*.example.com`, `foo*-bar.example.com`), or catch-all (`*`) domains to different upstreams in config order.
- **Domain Remapping**: Transparently rewrites queried domains (including wildcard substitutions like `*.foo.test` -> `*.example.com` or `node*-a.example.net` -> `srv*-b.example.org`) and maps response records back to the original query name.
- **EDNS Client Subnet (ECS)**: Optionally forwards masked client subnets (RFC 7871) to upstreams using peer IP or trusted `X-Forwarded-For` headers.
- **In-Memory TTL Cache**: Thread-safe LRU cache supporting positive and negative (NXDOMAIN/NODATA) DNS caching, ECS subnet isolation, automatic TTL countdown on hits, and configurable size and `min_ttl`/`max_ttl` bounds.
- **Flexible Deployment**: Serves native HTTPS when `tls_cert`/`tls_key` are configured, or plain HTTP behind a reverse proxy.

## Quick Start

```bash
go run . -c config.yaml
```
