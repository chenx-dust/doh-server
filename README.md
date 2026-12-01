# doh-server

A lightweight DNS-over-HTTPS (RFC 8484) proxy server written in Go, featuring rule-based upstream routing and transparent domain remapping.

## Features

- **RFC 8484 Compliant**: Supports both `GET` (`?dns=`) and `POST` (`application/dns-message`) DoH requests, with `Cache-Control` derived from the minimum response TTL.
- **Multiple Upstream Protocols**: Forwards queries over DoH (`https://`), DoT (`tls://`), TCP (`tcp://`), and UDP (`udp://`, with automatic TCP fallback on truncated responses).
- **Rule-Based Routing**: Routes exact, wildcard (`*.example.com`), or catch-all (`*`) domains to different upstreams in config order.
- **Domain Remapping**: Transparently rewrites queried domains (including prefix-preserving wildcards like `*.foo.test` -> `*.example.com`) and maps response records back to the original query name.
- **Flexible Deployment**: Serves native HTTPS when `tls_cert`/`tls_key` are configured, or plain HTTP behind a reverse proxy.

## Quick Start

```bash
go run . -c config.yaml
```
