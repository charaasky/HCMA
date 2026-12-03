**Verdict:** use a separate daemon, a proxy-custodied key, a root-owned allowlist, and fail-closed behavior. Without moving the key or giving the dashboard its own UID, the proxy only provides cooperative auditing and does not justify its cost.

**Basis:** I did not independently verify these claims; I take the supplied facts as given. I assume:
- The dashboard is a system-wide systemd unit (because of `User=`).
- The dashboard needs no internet egress other than the LLM.
- The developer has sudo access.
- The threat is compromised or buggy code in the charasky session, not the human developer.

## A. Separate daemon
An `llm` frame breaks the hardened proxy's three invariants: outgoing bytes are no longer a function of the intent (the body is opaque), it returns the body, and it accepts a second UID. Non-streaming LLM requests also last minutes and can be megabytes, versus the 1 MiB limit.

- **Create:** `hcma-llm-egress` with its own UID, socket, and nft `skuid` rule, following the existing pattern without `policy drop`.
- **Share:** designated DNS, public-IP validation, and pinning code as a library. Do not share the process, socket, or UID.
- **Limit:** while the dashboard runs as charasky, `SO_PEERCRED` authenticates the whole desktop session, not the dashboard specifically.

## B. Proxy-custodied key
The dashboard sends only `provider_id`. The key lives in a root-owned file readable only by the proxy UID.

- **Benefit:** this is the only real enforcement without changing UIDs: a direct provider bypass cannot authenticate without the key. The key is also bound to the host and removed from the desktop UID's memory and files.
- **Tradeoff:** the panel can no longer edit keys or `base_url`; configuration becomes a sudo command.
- **Condition:** remove the key from `llm_config.json` and rotate it because charasky has already had access. A remaining copy eliminates the benefit.
- **Residual risk:** any charasky process can use the key through the socket and consume quota, but cannot steal it; requests are logged.
- **Google:** inject the key in the `x-goog-api-key` header instead of `?key=` to keep it out of logs. Verify that the endpoint accepts it.

Passing the key with each request adds no security and creates another place requiring redaction.

## C. Auditing only today
With the charasky UID and no kernel rule, a compromised gateway can use urllib directly. Requirement 2 (metrics) also needs no proxy: instrument it in the gateway. The proxy is worthwhile only with B, a dedicated UID, or both.

- **Minimum effective change:** run the dashboard as `hcma-dash`, with an `skuid hcma-dash` rule allowing loopback and dropping the rest. Unix sockets bypass nft, and the local LLM at 127.0.0.1:8080 remains available.
- **Two-line interim measure:** `IPAddressDeny=any` and `IPAddressAllow=localhost` in the unit. This prevents accidental bypass, not compromise: the same UID can escape through user systemd, cron, or `.bashrc`.

## D. Proxy-owned allowlist
With B this is mandatory: otherwise `provider_id` plus an arbitrary `base_url` becomes a key-exfiltration oracle.

- **Format:** root-owned `providers.json`, mapping `provider_id → {host, 443, exact paths, auth style, secret reference}`.
- **Control:** root; the panel only proposes changes.
- **Proxy rules:** construct headers itself, do not follow redirects, require valid JSON within a size limit, and reject `stream:true`.
- **Public-IP filtering and pinning:** retain these defenses against SSRF and rebinding, but they do not replace the allowlist: they cannot prevent exfiltration to an arbitrary public host.

## E. Fail-closed, with no automatic fallback
With B, direct fallback is structurally impossible because the dashboard has no key. This is an advantage.

- **Resilience:** `Restart=always`, socket activation, and an explicit UI error ("egress proxy down"). The local LLM remains a degraded option.
- **If direct mode is still needed:** set `egress_mode=direct` in a root-owned file, never in the panel. Display a red banner in Overview, record `via=direct` in every event, and maintain a separate counter. Never switch automatically.

## Minimum plan
1. **Instrument the gateway now.** Define an event schema: `trace_id`, method, `provider_id`, status, DNS/connect/TLS/total times, inbound and outbound bytes, `error_stage`, and `via`. A ring buffer of N and p50/p95 provide requirement 2 and a baseline.
2. **Create `hcma-llm-egress`.** Give it a dedicated UID, socket and nft rule, `providers.json`, and limits (for example 2 MiB per request and 16 MiB per response). Return the body and stage timings; write a separate JSONL audit record with SHA-256 and sizes, but no bodies or keys.
3. **Move keys to the proxy.** Remove them from `llm_config.json` and rotate them. The gateway sends `provider_id` and uses fail-closed `egress_mode=proxy`.
4. **Give the dashboard a dedicated UID** with its own `skuid` rule. Use `IPAddressDeny` as an interim measure.
5. **Negative tests.** A direct curl from the dashboard UID fails, a host outside the allowlist is blocked, and a stopped proxy produces an explicit error. Then add the Overview tab.

## What I would not do
- Change the hardened proxy.
- Use a generic forward proxy or CONNECT: it cannot see status or byte counts, and the key stays in the dashboard.
- Use TLS MITM.
- Support streaming.
- Sign intents with opaque bodies: it adds nothing.
- Make the allowlist editable from the panel.
- Add automatic fallback.
- Apply `policy drop` on output.
- Log prompts or keys.
