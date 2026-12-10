# Addendum: Gopher URI SSRF and HTTP Request Construction

## How this relates to the HTTP request-smuggling playbook

A `gopher://` URL is not itself an HTTP request-smuggling technique. It is a URI scheme that can be used by some URL-fetching clients to send bytes to a host and port. If an application accepts an attacker-controlled URL and its fetcher supports Gopher, an attacker may be able to make the application connect to internal services and, depending on the client and implementation, send data those services interpret as a protocol request. This is primarily a **server-side request forgery (SSRF) / unsafe protocol handling** risk.

This differs from CL.TE, TE.CL, and TE.TE desynchronization in Sections 1–5: those involve disagreement between HTTP parsers about message boundaries on a connection. A Gopher-driven request only becomes related to request smuggling if a separate downstream parsing or connection-reuse flaw is also present.

## Why encoded line breaks matter

A Gopher URI can represent selector data using percent-encoding. When a fetcher decodes that data and writes it to a socket, encoded CRLF bytes may become actual line breaks in the protocol stream. If the destination is an HTTP service, that can cause the service to parse a request assembled by the fetcher. Whether this works depends on the URL library, supported schemes, destination protocol, and server behavior; the presence of `%0D%0A` in a URL alone does not establish a vulnerability.

Treat any user-controlled URL passed to a server-side fetcher as untrusted. Do not assume that validating only the hostname or stripping CRLF from an HTTP URL is sufficient when other schemes or protocols are accepted.

## Safe assessment guidance

- Assess only systems for which you have explicit authorization, preferably in an isolated lab or staging environment.
- Use a harmless test service and a non-sensitive path; do not target administrative endpoints, submit credentials, or attempt access-control bypasses.
- Confirm the behavior from server-side logs or a controlled listener, and avoid sending arbitrary protocol bytes to production or shared services.
- Record the accepted scheme, resolved destination, port, and evidence that the application—not the tester's client—made the outbound connection.

## Defensive controls

- Allowlist the schemes the feature actually needs, usually `https` (and `http` only where required); reject Gopher and other unexpected schemes before fetching.
- Enforce egress network controls and restrict destination ports. Block loopback, private, link-local, and cloud-metadata ranges, including after DNS resolution and on redirects.
- Resolve and validate destinations safely to mitigate DNS rebinding and time-of-check/time-of-use issues; re-validate every redirect target.
- Prefer a maintained HTTP client with strict URL parsing over raw socket construction. Do not concatenate user input into protocol request lines or headers.
- Apply timeouts, response-size limits, and logging that records blocked fetch attempts without storing secrets.

## Classification and reporting

Report this as SSRF or unsafe URL-scheme handling when the issue is that an application can be induced to connect to an unintended destination. Report HTTP request smuggling only when you have separate evidence of a framing disagreement between HTTP parsers. In either case, include the affected URL-fetching feature, scheme and destination restrictions, safe evidence, impact, and remediation; do not include credentials or sensitive target requests in a public proof of concept.
