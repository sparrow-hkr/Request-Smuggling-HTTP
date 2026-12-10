# Gopher URI Handling: SSRF, Not HTTP Request Smuggling

> **Scope:** This is a companion note to the HTTP Request Smuggling Playbook. Gopher-based request construction is not, by itself, HTTP request smuggling. It is an SSRF / unsafe URL-scheme issue when a server-side fetch feature accepts an attacker-controlled Gopher URL and makes the outbound connection.

## Classification

The CL.TE, TE.CL, and TE.TE cases in the playbook arise when HTTP parsers disagree about message framing. A `gopher://` URL instead asks a URL-fetching client to connect using a different URI scheme; depending on that client, encoded data may be written to a socket. If the destination speaks HTTP, it might interpret those bytes as an HTTP request. This does not demonstrate a parser desynchronization or smuggling between front-end and back-end HTTP parsers.

The risk depends on the application, URL library, scheme support, redirect behavior, DNS resolution, and network egress controls. Percent-encoded CRLF in a URL is not by itself a vulnerability: the relevant question is whether a server-side component decodes and transmits it to an unintended destination.

## Safe documentation and verification

Do not include or replay a request that posts credentials, targets an administrative route, or addresses a real internal host. For an authorized assessment, use an isolated lab and a harmless endpoint such as a test-only health check on a service you control. Keep any example destination and path as placeholders in reports; demonstrate only that the application made an outbound connection, using server-side logs or a controlled listener. Do not send arbitrary protocol data to production or shared services.

If documenting a captured value, separate the *encoded URI representation* from the *decoded protocol bytes* and label both as illustrative placeholders. Do not describe the URI as a working exploit or infer impact beyond the evidence. A decoded request, if needed for a lab report, should be a harmless request to the tester-controlled lab service and contain no credentials or privileged headers.

## Defensive controls

- Allowlist only required URI schemes (typically `https`, and `http` only when necessary); reject `gopher` and all unneeded schemes before fetching.
- Restrict outbound network access and ports. Deny loopback, private, link-local, and cloud-metadata destinations, accounting for DNS resolution and redirects.
- Resolve and validate destinations safely, re-check each redirect, and guard against DNS rebinding and time-of-check/time-of-use changes.
- Use a maintained HTTP client with strict URL parsing rather than constructing raw socket requests from user input.
- Apply connection timeouts and response-size limits, and log blocked requests without recording secrets.

## Reporting

Classify the finding as **SSRF / unsafe URL-scheme handling** if the issue is that an application can be induced to connect to an unintended destination. Classify it as **HTTP request smuggling** only if there is independent evidence that two HTTP parsers disagree about request boundaries. Include the affected feature, allowed schemes, destination controls, safe evidence, impact, and remediation.
