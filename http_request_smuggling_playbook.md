# Modern HTTP Request Smuggling
## Visual Hunting Playbook — 2026 Edition

**Purpose:** Learn advanced HTTP request smuggling in simple English. Use this note for learning, revision and authorized security testing.

**Research checked:** 10 December 2026. **Scope:** your original updated playbook, plus selected public research from 2025–2026 and older techniques that were missing. This is a new learning version; the detailed original remains a separate reference.

> Read one chapter at a time. First understand the diagram. Then read the example. Finally, try the exercise. You do not need to memorize every payload.
>
> Use only your own isolated systems or explicitly authorized labs. Desync tests can affect unrelated requests on shared infrastructure. Do not run experiments on production users. The diagrams and exercises in this note are educational models; a real vulnerability needs independent evidence.

**Reading this file:** In Obsidian, open Reading View or Live Preview to see Mermaid diagrams. In a viewer without Mermaid support, the diagrams appear as text. Every diagram also has a plain-English explanation.

## Contents

- [01 — HTTP architecture](#01--http-architecture)
- [02 — Byte counting and framing](#02--byte-counting-and-framing)
- [03 — Classic CL.TE, TE.CL and TE.TE](#03--classic-clte-tecl-and-tete)
- [04 — CRLF, JSON and header injection](#04--crlf-json-and-header-injection)
- [05 — CL.0, 0.CL and TE.0](#05--cl0-0cl-and-te0)
- [06 — Early responses and double desync](#06--early-responses-and-double-desync)
- [07 — HTTP/2 downgrade](#07--http2-downgrade)
- [08 — HTTP/3 and protocol transitions](#08--http3-and-protocol-transitions)
- [09 — Browser and pause-based desync](#09--browser-and-pause-based-desync)
- [10 — HTTP request tunnelling](#10--http-request-tunnelling)
- [11 — SSRF via alternative protocols](#11--ssrf-via-alternative-protocols)
- [12 — Response queue poisoning and impact](#12--response-queue-poisoning-and-impact)
- [13 — Detection and false positives](#13--detection-and-false-positives)
- [14 — AI-assisted and experimental research](#14--ai-assisted-and-experimental-research)
- [15 — Practical learning and verification](#15--practical-learning-and-verification)
- [16 — Reporting and defenses](#16--reporting-and-defenses)
- [17 — Tools, original research and standards](#17--tools-original-research-and-standards)

## 01 — HTTP architecture

### What is request smuggling?

HTTP request smuggling happens when two components disagree about the meaning or boundary of an HTTP request. One component may see a single request while another sees additional request data.

A **front-end** is a proxy, CDN, load balancer or gateway. A **back-end** is the application or origin server. A **parser** is code that reads HTTP bytes and decides what they mean. **Framing** means finding the start and end of a message. **Desync** means the components lose agreement about that boundary.

```mermaid
flowchart TD
    A[Client] --> B[Front-end proxy]
    B --> C[Back-end server]
    B -.-> D[Sees one request]
    C -.-> E[May see a different boundary]
    D --> F[Parser disagreement]
    E --> F
```

**Secure:** Both components agree, or reject the request and close the affected connection safely.

**Vulnerable:** A boundary disagreement can leave data in a connection buffer. A later request or response may be interpreted incorrectly.

A **buffer** holds bytes until software reads them. A **connection pool** is a group of reusable connections. A proxy may reuse one connection for multiple client requests. This makes some desync bugs dangerous even when the original request looked harmless.

### Three common situations

| Situation | Main problem |
|---|---|
| Classic desync | Two parsers disagree on message length |
| Protocol translation | HTTP is converted incorrectly between versions |
| Application-layer injection | Decoded user data becomes protocol structure |

These situations are related, but they are not all the same vulnerability. Always name the real root cause.

**Exercise:** Draw your own architecture: Browser → CDN → reverse proxy → application. Mark where HTTP versions could change and where connections might be reused.

**Remember:** HTTP/2 or HTTP/3 at the browser does not prove the upstream connection uses the same version.

## 02 — Byte counting and framing

### 2.1 Content-Length (CL)

`Content-Length` says how many bytes the message body contains. It does not count the request line or headers.

```http
POST /submit HTTP/1.1
Host: example.com
Content-Type: text/plain
Content-Length: 5

hello
```

```text
Body:       h  e  l  l  o
Byte:       1  2  3  4  5
CL = 5
```

Each HTTP/1.1 line normally ends with CRLF (`\r\n`), which is two bytes. A blank line separates headers from the body.

| Part | Bytes, including its CRLF if applicable |
|---|---:|
| `POST /submit HTTP/1.1` | 23 |
| `Host: example.com` | 19 |
| `Content-Type: text/plain` | 26 |
| `Content-Length: 5` | 19 |
| Blank line | 2 |
| `hello` | 5 |
| **Full message** | **94** |

The body length is 5, not 94. The final body does not need an extra newline. If you add one, count it as part of the body.

UTF-8 example: `café` has four characters but five bytes. Always count the encoded bytes, not characters.

### 2.2 Transfer-Encoding: chunked (TE)

Chunked encoding divides the body into pieces. Each piece starts with its size in hexadecimal (base 16). Zero ends the chunked message; trailers, if present, follow according to the protocol.

```text
5\r\n
hello\r\n
5\r\n
world\r\n
0\r\n
\r\n
```

```mermaid
flowchart LR
    A[Size 5] --> B[hello]
    B --> C[Size 5]
    C --> D[world]
    D --> E[Zero chunk]
    E --> F[End of body]
```

| Part | Bytes |
|---|---:|
| First size line | 3 |
| First data and CRLF | 7 |
| Second size line | 3 |
| Second data and CRLF | 7 |
| End marker without trailers | 5 |
| **Chunked body on the wire** | **25** |

Decoded body: `helloworld` = 10 bytes. With the request line `POST /submit HTTP/1.1`, `Host: example.com` and `Transfer-Encoding: chunked`, the complete request is 97 bytes.

### 2.3 Offline lab — count bytes with Python

Save as `count_bytes.py`. No server or network is needed.

```python
body = 'café'.encode('utf-8')
chunked = b'5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n'
request = (b'POST /submit HTTP/1.1\r\n'
           b'Host: example.com\r\n'
           b'Content-Type: text/plain\r\n'
           b'Content-Length: 5\r\n\r\nhello')
print('UTF-8 body:', len(body))
print('Chunked wire body:', len(chunked))
print('Complete CL request:', len(request))
```

Run `python3 count_bytes.py`. Expected: `5`, `25`, `94`.

**Remember:** Decoded body bytes, encoded body bytes and total wire bytes are different measurements.

## 03 — Classic CL.TE, TE.CL and TE.TE

CL = Content-Length. TE = Transfer-Encoding. The first part of a desync name describes the front-end, and the second part describes the back-end.

| Class | Front-end follows | Back-end follows |
|---|---|---|
| CL.TE | Content-Length | Chunked framing |
| TE.CL | Chunked framing | Content-Length |
| TE.TE | One interpretation of TE | Different interpretation of TE |

```mermaid
flowchart TD
    A[Same incoming request] --> B[Front-end parser]
    B --> C[Back-end parser]
    B -.-> D[Boundary A]
    C -.-> E[Boundary B]
    D --> F{Same boundary?}
    E --> F
    F -->|Yes| G[Aligned]
    F -->|No| H[Possible desync]
```

### TE.TE and normalization

Servers may process header names, whitespace, repeated fields, folded lines and encoding tokens differently. A difference does not automatically mean request smuggling.

The original note discusses these categories: whitespace before the colon, duplicate or conflicting TE fields, letter case, invalid coding tokens, comma-separated values, obsolete line folding and whitespace in the value. Header names and transfer-coding tokens are case-insensitive; a case change alone is not a bug. Obsolete folding and malformed header syntax need careful handling according to RFC 9112.

**Vulnerable:** The components select different message boundaries because one accepts a framing signal that the other ignores or interprets differently.

**Secure:** Reject conflicting or invalid framing, normalize valid fields consistently, and do not reuse a connection with an unresolved message boundary.

### Offline exercise — two boundary models

This is a model, not an HTTP server. It does not open a socket.

```python
body = b'helloNEXT'
for name, length in [('parser_A', 5), ('parser_B', 9)]:
    print(name, 'reads', body[:length], 'left:', body[length:])
```

Expected: A reads `hello` and leaves `NEXT`; B reads all nine bytes. If both use 5, they agree. In real HTTP, the boundary comes from protocol parsing, not a fixed number as in this model.

**Authorized practice:** [Academy: Basic CL.TE lab][L1] and [TE.CL differential responses lab][L2]. Use the official lab's instructions and record which parser uses which length. Do not use real shared traffic as a test subject.

**Remember:** A header anomaly is a clue. A boundary mismatch is the security primitive. Impact needs further evidence.

## 04 — CRLF, JSON and header injection

### 4.1 CRLF in URLs and headers

CR = carriage return (`\r`, byte 13); LF = line feed (`\n`, byte 10). Together they form CRLF. HTTP/1.1 uses CRLF to mark lines.

| URL encoding | Decoded meaning |
|---|---|
| `%20` | Space |
| `%0D` | CR |
| `%0A` | LF |
| `%0D%0A` | CRLF |
| `%0D%0A%0D%0A` | Blank line after headers |
| `%2F` | Slash |
| `%3D` | Equals sign |

Safe data example: `https://example.com/notes?text=Line%201%0D%0ALine%202`.

The URL is still one line. An application may decode the text into two lines when displaying a note. This is normal. It becomes dangerous if decoded data is placed into an HTTP header or manually built protocol message without validation.

```mermaid
flowchart TD
    A[Encoded URL value] --> B[URL decoder]
    B --> C[Decoded data with newline]
    C --> D{How is data used?}
    D -->|Text or validated field| E[Safe data]
    D -->|Raw protocol construction| F[Possible header injection]
    F --> G{Changes message boundary?}
    G -->|No| H[Not proven desync]
    G -->|Yes| I[Investigate boundary violation in lab]
```

**Response splitting vs request injection:** Response header injection changes the server's response. Request header injection changes a request, often an outbound one. A header injection is not automatically a second request or desync.

### 4.2 JSON body fields — second-order injection

JSON supports escaped characters such as `\r`, `\n`, `\u000d` and `\u000a`. A JSON parser can correctly decode them into real control characters. The problem appears later when the application uses the decoded value in another protocol.

```json
{"note": "Line 1\r\nLine 2"}
```

```mermaid
flowchart LR
    A[JSON input] --> B[JSON parser]
    B --> C[Decoded string]
    C --> D[Outbound request builder]
    D --> E{Validation}
    E -->|Reject control bytes| F[Safe]
    E -->|Unsafe raw construction| G[Injection risk]
```

Common architecture examples from the original note: a webhook service, a backend-for-frontend, a gateway or a logging pipeline that later reuses data. A log line alone is not an HTTP request; a later HTTP serialization step must exist for request injection.

### 4.3 Bare LF and obsolete line handling

HTTP/1.1 normally uses CRLF. RFC 9112 section 2.2 allows a recipient to recognize a single LF in some parsing contexts. If a filter and parser disagree about bare LF, unsafe input handling may result.

Defensive validation should reject both CR and LF where a single header value is expected. Do not rely only on blocking the pair `\r\n`.

### 4.4 Modern research — CRLF-powered desync (2026)

Tom Stacey's August 2026 research shows that outbound HTTP request-header injection can have consequences beyond extra headers, including desync and tunnelling. The seriousness depends on the actual request stream and its handling by downstream components. Treat a scanner alert as an investigation lead, not an automatic critical finding. [R8]

### Offline lab — decoding and validation

```python
from urllib.parse import unquote
import json
url_value = unquote('Line%201%0D%0ALine%202')
json_value = json.loads(r'{"note":"Line 1\r\nLine 2"}')['note']
for value in (url_value, json_value):
    print(repr(value))
    print('Valid single-line header:', '\r' not in value and '\n' not in value)
```

Expected: both values contain CRLF; both are invalid as single-line header values. Decoding works as designed. The check prevents unsafe reuse in this limited example; production code should also use a proper HTTP library and field-specific validation.

**Remember:** Encoding is not the vulnerability. Unsafe use after decoding is the problem.

## 05 — CL.0, 0.CL and TE.0

A zero in these names means a component treats the message as having no body, even though another component does not.

```mermaid
flowchart LR
    A[CL.0] --> B[Front-end reads CL body]
    B --> C[Back-end sees zero body]
    D[0.CL] --> E[Front-end sees zero body]
    E --> F[Back-end expects CL body]
    G[TE.0] --> H[Front-end uses TE]
    H --> I[Back-end sees zero body]
```

| Technique | Main idea | Research context |
|---|---|---|
| CL.0 | Back-end ignores the body length | Browser-powered research, 2022 |
| 0.CL | Front-end assumes zero; back-end expects a body | Major 2025 advances |
| TE.0 | Chunked framing at one side, zero body at the other | Earlier public research; discussed in 2025 review |

**CL.0:** Some request paths or methods may return a response without consuming the declared body correctly. If the connection remains reusable, unread data can matter.

**0.CL:** The two sides can wait for each other. This may cause a timeout without demonstrating an exploitable desync. The 2025 research describes how an early response can change that situation (Chapter 06).

**TE.0:** Dechunking and forwarding may create inconsistent body expectations. Do not assume all implementations behave alike.

**Secure:** Consume or safely discard the body, reject invalid framing, and close affected connections when the message state cannot be recovered.

**Authorized practice:** [Academy CL.0 lab][L3]. Draw the before-and-after boundary in your notebook. Explain why a timeout alone is not sufficient evidence.

## 06 — Early responses and double desync

### Early response

A server can send a response before all request-body bytes arrive. This is not always wrong: a server may reject a request early. A problem arises when the connection is reused despite unresolved body state.

```mermaid
sequenceDiagram
    participant F as Front-end
    participant B as Back-end
    F->>B: Request headers
    Note over B: Body not complete
    B-->>F: Early response
    Note over F,B: Connection state must be handled safely
```

### 2025 research: 0.CL and double desync

The research in [R5] uses early responses to overcome the usual 0.CL waiting problem. It also describes a multi-stage desync in which the first boundary error makes a second boundary error possible. This is called **double desync**. Each stage needs its own evidence.

### Expect: 100-continue

`Expect: 100-continue` is a normal HTTP feature. A client can ask whether it should send the body. A `100 Continue` response is informational, not the final response. Proxies and servers may handle this exchange differently. The 2025 work identified additional desync issues involving this feature.

```mermaid
flowchart TD
    A[Headers received] --> B{Continue or final response?}
    B -->|Continue| C[Receive body]
    B -->|Final response| D[Handle unread body safely]
    C --> E[Valid connection state]
    D --> E
```

**Secure:** Both sides correctly track interim and final responses, body completion and whether the connection can be reused.

**Exercise:** Draw a timeline with a body arriving before a response, then one where the final response arrives early. For each, write what happens to unread bytes. [Academy advanced material][L4] has controlled practice.

**Remember:** Early response is a behavior, not a finding by itself.

## 07 — HTTP/2 downgrade

HTTP/2 sends binary frames. Frame lengths and stream state help define the message. But a proxy may turn HTTP/2 into a text-based HTTP/1.1 request for the back-end. Translation must preserve valid HTTP semantics.

```mermaid
flowchart TD
    A[Client: HTTP/2 frames] --> B[Proxy: HTTP/2 parser]
    B --> C[HTTP/1.1 request builder]
    C --> D[Back-end: HTTP/1.1 parser]
    C -.-> E[Important translation boundary]
```

| Class | Meaning |
|---|---|
| H2.CL | Incorrect or inconsistent Content-Length when converting to HTTP/1.1 |
| H2.TE | Invalid Transfer-Encoding reaches the HTTP/1.1 side |
| H2.0 | HTTP/2-side body becomes a zero-body interpretation upstream |
| HTTP/2 header injection | Invalid control data in header fields becomes HTTP/1.1 structure during conversion |

HTTP/2 forbids connection-specific headers including `Transfer-Encoding`. The separate `TE` header is permitted only with value `trailers`. If Content-Length exists, it must match the message content length. Pseudo-headers such as `:method`, `:path` and `:authority` describe request metadata; their validity matters during translation.

**Secure:** Validate HTTP/2 fields and stream lengths. Build consistent upstream framing. Prefer HTTP/2 or higher between components where feasible; still validate all transitions.

**Vulnerable:** A translation error creates conflicting framing or changes header/request structure. HTTP/2 support alone is not proof of such an error.

**Exercise:** Study the [Academy advanced request smuggling page][L4]. Compare an HTTP/2 message with its HTTP/1.1 representation. Identify which component chooses the upstream length.

**Remember:** Test the architecture, not just the protocol shown in Burp.

## 08 — HTTP/3 and protocol transitions

### 8.1 HTTP/3 downgrade (2026 case study)

HTTP/3 uses QUIC streams. A proxy can still convert an HTTP/3 request into HTTP/1.1 for an upstream server. The message must remain valid across the conversion.

```mermaid
flowchart LR
    A[HTTP/3 client] --> B[Gateway]
    B --> C[HTTP/1.1 upstream]
    B -.-> D[Validate stream end and content length]
```

**Verified case study:** Envoy advisory CVE-2026-48743 describes a mismatch during HTTP/3-to-HTTP/1 conversion involving a request whose stream ends with headers while its declared length is nonzero. [R10] The advisory is version-specific, not evidence that all HTTP/3 services are vulnerable. Check the vendor's current affected and fixed versions.

### 8.2 Protocol upgrade and CONNECT

A protocol transition changes how the bytes after a request are understood. For example, a successful CONNECT can establish a tunnel. An Upgrade may switch to another protocol. H2C means cleartext HTTP/2; an unauthorized upgrade may be a separate access-control issue, not necessarily a desync.

```mermaid
flowchart TD
    A[HTTP/1.1 connection] --> B[Transition requested]
    B --> C{Transition accepted?}
    C -->|Yes| D[Use agreed new protocol]
    C -->|No| E[Handle remaining bytes as specified]
    E --> F[Close if state is unsafe]
```

**Modern standards:** RFC 9931 (March 2026) discusses risks when data for a new protocol is sent before a transition is confirmed. It adds requirements intended to avoid interpretation of data in the wrong protocol context. [R9]

**Secure:** Track the protocol state explicitly. Handle rejected transitions according to the standard and avoid uncertain connection reuse.

**Exercise:** Read the RFC introduction and the Envoy advisory. In a diagram, identify the boundary where the source and destination disagree. No live service testing is needed for this exercise.

## 09 — Browser and pause-based desync

**Browser-powered desync** is a family of techniques that can be triggered through browser-compatible requests. **Client-side desync (CSD)** affects the connection between the browser and the server, so a traditional two-server proxy chain is not always necessary.

```mermaid
flowchart LR
    A[Browser] --> B[Reused connection]
    B --> C[HTTP server]
    C -.-> D[Unexpected unread data]
    D -.-> B
```

A pause-based desync involves timing and incomplete request handling. Some servers may respond or change state while a request is incomplete. A delay by itself proves nothing.

Connection-state bugs can also occur when software incorrectly treats a new request as if it has the same identity, host or permissions as a previous request on a reused connection. This is a related class, but it does not always involve message-length disagreement.

**Secure:** Each request is authorized independently. The server handles unfinished messages safely, and a browser or proxy never receives a response belonging to a different request.

**Authorized practice:** [Client-side desync lab][L5] and [Pause-based desync lab][L6]. Use only the assigned training instance. Record whether the issue is browser-to-server or proxy-to-back-end. Do not test with other people's browsers.

**Remember:** A browser-compatible attack and a classic server-to-server desync have different prerequisites.

## 10 — HTTP request tunnelling

Request tunnelling is related to smuggling, but it does not always need a later victim request on a shared back-end connection. A front-end and back-end may disagree about the requests contained in a single exchange.

```mermaid
flowchart TD
    A[Client request] --> B[Front-end sees one exchange]
    B --> C[Back-end sees extra HTTP structure]
    C --> D[Response handling]
    D --> E[Possible unexpected response data]
```

**Visible tunnelling:** Extra back-end response data is observable through the front-end.

**Blind tunnelling:** The extra response is not directly visible. Evidence may require controlled back-end logs or other independent observation. Lack of a visible response is not proof that the extra operation happened.

**Secure:** The front-end and back-end preserve one consistent HTTP exchange; unauthorized operations remain blocked at the application.

**Exercise:** Read [Academy request tunnelling][L7]. Compare tunnelling with classic desync. Explain why disabling connection reuse can reduce some desync risks without necessarily eliminating tunnelling.

## 11 — SSRF via alternative protocols

### What is it?

SSRF (Server-Side Request Forgery) occurs when user input makes a server access a resource or perform a request outside the allowed boundary. A URL fetcher may support more than HTTP and HTTPS. Some handlers can transmit other types of protocol data.

This is often called **cross-protocol request injection** or informally **protocol smuggling**. It is not automatically classic HTTP request smuggling (CWE-444). SSRF is normally CWE-918; local file disclosure can need a different classification.

```mermaid
flowchart TD
    A[User-controlled URL] --> B[Server-side URL fetcher]
    B --> C{Scheme handler}
    C --> D[HTTP or HTTPS: web request]
    C --> E[Gopher: protocol data]
    C --> F[File: local file access]
    D --> G[Destination policy]
    E --> G
    F --> G
```

### 11.1 Original HTB example — Gopher

The following URL was supplied in your original note. It is a historical training-lab example, preserved here for reference. It was decoded offline; the lab was not contacted or executed for this playbook.

```text
gopher://dateserver.htb:80/_POST%20/admin.php%20HTTP%2F1.1%0D%0AHost:%20dateserver.htb%0D%0AContent-Length:%2013%0D%0AContent-Type:%20application/x-www-form-urlencoded%0D%0A%0D%0Aadminpw%3Dadmin
```

Decoded HTTP request in Burp raw format:

```http
POST /admin.php HTTP/1.1
Host: dateserver.htb
Content-Length: 13
Content-Type: application/x-www-form-urlencoded

adminpw=admin
```

- The `/_` part belongs to the Gopher URL representation; it is not the HTTP request line.
- `%0D%0A` represents CRLF; two CRLFs mark the end of the headers.
- `adminpw` (7) + `=` (1) + `admin` (5) = 13 body bytes.
- The actual emitted data depends on the URL client's Gopher implementation, including any additional terminator bytes.

### 11.2 Can it actually work?

Yes, in some environments. The server-side fetcher must allow the scheme, support it at runtime, and be able to reach the relevant resource. The destination must understand the emitted data. An unauthorized operation or disclosure must actually occur for a security finding.

| Scheme | What it may access, when supported |
|---|---|
| `http://`, `https://` | Web services |
| `gopher://` | Network protocol data |
| `file://` | Files readable by the fetching process |
| `dict://` | DICT service |
| `ftp://`, `tftp://` | File transfer services |
| `ldap://` | Directory service |

A library may support a scheme but disable it in a particular build or configuration. `file://` accesses local files rather than sending a network request. See curl documentation and the SSRF prevention reference in Chapter 17.

**Secure:** Allow only approved schemes and destinations. Apply policy after redirects, control outgoing network access and enforce authorization on internal services.

**Vulnerable:** The fetcher performs a forbidden operation or accesses a resource that should not be available to the caller.

**Offline exercise:** Count the supplied body's bytes with `len(b'adminpw=admin')`; expected 13. Decode the URL text in an offline decoder, without opening the URL, and compare the result to the Burp-format request.

**Remember:** A Gopher-delivered HTTP request can be valid and still not be HTTP desync. A callback alone does not prove privileged access or local file disclosure.

## 12 — Response queue poisoning and impact

A proxy expects responses in an order that matches its requests. A request boundary bug can break that relationship. This is called **response queue poisoning (RQP)**.

```mermaid
flowchart TD
    A[Request A] --> C[Expected response A]
    B[Request B] --> D[Expected response B]
    E[Boundary or response-state error] --> F[Response association may become wrong]
    F --> G[Confidentiality or integrity risk]
```

| Impact | Meaning | Evidence needed in a controlled lab |
|---|---|---|
| Access-control bypass | Forbidden route or action becomes reachable | Own test role and a protected dummy resource |
| Response/session mix-up | Response goes to the wrong request or user | Two controlled identities and unique dummy markers |
| Cache poisoning | Wrong content is stored and served for a cache key | Isolated cache and a harmless unique marker |
| Cache deception | Private content becomes incorrectly cacheable | Dummy private data in a controlled cache |
| XSS or SSRF chain | Desync enables another vulnerability | Evidence for every link; no real victim data |

These outcomes are possible, not guaranteed. Even a confirmed desync may have limited impact depending on the architecture.

**Secure:** Keep response ordering, connection state and cache keys correct; enforce authorization at the resource rather than relying only on the front-end.

**Exercise:** Write a table of request IDs and response IDs for two test users. Explain how you would recognize a wrong association using dummy data only.

## 13 — Detection and false positives

### 13.1 Evidence ladder

```mermaid
flowchart TD
    A[Confirm authorized scope] --> B[Record normal baseline]
    B --> C[Observe anomaly in controlled lab]
    C --> D{Reproducible?}
    D -->|No| E[Stop or hold]
    D -->|Yes| F[Compare parser or connection evidence]
    F --> G{Boundary mismatch demonstrated?}
    G -->|No| H[Candidate only]
    G -->|Yes| I[Validate harmless impact]
    I --> J[Document exact evidence]
```

A **baseline** is normal behavior before a test. A **differential** is an observed change between controlled cases. **OOB** (out-of-band) evidence is observed through a separate channel, such as an owned test listener or server log.

| Method from the original note | What it tells you |
|---|---|
| Timing-based detection | An unusual delay may show a parser waiting for more data |
| Differential response | The response changes between controlled cases |
| Harmless confirmation | A dummy resource or marker shows the boundary effect |
| OOB evidence for JSON/CRLF | A controlled destination or log records outbound behavior |

Some classic follow-up tests need the same connection. However, not every technique needs that condition: timing, tunnelling and application-layer injection have different evidence requirements. A single client connection also does not guarantee the same upstream connection.

### 13.2 Modern parser-discrepancy detection (2025)

The 2025 research describes comparing how headers are recognized at different layers. A field may be visible to one parser and hidden from another (V-H or H-V). Record where the difference occurs. A status code by itself does not identify a parser or a smuggling class. [R5]

### 13.3 Common false positives

| Observation | Alternative explanation |
|---|---|
| Timeout | Network delay, overload, rate limit, normal incomplete message timeout |
| Two responses | Normal HTTP pipelining or informational response |
| Unexpected 400 | Ordinary rejection of invalid syntax |
| Different response across requests | Cache, authentication, routing or application state |
| Burp result differs from raw bytes | Client normalization or auto Content-Length updates |
| OOB callback | Ordinary server fetch, no protected boundary crossed |
| Scanner alert | Tool heuristic; not independent proof |

**Pipelining:** A client can send multiple complete HTTP requests on one connection. Multiple responses are expected in that case. The 2025 paper [R6] explains why it matters to distinguish this from desync, and also why dismissing every two-response result as pipelining can miss real bugs.

**Evidence checklist:** Record the exact protocol version, client and upstream connection IDs where available, raw bytes, baseline response, test response, server logs in your lab, and what each alternative explanation would predict.

**Stop condition:** If you cannot reproduce the boundary failure or identify a realistic protected resource, keep it as an observation. Do not promote it to a finding.

## 14 — AI-assisted and experimental research

### 14.1 What changed in 2026?

PortSwigger's August 2026 HTTP Terminator research reports AI-assisted discovery of new desync triggers and patterns. The authors distinguish demonstrated results from an idea called response forking that they could not establish in the wild. Human validation was important to the discovery of shared-parser confusion. [R11]

| Research topic | Status in the published work |
|---|---|
| New desync triggers | Reported demonstrated |
| Dual-matching CL headers | Reported demonstrated pattern |
| Dangling-byte technique | Reported demonstrated |
| Shared-parser confusion | Proposed with AI; validated by human researcher |
| Response forking | Evidence reported; real-world proof not established |

Shared-parser confusion means code intended for response parsing is also applied to requests, potentially creating unexpected semantics. These are research reading topics, not universal test signatures. The published work does not establish that every parser is affected.

### 14.2 Use AI as a reviewer, not as proof

```mermaid
flowchart TD
    A[Human defines authorized scope] --> B[AI summarizes source and standards]
    B --> C[Human reviews assumptions]
    C --> D[Isolated local regression tests]
    D --> E[Compare results and logs]
    E --> F{Evidence supports claim?}
    F -->|No| G[Reject or hold]
    F -->|Yes| H[Human validates and documents]
```

Practical workflow:

1. Give AI only the allowed source code, protocol documentation and sanitized lab traffic.
2. Ask it to explain the parser's body-length decisions and identify unknowns.
3. Ask for defensive regression tests and a baseline for a local environment.
4. Run controlled tests yourself. Record the actual outputs; never accept invented results.
5. Ask a second reviewer to challenge the finding and alternative explanations.
6. Require a real boundary failure and meaningful impact before promoting a candidate.

Example prompt for reviewing your own lab source:

```text
Review this local HTTP parser and its tests.
Explain in simple English how it decides when a request ends.
List assumptions, standards requirements, and missing regression tests.
Separate source evidence from hypotheses.
Do not contact any external service or use real user data.
```

**Remember:** AI can help organize evidence and reason about code, but does not replace authorization, controlled testing or human verification.

## 15 — Practical learning and verification

### 15.1 Suggested learning order

| Stage | Topics | Finish when you can explain… |
|---|---|---|
| 1 | Chapters 01–03 | Bytes, framing, and the two parsers |
| 2 | Chapters 04–05 | Injection versus length disagreement |
| 3 | Chapters 06–09 | Early responses, versions, connection state |
| 4 | Chapters 10–12 | Tunnelling, SSRF and real impact |
| 5 | Chapters 13–16 | False positives, evidence, reporting |
| 6 | Chapter 17 | How to read original research independently |

### 15.2 Authorized lab practice plan

Use the Python exercises first, then your assigned PortSwigger Web Security Academy lab. The Academy has its own intentionally vulnerable infrastructure. Follow its lab instructions; do not reuse the exercise against unrelated services.

| Practice | Link | Record in your notes |
|---|---|---|
| Basic CL.TE | [Lab][L1] | Which parser decides the end? |
| TE.CL differential | [Lab][L2] | Baseline vs test result |
| CL.0 | [Lab][L3] | Where is the body ignored? |
| Advanced HTTP/2 and 0.CL | [Learning material][L4] | Where does translation occur? |
| Client-side desync | [Lab][L5] | Which connection is affected? |
| Pause-based desync | [Lab][L6] | What does timing prove or not prove? |
| Tunnelling | [Learning material][L7] | How is it different from shared-connection desync? |
| SSRF | [Academy SSRF][L8] | Which access policy is violated? |

### 15.3 Verification checklist

- [ ] Scope and test authorization confirmed; use a private lab where possible.
- [ ] Normal baseline captured; identify method, endpoint, protocol and components.
- [ ] Body bytes counted correctly, including encoding and chunk markers.
- [ ] Client normalization and auto Content-Length updates understood.
- [ ] Appropriate connection behavior verified, not merely assumed.
- [ ] Conflicting CL/TE and normalization behavior understood in the lab.
- [ ] HTTP/2 or HTTP/3 conversion boundary identified when applicable.
- [ ] CRLF, bare LF and JSON decoding paths understood where relevant.
- [ ] Early response, transition and response-order behavior assessed where relevant.
- [ ] Alternative schemes and destination policy evaluated for SSRF.
- [ ] Timing and differential observations checked for false positives.
- [ ] Reproducible evidence of boundary failure and harmless meaningful impact recorded.
- [ ] No third-party traffic or private data affected.
- [ ] Human reviewer challenges the result.

### 15.4 Stop, hold or report

```mermaid
flowchart LR
    A[Observation] --> B{Real boundary violation?}
    B -->|No| C[KILL or HOLD]
    B -->|Yes| D{Meaningful impact and policy eligible?}
    D -->|No| E[HOLD or KILL]
    D -->|Yes| F[Report with evidence]
```

KILL = reject a low-signal or disproved idea. HOLD = a necessary fact is missing. REPORT = confirmed finding with scope, evidence and impact. Do not call a system secure just because one test found nothing.

## 16 — Reporting and defenses

### 16.1 Simple reporting template

```text
Title:
Vulnerability class and root cause:
Authorized scope and environment:
Front-end / back-end / relevant software versions:
HTTP protocol and translation points:
Attacker role and protected resource:
Expected secure behavior:
Observed vulnerable behavior:
Reproduction in controlled environment:
Raw evidence, timestamps and request / connection IDs:
Baseline and negative control:
Alternative explanations checked:
Practical impact and limitations:
Suggested fix:
```

For a framing issue, include the exact bytes and relevant length decisions. For an injection issue, show the source, decoding step and unsafe destination. For SSRF, demonstrate the access-policy violation. Do not submit unrelated impact claims.

### 16.2 Defense summary

| Layer | Defensive practice |
|---|---|
| HTTP/1.1 parsing | Reject ambiguity and invalid framing; follow RFC 9112 |
| Connection management | Correctly handle unread bodies, errors, early responses and response associations |
| HTTP translation | Validate source messages and construct consistent upstream messages |
| Protocol upgrades | Track negotiated state; handle rejected transitions safely |
| Header construction | Reject invalid control bytes; use structured HTTP APIs |
| SSRF fetchers | Restrict schemes, destinations, redirects and network access |
| Application | Enforce authorization at protected resources, not only at the proxy |
| Cache | Prevent private or unexpected responses from being cached incorrectly |

End-to-end HTTP/2 or higher reduces HTTP/1.1-specific framing risks. It does not remove the need for correct parsing and authorization. Disabling back-end connection reuse can reduce some impacts but does not address every vulnerability class.

## 17 — Tools, original research and standards

### Tools

| Tool | Use |
|---|---|
| Burp Suite Repeater | Inspect and compare authorized lab requests and responses; understand its normalization settings |
| HTTP Request Smuggler | PortSwigger's extension for desync detection; alerts need verification |
| Turbo Intruder | Controlled lab timing experiments; use conservative limits |
| smuggler.py (defparam) | Existing standalone tool from original playbook; review behavior before use |
| Python 3 | Offline byte counting and defensive parser tests |
| Wireshark or local logs | Observe exact bytes and connection state in your own lab |
| Burp Collaborator or owned listener | OOB observation within scope; never treat a callback alone as proof |
| Obsidian | Render Mermaid diagrams and read Markdown |

### Original research reading list

- **[R1] 2019 —** [HTTP Desync Attacks: Request Smuggling Reborn](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn). Classic framing and differential evidence.
- **[R2] 2021 —** [HTTP/2: The Sequel is Always Worse](https://portswigger.net/research/http2). Protocol translation and advanced desync.
- **[R3] 2022 —** [Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks). CL.0, CSD, browser and pause-based behavior.
- **[R4] Ongoing —** [PortSwigger request smuggling research index](https://portswigger.net/research/request-smuggling). Research papers and learning material.
- **[R5] 6 August 2025 —** [HTTP/1.1 Must Die: The Desync Endgame](https://portswigger.net/research/http1-must-die). Parser discrepancies, 0.CL, early responses, double desync and Expect handling.
- **[R6] 19 August 2025 —** [How to Distinguish HTTP Pipelining from Request Smuggling](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling). False-positive reasoning.
- **[R7] 2026 —** [Conquering the 0.CL Challenge](https://portswigger.net/blog/http-1-1-must-die-conquering-the-0-cl-challenge). Controlled learning material related to 2025 research.
- **[R8] 5 August 2026 —** [CRLF-Powered Desync Attacks: Beheading HTTP Streams](https://portswigger.net/research/crlf-powered-desync-attacks). Updated November 2026; header injection and desync.
- **[R9] March 2026 —** [RFC 9931: Security Considerations for Optimistic Protocol Transitions in HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9931.html).
- **[R10] 2026 —** [Envoy advisory CVE-2026-48743](https://github.com/envoyproxy/envoy/security/advisories/GHSA-8phg-2h2q-jgxf). Specific HTTP/3-to-HTTP/1 case.
- **[R11] 5 August 2026 —** [Can AI Do Novel Security Research? Meet the HTTP Terminator](https://portswigger.net/research/can-ai-do-novel-security-research). AI-assisted discoveries and limitations.

### Standards and defensive references

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112), especially sections 2.2, 6.3 and 11.2.
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [OWASP HTTP Request Smuggling](https://owasp.org/www-community/attacks/HTTP_Request_Smuggling)
- [OWASP CRLF Injection](https://owasp.org/www-community/vulnerabilities/CRLF_Injection)
- [OWASP HTTP Request Smuggling Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-444 — HTTP Request/Response Smuggling](https://cwe.mitre.org/data/definitions/444.html)
- [CWE-113 — CRLF in HTTP Headers](https://cwe.mitre.org/data/definitions/113.html)
- [CWE-918 — SSRF](https://cwe.mitre.org/data/definitions/918.html)
- [curl manual — supported protocols](https://curl.se/docs/manpage.html)
- [HTTP Request Smuggler extension](https://portswigger.net/bappstore/aaaa60ef945341e8a450217a54a11646)
- [Web Security Academy — request smuggling](https://portswigger.net/web-security/request-smuggling)

[L1]: https://portswigger.net/web-security/request-smuggling/lab-basic-cl-te
[L2]: https://portswigger.net/web-security/request-smuggling/finding/lab-confirming-te-cl-via-differential-responses
[L3]: https://portswigger.net/web-security/request-smuggling/browser/cl-0/lab-cl-0-request-smuggling
[L4]: https://portswigger.net/web-security/request-smuggling/advanced
[L5]: https://portswigger.net/web-security/request-smuggling/browser/client-side-desync/lab-client-side-desync
[L6]: https://portswigger.net/web-security/request-smuggling/browser/pause-based-desync/lab-server-side-pause-based-request-smuggling
[L7]: https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling
[L8]: https://portswigger.net/web-security/ssrf

---

### Revision notes and limitations

- Source: `http_request_smuggling_playbook_updated.md`, including its original Gopher/HTB example. All its major technical topics remain represented; the chapter structure and wording were reorganized. It is not a line-by-line copy. The advanced original retains its detailed probe examples.
- New research was added from the linked public papers, standards and advisory. The descriptions are simplified summaries, not quotations or claims that these techniques work on every target.
- The lab exercises in this version use offline models and links to authorized training material. No network tests against HTB, Academy instances or external systems were performed for this document. The models are not real HTTP parser implementations.
- Mermaid diagrams require a compatible viewer. The Markdown includes readable text alternatives and examples.

**Final takeaway:** Understand the protocol, find the disagreement, verify the real boundary failure, and prove meaningful impact in an authorized environment. Never confuse a strange response with a confirmed vulnerability.
