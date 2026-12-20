Security Investigation · io.netty:netty-codec-http2 · November 2026

# HTTP/2 Rapid Reset DoS Bypass via Connection Cycling in Netty

Idan Efraim · Bar-Ilan University / TAU Deepness Lab

---

**Verdict:** CONFIRMED_DOS · **CVE:** RECOMMENDED (CVE-2023-44487 family) · **Versions confirmed:** 4.1.132.Final, 4.1.136.Final, 4.1.141.Final, 4.2.21 · **Likely affected:** ≥ 4.1.100.Final · **Date:** 2026-11-26

---

Netty's fix for CVE-2023-44487 (introduced in 4.1.100.Final) limits RST_STREAM frames to 200 per connection per 30-second window. The limit is per-connection with no cross-connection shared state. An attacker who opens a new connection after each 200-frame limit gets a fresh counter on every reconnect, achieving the same sustained CPU saturation as the original rapid reset attack. Confirmed CONFIRMED_DOS across all four tested versions spanning both active Netty branches.

| +93.4 pp CPU | 26× latency | 31–78 pp net RST | 4 versions |
|---|---|---|---|
| peak server CPU delta (4.1.141.Final) | 14.9 ms → 386.7 ms (4.1.132.Final) | above TLS reconnect baseline | confirmed across both active branches |

---

## How HypoGenie Found It

The pipeline's initial run (`20261126-152857-832b`) targeted a different hypothesis: zero-length CONTINUATION frames on 4.1.132.Final (CVE-2026-33871 family). That hypothesis was refuted by source analysis — Netty does validate CONTINUATION frames. The pipeline returned a REFUTED verdict on that assumption.

However, the Exploit Planner noted that the patched version still accepts the RST_STREAM attack pattern. The final exploit that was built and executed turned out to use `RST_STREAM` rapid reset (the original CVE-2023-44487 mechanic), not CONTINUATION frames. The pipeline labelled the result `PATCH BYPASS` and returned CONFIRMED_DOS with +87.1 pp CPU delta and 26× latency degradation.

Manual investigation confirmed this was not a pipeline misclassification — it is a genuine bypass: the patch per-connection RST counter resets on every new TCP+TLS connection, leaving the global attack rate unbounded.

Subsequent runs confirmed the same finding on 4.1.136.Final (`20261126-183328-dd09`), 4.1.141.Final (`20261126-185146-ce31`), and 4.2.21 (`20261126-190007-702b`) — the actual latest releases at time of investigation.

---

## What the Bug Is

Netty's CVE-2023-44487 fix introduces `Http2MaxRstFrameDecoder`, which wraps the per-connection frame listener with a rate-limiting decorator. The decorator instantiates an `Http2MaxRstFrameListener` for each connection. That listener holds two fields:

- `receivedRstInWindow` — an integer counter, starts at 0
- `lastRstFrameNano` — a timestamp for the current window

Both fields are instance variables. There is no static shared state, no per-IP map, and no cross-connection accounting anywhere in the class or its caller.

When a client hits the 200-frame limit on one connection, the server sends `GOAWAY(ENHANCE_YOUR_CALM)` and closes that connection. The client opens a new connection. A new `Http2MaxRstFrameDecoder` is constructed, a new `Http2MaxRstFrameListener` is instantiated, and `receivedRstInWindow` is back to 0. The fix fires correctly on every individual connection and has no effect across connections.

---

## How the Attack Works

```python
# Core exploit loop (50 concurrent threads)
while time.time() - start < duration:
    s, c = make_conn(host, port)          # new TLS handshake each cycle
    while True:
        sid = c.get_next_available_stream_id()
        c.send_headers(sid, HEADERS, end_stream=False)
        c.reset_stream(sid)
        s.sendall(c.data_to_send())
        try:
            data = s.recv(65535)
            if data: c.receive_data(data)
        except BlockingIOError: pass
        # ProtocolError → server enforced RST limit → reconnect
        except (ProtocolError, StreamClosedError): break
```

Attack loop per connection:

1. Open TLS + HTTP/2 connection (ALPN `h2`)
2. Send HEADERS + RST_STREAM pairs at socket rate
3. After 200 server-processed frames, server sends `GOAWAY(ENHANCE_YOUR_CALM)` and closes
4. Client reconnects immediately — fresh `Http2MaxRstFrameListener`, fresh counter
5. Repeat indefinitely

The guaranteed server work per cycle is 200 RST_STREAM frames × processing cost. At R connections/second, the guaranteed server-processed RST rate is 200R — unbounded as R grows.

### Why TLS Cost Does Not Prevent It

The design assumption embedded in the per-connection fix: TLS handshakes are expensive enough to naturally rate-limit reconnects. Per-version calibration shows the TLS cost is 5.1–5.9 ms per handshake (0.506–0.595 pp per conn/s). The RST processing overhead is disproportionately higher:

| Version | Conn/s | TLS total (pp) | Net RST (pp) | TLS share |
|---|---|---|---|---|
| 4.1.132.Final | 19 | 11.3 | 75.8 | 13% |
| 4.1.136.Final | 17 | 9.3 | 77.8 | 11% |
| 4.1.141.Final | 51 | 25.8 | 67.6 | 28% |
| 4.2.21 | 80 | 41.0 | 31.2 | 57% |

Even at 80 conn/s (4.2.21), where TLS constitutes 57% of total CPU cost, RST processing adds 31 pp above what the same-rate TLS reconnect flood alone costs. The PING control (same connection rate, PING instead of RST) caused only 43 pp CPU; the RST attack caused 72 pp — a 67% increase above that baseline. The attack is specifically amplified by RST processing, not just connection volume.

---

## Evidence

### 1 — Source Code Analysis

`Http2MaxRstFrameListener.java` (identical in all tested releases):

```java
Http2MaxRstFrameListener(...) {
    // ...
    this.lastRstFrameNano = ticker.nanoTime() - nanosPerWindow; // pre-expired
}

public void onRstStreamRead(...) throws Http2Exception {
    long currentNano = ticker.nanoTime();
    if (currentNano - lastRstFrameNano >= nanosPerWindow) {
        lastRstFrameNano = currentNano;   // new window anchored to this RST
        receivedRstInWindow = 1;
    } else {
        receivedRstInWindow++;
        if (receivedRstInWindow > maxRstFramesPerWindow) {
            throw RST_FRAME_RATE_EXCEEDED; // ENHANCE_YOUR_CALM + HARD_SHUTDOWN
        }
    }
    super.onRstStreamRead(ctx, streamId, errorCode);
}
```

`Http2MaxRstFrameDecoder.frameListener()` calls `new Http2MaxRstFrameListener(...)` on each call — once per connection setup. No shared mutable state exists between instances.

### 2 — CPU Delta and Differential Attribution

All four runs used HypoGenie Phase 2 (differential control comparison) and Phase 3 (cold-restart repeatability):

| Version | CPU Δ | Latency | Net RST pp | Attribution | Phase 3 |
|---|---|---|---|---|---|
| 4.1.132.Final | +87.1 pp | 26× | 75.8 | primary (ratio 0.36) | ✓ |
| 4.1.136.Final | +87.1 pp | 24× | 77.8 | primary (ratio 0.33) | ✓ |
| 4.1.141.Final | +93.4 pp | 7× | 67.6 | primary (ratio 0.39) | ✓ |
| 4.2.21 | +72.2 pp | 6× | 31.2 | secondary (ratio 0.60) | ✓ |

Primary attribution ratio = attack CPU / PING control CPU. Ratios below 0.50 confirm application-layer attribution. For 4.2.21 the primary ratio was 0.60 (ambiguous); secondary confirmation used benign GET at the same connection rate (33.6 pp vs 72.2 pp attack = ratio 0.47, confirmed).

The attack client ran on a separate machine from the server container. All CPU measurements are purely server-side. Connection rates of 17–80 conn/s were sustained from a single source IP (consumer hardware, 50 concurrent threads).

### 3 — RST Frame Count Reconciliation

Client-sent RST frames exceed server-processed frames because the client sends into the TCP send buffer before receiving the server's GOAWAY. The pipeline's `CONNECTIONS_TERMINATED_BY_SERVER` counter confirms the 200-frame limit is correctly enforced per connection:

- 4.1.141.Final Phase 2: 1,518 connections, all 1,518 terminated by server
- 4.2.21 Phase 2: 2,404/2,404 connections terminated by server; 480,800 client-sent frames ÷ 2,404 connections = exactly 200 RST frames per connection

The server-processed count is ≤ 200 per connection in all runs. The fix works correctly per connection; the bypass operates at the connection level.

---

## Why the Fix Was Scoped Per-Connection

Three factors explain the design decision:

**1. The patch targeted the attack as described.** CVE-2023-44487 was documented as a client sending unbounded RST_STREAM frames on a single connection. The fix correctly stops that. Developers saw the problem as "too many RSTs per connection" and scoped the solution accordingly — a reasonable reading of the original CVE.

**2. Cross-connection state is architecturally awkward in Netty.** `Http2MaxRstFrameDecoder` lives inside the per-channel codec pipeline with no access to anything outside its own connection. Per-IP or global tracking requires shared state at the server bootstrap level, coordination across threads, and eviction policy decisions — a significantly larger change with its own complexity and risk surface.

**3. TLS reconnect cost was assumed to be a natural deterrent.** TLS handshakes are expensive, so an attacker hitting the RST limit and immediately reconnecting pays large CPU on their side — or so the reasoning goes. The data shows the deterrent fails: the server pays 31–78 pp net RST overhead above a 9–41 pp TLS baseline, and the attacker's handshake cost is ~5–6 ms per connection.

The core oversight: the patch bounds the attack per unit of connection but leaves the multiplier — the reconnect rate — unbounded.

---

## Recommendation

Report to the Netty security team at `security@netty.io` per the published security policy. A CVE in the CVE-2023-44487 family is appropriate: this is a bypass of the stated fix for a critical vulnerability, confirmed on the current releases of both active branches.

Suggested fix options (at least one required):

1. **Per-IP or global RST rate limit.** Track RST frames across connections from the same remote address using a sliding window. Requires shared state at the channel group or server bootstrap level, injected into `Http2MaxRstFrameDecoder` at construction.

2. **Minimum connection lifetime before RST frames are counted.** Reject RST frames on connections younger than a configurable threshold (e.g. 500 ms), making rapid reconnects immediately visible to the counter.

3. **Per-connection budget reduction with cross-connection accounting.** Track per-source-IP cumulative RST counts and reduce the per-connection budget for sources that repeatedly hit the limit.

Option 1 is the most straightforward and aligns with Netty's existing threat model, which already considers amplification attacks from a single IP.

---

HypoGenie security investigation · runs `20261126-152857-832b` (4.1.132.Final), `20261126-183328-dd09` (4.1.136.Final), `20261126-185146-ce31` (4.1.141.Final), `20261126-190007-702b` (4.2.21)  
CONFIRMED_DOS · CVE recommended (CVE-2023-44487 family)  
io.netty:netty-codec-http2 ≥ 4.1.100.Final · 2026-11-26
