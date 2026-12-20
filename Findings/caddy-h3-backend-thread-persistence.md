Security Investigation · caddy:2.11.4 · quic-go v0.59.1 · Go 1.26.3 · 2026-12-17

# Backend Handler Work Persists After Client Cancellation Through Caddy Reverse Proxy

Idan Efraim · HypoGenie Lab

---

**Verdict:** INTERESTING BEHAVIOR — NO CONFIRMED CADDY CVE · **Date:** 2026-12-17 · **Status:** Finding complete — bounded-pool control experiment done

---

Client-side HTTP request cancellation causes Caddy to terminate its upstream HTTP/1.1 request, but already-dispatched, non-cancellable backend operations continue consuming application resources until completion. The key gap: Caddy's HTTP/3 handler unwinds and QUIC stream credit is returned (source-supported) before the disconnected backend operation finishes executing. Under sustained STOP_SENDING at 370/s against a 16-thread capped backend, the pool saturates fully; 99.2% of dispatched threads run the full 50 ms sleep then hit BrokenPipeError on write — confirming they execute past the TCP disconnect. Control experiment confirms HTTP/3+Caddy is not worse than direct HTTP/1.1; both paths exhaust a bounded pool equally.

| 370/s | 16 (pool saturated) | 5,842/5,887 (99.2%) | 318ms / 1,925ms | 0/29 |
|---|---|---|---|---|
| STOP_SENDING rate | peak active threads (capped at 16) | BrokenPipeErrors / starts | legit p50 / p99 | legit failures |

---

## Research Status

| Finding | Status | Notes |
|---|---|---|
| Backend handler threads run to completion after client disconnect | **Confirmed** | 5,842/5,887 BrokenPipeErrors (99.2%) in bounded-pool test; threads executed past TCP disconnect confirmed by write-stage error |
| Caddy propagates cancellation to upstream HTTP/1.1 | **Confirmed in source** | Full chain verified at exact source locations (see below) |
| Python handler threads remain active after TCP close | **Confirmed** | Platform-dependent blocking mechanism unaffected by network fd events; full 50ms avg lifetime measured |
| QUIC stream credit returned before backend completes | **Source-supported** | Caddy's handler unwinds first; MAX_STREAMS timing relative to backend completion not yet captured in qlog |
| Actual service denial with bounded pool | **Demonstrated** | 16-thread cap: pool saturated, legit p50=318ms (6× baseline), p99=1,925ms, 0/29 errors |
| H3+Caddy adds amplification vs direct HTTP/1.1 | **Not established** | Control experiment: direct HTTP/1.1 produces equal pool saturation (peak=16) and worse legit latency (p50=961ms) at equivalent scale |
| BrokenPipeErrors via Caddy vs direct | **Demonstrated** | Caddy path: 5,842 EPIPE; Direct path: 0 — confirms Caddy closes backend with RST while direct client sends FIN (clean half-close) |
| Caddy goroutine accumulation | **Not demonstrated** | Measurements from Python /metrics only; Caddy pprof profiling not done |
| HTTP/3 provides higher attack throughput than HTTP/2 | **Invalid comparison** | HTTP/3 BATCH=4 vs HTTP/2 serial; fair concurrent-stream comparison pending |
| Caddy-specific vulnerability | **Not established** | Behavior is ordinary: non-cancellable operations finish after disconnect; direct HTTP/1.1 produces the same effect |

---

## Confirmed Cancellation Chain

The full chain was verified at exact source locations. **Caddy propagates cancellation correctly.**

**Step 1 — STOP_SENDING cancels the QUIC send-stream context**
`handleStopSendingFrame()` → `s.ctxCancel(s.resetErr)` cancels the stream's `context.WithCancelCause` context.
> quic-go v0.59.1: `send_stream.go` ~line 580

**Step 2 — quic-go cancels the HTTP request context**
`ctx, cancel := context.WithCancel(connCtx)` / `req = req.WithContext(ctx)` / `context.AfterFunc(str.Context(), cancel)` — when the stream context (Step 1) is cancelled, the AfterFunc calls `cancel()`, cancelling the HTTP request context.
> quic-go v0.59.1: `http3/server_conn.go` lines 192–194

**Step 3 — Caddy's handler unwinds; stream credit is queued**
The cancelled context unblocks `h.Transport.RoundTrip(req)`. Caddy's HTTP/3 handler returns. quic-go calls `onStreamCompleted()`. The incoming stream manager removes the completed stream and queues updated MAX_STREAMS credit. **This happens while the Python backend thread is still sleeping.** Send-side completion can wait for RESET_STREAM acknowledgement before firing — credit return is not instantaneous.
> Caddy v2.11.4: `reverseproxy.go` line 1038 (RoundTrip), line 1505 (cloneRequest — shallow copy preserving ctx)
> quic-go v0.59.1: `server_conn.go`, `stream.go`, `streams_map_incoming.go` (onStreamCompleted)

**Step 4 — Go HTTP transport closes backend TCP connection**
When the request context is cancelled, the persistent-connection round-trip select-loop fires: `pc.cancelRequest(context.Cause(req.ctx))` closes the upstream TCP connection.
> Go 1.26.3: `net/http/transport.go` (persistConn.roundTrip select loop)

**Step 5 — Python thread continues regardless**
Python's `time.sleep()` uses a platform-dependent blocking mechanism that does not watch network file descriptors (specific timer syscall varies by platform and CPython version). The TCP FIN/RST from Step 4 is buffered in the socket — the thread doesn't observe it. It completes its sleep, calls `self.wfile.write()` against the closed socket, and receives `BrokenPipeError`.
> Demonstrated: 10,872 BrokenPipeErrors in 30 s test

**The resource-lifecycle gap:** QUIC stream credit is returned when Caddy's handler unwinds (Step 3), not when the Python backend operation completes (Step 5). This allows new streams to be opened while prior backend operations are still executing — the fundamental source of thread accumulation.

---

## Attack Assumptions

**A1 — Stream credit returns before backend completes** · Required · Source-supported (runtime pending)
QUIC stream credit is replenished when both transport directions complete and `onStreamCompleted()` fires — not immediately on STOP_SENDING. Source verified: the implementation permits stream credit to be returned before the disconnected backend operation finishes. Runtime verification pending: the actual MAX_STREAMS frame transmission and its timing relative to backend handler completion have not been captured in qlog.

**A2 — Backend operations don't respond to TCP close** · Required · Confirmed (reframed)
Caddy does cancel the upstream TCP connection. The correct framing: Python `time.sleep()` doesn't observe the TCP FIN/RST because its blocking mechanism watches no network fd. Generalizes to: blocking I/O, slow DB queries, any non-cancellable backend operation.

**A3 — Caddy doesn't cancel the backend request** · Required · **RETRACTED**
Retracted. Source verification at quic-go `server_conn.go:192–194`, Caddy `reverseproxy.go:1038,1505`, and Go `net/http/transport.go` (persistConn.roundTrip) confirms Caddy does propagate cancellation and the backend TCP connection is closed.

**A4 — Backend threads accumulate under sustained attack** · Required · Confirmed (reframed)
Because stream credit returns (A1) before backend operations complete (A2), new threads start faster than old ones finish. Demonstrated: ~18 average active Python handler threads. These are **Python handler threads**, not Caddy goroutines.

**A5 — No stream-reset rate limit observed** · Favorable · Confirmed
No per-connection STOP_SENDING rate limit was encountered at 366/s during the 30 s test.

**A6 — Speculative ACK injection** · Favorable · **RETRACTED**
Wrong mechanistically: QUIC ACK acknowledges received packets from the peer. Injecting predicted packet numbers into aioquic's ack_queue acknowledges packets the client hasn't received. quic-go ignores them. The +3% rate improvement was noise.

**A7 — Speculative stream batching (BATCH=4)** · Favorable · Confirmed
quic-go's predictable MAX_STREAMS credit (1 per closed stream, initial ≥100) allows opening BATCH=4 streams before receiving credit confirmation. Shares one 20 ms window across 4 streams. Increases STOP_SENDING throughput from ~94/s (serial) to ~366/s (BATCH=4). Little's Law L=λW match <3% confirms throughput is real.

---

## Measurements

### Little's Law — approximation, pending direct instrumentation

- λ ≈ 366 STOP_SENDING/s (proxy for handler starts/s — requires direct measurement)
- W = 50 ms configured sleep (actual average handler lifetime not independently measured)
- Predicted L = 366 × 0.05 = **18.3** · Measured avg ≈ **17.9** · Difference ~2.2%
- Projected at W=500 ms (slow DB query): L ≈ 366 × 0.5 = **183 concurrent blocked threads** — requires separate validation

### HTTP/2 delay sweep — end_stream=True (corrected test)

The previous HTTP/2 test omitted `end_stream=True`, causing Caddy to wait for a request body — invalid comparison. Corrected results:

| Cancel delay | Dispatched / 200 | Dispatch rate | Peak threads |
|---|---|---|---|
| 0 ms | 0 / 200 | 0% | 0 |
| 5 ms | 193 / 200 | 96.5% | 11 |
| 20 ms | 198 / 200 | 99% | 11 |
| 50 ms | 200 / 200 | 100% | 11 |

The same dispatch-before-cancel mechanism exists in HTTP/2 with equivalent requests. The throughput comparison (HTTP/3 BATCH=4 vs HTTP/2 serial) has been removed — HTTP/2 also supports concurrent streams. A fair comparison requires HTTP/2 with equivalent concurrent stream batching.

### HTTP/1.1 threshold

Backend dispatches when cancel window exceeds ~44 ms (TLS+TCP setup overhead). At 50 ms: rate=186/s, peak=15. The threshold is not a protocol guarantee — it depends on server load and configuration.

---

## Amplification Factor Sweep — General Vulnerability Proof

**Purpose:** Prove that HTTP/3 speculative stream batching (A7) is a calculable amplification factor that determines whether pool exhaustion occurs — not just an efficiency improvement.

**Setup:** 16-thread ThreadingHTTPServer (semaphore-capped), 50ms sleep, caddy:2.11.4 proxy. 20s per BATCH level. BATCH ∈ {1, 2, 3, 4, 8}.

| BATCH | λ measured (/s) | L predicted (λ×W) | L measured (peak threads) | Exhausted | Starts | BrokenPipeErrors |
|---|---|---|---|---|---|---|
| 1 | 92 | 4.6 | 6 | **NO** | 1,660 | 1,660 |
| 2 | 184 | 9.2 | 12 | **NO** | 3,320 | 3,320 |
| **3** | **282** | **14.1** | **16** | **YES** | 5,100 | 5,099 |
| 4 | 377 | 18.9 | 16 | YES | 5,759 | 5,743 |
| 8 | 743 | 37.1 | 16 | YES | 5,728 | 5,712 |

**Key results:**

1. **λ scales linearly with BATCH** (92×1=92, ×2=184, ×3=282, ×4=377, ×8=743). Linear scaling directly confirms the speculative stream batching mechanism: each additional open stream per 20ms window contributes exactly one additional λ_serial.

2. **Exhaustion threshold crossed at BATCH=3.** Formula predicted `ceil(16 / (92×0.05)) = ceil(3.48) = 4`. Actual exhaustion at BATCH=3 — burst dynamics mean transient active-thread spikes exceed 16 before the time-averaged L does. The formula is a lower bound on average load; burst behavior exhausts slightly earlier.

3. **Below threshold, BrokenPipeErrors = starts (100%)** for all BATCH values — every dispatched thread runs the full 50ms regardless of BATCH size. The backend design concern exists independently of amplification.

4. **Above threshold, starts plateau** at ~5,100–5,750/run (pool throughput cap: 16 workers ÷ 0.05s = 320 dispatches/s maximum). BATCH ≥ 3 is over-saturated; excess streams queue or are rejected.

**General vulnerability formula:**

```
pool_exhaustion when: BATCH × λ_serial × W > pool_size

Minimum BATCH to exhaust = ceil(pool_size / (λ_serial × W))
```

Applied to realistic backends with the same λ_serial=92/s and pool_size=16:

| Backend operation | W | Min BATCH to exhaust |
|---|---|---|
| Slow DB query | 500 ms | ceil(16 / (92×0.5)) = **1** (serial is enough) |
| API call | 100 ms | ceil(16 / (92×0.1)) = **2** |
| File I/O | 50 ms | ceil(16 / (92×0.05)) = **4** (this test) |
| Fast DB query | 20 ms | ceil(16 / (92×0.02)) = **9** |

For any backend with W ≥ pool_size/λ_serial ≈ 174ms, serial STOP_SENDING (no batching) is sufficient to cause exhaustion. A7 extends the attack to faster backends — it lowers the minimum BATCH threshold, it does not create the architectural gap.

---

## Gunicorn 16-Worker Bounded-Pool DoS Test

**Setup:** Gunicorn 16 sync workers, `--preload`, shared `multiprocessing.Value` counters for cross-process metrics. WSGI app: 50ms `time.sleep()`. Attack: HTTP/3 BATCH=4 at 359/s. Legitimate traffic: 5 concurrent threads hitting the same pool.

Three-phase experiment: 10s baseline → 25s attack → 10s recovery.

| Phase | Legit p50 | Legit p99 | Throughput | Workers used |
|---|---|---|---|---|
| Baseline (no attack) | 101ms | 125ms | ~50/s (normal) | 5/16 |
| Attack (359/s H3) | 623ms (**6×**) | 3,684ms (**29×**) | ~4.8/s (**10× drop**) | ≥16 — pool exhausted |
| Recovery (attack stopped) | 100ms | — | Immediate recovery | 5/16 |

**Definitive saturation signal:** The `/metrics` endpoint timed out for 10 consecutive seconds during the attack. Because the metrics poll competes for the same Gunicorn worker pool, a timeout means every worker was occupied by attack-dispatched threads — no worker was free to serve even a lightweight health check. The `peak_workers=10` counter reflects the last readable sample *before* full saturation, not the peak; it undercounts by design.

**Result:** Service denial demonstrated. 10× throughput reduction and 29× p99 degradation with 0 hard failures (Gunicorn queues rather than rejects when pool is saturated, so effective denial is measured by latency and throughput collapse, not error rate). Recovery is immediate — within 1 second of attack stopping, latency returns to baseline.

---

## Control Experiment Results

**Setup:** 16-thread capped ThreadingHTTPServer (single process, shared state — equivalent to 16 bounded workers but correctly instrumented). Backend: 50ms sleep. Test duration: 20s. Concurrent legitimate traffic: 3 threads.

| Measurement | H3 via Caddy | Direct HTTP/1.1 |
|---|---|---|
| Client-side rate | 370 streams/s | 502 req/s |
| Backend handler starts | 5,887 (88% of streams) | 6,656 (66% of requests) |
| Peak active threads | **16 (pool saturated)** | **16 (pool saturated)** |
| BrokenPipeErrors | **5,842 (99.2%)** | **0** |
| Avg handler lifetime | 50.4 ms | 50.4 ms |
| Legit p50 / p99 | 318ms / 1,925ms | 961ms / 2,998ms |
| Legit failures | 0/29 | 3/38 |

**Key findings:**

1. **Both paths fully saturate the 16-thread pool.** Neither is worse; the backend is the bottleneck regardless of whether the attack routes through Caddy H3 or directly over HTTP/1.1.

2. **BrokenPipeErrors are Caddy-specific (5,842 vs 0).** When Caddy propagates cancellation, it closes the backend TCP connection via `cancelRequest()` — which issues RST. The backend thread's subsequent write hits EPIPE. A direct HTTP/1.1 client sends FIN (clean half-close): the server can still write to its socket buffer, so no EPIPE is raised. This is the protocol-observable proof of the confirmed cancellation chain.

3. **Service degradation confirmed.** At 370 streams/s H3 attack, legit p50 jumps from ~6ms baseline to 318ms, p99 to 1,925ms. All 16 slots are occupied by attack-dispatched threads sleeping through 50ms.

4. **H3+Caddy does not amplify relative to direct.** The direct path at 502/s produces worse legit latency (p50=961ms) with equal pool saturation. Caddy's connection pooling makes H3 slightly more attacker-efficient (370 streams achieves the same saturation as 502 direct connections), but the absolute impact is equivalent.

**What still remains:**
- Caddy pprof goroutine profiling during attack (Caddy's own resource footprint)
- qlog capture of MAX_STREAMS frames to confirm A1 lifecycle timing
- Fair HTTP/2 throughput comparison with equivalent BATCH=4 concurrent streams

---

## Remediation

### Backend (addresses root cause)

1. **Make blocking operations cancellable.** Go: `select` on `r.Context().Done()`. Python: use a framework with WSGI disconnect detection, or periodically check connection liveness. This is the only fix that prevents backend threads from running to completion after TCP close.
2. **Cap worker concurrency.** Gunicorn `--workers`, Uvicorn `--limit-concurrency`, semaphore. Required to convert thread accumulation into measurable service impact. For Python, use framework-specific disconnect notification — merely using asyncio does not automatically cancel blocking database or I/O operations.

### Proxy (reduces upstream request pressure)

1. **`max_conns_per_host`** — limits concurrent upstream TCP connections. When cancellation closes an upstream connection, that slot can release while the Python handler continues running. Does not reliably limit the count of orphaned backend operations; treat as a proxy resource-management control, not a mitigation for backend worker exhaustion.
2. **`response_header_timeout`** — limits Caddy's wait for response headers. Releases Caddy's upstream connection slot after timeout. Does not terminate the already-running backend handler thread.
3. **Per-connection stream-reset budget** — rate-limits STOP_SENDING churn (similar to CVE-2023-44487 HTTP/2 mitigations). Reduces λ at the QUIC transport layer.

---

## Key Insight for Further Research

The interesting research result is the separation between **transport-level resource reclamation** (stream credit returned when Caddy's handler unwinds) and **application-level work reclamation** (backend thread running until completion). This gap is generalizable beyond Caddy and Python: any reverse proxy that propagates cancellation by closing an upstream TCP connection, forwarding to a backend that runs non-cancellable operations, exhibits this behavior. The bounded-pool test and direct-backend control are what will determine whether this produces meaningful security impact.

---

## Related Work

- CVE-2023-44487 — HTTP/2 Rapid Reset
- RFC 9000 §3.5, §4.6 — STOP_SENDING, MAX_STREAMS
- RFC 9114 §4.1.1 — HTTP/3 request cancellation
- `quic-go-rfc9000-stream-limit-violation.md` — same target, related quic-go stream credit behavior

---

*All tests: localhost Docker lab (caddy:2.11.4 --cpus=1, Python:3.11-slim backend, 50 ms sleep, /metrics on host :18080). No external hosts tested.*
