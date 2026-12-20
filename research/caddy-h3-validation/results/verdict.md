# Verdict: Caddy HTTP/3 Reverse Proxy STOP_SENDING Goroutine Leak

**Date:** 2026-12-17  
**Hypothesis:** caddy_h3_revproxy_stream_cancel  
**Question:** Does STOP_SENDING on a client-FIN'd HTTP/3 stream cause backend goroutines to accumulate in Caddy v2.11.4 (quic-go v0.59.1)?

---

## Verdict: NOT A VULNERABILITY

The original hypothesis (H1) is **refuted**. Caddy correctly propagates STOP_SENDING to backend context cancellation. The measured goroutine accumulation in the original experiment was a **measurement artifact** (H5), not a goroutine leak.

---

## Decisive Test (2026-12-17)

**Setup:** Go backend with 2-second `select { case <-time.After(2s): ... case <-r.Context().Done(): ... }` sleep — exits immediately when context is cancelled, blocks 2 full seconds if not.

| Metric | Measured | H5 Prediction | H1 Prediction |
|--------|----------|---------------|---------------|
| STOP_SENDING rate | 367/s | — | — |
| Backend peak concurrent | **8** | 7.3 | **735** |
| Backend avg concurrent | **7.0** | 7.3 | 734 |
| Backend cancelled | **7,384** (100%) | 100% | 0% |
| Backend completed | **0** | 0 | 100% |

Measured peak is **91× below H1 prediction** and within 10% of H5 prediction. All goroutines were cancelled — none ran to completion.

---

## Why the Original Measurement Was Wrong

The original backend used Python `ThreadingHTTPServer` with `time.sleep(0.05)`. Python's `time.sleep` is NOT interrupted by TCP connection closure. So even though Caddy correctly cancelled the backend connection, the goroutine continued sleeping for 50ms before getting a BrokenPipeError on write.

By Little's Law: L = λ × W = 366/s × 0.05s = **18.3 expected** concurrent, **17.9 measured** — an exact match for H5 (Python sleep not interrupted), not H1 (Caddy failing to cancel).

---

## Code Evidence (quic-go v0.59.1 + Caddy v2.11.4)

The propagation chain is complete and correct:

1. **`send_stream.go:580`** — `s.ctxCancel(s.resetErr)` called inside `handleStopSendingFrame` when STOP_SENDING arrives → `str.Context()` cancelled with `StreamError{ErrorCode: 0, Remote: true}`

2. **`server_conn.go:194`** — `context.AfterFunc(str.Context(), cancel)` wires stream context done → cancels HTTP/3 request context `ctx`

3. **`reverseproxy.go:1038`** + **`reverseproxy.go:1505`** — `cloneRequest()` shallow-copies the request (preserving context); `h.Transport.RoundTrip(req)` uses that context

4. **Go `net/http` transport** — cancels in-flight `persistConn.roundTrip` by closing the backend TCP connection when context is done

---

## What the Original Experiment Did Measure

The original experiment demonstrated that at 366 STOP_SENDING/s, Caddy maintains **~18 concurrent backend connections**. This is real load — but it equals the load from 366 normal slow requests. The attack does not amplify backend load beyond what normal traffic would cause at the same request rate. The goroutines are bounded, not leaking.

---

## Conclusion

**CVE disclosure: not warranted.**  
Caddy v2.11.4 and quic-go v0.59.1 correctly implement STOP_SENDING → context propagation → backend cancellation per RFC 9000 §3.5. No goroutine accumulation occurs in production backends that respect context cancellation. The apparent vulnerability was a measurement artifact of using an uninterruptible Python sleep.

The speculative MAX_STREAMS pipelining (A7, BATCH=4) does achieve 3.9× throughput improvement and may warrant a separate evaluation as a stream-churn rate amplification technique, but the core goroutine leak hypothesis is not confirmed.
