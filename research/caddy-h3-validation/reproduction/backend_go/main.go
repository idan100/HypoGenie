package main

import (
	"encoding/json"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

var (
	active int64
	peak   int64
	cancelled int64
	completed int64
)

func handler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/metrics" {
		a := atomic.LoadInt64(&active)
		p := atomic.LoadInt64(&peak)
		ca := atomic.LoadInt64(&cancelled)
		co := atomic.LoadInt64(&completed)
		json.NewEncoder(w).Encode(map[string]int64{
			"active": a, "peak": p, "cancelled": ca, "completed": co,
		})
		return
	}
	if r.URL.Path == "/reset" {
		atomic.StoreInt64(&peak, 0)
		atomic.StoreInt64(&cancelled, 0)
		atomic.StoreInt64(&completed, 0)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	cur := atomic.AddInt64(&active, 1)
	for {
		p := atomic.LoadInt64(&peak)
		if cur <= p || atomic.CompareAndSwapInt64(&peak, p, cur) {
			break
		}
	}
	defer atomic.AddInt64(&active, -1)

	// 2-second sleep that respects context cancellation
	select {
	case <-time.After(2 * time.Second):
		atomic.AddInt64(&completed, 1)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK\n"))
	case <-r.Context().Done():
		atomic.AddInt64(&cancelled, 1)
		// do not write response — connection already closed
	}
}

func main() {
	http.HandleFunc("/", handler)
	log.Println("Go context-aware backend listening on :8080 (2s sleep, context-cancel aware)")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
