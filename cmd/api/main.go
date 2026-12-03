// api is a small HTTP service that runs the same three probes as pqscan
// against one host a visitor names.
//
//	GET /api/check?host=example.com
//	GET /healthz
//
// Environment:
//
//	PORT             listen port (default 8080)
//	ALLOWED_ORIGINS  comma-separated origins for CORS (default "*")
//	OPENSSL          OpenSSL 3.5+ binary (default "openssl")
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/krisselberg/pq-auth-gap/internal/probe"
)

const (
	perIPLimit   = 12              // requests
	perIPWindow  = time.Minute     // per window, per client address
	maxInFlight  = 8               // probes running at once
	cacheTTL     = 5 * time.Minute // repeat checks of one host are served from memory
	cacheMax     = 5000
	probeTimeout = 8 * time.Second
)

type server struct {
	opt     probe.Options
	origins []string
	slots   chan struct{}

	mu    sync.Mutex
	hits  map[string][]time.Time
	cache map[string]cached
}

type cached struct {
	at  time.Time
	res probe.Result
}

func main() {
	s := &server{
		opt:   probe.Options{Timeout: probeTimeout, PrefProbe: true, PQSigProbe: true, PublicOnly: true, TryWWW: true},
		slots: make(chan struct{}, maxInFlight),
		hits:  map[string][]time.Time{},
		cache: map[string]cached{},
	}
	bin := envOr("OPENSSL", "openssl")
	if v, ok := probe.OpenSSLVersion(bin); ok {
		s.opt.OpenSSL = bin
		log.Printf("using %s", v)
	} else {
		log.Printf("warning: no OpenSSL 3.5+ found (%q); server preference and ML-DSA handshake will be reported as not measured", v)
	}
	for _, o := range strings.Split(envOr("ALLOWED_ORIGINS", "*"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			s.origins = append(s.origins, o)
		}
	}
	go s.sweep()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/check", s.check)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	srv := &http.Server{
		Addr:              ":" + envOr("PORT", "8080"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}

func (s *server) check(w http.ResponseWriter, r *http.Request) {
	s.cors(w, r)
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
	default:
		fail(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	host, err := probe.ValidateHostname(r.URL.Query().Get("host"))
	if err != nil {
		fail(w, http.StatusBadRequest, "host must be a public domain name such as example.com")
		return
	}
	if !s.allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "too many checks from this address; try again in a minute")
		return
	}
	if res, ok := s.cached(host); ok {
		w.Header().Set("X-Cache", "hit")
		writeJSON(w, http.StatusOK, res)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-time.After(5 * time.Second):
		fail(w, http.StatusServiceUnavailable, "busy; try again in a moment")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res := probe.Probe(ctx, probe.Target{Cohort: "live", Host: host}, s.opt)
	s.store(host, res)
	writeJSON(w, http.StatusOK, res)
}

func (s *server) cors(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.Header().Set("Access-Control-Max-Age", "86400")
	origin := r.Header.Get("Origin")
	for _, o := range s.origins {
		if o == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			return
		}
		if o == origin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			return
		}
	}
}

func (s *server) allow(ip string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	recent := s.hits[ip][:0]
	for _, t := range s.hits[ip] {
		if now.Sub(t) < perIPWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= perIPLimit {
		s.hits[ip] = recent
		return false
	}
	s.hits[ip] = append(recent, now)
	return true
}

func (s *server) cached(host string) (probe.Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cache[host]
	if !ok || time.Since(c.at) > cacheTTL {
		return probe.Result{}, false
	}
	return c.res, true
}

func (s *server) store(host string, res probe.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= cacheMax {
		s.cache = map[string]cached{}
	}
	s.cache[host] = cached{at: time.Now(), res: res}
}

// sweep drops old rate-limit and cache entries so memory stays flat.
func (s *server) sweep() {
	for range time.Tick(time.Minute) {
		now := time.Now()
		s.mu.Lock()
		for ip, ts := range s.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > perIPWindow {
				delete(s.hits, ip)
			}
		}
		for h, c := range s.cache {
			if now.Sub(c.at) > cacheTTL {
				delete(s.cache, h)
			}
		}
		s.mu.Unlock()
	}
}

// clientIP trusts Fly's header when it is present, because on Fly every
// request arrives through the Fly proxy.
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("Fly-Client-IP"); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
