// pqscan reads targets.csv, runs the three probes against every host, and
// writes web/latest.json and data/scan_<date>.csv.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krisselberg/pq-auth-gap/internal/probe"
)

type output struct {
	GeneratedAt  string                    `json:"generated_at"`
	Scanner      scannerInfo               `json:"scanner"`
	TrancoListID string                    `json:"tranco_list_id,omitempty"`
	Summary      map[string]*probe.Summary `json:"summary"`
	Results      []probe.Result            `json:"results"`
}

type scannerInfo struct {
	Go         string `json:"go"`
	OpenSSL    string `json:"openssl"`
	PrefProbe  bool   `json:"pref_probe"`
	PQSigProbe bool   `json:"pq_sig_probe"`
	Vantage    string `json:"vantage,omitempty"`
}

func main() {
	today := time.Now().UTC().Format("2006-01-02")
	var (
		targetsPath = flag.String("targets", "targets.csv", "CSV of cohort,org,role,host,rank")
		outJSON     = flag.String("out-json", "web/latest.json", "JSON output path")
		outCSV      = flag.String("out-csv", "data/scan_"+today+".csv", "CSV output path")
		workers     = flag.Int("c", 48, "hosts probed at once")
		timeout     = flag.Duration("timeout", 10*time.Second, "timeout for each connection")
		prefProbe   = flag.Bool("pref-probe", true, "run Probe B (classical-first handshake through OpenSSL 3.5+)")
		pqSigProbe  = flag.Bool("pqsig-probe", true, "run the ML-DSA-only handshake through OpenSSL 3.5+")
		opensslPath = flag.String("openssl", "openssl", "OpenSSL binary for Probe B and the ML-DSA handshake")
		cohort      = flag.String("cohort", "", "scan only this cohort")
		limit       = flag.Int("limit", 0, "scan only the first N targets")
		tryWWW      = flag.Bool("try-www", true, "if a host does not answer, try www.host")
		vantage     = flag.String("vantage", "", "free-text label for where the scan ran")
		trancoID    = flag.String("tranco-id-file", "data/tranco_list_id.txt", "file holding the Tranco list ID used in targets.csv")
	)
	flag.Parse()

	targets, err := readTargets(*targetsPath)
	if err != nil {
		log.Fatal(err)
	}
	if *cohort != "" {
		var keep []probe.Target
		for _, t := range targets {
			if t.Cohort == *cohort {
				keep = append(keep, t)
			}
		}
		targets = keep
	}
	if *limit > 0 && *limit < len(targets) {
		targets = targets[:*limit]
	}

	opt := probe.Options{Timeout: *timeout, PrefProbe: *prefProbe, PQSigProbe: *pqSigProbe, TryWWW: *tryWWW}
	info := scannerInfo{Go: runtime.Version(), Vantage: *vantage}
	if *prefProbe || *pqSigProbe {
		version, ok := probe.OpenSSLVersion(*opensslPath)
		info.OpenSSL = version
		if ok {
			opt.OpenSSL = *opensslPath
			info.PrefProbe, info.PQSigProbe = *prefProbe, *pqSigProbe
		} else {
			log.Printf("warning: %q is not OpenSSL 3.5 or later (%q); skipping Probe B and the ML-DSA handshake", *opensslPath, version)
		}
	}
	log.Printf("scanning %d targets with %s, %s", len(targets), info.Go, info.OpenSSL)

	results := make([]probe.Result, len(targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = probe.Probe(context.Background(), targets[i], opt)
				mu.Lock()
				done++
				if done%100 == 0 || done == len(targets) {
					log.Printf("%d / %d", done, len(targets))
				}
				mu.Unlock()
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	// Second pass, eight at a time, over hosts that resolved but did not
	// answer. A timeout in a burst of 48 connections is often the scanner's
	// fault, not the server's.
	var retry []int
	for i := range results {
		if !results[i].Reachable && !strings.HasPrefix(results[i].Error, "dns:") {
			retry = append(retry, i)
		}
	}
	recovered := 0
	sem := make(chan struct{}, 8)
	for _, i := range retry {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if r := probe.Probe(context.Background(), targets[i], opt); r.Reachable {
				mu.Lock()
				results[i] = r
				recovered++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	retried := len(retry)
	log.Printf("second pass: %d hosts retried, %d answered", retried, recovered)

	out := output{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Scanner:     info,
		Summary:     probe.Summarize(results),
		Results:     results,
	}
	if b, err := os.ReadFile(*trancoID); err == nil {
		out.TrancoListID = strings.TrimSpace(string(b))
	}
	if err := writeJSON(*outJSON, out); err != nil {
		log.Fatal(err)
	}
	if err := writeCSV(*outCSV, results); err != nil {
		log.Fatal(err)
	}
	for _, k := range []string{"signatory", "gov", "tranco1k", "all"} {
		if s := out.Summary[k]; s != nil {
			log.Printf("%-9s reachable %d/%d | PQ kex %.1f%% | server prefers PQ %.1f%% | PQ auth %.1f%% | P-256 or RSA-2048 on path %.1f%%",
				k, s.Reachable, s.Targets, s.PctPQKexSupported, s.PctServerPrefersPQ, s.PctPQAuthReady, s.PctChainP256OrRSA2048)
		}
	}
	log.Printf("wrote %s and %s", *outJSON, *outCSV)
}

func readTargets(path string) ([]probe.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []probe.Target
	for i, row := range rows {
		if i == 0 || len(row) < 4 || strings.TrimSpace(row[3]) == "" {
			continue
		}
		t := probe.Target{Cohort: row[0], Org: row[1], Role: row[2], Host: strings.ToLower(strings.TrimSpace(row[3]))}
		if len(row) > 4 {
			t.Rank, _ = strconv.Atoi(row[4])
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets in %s", path)
	}
	return out, nil
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func writeCSV(path string, results []probe.Result) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Write([]string{
		"cohort", "org", "role", "host", "rank", "probed_host", "scanned_at", "reachable", "error",
		"tls_version", "kex_pq_first", "pq_kex_negotiated", "kex_pq_only", "pq_kex_supported",
		"kex_classical_first", "server_prefers_pq", "handshake_sig_alg",
		"leaf_key_type", "leaf_sig_alg", "intermediate_key_type", "intermediate_sig_alg",
		"root_key_type", "root_sig_alg", "issuer_org", "cert_not_after", "cert_verified",
		"chain_key_types", "chain_has_p256", "chain_has_rsa2048", "pq_sig_handshake", "pq_auth_ready",
	})
	for _, r := range results {
		rank := ""
		if r.Rank > 0 {
			rank = strconv.Itoa(r.Rank)
		}
		w.Write([]string{
			r.Cohort, r.Org, r.Role, r.Host, rank, r.ProbedHost, r.ScannedAt, b(r.Reachable), r.Error,
			r.TLSVersion, r.KexPQFirst, b(r.PQKexNegotiated), r.KexPQOnly, b(r.PQKexSupported),
			r.KexClassicalFirst, bp(r.ServerPrefersPQ), r.HandshakeSigAlg,
			r.LeafKeyType, r.LeafSigAlg, r.IntermediateKeyType, r.IntermediateSigAlg,
			r.RootKeyType, r.RootSigAlg, r.IssuerOrg, r.CertNotAfter, b(r.CertVerified),
			r.ChainKeyTypes, b(r.ChainHasP256), b(r.ChainHasRSA2048), bp(r.PQSigHandshake), b(r.PQAuthReady),
		})
	}
	w.Flush()
	return w.Error()
}

func b(v bool) string { return strconv.FormatBool(v) }

// bp prints a three-state answer: true, false, or empty for "not measured".
func bp(v *bool) string {
	if v == nil {
		return ""
	}
	return strconv.FormatBool(*v)
}
