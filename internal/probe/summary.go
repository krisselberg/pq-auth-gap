package probe

import "math"

// Summary counts one cohort. Every percentage is a share of reachable hosts.
type Summary struct {
	Targets   int `json:"targets"`
	Reachable int `json:"reachable"`
	TLS13     int `json:"tls13"`

	PQKexSupported     int `json:"pq_kex_supported"`
	PQKexNegotiated    int `json:"pq_kex_negotiated"`
	ServerPrefersPQ    int `json:"server_prefers_pq"`
	PrefProbeAnswered  int `json:"pref_probe_answered"`
	PQAuthReady        int `json:"pq_auth_ready"`
	PQSigProbeAnswered int `json:"pq_sig_probe_answered"`
	ChainP256OrRSA2048 int `json:"chain_p256_or_rsa2048"`
	ChainHasP256       int `json:"chain_has_p256"`
	ChainHasRSA2048    int `json:"chain_has_rsa2048"`
	LeafP256OrRSA2048  int `json:"leaf_p256_or_rsa2048"`
	CertVerified       int `json:"cert_verified"`

	PctPQKexSupported     float64 `json:"pct_pq_kex_supported"`
	PctPQKexNegotiated    float64 `json:"pct_pq_kex_negotiated"`
	PctServerPrefersPQ    float64 `json:"pct_server_prefers_pq"`
	PctPQAuthReady        float64 `json:"pct_pq_auth_ready"`
	PctChainP256OrRSA2048 float64 `json:"pct_chain_p256_or_rsa2048"`
	PctLeafP256OrRSA2048  float64 `json:"pct_leaf_p256_or_rsa2048"`

	LeafKeyTypes map[string]int `json:"leaf_key_types"`
	RootKeyTypes map[string]int `json:"root_key_types"`
	KexPQFirst   map[string]int `json:"kex_pq_first"`
}

// Summarize returns one Summary per cohort plus "all".
func Summarize(results []Result) map[string]*Summary {
	out := map[string]*Summary{}
	get := func(k string) *Summary {
		if out[k] == nil {
			out[k] = &Summary{LeafKeyTypes: map[string]int{}, RootKeyTypes: map[string]int{}, KexPQFirst: map[string]int{}}
		}
		return out[k]
	}
	for _, r := range results {
		for _, s := range []*Summary{get("all"), get(r.Cohort)} {
			s.Targets++
			if !r.Reachable {
				continue
			}
			s.Reachable++
			if r.TLSVersion == "TLS 1.3" {
				s.TLS13++
			}
			if r.PQKexSupported {
				s.PQKexSupported++
			}
			if r.PQKexNegotiated {
				s.PQKexNegotiated++
			}
			if r.ServerPrefersPQ != nil {
				s.PrefProbeAnswered++
				if *r.ServerPrefersPQ {
					s.ServerPrefersPQ++
				}
			}
			if r.PQSigHandshake != nil {
				s.PQSigProbeAnswered++
			}
			if r.PQAuthReady {
				s.PQAuthReady++
			}
			if r.ChainHasP256 {
				s.ChainHasP256++
			}
			if r.ChainHasRSA2048 {
				s.ChainHasRSA2048++
			}
			if r.ChainHasP256 || r.ChainHasRSA2048 {
				s.ChainP256OrRSA2048++
			}
			if r.LeafKeyType == "ECDSA P-256" || r.LeafKeyType == "RSA 2048" {
				s.LeafP256OrRSA2048++
			}
			if r.CertVerified {
				s.CertVerified++
			}
			s.LeafKeyTypes[r.LeafKeyType]++
			if r.RootKeyType != "" {
				s.RootKeyTypes[r.RootKeyType]++
			}
			s.KexPQFirst[r.KexPQFirst]++
		}
	}
	for _, s := range out {
		s.PctPQKexSupported = pct(s.PQKexSupported, s.Reachable)
		s.PctPQKexNegotiated = pct(s.PQKexNegotiated, s.Reachable)
		s.PctServerPrefersPQ = pct(s.ServerPrefersPQ, s.Reachable)
		s.PctPQAuthReady = pct(s.PQAuthReady, s.Reachable)
		s.PctChainP256OrRSA2048 = pct(s.ChainP256OrRSA2048, s.Reachable)
		s.PctLeafP256OrRSA2048 = pct(s.LeafP256OrRSA2048, s.Reachable)
	}
	return out
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return math.Round(float64(n)/float64(d)*1000) / 10
}
