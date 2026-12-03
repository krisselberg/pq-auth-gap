// Package probe runs three TLS probes against one host and reports which half
// of the handshake is post-quantum: the key exchange, the authentication, both
// or neither.
//
//	Probe A  Go crypto/tls offers post-quantum hybrid and classical groups
//	         together. Records what the server picks, then (if it picked a
//	         classical group) retries with hybrids only to see if it can do
//	         post-quantum key exchange at all.
//	Probe B  OpenSSL lists classical X25519 first and sends a key share only
//	         for it. A server that still picks a hybrid spends an extra round
//	         trip (HelloRetryRequest) to get post-quantum key exchange.
//	Probe C  Reads the certificate chain the server presents, and asks OpenSSL
//	         for a handshake that accepts only ML-DSA signatures.
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Target is one row of targets.csv.
type Target struct {
	Cohort string `json:"cohort"`
	Org    string `json:"org"`
	Role   string `json:"role"`
	Host   string `json:"host"`
	Rank   int    `json:"rank,omitempty"`
}

// Result is everything measured for one target.
type Result struct {
	Target
	ProbedHost string `json:"probed_host"`
	ScannedAt  string `json:"scanned_at"`
	Reachable  bool   `json:"reachable"`
	Error      string `json:"error,omitempty"`

	// Probe A: post-quantum offered first.
	TLSVersion      string `json:"tls_version"`
	KexPQFirst      string `json:"kex_pq_first"`
	PQKexNegotiated bool   `json:"pq_kex_negotiated"`
	KexPQOnly       string `json:"kex_pq_only,omitempty"`
	PQKexSupported  bool   `json:"pq_kex_supported"`

	// Probe B: classical offered first. Nil means the probe did not run or
	// gave no answer.
	KexClassicalFirst string `json:"kex_classical_first"`
	ServerPrefersPQ   *bool  `json:"server_prefers_pq"`
	HandshakeSigAlg   string `json:"handshake_sig_alg"`

	// Probe C: certificate chain.
	LeafKeyType         string `json:"leaf_key_type"`
	LeafSigAlg          string `json:"leaf_sig_alg"`
	IntermediateKeyType string `json:"intermediate_key_type"`
	IntermediateSigAlg  string `json:"intermediate_sig_alg"`
	RootKeyType         string `json:"root_key_type"`
	RootSigAlg          string `json:"root_sig_alg"`
	IssuerOrg           string `json:"issuer_org"`
	CertNotAfter        string `json:"cert_not_after"`
	CertVerified        bool   `json:"cert_verified"`
	ChainKeyTypes       string `json:"chain_key_types"`
	ChainHasP256        bool   `json:"chain_has_p256"`
	ChainHasRSA2048     bool   `json:"chain_has_rsa2048"`
	PQSigHandshake      *bool  `json:"pq_sig_handshake"`
	PQAuthReady         bool   `json:"pq_auth_ready"`
}

// Options controls one probe run.
type Options struct {
	Timeout    time.Duration
	OpenSSL    string // path to an OpenSSL 3.5+ binary; empty disables the OpenSSL probes
	PrefProbe  bool   // run Probe B
	PQSigProbe bool   // run the ML-DSA-only handshake in Probe C
	PublicOnly bool   // refuse hosts that resolve to private or reserved addresses
	TryWWW     bool   // if host fails, try www.host
}

var (
	// Groups offered in Probe A. Go has ignored the order of CurvePreferences
	// since 1.24, so this is a set: Go sends key shares for X25519MLKEM768
	// and X25519.
	allGroups = []tls.CurveID{
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
	}
	pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
)

const (
	// Probe B: classical first, one key share (X25519). Hybrids are listed
	// but need a HelloRetryRequest.
	opensslPrefGroups = "X25519:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256"
	// Probe C: the client accepts only ML-DSA signatures.
	opensslPQSigalgs = "mldsa65:mldsa44:mldsa87"
)

// Probe runs every enabled probe against the target.
func Probe(ctx context.Context, t Target, o Options) Result {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	r := Result{Target: t, ProbedHost: t.Host, ScannedAt: time.Now().UTC().Format(time.RFC3339)}
	hosts := []string{t.Host}
	if o.TryWWW && !strings.HasPrefix(t.Host, "www.") {
		hosts = append(hosts, "www."+t.Host)
	}
	firstErr := ""
	for _, h := range hosts {
		err := probeHost(ctx, h, o, &r)
		if err == nil {
			r.ProbedHost = h
			r.Reachable = true
			return r
		}
		if firstErr == "" {
			firstErr = shortErr(err)
		}
	}
	r.Error = firstErr
	return r
}

func probeHost(ctx context.Context, host string, o Options, r *Result) error {
	ip, err := resolve(ctx, host, o)
	if err != nil {
		return err
	}

	// Probe A.
	cs, err := handshakeRetry(ctx, ip, host, allGroups, o.Timeout)
	if err != nil {
		return err
	}
	r.TLSVersion = tls.VersionName(cs.Version)
	r.KexPQFirst = kexName(cs)
	r.PQKexNegotiated = IsPQGroup(r.KexPQFirst)
	r.PQKexSupported = r.PQKexNegotiated
	tls13 := cs.Version == tls.VersionTLS13
	if tls13 && !r.PQKexNegotiated {
		if cs2, err := handshakeRetry(ctx, ip, host, pqGroups, o.Timeout); err == nil {
			r.KexPQOnly = kexName(cs2)
			r.PQKexSupported = IsPQGroup(r.KexPQOnly)
		}
	}

	// Probe C, part 1: the chain the server presented.
	auditChain(host, cs.PeerCertificates, r)

	if !tls13 {
		// Hybrid groups and ML-DSA signatures exist only in TLS 1.3.
		no := false
		if o.OpenSSL != "" && o.PrefProbe {
			r.ServerPrefersPQ = &no
		}
		if o.OpenSSL != "" && o.PQSigProbe {
			r.PQSigHandshake = &no
		}
		return nil
	}

	// Probe B.
	if o.OpenSSL != "" && o.PrefProbe {
		out, answered := opensslHandshake(ctx, o, ip, host, "-groups", opensslPrefGroups)
		if answered {
			g := opensslGroup(out)
			r.KexClassicalFirst = g
			if m := reSigType.FindStringSubmatch(out); m != nil {
				r.HandshakeSigAlg = m[1]
			}
			prefers := IsPQGroup(g)
			r.ServerPrefersPQ = &prefers
		}
	}

	// Probe C, part 2: a handshake that accepts only ML-DSA signatures.
	if o.OpenSSL != "" && o.PQSigProbe {
		out, answered := opensslHandshake(ctx, o, ip, host, "-sigalgs", opensslPQSigalgs)
		if answered {
			ok := false
			if strings.Contains(out, "Protocol version: TLSv1.3") {
				if m := reSigType.FindStringSubmatch(out); m != nil {
					ok = strings.HasPrefix(strings.ToLower(m[1]), "mldsa")
				}
			}
			r.PQSigHandshake = &ok
			if ok {
				r.PQAuthReady = true
			}
		}
	}
	return nil
}

// ---- Go handshake ----

func handshakeRetry(ctx context.Context, ip, host string, groups []tls.CurveID, timeout time.Duration) (*tls.ConnectionState, error) {
	cs, err := handshake(ctx, ip, host, groups, timeout, false)
	if err == nil {
		return cs, nil
	}
	if isTransient(err) {
		time.Sleep(500 * time.Millisecond)
		return handshake(ctx, ip, host, groups, timeout, false)
	}
	// Old servers that only speak RSA key exchange or CBC suites: try once
	// more with every suite Go knows, so they count as reachable.
	if strings.Contains(err.Error(), "handshake failure") || strings.Contains(err.Error(), "protocol version") {
		if cs2, err2 := handshake(ctx, ip, host, groups, timeout, true); err2 == nil {
			return cs2, nil
		}
	}
	return nil, err
}

func handshake(ctx context.Context, ip, host string, groups []tls.CurveID, timeout time.Duration, legacy bool) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	cfg := &tls.Config{
		ServerName: host,
		// The chain is recorded whether or not it verifies; verification is
		// done separately in auditChain.
		InsecureSkipVerify: true,
		CurvePreferences:   groups,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS10,
	}
	if legacy {
		for _, s := range tls.CipherSuites() {
			cfg.CipherSuites = append(cfg.CipherSuites, s.ID)
		}
		for _, s := range tls.InsecureCipherSuites() {
			cfg.CipherSuites = append(cfg.CipherSuites, s.ID)
		}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	cs := tc.ConnectionState()
	return &cs, nil
}

func isTransient(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := err.Error()
	return errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "connection reset") || strings.Contains(s, "EOF")
}

func kexName(cs *tls.ConnectionState) string {
	if cs.CurveID == 0 {
		if strings.HasPrefix(tls.CipherSuiteName(cs.CipherSuite), "TLS_RSA_") {
			return "RSA"
		}
		return ""
	}
	return GroupName(cs.CurveID)
}

// GroupName gives one spelling for each TLS group.
func GroupName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	}
	return fmt.Sprintf("group-%d", uint16(id))
}

// IsPQGroup reports whether a group name is a post-quantum or hybrid group.
func IsPQGroup(name string) bool {
	return strings.Contains(strings.ToUpper(name), "MLKEM")
}

// ---- OpenSSL probes ----

var (
	reNegGroup = regexp.MustCompile(`Negotiated TLS1\.3 group: (\S+)`)
	reTempKey  = regexp.MustCompile(`(?:Server|Peer) Temp Key: (?:ECDH, )?([A-Za-z0-9_-]+)`)
	reSigType  = regexp.MustCompile(`Signature type: (\S+)`)
	reVersion  = regexp.MustCompile(`OpenSSL (\d+)\.(\d+)`)
	reNetAddr  = regexp.MustCompile(`(dial|read|write) (?:tcp|tcp4|tcp6) \S+: `)
	reDropped  = regexp.MustCompile(`(?:write|read):errno=\d+`)
)

// OpenSSLVersion returns the version line of the binary and whether it is new
// enough (3.5 or later) to offer X25519MLKEM768 and ML-DSA.
func OpenSSLVersion(path string) (string, bool) {
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		return "", false
	}
	line := strings.TrimSpace(string(out))
	m := reVersion.FindStringSubmatch(line)
	if m == nil {
		return line, false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return line, major > 3 || (major == 3 && minor >= 5)
}

// opensslHandshake runs one TLS 1.3 s_client handshake. answered is false when
// the server gave no TLS-level answer (timeout, connection error), in which
// case the caller records "unknown" instead of "no".
func opensslHandshake(ctx context.Context, o Options, ip, host string, extra ...string) (out string, answered bool) {
	for attempt := 0; attempt < 2; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, o.Timeout)
		args := append([]string{"s_client", "-connect", net.JoinHostPort(ip, "443"), "-servername", host, "-tls1_3", "-brief"}, extra...)
		cmd := exec.CommandContext(cctx, o.OpenSSL, args...)
		cmd.Stdin = strings.NewReader("")
		b, _ := cmd.CombinedOutput()
		cancel()
		out = string(b)
		// A finished handshake, a TLS alert, or a connection the server
		// dropped mid-handshake (some servers reset instead of sending an
		// alert) all count as an answer. A timeout or a failed TCP connect
		// does not.
		if strings.Contains(out, "Protocol version:") || strings.Contains(out, "alert") ||
			strings.Contains(out, "SSL routines") || reDropped.MatchString(out) {
			return out, true
		}
	}
	return out, false
}

func opensslGroup(out string) string {
	if !strings.Contains(out, "Protocol version: TLSv1.3") {
		return ""
	}
	if m := reNegGroup.FindStringSubmatch(out); m != nil {
		return normalizeGroup(m[1])
	}
	if m := reTempKey.FindStringSubmatch(out); m != nil {
		return normalizeGroup(m[1])
	}
	return ""
}

func normalizeGroup(s string) string {
	switch strings.ToLower(s) {
	case "x25519":
		return "X25519"
	case "x25519mlkem768":
		return "X25519MLKEM768"
	case "secp256r1mlkem768":
		return "SecP256r1MLKEM768"
	case "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024"
	case "secp256r1", "prime256v1", "p-256":
		return "P-256"
	case "secp384r1", "p-384":
		return "P-384"
	}
	return s
}

// ---- Certificate chain ----

// NIST OIDs for the post-quantum signature schemes (FIPS 204, FIPS 205).
var pqOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

func init() {
	for i := 20; i <= 31; i++ {
		pqOIDs[fmt.Sprintf("2.16.840.1.101.3.4.3.%d", i)] = "SLH-DSA"
	}
}

func isPQAlg(name string) bool {
	return strings.HasPrefix(name, "ML-DSA") || strings.HasPrefix(name, "SLH-DSA")
}

// KeyType names a certificate's public key, for example "ECDSA P-256" or
// "RSA 2048".
func KeyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
		oid := spki.Alg.Algorithm.String()
		if n, ok := pqOIDs[oid]; ok {
			return n
		}
		return "unknown " + oid
	}
	return "unknown"
}

// SigAlg names the algorithm the issuer used to sign a certificate.
func SigAlg(c *x509.Certificate) string {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String()
	}
	var cert struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &cert); err == nil {
		oid := cert.Alg.Algorithm.String()
		if n, ok := pqOIDs[oid]; ok {
			return n
		}
		return "unknown " + oid
	}
	return "unknown"
}

func auditChain(host string, certs []*x509.Certificate, r *Result) {
	if len(certs) == 0 {
		return
	}
	leaf := certs[0]
	r.LeafKeyType = KeyType(leaf)
	r.LeafSigAlg = SigAlg(leaf)
	r.CertNotAfter = leaf.NotAfter.UTC().Format("2006-01-02")
	if len(leaf.Issuer.Organization) > 0 {
		r.IssuerOrg = leaf.Issuer.Organization[0]
	} else {
		r.IssuerOrg = leaf.Issuer.CommonName
	}
	if len(certs) > 1 {
		r.IntermediateKeyType = KeyType(certs[1])
		r.IntermediateSigAlg = SigAlg(certs[1])
	}

	// The path to audit: the verified path to a trusted root when there is
	// one, otherwise just what the server sent.
	path := certs
	pool := x509.NewCertPool()
	for _, c := range certs[1:] {
		pool.AddCert(c)
	}
	if chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool}); err == nil && len(chains) > 0 {
		r.CertVerified = true
		path = chains[0]
		root := path[len(path)-1]
		r.RootKeyType = KeyType(root)
		r.RootSigAlg = SigAlg(root)
	}

	var keys []string
	allPQ := true
	for i, c := range path {
		k := KeyType(c)
		keys = append(keys, k)
		if k == "ECDSA P-256" {
			r.ChainHasP256 = true
		}
		if k == "RSA 2048" {
			r.ChainHasRSA2048 = true
		}
		if !isPQAlg(k) {
			allPQ = false
		}
		// Every certificate below the root must also carry a post-quantum
		// signature from its issuer.
		if i < len(path)-1 && !isPQAlg(SigAlg(c)) {
			allPQ = false
		}
	}
	r.ChainKeyTypes = strings.Join(keys, " > ")
	r.PQAuthReady = allPQ
}

// ---- Names and addresses ----

func resolve(ctx context.Context, host string, o Options) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	var v4, v6 []net.IP
	for _, a := range addrs {
		if o.PublicOnly && !IsPublicIP(a.IP) {
			continue
		}
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP)
		} else {
			v6 = append(v6, a.IP)
		}
	}
	// One address is used for every probe, so all probes talk to the same
	// server. IPv4 first, because not every vantage point has IPv6.
	if len(v4) > 0 {
		return v4[0].String(), nil
	}
	if len(v6) > 0 {
		return v6[0].String(), nil
	}
	if o.PublicOnly && len(addrs) > 0 {
		return "", errors.New("host does not resolve to a public address")
	}
	return "", errors.New("no address")
}

var blockedNets = mustCIDRs(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2002::/16",
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// IsPublicIP reports whether an address is a normal public unicast address.
func IsPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

var (
	reHostname   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	blockedTLDs  = []string{"local", "localhost", "internal", "intranet", "lan", "home", "corp", "arpa", "test", "invalid", "example", "onion"}
	errBadHost   = errors.New("not a valid public hostname")
	maxHostBytes = 253
)

// ValidateHostname cleans up what a visitor typed and accepts only a plain
// public DNS name: no scheme, port, path, IP address or internal suffix.
func ValidateHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHostBytes || !reHostname.MatchString(h) {
		return "", errBadHost
	}
	tld := h[strings.LastIndex(h, ".")+1:]
	for _, b := range blockedTLDs {
		if tld == b {
			return "", errBadHost
		}
	}
	return h, nil
}

func shortErr(err error) string {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsNotFound {
			return "dns: no such host"
		}
		return "dns: lookup failed"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	// Drop the local and remote addresses Go puts in network errors; the
	// scanner's own address has no place in published data.
	s := reNetAddr.ReplaceAllString(err.Error(), "")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
