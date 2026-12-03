package probe

import (
	"net"
	"testing"
)

func TestValidateHostname(t *testing.T) {
	good := map[string]string{
		"example.com":           "example.com",
		" Example.COM. ":        "example.com",
		"api.github.com":        "api.github.com",
		"xn--bcher-kva.example": "",
		"a-b.c-d.io":            "a-b.c-d.io",
	}
	for in, want := range good {
		got, err := ValidateHostname(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q: want rejection, got %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "localhost", "127.0.0.1", "10.0.0.1", "[::1]", "example.com:22", "https://example.com",
		"example.com/path", "foo.internal", "printer.local", "a..b.com", "-a.com", "a_b.com",
		"example.com@evil.com", "169.254.169.254", "metadata.google.internal", "exa mple.com",
	}
	for _, in := range bad {
		if got, err := ValidateHostname(in); err == nil {
			t.Errorf("%q: want rejection, got %q", in, got)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "224.0.0.1": false,
		"198.18.0.1": false, "240.0.0.1": false,
	}
	for s, want := range cases {
		if got := IsPublicIP(net.ParseIP(s)); got != want {
			t.Errorf("%s: got %v, want %v", s, got, want)
		}
	}
}

func TestGroups(t *testing.T) {
	out := "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nSignature type: ecdsa_secp256r1_sha256\nNegotiated TLS1.3 group: X25519MLKEM768\n"
	if g := opensslGroup(out); g != "X25519MLKEM768" || !IsPQGroup(g) {
		t.Errorf("got %q", g)
	}
	old := "Protocol version: TLSv1.3\nPeer Temp Key: X25519, 253 bits\n"
	if g := opensslGroup(old); g != "X25519" || IsPQGroup(g) {
		t.Errorf("got %q", g)
	}
	nist := "Protocol version: TLSv1.3\nServer Temp Key: ECDH, prime256v1, 256 bits\n"
	if g := opensslGroup(nist); g != "P-256" {
		t.Errorf("got %q", g)
	}
	if g := opensslGroup("alert handshake failure"); g != "" {
		t.Errorf("got %q", g)
	}
}
