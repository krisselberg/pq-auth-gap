module github.com/krisselberg/pq-auth-gap

// Go 1.26 is required: it adds the SecP256r1MLKEM768 and SecP384r1MLKEM1024
// hybrid groups next to X25519MLKEM768 (Go 1.24) and ConnectionState.CurveID
// (Go 1.25). The project has no third-party dependencies.
go 1.26
