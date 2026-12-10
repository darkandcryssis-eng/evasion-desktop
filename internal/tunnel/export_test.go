package tunnel

import "crypto/x509"

// SetTraceRoots подставляет корни для ExitInfo и возвращает отмену.
func SetTraceRoots(p *x509.CertPool) func() {
	prev := traceRoots
	traceRoots = p
	return func() { traceRoots = prev }
}
