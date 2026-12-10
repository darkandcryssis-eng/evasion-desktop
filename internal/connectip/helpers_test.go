package connectip

import (
	"io"

	"github.com/quic-go/quic-go/http3"
)

// parseCapsuleForTest заменяет http3.ParseCapsule, убранный из quic-go.
func parseCapsuleForTest(r io.Reader) (http3.CapsuleType, http3.CapsuleReader, error) {
	return http3.NewCapsuleParser(r).Next()
}
