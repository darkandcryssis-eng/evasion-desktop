package rulesbundle

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	BundleFileName = "rules-bundle.json"
	SigFileName    = "rules-bundle.json.sig"
)

// DefaultMirrorBases are the default HTTPS base URLs for signed rules bundles.
var DefaultMirrorBases = []string{
	"https://raw.githubusercontent.com/darkandcryssis-eng/evasion-desktop/main/rules",
	"https://cdn.jsdelivr.net/gh/darkandcryssis-eng/evasion-desktop@main/rules",
}

// Fetcher downloads rules-bundle.json and rules-bundle.json.sig from a list of
// mirror base URLs, with optional fallback HTTP client (e.g. local reserve) and
// optional Validate hook so mirrors serving invalid, forged, or rejected
// bundles are skipped in favor of healthy mirrors.
type Fetcher struct {
	Mirrors        []string
	Client         *http.Client
	FallbackClient func() *http.Client
	Validate       func(raw, sig []byte) error
	Timeout        time.Duration
}

// NewFetcher builds a Fetcher with safe redirect checking.
func NewFetcher(mirrors []string) *Fetcher {
	if len(mirrors) == 0 {
		mirrors = append([]string(nil), DefaultMirrorBases...)
	}
	return &Fetcher{
		Mirrors: mirrors,
		Client: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: checkMirrorRedirect,
		},
		Timeout: 15 * time.Second,
	}
}

// Fetch tries each mirror in order using the primary client; if all fail and
// FallbackClient is provided, it retries through the fallback client.
func (f *Fetcher) Fetch(ctx context.Context) (raw, sig []byte, mirror string, err error) {
	if len(f.Mirrors) == 0 {
		return nil, nil, "", errors.New("rulesbundle: no mirrors configured")
	}
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: checkMirrorRedirect}
	}
	raw, sig, mirror, err = f.fetchWithClient(ctx, client)
	if err == nil {
		return raw, sig, mirror, nil
	}
	if f.FallbackClient != nil {
		if fb := f.FallbackClient(); fb != nil {
			fbRaw, fbSig, fbMirror, fbErr := f.fetchWithClient(ctx, fb)
			if fbErr == nil {
				return fbRaw, fbSig, fbMirror, nil
			}
			err = fmt.Errorf("%v; fallback: %w", err, fbErr)
		}
	}
	return nil, nil, "", err
}

func (f *Fetcher) fetchWithClient(ctx context.Context, client *http.Client) ([]byte, []byte, string, error) {
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var errs []string
	for _, base := range f.Mirrors {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" {
			continue
		}
		if ctx.Err() != nil {
			return nil, nil, "", ctx.Err()
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		raw, err := fetchBytes(reqCtx, client, base+"/"+BundleFileName, MaxBundleSize)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		sig, err := fetchBytes(reqCtx, client, base+"/"+SigFileName, ed25519.SignatureSize+1)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s (sig): %v", base, err))
			continue
		}
		if len(sig) != ed25519.SignatureSize {
			errs = append(errs, fmt.Sprintf("%s (sig): %v", base, ErrSignatureSize))
			continue
		}
		if f.Validate != nil {
			if verr := f.Validate(raw, sig); verr != nil {
				errs = append(errs, fmt.Sprintf("%s (verify): %v", base, verr))
				continue
			}
		}
		return raw, sig, base, nil
	}
	if len(errs) == 0 {
		return nil, nil, "", errors.New("rulesbundle: no valid mirror URLs")
	}
	return nil, nil, "", fmt.Errorf("rulesbundle: all mirrors failed: %s", strings.Join(errs, "; "))
}

func fetchBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("response size %d exceeds limit %d", resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds limit %d", maxBytes)
	}
	return data, nil
}

func checkMirrorRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("rulesbundle: too many redirects")
	}
	if len(via) == 0 {
		return nil
	}
	from, to := via[0].URL, req.URL
	if from.Scheme != to.Scheme {
		return errors.New("rulesbundle: insecure scheme downgrade redirect")
	}
	if strings.EqualFold(to.Host, from.Host) {
		return nil
	}
	if from.Scheme == "https" && allowedCrossHostRedirect(from, to) {
		return nil
	}
	return fmt.Errorf("rulesbundle: disallowed redirect host %s", to.Host)
}

func allowedCrossHostRedirect(from, to *url.URL) bool {
	if strings.EqualFold(from.Host, "github.com") &&
		strings.Contains(from.Path, "/releases/download/") &&
		strings.EqualFold(to.Host, "release-assets.githubusercontent.com") {
		return true
	}
	return false
}
