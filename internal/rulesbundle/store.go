package rulesbundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	activeBundleFile = "rules-bundle.active.json"
	activeSigFile    = "rules-bundle.active.json.sig"
	prevBundleFile   = "rules-bundle.prev.json"
	prevSigFile      = "rules-bundle.prev.json.sig"
	stateFile        = "rules-bundle.state.json"

	SourceEmbedded = "embedded"
	SourceCached   = "cached"
	SourceRemote   = "remote"
)

// Status describes the currently active rules bundle and rollback state.
type Status struct {
	Version         int    `json:"version"`
	Source          string `json:"source"`
	Digest          string `json:"digest"`
	IssuedAt        string `json:"issuedAt"`
	ExpiresAt       string `json:"expiresAt"`
	Stale           bool   `json:"stale"`
	CanRollback     bool   `json:"canRollback"`
	RejectedVersion int    `json:"rejectedVersion,omitempty"`
	ActivePath      string `json:"activePath,omitempty"`
	LastError       string `json:"lastError,omitempty"`
}

type storeState struct {
	RejectedVersion int    `json:"rejected_version,omitempty"`
	RejectedDigest  string `json:"rejected_digest,omitempty"`
}

// Store manages the active, previous (rollback), and embedded bootstrap
// rules bundles on disk with Ed25519 verification on every load.
type Store struct {
	mu        sync.Mutex
	dir       string
	publicKey string
	now       func() time.Time

	active       *Bundle
	activeRaw    []byte
	activeSource string
	activePath   string
	state        storeState
	lastError    string
}

// NewStore creates a rules bundle store rooted at dir using publicKeyHex.
// If publicKeyHex is empty, RulesPublicKey is used.
func NewStore(dir, publicKeyHex string) *Store {
	if publicKeyHex == "" {
		publicKeyHex = RulesPublicKey
	}
	return &Store{
		dir:       dir,
		publicKey: publicKeyHex,
		now:       time.Now,
	}
}

// LoadActive loads the best valid bundle:
//  1. Verified active disk bundle (even if expired offline: LKG fallback, Stale=true).
//  2. Verified previous disk bundle (automatic fallback if active was corrupted/tampered).
//  3. Embedded bootstrap bundle.
func (s *Store) LoadActive() (*Bundle, Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.loadStateLocked()

	if s.dir != "" {
		if b, raw, err := s.loadSignedPairLocked(activeBundleFile, activeSigFile); err == nil {
			s.active = b
			s.activeRaw = raw
			s.activeSource = SourceCached
			s.activePath = filepath.Join(s.dir, activeBundleFile)
			return b, s.statusLocked(), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			s.lastError = err.Error()
		}

		if b, raw, err := s.loadSignedPairLocked(prevBundleFile, prevSigFile); err == nil {
			s.active = b
			s.activeRaw = raw
			s.activeSource = SourceCached
			s.activePath = filepath.Join(s.dir, prevBundleFile)
			return b, s.statusLocked(), nil
		}
	}

	raw, err := DefaultBootstrapRaw()
	if err != nil {
		return nil, Status{}, err
	}
	b, err := ParseAndValidate(raw)
	if err != nil {
		return nil, Status{}, err
	}
	s.active = b
	s.activeRaw = raw
	s.activeSource = SourceEmbedded
	s.activePath = ""
	return b, s.statusLocked(), nil
}

// Active returns the currently loaded bundle (loading it if needed).
func (s *Store) Active() (*Bundle, Status, error) {
	s.mu.Lock()
	if s.active != nil {
		b := s.active
		st := s.statusLocked()
		s.mu.Unlock()
		return b, st, nil
	}
	s.mu.Unlock()
	return s.LoadActive()
}

// Status returns a snapshot of the store's current status.
func (s *Store) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

// ValidateCandidate verifies signature, schema, freshness, and rollback/downgrade
// checks without mutating store state. Suitable as Fetcher.Validate so mirrors
// serving invalid, expired, or rolled-back bundles fail over to healthy mirrors.
func (s *Store) ValidateCandidate(raw, sig []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := Verify(raw, sig, s.publicKey); err != nil {
		return err
	}
	b, err := ParseAndValidate(raw)
	if err != nil {
		return err
	}
	if err := b.ValidateFreshness(s.now()); err != nil {
		return err
	}
	s.loadStateLocked()
	digest := Digest(raw)
	if s.state.RejectedVersion > 0 && b.Version <= s.state.RejectedVersion {
		return fmt.Errorf("rulesbundle: version %d was rolled back (rejected <= %d)", b.Version, s.state.RejectedVersion)
	}
	if s.state.RejectedDigest != "" && s.state.RejectedDigest == digest {
		return errors.New("rulesbundle: bundle digest was rolled back")
	}
	if s.active != nil && b.Version < s.active.Version {
		return fmt.Errorf("rulesbundle: downgrade rejected (candidate v%d < active v%d)", b.Version, s.active.Version)
	}
	return nil
}

// ApplySigned verifies, validates, checks TTL and anti-downgrade, persists
// the previous active bundle for rollback, and atomically activates raw+sig.
func (s *Store) ApplySigned(raw, sig []byte) (*Bundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := Verify(raw, sig, s.publicKey); err != nil {
		s.lastError = err.Error()
		return nil, false, err
	}
	b, err := ParseAndValidate(raw)
	if err != nil {
		s.lastError = err.Error()
		return nil, false, err
	}
	now := s.now()
	if err := b.ValidateFreshness(now); err != nil {
		s.lastError = err.Error()
		return nil, false, err
	}

	s.loadStateLocked()
	digest := Digest(raw)
	if s.state.RejectedVersion > 0 && b.Version <= s.state.RejectedVersion {
		err := fmt.Errorf("rulesbundle: version %d was rolled back (rejected <= %d)", b.Version, s.state.RejectedVersion)
		s.lastError = err.Error()
		return nil, false, err
	}
	if s.state.RejectedDigest != "" && s.state.RejectedDigest == digest {
		err := errors.New("rulesbundle: bundle digest was rolled back")
		s.lastError = err.Error()
		return nil, false, err
	}

	if s.active != nil {
		if b.Version < s.active.Version {
			err := fmt.Errorf("rulesbundle: downgrade rejected (candidate v%d < active v%d)", b.Version, s.active.Version)
			s.lastError = err.Error()
			return nil, false, err
		}
		if b.Version == s.active.Version && Digest(s.activeRaw) == digest {
			s.lastError = ""
			return s.active, false, nil
		}
	}

	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0o755); err != nil {
			s.lastError = err.Error()
			return nil, false, err
		}
		// Preserve current verified active disk bundle as previous for rollback.
		// Fail before modifying active files if the rollback backup cannot be persisted.
		var prevCurRaw []byte
		if curRaw, err1 := os.ReadFile(filepath.Join(s.dir, activeBundleFile)); err1 == nil {
			if curSig, err2 := os.ReadFile(filepath.Join(s.dir, activeSigFile)); err2 == nil {
				if Verify(curRaw, curSig, s.publicKey) == nil {
					if err := writeAtomic(filepath.Join(s.dir, prevBundleFile), curRaw); err != nil {
						s.lastError = err.Error()
						return nil, false, err
					}
					if err := writeAtomic(filepath.Join(s.dir, prevSigFile), curSig); err != nil {
						s.lastError = err.Error()
						return nil, false, err
					}
					prevCurRaw = curRaw
				}
			}
		}
		if err := writeAtomic(filepath.Join(s.dir, activeBundleFile), raw); err != nil {
			s.lastError = err.Error()
			return nil, false, err
		}
		if err := writeAtomic(filepath.Join(s.dir, activeSigFile), sig); err != nil {
			if len(prevCurRaw) > 0 {
				_ = writeAtomic(filepath.Join(s.dir, activeBundleFile), prevCurRaw)
			} else {
				_ = os.Remove(filepath.Join(s.dir, activeBundleFile))
			}
			s.lastError = err.Error()
			return nil, false, err
		}
		s.activePath = filepath.Join(s.dir, activeBundleFile)
	}

	s.active = b
	s.activeRaw = append([]byte(nil), raw...)
	s.activeSource = SourceRemote
	s.lastError = ""
	return b, true, nil
}

// Rollback reverts the active bundle to the previous verified disk bundle, or
// to the embedded bootstrap if no valid previous bundle exists. The rolled-back
// version is recorded so it will not be immediately re-applied.
func (s *Store) Rollback() (*Bundle, Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active != nil && s.activeSource != SourceEmbedded {
		if s.active.Version > s.state.RejectedVersion {
			s.state.RejectedVersion = s.active.Version
		}
		s.state.RejectedDigest = Digest(s.activeRaw)
		s.saveStateLocked()
	}

	if s.dir != "" {
		if prevB, prevRaw, err := s.loadSignedPairLocked(prevBundleFile, prevSigFile); err == nil {
			prevSig, _ := os.ReadFile(filepath.Join(s.dir, prevSigFile))
			if err := writeAtomic(filepath.Join(s.dir, activeBundleFile), prevRaw); err != nil {
				return nil, s.statusLocked(), err
			}
			if err := writeAtomic(filepath.Join(s.dir, activeSigFile), prevSig); err != nil {
				return nil, s.statusLocked(), err
			}
			_ = os.Remove(filepath.Join(s.dir, prevBundleFile))
			_ = os.Remove(filepath.Join(s.dir, prevSigFile))
			s.active = prevB
			s.activeRaw = prevRaw
			s.activeSource = SourceCached
			s.activePath = filepath.Join(s.dir, activeBundleFile)
			s.lastError = ""
			return prevB, s.statusLocked(), nil
		}

		_ = os.Remove(filepath.Join(s.dir, activeBundleFile))
		_ = os.Remove(filepath.Join(s.dir, activeSigFile))
		_ = os.Remove(filepath.Join(s.dir, prevBundleFile))
		_ = os.Remove(filepath.Join(s.dir, prevSigFile))
	}

	raw, err := DefaultBootstrapRaw()
	if err != nil {
		return nil, s.statusLocked(), err
	}
	b, err := ParseAndValidate(raw)
	if err != nil {
		return nil, s.statusLocked(), err
	}
	s.active = b
	s.activeRaw = raw
	s.activeSource = SourceEmbedded
	s.activePath = ""
	s.lastError = ""
	return b, s.statusLocked(), nil
}

func (s *Store) loadSignedPairLocked(bundleName, sigName string) (*Bundle, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, bundleName))
	if err != nil {
		return nil, nil, err
	}
	sig, err := os.ReadFile(filepath.Join(s.dir, sigName))
	if err != nil {
		return nil, nil, err
	}
	if err := Verify(raw, sig, s.publicKey); err != nil {
		return nil, nil, err
	}
	b, err := ParseAndValidate(raw)
	if err != nil {
		return nil, nil, err
	}
	return b, raw, nil
}

func (s *Store) loadStateLocked() {
	if s.dir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, stateFile))
	if err != nil {
		return
	}
	var st storeState
	if json.Unmarshal(raw, &st) == nil {
		s.state = st
	}
}

func (s *Store) saveStateLocked() {
	if s.dir == "" {
		return
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return
	}
	if data, err := json.Marshal(s.state); err == nil {
		_ = writeAtomic(filepath.Join(s.dir, stateFile), data)
	}
}

func (s *Store) statusLocked() Status {
	st := Status{
		Source:          s.activeSource,
		RejectedVersion: s.state.RejectedVersion,
		ActivePath:      s.activePath,
		LastError:       s.lastError,
	}
	if s.active != nil {
		st.Version = s.active.Version
		st.Digest = Digest(s.activeRaw)
		st.IssuedAt = s.active.IssuedAt
		st.ExpiresAt = s.active.EffectiveExpiresAt().Format(time.RFC3339)
		st.Stale = s.active.IsExpired(s.now())
	}
	if s.activeSource != SourceEmbedded {
		st.CanRollback = true
	}
	return st
}

// LoadVerifiedFile loads a signed rules-bundle.json and its sibling .sig file
// from disk, verifying the Ed25519 signature against publicKeyHex.
func LoadVerifiedFile(bundlePath, publicKeyHex string) (*Bundle, error) {
	if publicKeyHex == "" {
		publicKeyHex = RulesPublicKey
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(bundlePath + ".sig")
	if err != nil {
		return nil, err
	}
	if err := Verify(raw, sig, publicKeyHex); err != nil {
		return nil, err
	}
	return ParseAndValidate(raw)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
