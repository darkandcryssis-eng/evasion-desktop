package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
)

func TestMobileAllowlistRequiresDomesticAccessAndAllExternalFailures(t *testing.T) {
	for _, tc := range []struct {
		name               string
		domestic, external networkReachability
		externalException  networkReachability
		want               bool
	}{
		{"allowlist", reachOK, reachFailed, reachFailed, true},
		{"offline", reachFailed, reachFailed, reachFailed, false},
		{"external recovery", reachOK, reachFailed, reachOK, false},
		{"uncertain", reachOK, reachFailed, reachUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := detectMobileAllowlist(t.Context(), func(_ context.Context, target string) networkReachability {
				if target == domesticChecks[0] || target == domesticChecks[1] {
					return tc.domestic
				}
				if target == externalChecks[0] {
					return tc.externalException
				}
				return tc.external
			})
			if got != tc.want {
				t.Fatalf("detected=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestMobileAllowlistDoesNotTreatResolverErrorsAsBlocking(t *testing.T) {
	for _, failure := range []error{
		&net.DNSError{IsNotFound: true},
		&net.DNSError{IsTimeout: true},
	} {
		got := detectMobileAllowlist(t.Context(), func(ctx context.Context, target string) networkReachability {
			if target == domesticChecks[0] || target == domesticChecks[1] {
				return reachOK
			}
			return allowlistRequestFailure(ctx, &url.Error{Op: "Get", URL: target, Err: failure})
		})
		if got {
			t.Errorf("resolver failure %v was reported as an allowlist", failure)
		}
	}
}

func TestYouTubeInconclusiveAndAllowlistDoNotCycle(t *testing.T) {
	a, _ := recoveryFixture(t)
	blocked := true
	a.allowlist = func() bool { return blocked }
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		if blocked || name != "active" {
			t.Errorf("unexpected probe for %s while allowlist=%v", name, blocked)
		}
		checks := goodYouTubeChecks(true)
		checks[0] = youtubeCheck{Target: "site", Stage: "tcp", Outcome: "inconclusive", Reason: core.ReasonConnectFailed}
		return checks
	}
	a.round(t.Context())
	if a.state.Phase != "mobile_allowlist" {
		t.Fatal(a.state)
	}
	blocked = false
	for range 3 {
		a.round(t.Context())
	}
	if a.state.Phase != "inconclusive" || a.state.Failures != 0 || a.state.Switches != 0 || !a.lastScan.IsZero() {
		t.Fatal(a.state)
	}
	a.flakyUntil = map[string]time.Time{"split": time.Now().Add(time.Hour)}
	a.state.HealthyAt = time.Now()
	a.identity = func() string { return "new network" }
	a.round(t.Context())
	if len(a.flakyUntil) != 0 || !a.state.HealthyAt.IsZero() {
		t.Fatal("old network's health carried forward")
	}
}

func TestLiveTransferRequiresAppliedStrategy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/short" {
			_, _ = w.Write([]byte("short"))
			return
		}
		_, _ = w.Write(make([]byte, youtubePageBytes))
	}))
	defer server.Close()
	a, _ := recoveryFixture(t)
	e := discordEvolver{dial: (&net.Dialer{}).DialContext, minBytes: youtubePageBytes}
	for _, tc := range []struct {
		id               core.StrategyID
		path             string
		youtube, discord core.Outcome
	}{
		{"", "/", core.OutcomeInconclusive, core.OutcomeInconclusive},
		{"actual", "/", core.OutcomeOK, core.OutcomeOK},
		{"unexpected", "/", core.OutcomeOK, core.OutcomeInconclusive},
		{"actual", "/short", core.OutcomeFail, core.OutcomeFail},
	} {
		watch := func(net.Conn) func() core.StrategyID { return func() core.StrategyID { return tc.id } }
		a.p.watchProbe = watch
		e.watchProbe = watch
		r := a.p.probe(t.Context(), "active", "site", server.URL+tc.path, false)
		if r.Stage != "transfer" || r.Outcome != tc.youtube.String() {
			t.Errorf("YouTube %s/%q: %+v", tc.path, tc.id, r)
		}
		target, err := url.Parse(server.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.download(t.Context(), target, "actual"); got != tc.discord {
			t.Errorf("Discord %s/%q: %s, want %s", tc.path, tc.id, got, tc.discord)
		}
	}
}

func TestLiveProbeClassifiesLocalFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx    context.Context
		stage  string
		err    error
		reason core.Reason
	}{
		{ctx, "transfer", nil, core.ReasonCanceled},
		{t.Context(), "dns", errors.New("resolver failed"), core.ReasonResolveFailed},
		{t.Context(), "tcp", errors.New("dial failed"), core.ReasonConnectFailed},
	} {
		if outcome, reason := liveProbeOutcome(tc.ctx, tc.stage, tc.err, true, false); outcome != core.OutcomeInconclusive || reason != tc.reason {
			t.Errorf("%s: %s/%s", tc.stage, outcome, reason)
		}
	}
}

func TestLiveProbeRetryDeadlinePreservesTransferFailure(t *testing.T) {
	retry, cancel := context.WithTimeoutCause(t.Context(), 0, errLiveProbeBudget)
	defer cancel()
	caller, stop := context.WithTimeout(t.Context(), 0)
	defer stop()
	for _, tc := range []struct {
		ctx      context.Context
		stage    string
		verified bool
		outcome  core.Outcome
		reason   core.Reason
	}{
		{retry, "transfer", true, core.OutcomeFail, core.ReasonTimeout},
		{retry, "transfer", false, core.OutcomeInconclusive, core.ReasonStrategyNotApplied},
		{retry, "tcp", false, core.OutcomeInconclusive, core.ReasonConnectFailed},
		{caller, "transfer", true, core.OutcomeInconclusive, core.ReasonCanceled},
	} {
		outcome, reason := liveProbeOutcome(tc.ctx, tc.stage, context.DeadlineExceeded, tc.verified, false)
		if outcome != tc.outcome || reason != tc.reason {
			t.Errorf("%s (verified=%v): got %s/%s, want %s/%s", tc.stage, tc.verified, outcome, reason, tc.outcome, tc.reason)
		}
	}
}
