package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptrace"
	"sync"
	"syscall"

	"github.com/fitting-1c/evasion/internal/core"
)

type probeWatcher func(net.Conn) func() core.StrategyID

var errLiveProbeBudget = errors.New("live probe budget exhausted")

type liveProbe struct {
	mu       sync.Mutex
	stage    string
	watch    probeWatcher
	read     []func() core.StrategyID
	finished bool
}

func (p *liveProbe) set(stage string) {
	p.mu.Lock()
	p.stage = stage
	p.mu.Unlock()
}

func (p *liveProbe) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { p.set("dns") },
		DNSDone: func(d httptrace.DNSDoneInfo) {
			if d.Err == nil {
				p.set("tcp")
			}
		},
		ConnectStart:      func(string, string) { p.set("tcp") },
		TLSHandshakeStart: func() { p.set("tls") },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				p.set("http")
			}
		},
	})
}

func (p *liveProbe) connected(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.finished && p.watch != nil {
		p.read = append(p.read, p.watch(c))
	}
}

func (p *liveProbe) finish() (string, core.StrategyID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finished = true
	var applied core.StrategyID
	for _, read := range p.read {
		applied = read()
	}
	p.read = nil
	return p.stage, applied
}

func liveProbeOutcome(parent context.Context, stage string, err error, verified, ok bool) (core.Outcome, core.Reason) {
	switch {
	case (parent.Err() != nil && context.Cause(parent) != errLiveProbeBudget) || errors.Is(err, context.Canceled):
		return core.OutcomeInconclusive, core.ReasonCanceled
	case stage == "dns":
		return core.OutcomeInconclusive, core.ReasonResolveFailed
	case stage == "tcp":
		return core.OutcomeInconclusive, core.ReasonConnectFailed
	case !verified:
		return core.OutcomeInconclusive, core.ReasonStrategyNotApplied
	case ok:
		return core.OutcomeOK, ""
	case errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENOBUFS),
		errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, net.ErrClosed):
		return core.OutcomeInconclusive, core.ReasonLocalError
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return core.OutcomeInconclusive, core.ReasonTLSRejected
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return core.OutcomeInconclusive, core.ReasonTLSRejected
	}
	if op, ok := errors.AsType[*net.OpError](err); stage == "tls" && ok && op.Op == "remote error" {
		return core.OutcomeInconclusive, core.ReasonTLSRejected
	}
	if timeout, ok := errors.AsType[net.Error](err); errors.Is(err, context.DeadlineExceeded) || ok && timeout.Timeout() {
		return core.OutcomeFail, core.ReasonTimeout
	}
	return core.OutcomeFail, ""
}
