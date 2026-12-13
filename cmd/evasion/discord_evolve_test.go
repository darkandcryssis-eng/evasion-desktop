package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/rotationstore"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tlsfake"
)

type suffixMatcher string

func (m suffixMatcher) Matches(host, sni string) bool { return sni == string(m) || host == string(m) }

func evolveTestProvider(t *testing.T) proxy.MultiGroupProvider {
	t.Helper()
	cfg, err := loadConfig(filepath.Join("..", "..", "examples", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := proxy.NewMultiGroupProvider([]proxy.GroupRule{
		{Name: "discord_cdn", Matcher: suffixMatcher("stable.dl2.discordapp.net"), Strategies: cfg.StrategiesRotation["discord_cdn"]},
		{Name: "discord_web", Matcher: suffixMatcher("web.test"), Strategies: cfg.StrategiesRotation["discord_web"]},
	}, nil, suffixMatcher("none.test"))
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// Потомки поставляемых стратегий обязаны в большинстве исполняться движком и переживать
// сохранение: иначе отбор тратил бы загрузки на неприменимое, а выведенное
// терялось бы при перезапуске.
func TestEvolvedChildrenExecuteAndSurviveStorage(t *testing.T) {
	provider := evolveTestProvider(t)
	evolver := newDiscordEvolver(provider, nil, slog.New(slog.DiscardHandler))
	if evolver == nil {
		t.Fatal("отбор не создан для поставляемых групп Discord")
	}
	parents := provider.Strategies("discord_cdn")
	hello := tlsfake.FreshGoogleClientHello()
	bred, unusable := 0, 0
	for i := 0; i < 60; i++ {
		child, err := evolver.breed(parents[i%len(parents)].Strategy, parents[(i+1)%len(parents)].Strategy, i)
		if err != nil {
			continue
		}
		bred++
		id, err := strategy.ComputeID(child)
		if err != nil {
			t.Fatalf("потомок %d: %v", i, err)
		}
		raw, err := strategy.Marshal(child)
		if err != nil {
			t.Fatalf("потомок %d не сохраняется: %v", i, err)
		}
		restored, err := strategy.Unmarshal(raw, strategy.DefaultLimits())
		if err != nil {
			t.Fatalf("потомок %d не читается обратно: %v\n%s", i, err, raw)
		}
		if got, _ := strategy.ComputeID(restored); got != id {
			t.Fatalf("потомок %d сменил id после сохранения", i)
		}
		static, err := proxy.NewStaticProvider(child)
		if err != nil {
			t.Fatal(err)
		}
		observer := &rotationBuildObserver{}
		engine, err := intercept.New(intercept.Options{
			ShortHelloFallback: true,
			Source: capture.NewSyntheticSource(capture.Packet{
				Data: rotationClientHelloPacket(t, false, hello),
				Dir:  core.DirectionOutbound,
			}),
			Sink:     &capture.SyntheticSink{},
			Flows:    flow.NewTable(16, time.Minute, intercept.TLSHelloDetector),
			Provider: static,
			Exec:     packetexec.New(),
			Parse:    intercept.TLSHelloParser,
			Observer: observer,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Run(context.Background()); err != nil {
			t.Fatalf("потомок %d: %v\n%s", i, err, raw)
		}
		// Часть потомков неисполнима на конкретном приветствии (например,
		// разрез по домену в подменённой нагрузке); таких отсеивает живая
		// загрузка, но их не должно быть много.
		if len(observer.failed) != 0 {
			unusable++
		}
	}
	if bred < 30 {
		t.Fatalf("выведено только %d потомков из 60", bred)
	}
	if unusable*3 > bred {
		t.Fatalf("неисполнимых потомков %d из %d", unusable, bred)
	}
}

func TestEvolverPromotesAndPrunes(t *testing.T) {
	provider := evolveTestProvider(t)
	evolver := newDiscordEvolver(provider, nil, slog.New(slog.DiscardHandler))
	evolver.path = filepath.Join(t.TempDir(), "evolved.json")
	parents := provider.Strategies("discord_cdn")
	results := []evolveResult{
		{sel: parents[3], passed: 3, trials: 3},
		{sel: parents[0], passed: 1, trials: 3},
	}
	evolver.promote(results)
	for group, id := range provider.ActiveStrategies() {
		if id != parents[3].ID {
			t.Fatalf("группа %s осталась на %s, ждали лучшую %s", group, id, parents[3].ID)
		}
	}
	before := len(provider.Strategies("discord_cdn"))
	for i := 0; len(evolver.evolved) < evolveKeep+2 && i < 200; i++ {
		child, err := evolver.breed(parents[0].Strategy, parents[1].Strategy, i)
		if err != nil {
			continue
		}
		if id, ok := evolver.admit(child); ok {
			evolver.evolved[id] = child
		}
	}
	evolver.prune()
	if got := len(provider.Strategies("discord_cdn")); got != before+evolveKeep {
		t.Fatalf("после чистки в группе %d стратегий, ждали %d", got, before+evolveKeep)
	}
	evolver.save()
	fresh := newDiscordEvolver(evolveTestProvider(t), nil, slog.New(slog.DiscardHandler))
	fresh.path = evolver.path
	fresh.restoreNetwork(fresh.fingerprint)
	if networkFingerprint() != "" && len(fresh.evolved) != evolveKeep {
		t.Fatalf("восстановлено %d стратегий, ждали %d", len(fresh.evolved), evolveKeep)
	}
}

func TestRotationRestoresLearnedDiscordSelectionOnNetworkReturn(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.DiscardHandler)
	provider := evolveTestProvider(t)
	evolver := newDiscordEvolver(provider, nil, logger)
	evolver.path = filepath.Join(dir, "evolved.json")
	store := rotationstore.New(filepath.Join(dir, "rotation.json"))
	const home = "known-network"
	evolver.fingerprint = home
	child := plainStrategy(provider.Strategies(evolveReferenceGrp)[0].Strategy)
	id, added := evolver.admit(child)
	if !added || !provider.SetActive(evolveReferenceGrp, id) {
		t.Fatal("could not select the learned Discord strategy")
	}
	evolver.evolved[id] = child
	provider.Record(evolveReferenceGrp, id, true)
	evolver.save()
	if err := store.Save(home, provider.ActiveStrategies(), time.Now()); err != nil {
		t.Fatal(err)
	}

	resetRotationNetwork(provider, store, "other-network", logger, evolver)
	if len(evolver.evolved) != 0 || provider.ActiveStrategies()[evolveReferenceGrp] == id {
		t.Fatal("learned strategy leaked onto another network")
	}
	resetRotationNetwork(provider, store, home, logger, evolver)
	if evolver.evolved[id] == nil || provider.ActiveStrategies()[evolveReferenceGrp] != id || provider.Scores(evolveReferenceGrp)[id] != (proxy.Score{OK: 1}) {
		t.Fatal("returning to a known network did not restore its learned strategy, score and selection")
	}
}

func TestEvolverRunsOnPhysicalAdapterWithTUN(t *testing.T) {
	route := netbind.Route{
		Tunnel: true, Default: netbind.Adapter{Index: 42}, Physical: netbind.Adapter{Index: 13},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var boundIndex uint32
	var dials atomic.Int32
	bind := func(index uint32) netbind.DialContextFunc {
		boundIndex = index
		return func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			cancel()
			return nil, context.Canceled
		}
	}
	dial := discordEvolverRouteDial(route, bind)
	if dial == nil || boundIndex != route.Physical.Index {
		t.Fatalf("TUN strategy selection bound adapter %d, want %d", boundIndex, route.Physical.Index)
	}
	current := route
	e := newDiscordEvolver(evolveTestProvider(t), dial, slog.New(slog.DiscardHandler))
	e.routeCurrent = func() bool {
		return discordEvolverRouteCurrent(route, func() (netbind.Route, error) { return current, nil })
	}
	current.Physical.Index++
	if err := e.cycleForHost(ctx, ""); err == nil || dials.Load() != 0 {
		t.Fatalf("cycle on changed route: dials=%d err=%v", dials.Load(), err)
	}
	current = route
	if err := e.cycleForHost(ctx, ""); !errors.Is(err, context.Canceled) || dials.Load() != 1 {
		t.Fatalf("cycle on current TUN route: dials=%d err=%v", dials.Load(), err)
	}
	route.Physical = netbind.Adapter{}
	if discordEvolverRouteDial(route, bind) != nil {
		t.Fatal("TUN without a physical adapter must not run on the default route")
	}
}

func TestEvolverRouteCurrentIgnoresNonTunnelDefaultAdapterChange(t *testing.T) {
	start := netbind.Route{Default: netbind.Adapter{Index: 1}, Physical: netbind.Adapter{Index: 1}}
	current := start
	current.Default.Index = 2
	detect := func() (netbind.Route, error) { return current, nil }
	if !discordEvolverRouteCurrent(start, detect) {
		t.Fatal("unbound selection should follow the new default when the physical adapter is unchanged")
	}
	start.Tunnel, current.Tunnel = true, true
	if discordEvolverRouteCurrent(start, detect) {
		t.Fatal("bound selection must wait for interception to be rebuilt when the TUN changes")
	}
}

func TestEvolverFallsBackToSiteWhenManifestIsFrozen(t *testing.T) {
	cfg, err := loadConfig(filepath.Join("..", "..", "examples", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := proxy.NewMultiGroupProvider([]proxy.GroupRule{
		{Name: "discord_cdn", Matcher: suffixMatcher("stable.dl2.discordapp.net"), Strategies: cfg.StrategiesRotation["discord_cdn"]},
		{Name: "discord_web", Matcher: suffixMatcher("discord.com"), Strategies: cfg.StrategiesRotation["discord_web"]},
		{Name: "discord_updates", Matcher: suffixMatcher("updates.discord.com"), Strategies: cfg.StrategiesRotation["discord_updates"]},
	}, nil, suffixMatcher("none.test"))
	if err != nil {
		t.Fatal(err)
	}
	dials := 0
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("frozen")
	}
	evolver := newDiscordEvolver(provider, dial, slog.New(slog.DiscardHandler))
	target, err := evolver.target(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if target.String() != evolveFallbackURL || evolver.minBytes != 0 {
		t.Fatalf("цель %s, порог %d", target, evolver.minBytes)
	}
	if want := 1 + len(provider.Strategies(evolveUpdatesGrp)); dials != want {
		t.Fatalf("манифест запрошен %d раз, ждали %d (без приёма и на каждой стратегии)", dials, want)
	}
}

func TestEvolverRejectsTimedOutUrgentPackageAfterMinimumBytes(t *testing.T) {
	e := discordEvolver{minBytes: discordUpdateMinBytes, probeGroup: evolveReferenceGrp}
	data := make([]byte, discordUpdateMinBytes)
	body := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(context.DeadlineExceeded))
	if got, reason := e.scoreDownload(t.Context(), body, discordUpdatePackageSize); got != core.OutcomeFail || reason != core.ReasonTimeout {
		t.Fatalf("partially read package: outcome=%v reason=%v", got, reason)
	}
	if got, _ := e.scoreDownload(t.Context(), bytes.NewReader(data), discordUpdatePackageSize); got != core.OutcomeOK {
		t.Fatalf("completed package: outcome=%v", got)
	}
}

func TestDiscordAppCheckRejectsStalledScriptAfterSuccessfulPage(t *testing.T) {
	const asset = "/assets/startup.js"
	requests := 0
	_, ok := discordDownloadApp(func(target string) ([]byte, int64, error) {
		requests++
		switch target {
		case evolveFallbackURL:
			return []byte(asset), int64(len(asset)), nil
		case "https://discord.com" + asset:
			return nil, 0, context.DeadlineExceeded
		default:
			t.Fatalf("unexpected request %s", target)
			return nil, 0, nil
		}
	})
	if ok || requests != 2 {
		t.Fatalf("app asset stall: ok=%v requests=%d", ok, requests)
	}
}

func TestDiscordStartupHealthWakesEvolverForStalledHost(t *testing.T) {
	for _, want := range []string{discordGatewayHost, "discord.com", "updates.discord.com", "media.discordapp.net"} {
		t.Run(want, func(t *testing.T) {
			cfg, err := loadConfig(filepath.Join("..", "..", "examples", "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			provider, err := proxy.NewMultiGroupProvider([]proxy.GroupRule{
				{Name: evolveReferenceGrp, Matcher: suffixMatcher("media.discordapp.net"), Strategies: cfg.StrategiesRotation[evolveReferenceGrp]},
				{Name: "discord_gateway", Matcher: suffixMatcher(discordGatewayHost), Strategies: cfg.StrategiesRotation["discord_gateway"]},
				{Name: "discord_web", Matcher: suffixMatcher("discord.com"), Strategies: cfg.StrategiesRotation["discord_web"]},
				{Name: evolveUpdatesGrp, Matcher: suffixMatcher("updates.discord.com"), Strategies: cfg.StrategiesRotation[evolveUpdatesGrp]},
			}, nil, suffixMatcher("none.test"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			wake, dialed := make(chan string, 1), make(chan string, 1)
			e := newDiscordEvolver(provider, func(_ context.Context, _, address string) (net.Conn, error) {
				dialed <- address
				cancel()
				return nil, context.Canceled
			}, slog.New(slog.DiscardHandler))
			e.wake = wake
			health := discordTunnelHealth{onDirectFailure: func(host string) { wake <- host }}
			health.check(ctx, nil, nil,
				func(context.Context, netbind.DialContextFunc) error {
					if want == discordGatewayHost {
						return errors.New("stalled gateway")
					}
					return nil
				},
				func(context.Context, netbind.DialContextFunc) (string, bool) { return "app", want != "discord.com" },
				func(context.Context, netbind.DialContextFunc) (string, string, bool) {
					if want != "updates.discord.com" && want != "media.discordapp.net" {
						t.Fatal("startup health continued past the failed probe")
					}
					return "stalled manifest", want, false
				})
			e.run(ctx)
			select {
			case got := <-dialed:
				if got != net.JoinHostPort(want, "443") {
					t.Fatalf("first urgent probe dialed %q, want %q", got, want)
				}
			default:
				t.Fatal("selection did not wake before the background delay")
			}
		})
	}
}
