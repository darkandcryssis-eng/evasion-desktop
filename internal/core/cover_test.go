package core

import (
	"errors"
	"strings"
	"testing"
)

type textRoundTrip interface {
	MarshalText() ([]byte, error)
	String() string
}

func TestEnumTextRoundTrips(t *testing.T) {
	for k := ActionKind(0); k < 32; k++ {
		_, known := k.Arity()
		data, err := k.MarshalText()
		if known != (err == nil) {
			t.Fatalf("ActionKind(%d): known=%v err=%v", k, known, err)
		}
		if !known {
			if !strings.HasPrefix(k.String(), "ActionKind(") {
				t.Fatal(k.String())
			}
			continue
		}
		var back ActionKind
		if err := back.UnmarshalText(data); err != nil || back != k {
			t.Fatalf("ActionKind %s: %v", data, err)
		}
	}
	var k ActionKind
	if k.UnmarshalText([]byte("nope")) == nil {
		t.Fatal("ActionKind nope")
	}

	for d := Direction(0); d < 8; d++ {
		data, err := d.MarshalText()
		if err != nil {
			if !strings.HasPrefix(d.String(), "Direction(") {
				t.Fatal(d.String())
			}
			continue
		}
		var back Direction
		if err := back.UnmarshalText(data); err != nil || back != d {
			t.Fatalf("Direction %s: %v", data, err)
		}
	}
	var d Direction
	if d.UnmarshalText([]byte("sideways")) == nil {
		t.Fatal("Direction sideways")
	}

	for _, o := range []Outcome{OutcomeInconclusive, OutcomeOK, OutcomeThrottled, OutcomeFail} {
		data, _ := o.MarshalText()
		var back Outcome
		if err := back.UnmarshalText(data); err != nil || back != o {
			t.Fatalf("Outcome %s: %v", data, err)
		}
	}
	if Outcome(99).String() != "Outcome(99)" {
		t.Fatal(Outcome(99).String())
	}
	var o Outcome
	var unk *UnknownTokenError
	if err := o.UnmarshalText([]byte("maybe")); !errors.As(err, &unk) || !strings.Contains(err.Error(), "maybe") {
		t.Fatalf("Outcome maybe: %v", err)
	}

	for _, p := range []Phase{PhaseFast, PhaseSlow} {
		data, _ := p.MarshalText()
		var back Phase
		if err := back.UnmarshalText(data); err != nil || back != p {
			t.Fatalf("Phase %s: %v", data, err)
		}
	}
	if Phase(7).String() != "Phase(7)" {
		t.Fatal(Phase(7).String())
	}
	var p Phase
	if p.UnmarshalText([]byte("medium")) == nil {
		t.Fatal("Phase medium")
	}

	for _, a := range []AccessType{AccessUnknown, AccessWired, AccessMobile} {
		data, _ := a.MarshalText()
		var back AccessType
		if err := back.UnmarshalText(data); err != nil || back != a {
			t.Fatalf("AccessType %s: %v", data, err)
		}
	}
	if AccessType(9).String() != "unknown" {
		t.Fatal(AccessType(9).String())
	}
	a := AccessMobile
	if err := a.UnmarshalText(nil); err != nil || a != AccessUnknown {
		t.Fatal("пустой тип доступа")
	}
	if a.UnmarshalText([]byte("satellite")) == nil {
		t.Fatal("AccessType satellite")
	}

	for _, e := range cutKindTokens {
		if e.kind.String() != e.token {
			t.Fatal(e.token)
		}
	}
	if CutNone.String() != "none" || !strings.HasPrefix(CutKind(250).String(), "CutKind(") {
		t.Fatal("CutKind")
	}

	for _, e := range statusTokens {
		if e.status.String() != e.text {
			t.Fatal(e.text)
		}
	}
	if Status(200).String() != "unset" {
		t.Fatal(Status(200).String())
	}

	for _, e := range allCapabilities {
		if e.cap.String() != e.text {
			t.Fatal(e.text)
		}
	}
	if !strings.HasPrefix(Capability(1<<31).String(), "Capability(") {
		t.Fatal("Capability")
	}
	if StrategyID("s1").String() != "s1" || VantageID("v1").String() != "v1" {
		t.Fatal("ids")
	}
}

func TestPrimitiveSetUnion(t *testing.T) {
	a := PrimitiveSet(0).With(CapDuplicate)
	b := PrimitiveSet(0).With(CapDelay)
	u := a.Union(b)
	if !u.Has(CapDuplicate) || !u.Has(CapDelay) || !u.Contains(a) || !u.Contains(b) || a.Contains(u) {
		t.Fatalf("%b", u)
	}
}
