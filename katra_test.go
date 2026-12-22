package katra

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

func fixture(t *testing.T) (*Engine, Facts) {
	t.Helper()
	wasm, err := os.ReadFile("target/wasm32-unknown-unknown/release/katra.wasm")
	if err != nil {
		t.Fatal("run make verify to build katra.wasm", err)
	}
	e, err := New(t.Context(), wasm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(context.Background()) })
	var f Facts
	load(t, "testdata/example.json", &f)
	return e, f
}
func load(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, dst); err != nil {
		t.Fatal(err)
	}
}
func decision(d Decision) Policy {
	return func(context.Context, Binding, Request) (Decision, error) { return d, nil }
}

func TestAlliumCases(t *testing.T) {
	e, base := fixture(t)
	var tables map[string]struct{ Rows [][4]bool }
	load(t, "specs/cases.json", &tables)
	if len(tables) != 4 {
		t.Fatal("incomplete comparison")
	}
	for model, table := range tables {
		if len(table.Rows) != 8 {
			t.Fatal(model)
		}
		for _, r := range table.Rows {
			f := base
			p := *base.Proof
			f.Proof = &p
			d := Allow
			switch model {
			case "binding":
				f.Assertion.Verified = r[0]
				if !r[1] {
					f.Assertion.Binding.Issuer = "https://other.example"
				}
				if !r[2] {
					f.Assertion.Binding.Audience = "other"
				}
			case "current":
				f.State.Active = r[0]
				if !r[1] {
					f.State.Generation++
				}
				if !r[2] {
					f.Now = f.Assertion.Expires
				}
			case "access":
				f.State.Active = r[0]
				if !r[1] {
					f.Request.Tenant = "other"
				}
				if !r[2] {
					d = "deny"
				}
			case "stepup":
				d = StepUp
				if !r[0] {
					f.Expected.Kind = "workload"
					f.State.Binding = f.Expected
					f.Assertion.Binding = f.Expected
					p.Binding = f.Expected
				}
				if !r[1] {
					p.Request.Revision = "old"
				}
			default:
				t.Fatal(model)
			}
			calls := 0
			err := e.Authorize(t.Context(), f, decision(d), func(context.Context, string) (bool, error) { calls++; return r[2], nil })
			if (err == nil) != r[3] || (calls == 1) != (model == "stepup" && r[0] && r[1]) {
				t.Fatalf("%s %v %v calls %d", model, r, err, calls)
			}
		}
	}
}
func TestDomains(t *testing.T) {
	e, base := fixture(t)
	for _, v := range [][3]string{{"workspace", "workspace", "invite"}, {"service", "job", "view"}, {"ledger", "account", "read"}} {
		f := base
		f.Expected.Audience = v[0]
		f.Assertion.Binding = f.Expected
		f.State.Binding = f.Expected
		f.Request.Audience = v[0]
		f.Request.ResourceType = v[1]
		f.Request.Action = v[2]
		grants := map[Binding]Request{f.Expected: f.Request}
		policy := func(_ context.Context, b Binding, r Request) (Decision, error) {
			if grants[b] == r {
				return Allow, nil
			}
			return "", nil
		}
		if err := e.Authorize(t.Context(), f, policy, nil); err != nil {
			t.Fatal(v, err)
		}
		for _, change := range []func(*Facts){
			func(f *Facts) { f.Assertion.Binding.Audience = "foreign" },
			func(f *Facts) { f.State.Binding.Tenant = "foreign" },
			func(f *Facts) { f.Request.Action = "delete" },
			func(f *Facts) { f.Request.ResourceID = "another" },
			func(f *Facts) { f.Request.Revision = "new" },
			func(f *Facts) { f.Request.Operation = "different" },
			func(f *Facts) { f.Assertion.Binding.Subject = "another" },
			func(f *Facts) { f.Assertion.Issued = f.Now + 1 },
			func(f *Facts) { f.Request.ResourceID = "\xff" },
		} {
			bad := f
			change(&bad)
			if e.Authorize(t.Context(), bad, policy, nil) == nil {
				t.Fatal("unexpected authority", v)
			}
		}
	}
}
func TestStepUp(t *testing.T) {
	e, f := fixture(t)
	ctx := t.Context()
	storeFailure := func(context.Context, string) (bool, error) { return true, errors.New("unavailable") }
	if e.Authorize(ctx, f, nil, nil) == nil || e.Authorize(ctx, f, decision(StepUp), nil) == nil || e.Authorize(ctx, f, decision(StepUp), storeFailure) == nil {
		t.Fatal("missing authority")
	}
	for _, change := range []func(*Proof){
		func(p *Proof) { p.At = f.Now - f.MaxAge },
		func(p *Proof) { p.At = f.Now + 1 },
		func(p *Proof) { p.Request.Operation = "other" },
		func(p *Proof) { p.Session = "other" },
		func(p *Proof) { p.Generation++ },
		func(p *Proof) { p.ID = "" },
	} {
		bad := f
		p := *f.Proof
		change(&p)
		bad.Proof = &p
		if e.Authorize(ctx, bad, decision(StepUp), func(context.Context, string) (bool, error) { t.Fatal("consumed invalid proof"); return false, nil }) == nil {
			t.Fatal("accepted invalid proof")
		}
	}
	var seen atomic.Bool
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			err := e.Authorize(ctx, f, decision(StepUp), func(_ context.Context, id string) (bool, error) {
				return id == "proof-1" && seen.CompareAndSwap(false, true), nil
			})
			if err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("expected one consumption", wins.Load())
	}
}

func TestWorkloadAndValidityBoundary(t *testing.T) {
	e, f := fixture(t)
	f.Expected.Kind = "workload"
	f.Assertion.Binding = f.Expected
	f.State.Binding = f.Expected
	f.Proof = nil
	f.Now = f.Assertion.Issued
	if err := e.Authorize(t.Context(), f, decision(Allow), nil); err != nil {
		t.Fatal(err)
	}
	if e.Authorize(t.Context(), f, decision(StepUp), nil) == nil {
		t.Fatal("workload substituted for human")
	}
	f.Now = f.Assertion.Expires
	if e.Authorize(t.Context(), f, decision(Allow), nil) == nil {
		t.Fatal("accepted expired workload")
	}
}
