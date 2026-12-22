// Package katra evaluates verified identity facts and a host policy with a
// pinned Rust/Wasm decision module. Inputs must come from trusted adapters.
package katra

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/tetratelabs/wazero"
	"unicode/utf8"
)

var ErrDenied = errors.New("katra: access denied")

type Binding struct {
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	Audience string `json:"audience"`
	Tenant   string `json:"tenant"`
	Kind     string `json:"kind"`
}
type Assertion struct {
	Binding    Binding `json:"binding"`
	Verified   bool    `json:"verified"`
	Session    string  `json:"session"`
	Generation uint64  `json:"generation"`
	Issued     uint64  `json:"issued"`
	Expires    uint64  `json:"expires"`
}
type State struct {
	Binding    Binding `json:"binding"`
	Active     bool    `json:"active"`
	Generation uint64  `json:"generation"`
}
type Request struct {
	Audience     string `json:"audience"`
	Tenant       string `json:"tenant"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Revision     string `json:"revision"`
	Operation    string `json:"operation"`
}
type Proof struct {
	Binding    Binding `json:"binding"`
	Session    string  `json:"session"`
	Generation uint64  `json:"generation"`
	Request    Request `json:"request"`
	ID         string  `json:"id"`
	Verified   bool    `json:"verified"`
	At         uint64  `json:"at"`
}

// Facts is a trusted server snapshot. All times and durations use milliseconds.
type Facts struct {
	Expected  Binding   `json:"expected"`
	Assertion Assertion `json:"assertion"`
	State     State     `json:"state"`
	Now       uint64    `json:"now"`
	Request   Request   `json:"request"`
	MaxAge    uint64    `json:"max_age"`
	Proof     *Proof    `json:"proof,omitempty"`
}
type Decision string

const (
	Allow  Decision = "allow"
	StepUp Decision = "stepup"
)

// Policy must be a side-effect-free evaluation of current host grants.
// Its arguments are candidates, not an authentication result.
type Policy func(context.Context, Binding, Request) (Decision, error)

// Consume must atomically accept a globally unique proof ID at most once.
type Consume func(context.Context, string) (bool, error)

type Engine struct {
	runtime wazero.Runtime
	module  wazero.CompiledModule
}

// New requires a trusted build of this revision's katra.wasm.
func New(ctx context.Context, wasm []byte) (*Engine, error) {
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().WithCloseOnContextDone(true))
	mod, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		rt.Close(ctx)
		return nil, err
	}
	if mod.ExportedFunctions()["katra_input"] == nil || mod.ExportedFunctions()["katra_decide"] == nil || mod.ExportedMemories()["memory"] == nil {
		rt.Close(ctx)
		return nil, errors.New("katra: missing decision interface")
	}
	return &Engine{rt, mod}, nil
}
func (e *Engine) Close(ctx context.Context) error { return e.runtime.Close(ctx) }

func validEncoding(values ...string) bool {
	for _, s := range values {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}
func (b Binding) validEncoding() bool {
	return validEncoding(b.Issuer, b.Subject, b.Audience, b.Tenant, b.Kind)
}
func (r Request) validEncoding() bool {
	return validEncoding(r.Audience, r.Tenant, r.Action, r.ResourceType, r.ResourceID, r.Revision, r.Operation)
}

// Authorize returns nil only for this request. Do not cache the result.
func (e *Engine) Authorize(ctx context.Context, f Facts, policy Policy, consume Consume) error {
	if e == nil || e.runtime == nil || policy == nil || ctx.Err() != nil {
		return ErrDenied
	}
	if !f.Expected.validEncoding() || !f.Assertion.Binding.validEncoding() || !f.State.Binding.validEncoding() || !f.Request.validEncoding() || !validEncoding(f.Assertion.Session) {
		return ErrDenied
	}
	if f.Proof != nil {
		p := *f.Proof
		if !p.Binding.validEncoding() || !p.Request.validEncoding() || !validEncoding(p.Session, p.ID) {
			return ErrDenied
		}
		f.Proof = &p
	}
	d, err := policy(ctx, f.Expected, f.Request)
	if err != nil || !validEncoding(string(d)) {
		return ErrDenied
	}
	raw, err := json.Marshal(struct {
		Facts
		Policy Decision `json:"policy"`
	}{f, d})
	if err != nil || len(raw) > 16384 {
		return ErrDenied
	}
	// Each invocation owns its memory. No shared decision handle or store lock.
	m, err := e.runtime.InstantiateModule(ctx, e.module, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return ErrDenied
	}
	defer m.Close(ctx)
	addr, err := m.ExportedFunction("katra_input").Call(ctx)
	if err != nil || len(addr) != 1 || !m.Memory().Write(uint32(addr[0]), raw) {
		return ErrDenied
	}
	out, err := m.ExportedFunction("katra_decide").Call(ctx, uint64(len(raw)))
	if err != nil || len(out) != 1 || ctx.Err() != nil {
		return ErrDenied
	}
	switch out[0] {
	case 1:
		return nil
	case 2:
		if f.Proof != nil && consume != nil {
			ok, err := consume(ctx, f.Proof.ID)
			if err == nil && ok && ctx.Err() == nil {
				return nil
			}
		}
	}
	return ErrDenied
}
