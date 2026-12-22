import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { authorize } from '../target/edge/katra.js'

const wasm = new WebAssembly.Module(readFileSync('target/wasm32-unknown-unknown/release/katra.wasm'))
const example = JSON.parse(readFileSync('testdata/example.json'))
const cases = JSON.parse(readFileSync('specs/cases.json'))
for (const [model, {rows}] of Object.entries(cases)) {
  for (const [a,b,c,expected] of rows) {
    const f = structuredClone(example)
    let policy = 'allow'
    switch (model) {
      case 'binding':
        f.assertion.verified = a
        if (!b) f.assertion.binding.subject = 'different'
        if (!c) f.assertion.binding.kind = 'workload'
        break
      case 'current':
        f.state.active = a
        if (!b) f.assertion.generation++
        if (!c) f.now = f.assertion.expires
        break
      case 'access':
        f.state.active = a
        if (!b) f.request.audience = 'different'
        if (!c) policy = 'deny'
        break
      case 'stepup':
        policy = 'stepup'
        if (!a) for (const binding of [f.expected,f.assertion.binding,f.state.binding,f.proof.binding]) binding.kind = 'workload'
        if (!b) f.proof.request.operation = 'other'
        break
      default: assert.fail(model)
    }
    let calls = 0
    assert.equal(await authorize(wasm, f, () => policy, async () => { calls++; return c }), expected)
    assert.equal(calls, Number(model === 'stepup' && a && b))
  }
}

// The same authenticated user can be a member but not a job owner.
const member = new Set(['user-1'])
const workspace = (b,r) => member.has(b.subject) && r.action === 'invite' ? 'allow' : 'deny'
assert.equal(await authorize(wasm, example, workspace), true)
member.clear()
assert.equal(await authorize(wasm, example, workspace), false)
const job = structuredClone(example)
for (const x of [job.expected,job.state.binding,job.assertion.binding,job.request]) x.audience='service'
job.request.resource_type='job'
job.request.action='read'
const owners = new Map([['scope-1','user-1']])
const desk = (b,r) => r.resource_type==='job' && r.action==='read' && owners.get(r.resource_id)===b.subject ? 'allow':'deny'
assert.equal(await authorize(wasm, job, desk), true)
job.request.resource_id='other'
assert.equal(await authorize(wasm, job, desk), false)
job.assertion=example.assertion
job.request.resource_id='scope-1'
assert.equal(await authorize(wasm, job, desk), false)
assert.equal(await authorize(wasm, example, ()=>'stepup', async ()=>{throw Error()}), false)
assert.equal(await authorize(wasm, example, ()=>'unknown'), false)
assert.equal(await authorize(wasm, example, ()=>{throw Error()}), false)
assert.equal(await authorize(wasm, example, undefined), false)
console.log('Edge adapter: finite comparisons, workspace membership and job ownership passed')
