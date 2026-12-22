// A Worker can import the precompiled module. No Node or network APIs here.
export interface Binding {
  issuer: string
  subject: string
  tenant: string
  audience: string
  kind: 'human' | 'workload'
}
export interface ResourceRequest {
  audience: string
  tenant: string
  action: string
  resource_type: string
  resource_id: string
  revision: string
  operation: string
}
interface Session {
  binding: Binding
  verified: boolean
  generation: number
  session: string
}
export interface Facts {
  expected: Binding
  assertion: Session & { issued: number; expires: number }
  state: { binding: Binding; active: boolean; generation: number }
  now: number
  request: ResourceRequest
  max_age: number
  proof?: Session & { request: ResourceRequest; id: string; at: number }
}
type Policy = (binding: Binding, request: ResourceRequest) => 'allow' | 'stepup' | 'deny'
type Consume = (id: string) => Promise<boolean>

// Use plain trusted server records. A policy evaluates the proposed action
// without side effects. Only a true return permits that exact action.
export async function authorize(
  module: WebAssembly.Module, facts: Facts, policy: Policy, consume?: Consume,
): Promise<boolean> {
  try {
    const f = structuredClone(facts)
    const result = policy({ ...f.expected }, { ...f.request })
    const bytes = new TextEncoder().encode(JSON.stringify({ ...f, policy: result }))
    if (bytes.length > 16384) return false
    const exports = new WebAssembly.Instance(module).exports
    const input = exports.katra_input as () => number
    const decide = exports.katra_decide as (length: number) => number
    const memory = exports.memory as WebAssembly.Memory
    const address = input()
    new Uint8Array(memory.buffer, address, bytes.length).set(bytes)
    switch (decide(bytes.length)) {
      case 1: return true
      case 2: return !!f.proof && (await consume?.(f.proof.id)) === true
      default: return false
    }
  } catch {
    return false
  }
}
