//! Pure decisions over trusted, externally verified facts. No token parsing or I/O.
#![deny(unsafe_code)]
use serde::Deserialize;

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    issuer: String,
    subject: String,
    audience: String,
    tenant: String,
    kind: Kind,
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Human,
    Workload,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    binding: Binding,
    verified: bool,
    session: String,
    generation: u64,
    issued: u64,
    expires: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    binding: Binding,
    active: bool,
    generation: u64,
}
#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Request {
    audience: String,
    tenant: String,
    action: String,
    resource_type: String,
    resource_id: String,
    revision: String,
    operation: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    binding: Binding,
    session: String,
    generation: u64,
    request: Request,
    id: String,
    verified: bool,
    at: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    expected: Binding,
    assertion: Assertion,
    state: State,
    now: u64,
    request: Request,
    policy: String,
    max_age: u64,
    proof: Option<Proof>,
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}
// Stay within the exact integer range shared by JSON hosts.
fn positive(n: u64) -> bool {
    n > 0 && n <= 9_007_199_254_740_991
}

impl Input {
    fn bound(&self) -> bool {
        let b = &self.expected;
        let a = &self.assertion;
        a.verified
            && [&b.issuer, &b.subject, &b.tenant, &b.audience, &a.session]
                .into_iter()
                .all(|v| valid(v))
            && a.binding == *b
    }
    fn current(&self) -> bool {
        let a = &self.assertion;
        self.state.active
            && self.state.binding == self.expected
            && positive(a.generation)
            && a.generation == self.state.generation
            && positive(a.issued)
            && positive(a.expires)
            && a.issued <= self.now
            && self.now < a.expires
    }
    fn scoped(&self) -> bool {
        let r = &self.request;
        self.expected.tenant == r.tenant
            && self.expected.audience == r.audience
            && [
                &r.action,
                &r.resource_type,
                &r.resource_id,
                &r.revision,
                &r.operation,
            ]
            .into_iter()
            .all(|v| valid(v))
    }
    fn fresh(&self) -> bool {
        let Some(p) = &self.proof else { return false };
        let a = &self.assertion;
        self.expected.kind == Kind::Human
            && p.verified
            && valid(&p.id)
            && p.binding == self.expected
            && p.generation == a.generation
            && p.session == a.session
            && p.request == self.request
            && a.issued <= p.at
            && p.at <= self.now
            && positive(self.max_age)
            && self.now - p.at < self.max_age
    }
}

const DENY: u32 = 0;
const ALLOW: u32 = 1;
// The host must still atomically consume the exact proof ID.
const CONSUME: u32 = 2;

fn evaluate(v: &Input) -> u32 {
    if !v.bound() || !v.current() || !v.scoped() {
        return DENY;
    }
    match v.policy.as_str() {
        "allow" => ALLOW,
        "stepup" if v.fresh() => CONSUME,
        _ => DENY,
    }
}

const LIMIT: usize = 16 * 1024;
pub fn check(bytes: &[u8]) -> u32 {
    if bytes.len() > LIMIT {
        return DENY;
    }
    serde_json::from_slice(bytes).map_or(DENY, |v| evaluate(&v))
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use std::cell::RefCell;
    thread_local! {static BUFFER:RefCell<[u8;LIMIT]>=const{RefCell::new([0;LIMIT])};}
    // Only this standalone Wasm module exports the prefixed ABI symbol.
    #[allow(unsafe_code)]
    #[no_mangle]
    pub extern "C" fn katra_input() -> *mut u8 {
        BUFFER.with(|b| b.borrow_mut().as_mut_ptr())
    }
    // Only this standalone Wasm module exports the prefixed ABI symbol.
    #[allow(unsafe_code)]
    #[no_mangle]
    pub extern "C" fn katra_decide(len: usize) -> u32 {
        BUFFER.with(|b| {
            let mut data = b.borrow_mut();
            let decision = data.get(..len).map_or(DENY, check);
            data.fill(0);
            decision
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    #[test]
    fn native_comparison() {
        let cases: Value = serde_json::from_str(include_str!("../specs/cases.json")).unwrap();
        let example: Value =
            serde_json::from_str(include_str!("../testdata/example.json")).unwrap();
        for (model, table) in cases.as_object().unwrap() {
            for row in table["rows"].as_array().unwrap() {
                let mut v = example.clone();
                v["policy"] = json!("allow");
                let yes = |i: usize| row[i].as_bool().unwrap();
                let mut consumed = false;
                match model.as_str() {
                    "binding" => {
                        v["assertion"]["verified"] = row[0].clone();
                        if !yes(1) {
                            v["assertion"]["binding"]["subject"] = json!("wrong");
                        }
                        if !yes(2) {
                            v["assertion"]["binding"]["tenant"] = json!("wrong");
                        }
                    }
                    "current" => {
                        v["state"]["active"] = row[0].clone();
                        if !yes(1) {
                            v["state"]["generation"] = json!(3);
                        }
                        if !yes(2) {
                            v["now"] = json!(5000);
                        }
                    }
                    "access" => {
                        v["state"]["active"] = row[0].clone();
                        if !yes(1) {
                            v["request"]["audience"] = json!("elsewhere");
                        }
                        if !yes(2) {
                            v["policy"] = json!("deny");
                        }
                    }
                    "stepup" => {
                        v["policy"] = json!("stepup");
                        if !yes(0) {
                            for key in [
                                "expected",
                                "assertion/binding",
                                "state/binding",
                                "proof/binding",
                            ] {
                                v.pointer_mut(&format!("/{key}")).unwrap()["kind"] =
                                    json!("workload");
                            }
                        }
                        v["proof"]["verified"] = row[1].clone();
                        consumed = yes(2);
                    }
                    _ => panic!("unexpected model"),
                }
                let result = check(&serde_json::to_vec(&v).unwrap());
                assert_eq!(
                    result == ALLOW || (result == CONSUME && consumed),
                    yes(3),
                    "{model} {row}"
                );
            }
        }
        assert_eq!(check(b"{}"), DENY);
        assert_eq!(check(&vec![0; LIMIT + 1]), DENY);
    }
}
