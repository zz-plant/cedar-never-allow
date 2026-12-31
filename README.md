# Cedar Never-Allow

Verify that your Cedar authorization policies never allow requests that match a plain-YAML **never-allow** rule. If they do, the check fails with a concrete request and entity store as the counterexample.

Built on [Cedar](https://www.cedarpolicy.com/), [Cedar SymCC](https://github.com/cedar-policy/cedar/tree/main/cedar-policy-symcc), and [CVC5](https://cvc5.github.io/). No theorem-prover syntax in the YAML or the output.

Cedar is an open-source authorization policy language (AWS/CNCF). If your service already evaluates Cedar policies, point this tool at your schema and policy files. If you do not use Cedar yet, this is not a policy engine; start with Cedar or an engine that supports it.

<p align="center">
  <img src="docs/readme/check.svg" alt="A looping terminal clip of never-allow check on the demo files. First the broad policy: both rules fail, and the nurse rule shows a nurse reading a high-sensitivity record. Then the policy allows only doctors: the nurse rule passes and the restricted-ward rule still fails" width="664">
</p>

Two runs on the demo files, with the output shortened. First, any role may read, and each rule comes back with a request that breaks it. Then only doctors may read, which fixes the nurse rule and leaves the ward rule failing.

> Status: v0 MVP. The YAML compiler is a small wrapper around Cedar SymCC. Cedar SymCC is formally modeled in Lean; this project is not affiliated with AWS or the Cedar project.

## 5-minute demo

Requirements: Rust (stable), and CVC5 **1.3.1** (the version required by `cedar-policy-symcc 0.10`). Put `cvc5` on `PATH` or set `CVC5=/path/to/cvc5`.

On Linux x86_64 you can skip Rust and use the prebuilt binary:

```sh
curl -fsSL https://github.com/zz-plant/cedar-never-allow/releases/download/v0.1.0/never-allow-linux-x86_64.tar.gz | tar -xz
./never-allow doctor
```

```sh
cargo build --release
./target/release/never-allow doctor          # checks cvc5 1.3.1
./target/release/never-allow init --dir demo
cd demo
CVC5=/path/to/cvc5 ../target/release/never-allow check
```

`init` writes three files:

- `schema.cedarschema` — your Cedar schema
- `policies.cedar` — your Cedar policy set
- `never-allow.yml` — the negative rules to prove

The included policy is intentionally broad (`permit(principal is Role, action == "read", resource is Patient)`), so `check` fails with two counterexamples:

```text
FAIL  no-nurse-high-sensitivity
      Nurses must never read high-sensitivity patient records
      allowed
      principal: Role::"nurse", action: Action::"read", resource: Patient::"<any>"
      entities: [
        Patient::"<any>" { sensitivity: "high", ward: "A" },
        Action::"read",
        Role::"nurse",
      ]
FAIL  no-ward-escape
      ...
2 rule(s): 0 passed, 2 violated, 0 error(s)
```

Narrow `policies.cedar` to `principal == Role::"doctor"` and the nurse rule passes while the restricted-ward rule still fails.

## `never-allow.yml`

```yaml
version: 1
schema: schema.cedarschema
policies:
  - policies.cedar
never_allow:
  - id: no-nurse-high-sensitivity
    description: Nurses must never read high-sensitivity patient records
    principal:
      type: Role
      id: nurse
    action:
      id: read
    resource:
      type: Patient
      attrs:
        sensitivity: high
  - id: no-ward-escape
    description: No role may read records from the restricted ward
    resource:
      type: Patient
      attrs:
        ward: restricted
    when: resource.ward == "restricted"   # optional raw Cedar condition
```

**Terms:** `principal` is who is asking; `action` is what they want to do; `resource` is what they want to access. A counterexample is the synthetic request and entity data that breaks the rule.

Fields:

- `principal`: omit for any principal; `{ type }` compiles to `principal is Type`; `{ type, id }` compiles to `principal == Type::"id"`.
- `action`: `{ id }` compiles to `action == Action::"id"`; omit for any action.
- `resource`: `{ type }` compiles to `resource is Type`; `{ type, id }` compiles to `resource == Type::"id"`; `attrs` becomes `resource.key == value` conditions.
- `when`: optional escape hatch for expressions the YAML fields cannot express; it uses raw Cedar syntax and is appended to the condition.
- Each rule compiles to a Cedar `permit` policy matching the forbidden requests. The check proves no request can be allowed by both your policy set and that forbidden policy (the two are **disjoint**).

Run `never-allow explain` to print the generated Cedar policies.

## GitHub Action

```yaml
name: policy
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  never-allow:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: zz-plant/cedar-never-allow@v0.1.0
        with:
          config: never-allow.yml
```

The composite action installs CVC5 1.3.1, downloads the matching prebuilt `never-allow` binary from GitHub Releases (falling back to `cargo build --release` if unavailable), runs the check, writes a SARIF report to `sarif-path`, writes the text report to the job summary, and comments on the PR when running on `pull_request`. It exits non-zero on any violation or error.

To upload findings to GitHub code scanning, add a step after the action:

```yaml
      - uses: zz-plant/cedar-never-allow@v0.1.0
        id: never-allow
        with:
          config: never-allow.yml
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.never-allow.outputs.sarif-path }}
# job permissions for the upload step: security-events: write
```

The action needs `pull-requests: write` to comment and `security-events: write`
if you upload SARIF. Prebuilt binaries are published for Linux x86_64; other platforms fall back to `cargo build --release`. `never-allow check --format json` and `--format sarif`
are available for other CI systems.

## How it works

1. Compile each YAML rule into a Cedar `permit` policy matching the forbidden request shape.
2. Compile your schema, policy set, and each rule policy with `cedar-policy-symcc`.
3. For every request environment in the schema, ask CVC5 whether the two policy sets are disjoint (`check_disjoint_with_counterexample_opt`).
4. A non-disjoint result is a concrete request plus synthetic entity data allowed by both policies. The tool prints that counterexample, re-checks it with the Cedar authorizer, and fails the check.

No heuristics and no sampling: the solver either proves disjointness for the schema's request environments or returns a counterexample.

## Boundaries

- Cedar's schema defines what requests are well-formed. A never-allow rule that references an attribute or entity type outside the schema fails to compile; that is intentional.
- This is a policy analysis tool, not an authorization runtime, policy editor, or legal-compliance product. Do not treat example rules as legal advice.
- CVC5 must match the version required by the pinned `cedar-policy-symcc` release. Version drift can break the SMT interface.
- The YAML surface is intentionally small. For complex conditions, use `when` with Cedar expressions or write the policy directly in `policies.cedar`.

## Packs and wrappers

- [`packs/healthcare-access/`](packs/healthcare-access/) — engineering example with three access rules; not legal advice.
- [`npm/`](npm/) — `npx cedar-never-allow` wrapper that downloads the matching release binary on first run (publishing pending npm trusted-publisher setup).

## Prior art and license

- [cedar-policy/cedar](https://github.com/cedar-policy/cedar) — Cedar language, validator, and `cedar-policy-symcc`.
- [cvc5/cvc5](https://github.com/cvc5/cvc5) — SMT solver.
- This repo is Apache-2.0.
