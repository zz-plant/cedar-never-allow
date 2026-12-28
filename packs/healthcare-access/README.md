# Healthcare access pack (engineering example)

A starting schema, policy set, and three never-allow rules for access-control
reviews in clinical agent tooling:

- `no-nurse-high-sensitivity`: a nurse must never read high-sensitivity records.
- `no-ward-escape`: no role may read records in the restricted ward.
- `no-navigator-write`: care navigators must never write patient records.

This pack is an engineering example, not legal advice and not a claim of HIPAA,
CA AB 1979, or other regulatory compliance. Have counsel and clinical owners
adapt the roles, attributes, and rules to your organization before relying on
them.

Run it from the repository root:

```sh
CVC5=/path/to/cvc5 ./target/release/never-allow check --config packs/healthcare-access/never-allow.yml
```

The broad starter policies intentionally fail all three rules; narrow the
permits until the rules pass.
