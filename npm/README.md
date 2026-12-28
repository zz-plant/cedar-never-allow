# cedar-never-allow (npm wrapper)

```sh
npx cedar-never-allow check --config never-allow.yml
```

The wrapper downloads the matching prebuilt binary from GitHub Releases on first
run and caches it under `~/.cache/never-allow/`. Prebuilt binary: Linux x86_64. Other platforms need `NEVER_ALLOW_BIN` or a local build. Requires CVC5 1.3.1 on `PATH` or in
`CVC5`. Set `NEVER_ALLOW_BIN` to use a local binary.

Publishing to npm is pending a one-time trusted-publisher setup. Until then,
install from GitHub Releases or `cargo build --release`.
