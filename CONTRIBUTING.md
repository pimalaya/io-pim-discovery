# Contributing guide

Thank you for investing your time in contributing to io-pim-discovery.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs (or src/main.rs): it is the architecture document of this crate;
4. the cairn/ folder (see AGENTS.md) for the living spec, in-flight change proposals and dated history.

Everything below documents only what differs from the Pimalaya standards.

## Library and binary

io-pim-discovery is both a library and a CLI: the coroutines and their commands are the library, and the `cli` feature adds the `pim-discovery` binary on top, an application running the compose orchestrator on a catalogue of its own (src/cli/host.rs). The library ships no client building its own host and targets no_std, except the `autoconfig` mechanism, whose XML parser needs std; the binary is std, as usual.

## Feature matrix

Every mechanism sits behind its own feature; the `cli` feature turns on the ones the binary exposes:

```sh
cargo build --no-default-features --features rfc6186        # one mechanism, its coroutines and its commands
cargo build --no-default-features --features rfc6764,std    # a mechanism plus the compose orchestrator
cargo build --features cli                                  # the full CLI binary
cargo build --all-features                                  # everything
```
