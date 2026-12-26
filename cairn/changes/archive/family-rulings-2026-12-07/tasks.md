---
cairn: tasks
change: family-rulings-2026-12-07
---

- [x] Baseline: 121 unit tests and 1 doc test pass, clippy clean, guard 85 hits
- [x] Ruling 1: scripted host and public-API tests to tests/, private unit tests kept in src/
- [x] Ruling 2: `DiscoveryClientStdOptions` renamed `DiscoveryClientOptions`
- [x] Ruling 3: client.rs split into client/error.rs, client/std.rs, client/connect.rs (`connect` feature)
- [x] Guard at 0: headers, import order, item order
- [x] Gate: tests, clippy, feature checks, docs, cairn
- [x] Delta folded into cairn/spec, log written, change archived
