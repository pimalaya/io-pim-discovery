---
cairn: spec
capability: testing
status: current
---

# Testing

The hosts the tests run the coroutines on, and where each test lives.

### Requirement: The scripted host
The scripted host of tests/scripted/mod.rs SHALL answer each request a coroutine asks with the next canned reply of its kind (`Send`, `Decide`, `Read`, `Dns`, `ReadFail`, `ConnectFail`), a connect, a write and a close succeeding on their own unless a failure is scripted, a redirect left to the coroutine's proposal when no decision is next, and keep every request for the test to look at. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A run SHALL fail when a reply is never asked.

### Requirement: Tests through the public API live in tests/
A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries (client, compose, dns, mechanisms, cli); src/ SHALL keep only the unit tests of private items, which never reach the scripted host (one compose test drives a private method through a client answering canned outputs). No item SHALL be made public for a test.
