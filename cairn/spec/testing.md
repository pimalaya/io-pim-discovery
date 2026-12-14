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
A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries (client, compose, dns, mechanisms, cli), the commands and the orchestrator running on test catalogues over the fake network; src/ SHALL keep only the unit tests of private items, the orchestrator's private passes running on io-net-std's and io-env-std's modules against loopback servers. No item SHALL be made public for a test.

### Requirement: The fake network
The fake network of tests/scripted/net.rs SHALL be a net module for test catalogues answering each connection by its endpoint's peer (an HTTP server answering each whole request it reads, a DNS resolver answering each whole framed query stamped with its id and question, a silent server), refusing a connection to no peer, timing out a read finding no byte, and keeping every connect, read deadline and written byte in its view, shared by the modules of every thread.
