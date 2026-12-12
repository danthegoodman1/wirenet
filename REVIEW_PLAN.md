# Wirenet review and development plan

Reviewed [main at 7ec2981](https://github.com/danthegoodman1/wirenet/commit/7ec2981fd1b5f0bf15940b8e12d289a985849106) against [SPEC.md](SPEC.md). The findings link to the reviewed commit. The ledgers track implementation on the stack.

## Overarching goal

Keep the deterministic cores, thin I/O drivers and receiver-side enforcement. Make the system recover when an operation succeeds only in part, and make a successful attach mean the caller can use the namespace it requested. Bound the memory spent on churn and idle capacity.

The [six stacked PRs](https://github.com/danthegoodman1/wirenet/pull/13) implement these phases. The [local comparisons](SPEC.md#review-measurements) include slower cases and a fresh-dial failover over the one-second target.

| Priority | Phases | Outcome |
| --- | --- | --- |
| Protect existing workloads | 1–3 | Recover stalled updates, preserve socket cleanup across failures and avoid expiring healthy workloads when the store returns. |
| Make success reliable | 4–5 | Check the winning attachment and DNS listeners before replying. Reject unusable paths and recover from relay loss. |
| Reduce memory and CPU costs | 6–7 | Retain one compilation per network, stream interface pairs and size relay batches to load. Fix dead readers before tuning throughput. |
| Decide API and guarantees | 8–9 | Allow graceful removal before final detach and choose how much slot movement to accept for full backend coverage. |

## Implementation principles

- Give each pending operation one owner, a completion signal and a retry or terminal state. Keep decisions in the core so the simulator can exercise them.
- Preserve host-only private keys, per-lease identity, receiver policy, atomic nftables changes and counter-ordered relay registration. Keep handling outages from the last known state.
- Keep the current transaction and poll ordering while reducing work per revision. A new revision scheme would need its own proof that a late commit cannot be skipped.
- Change [SPEC.md](SPEC.md) and the user-facing contract in [README.md](README.md) with any behavior change. Record measurements with their method and substrate in the spec.

## Testing strategy

The build, vet and unprivileged Go suite passed on Linux amd64 with Go 1.27.3. Temporary Go overlays exercised the cases marked **Reproduced** using existing fixtures. A complete finding records the diagnosis. The remaining gates identify needed evidence. Memory estimates use type sizes and defaults. Actual heap and RSS still need profiling.

For each phase, add a failing regression first. Check simulator properties independently of production decisions, exercise both families for isolation, and run the relevant kernel, store and end-to-end suites. Retain a failing seed or fault injection and a mutation that the new test catches. For performance changes, compare identical workloads, count successful operations and report errors alongside tails and resource use.

## Phase 1 — Recover from failed namespace reads

**Goal** — Apply the newest desired state after a transient kernel error, including during teardown.

**Scope** — Separate a read in flight from a read due for retry. After a partial write, require a successful read or confirmed namespace loss before planning another write.

**Testing plan** — Fail a periodic read, then revoke a peer. Repeat after a partial peer removal and during detach. Advance the fake clock through backoff and resync, then let the read succeed. Include the namespace-gone case.

**Completion gate** — Exactly one read retries when due. A healthy namespace progresses independently, the revoked peer becomes unreachable in both families, and detach completes without restarting the agent.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 1A · Reproduced stalled reconciliation | In the [adopted fixture](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/core_test.go#L29), a settled peer remained in the agent's installed set through two resync periods after a read error and a revision removing it. Zero retry reads or batches ran. [Observed](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/plan.go#L545) sets `observe` again without issuing a read. [Actions](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/plan.go#L24), [Tick](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/relays.go#L483) and [NextWake](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/relays.go#L536) all skip that state. |
| Complete | Work | 1B · Schedule retries explicitly | `Core.Actions` separates a due read from an outstanding one. `TestReadRetryPrecedesRevocation` checks backoff and duplicate suppression. |
| Complete | Test | 1C · Exercise recovery | `sim/hostnode.go` injects observation errors. `TestReadRetryDuringDetach` covers a failed delete and a missing namespace on retry. |
| Complete | Gate | 1D · Prove convergence | `TestRevocationAfterReadFailure` adopted a real device, failed its periodic observation and applied the retry. TCP worked before revocation and failed afterwards in both families. [Linux test log](https://github.com/danthegoodman1/wirenet/actions/runs/48989017286/job/150678996768). |

## Phase 2 — Make flow cleanup safe to interrupt

**Goal** — Preserve the information needed to destroy connected sockets before an address can change owners.

**Scope** — Make both normal flush and restart sweep recoverable. Identify matching original tuples and socket identities before discarding their mapping. Prefer destroying verified sockets while their conntrack evidence still exists, then deleting matching entries. Account for entries that disappear on close, tuple reuse and interrupted dumps. If ordering alone cannot preserve the evidence, persist the outstanding identities before deletion.

**Testing plan** — Interrupt between families, during socket destruction and at every deletion boundary. Retry in place and after adoption. Cover direct and service-address TCP and connected UDP, unrelated live service flows, loopback and IPv4 reuse.

**Completion gate** — No socket carried by a removed mapping survives a successful cleanup. Unrelated sockets survive. A failed cleanup keeps reuse pending.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 2A · Traced loss of the original tuple | If [Linux flush](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/kernel/linux/linux.go#L459) deletes IPv4 entries and the IPv6 pass fails, it returns before destroying any sockets. The local `carried` map linking a service socket to the removed backend is lost. [Retry](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/plan.go#L502) retains backend addresses, and a [sweep](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/kernel/linux/linux.go#L466) can match sockets only through entries still present. No packet misdelivery was demonstrated. |
| Complete | Work | 2B · Preserve cleanup evidence | `linux.flush` captures socket cookies before listing mappings. `sockDiag.list` rejects interrupted dumps. Translation deletion requires successful socket cleanup. |
| Complete | Test | 2C · Model partial completion | `TestCleanupCanResumeAfterSocketDestruction` and `TestASweepKeepsConnectionsThroughALiveService` passed locally. The latter failed on main with zero entries and sockets after a failed dump. |
| Complete | Gate | 2D · Prove safe reuse | `TestInterruptedUDPFlush` recovered four connected sockets after a failed dump across service and direct addresses in both families. `TestASweepKeepsConnectionsThroughALiveService` covers retained TCP and interrupted cleanup. Both passed in the [Linux test step](https://github.com/danthegoodman1/wirenet/actions/runs/48989017286/job/150678996768). |

## Phase 3 — Check outage recovery in every expiry transaction

**Goal** — Give agents the promised renewal window when the store returns midway through a sweep.

**Scope** — Check the last heartbeat and extend the shared expiry hold inside each transaction that can expire leases, using one time sample per attempt. Keep the longest hold across replicas. Preserve explicit revocation, drain and retention processing.

**Testing plan** — Delay the first batch, a later full batch and a serialization retry. Run with one and two replicas. Renew one expired lease during the hold and leave a second unrenewed.

**Completion gate** — No automatic expiry during the recovery window. The unrenewed lease expires afterwards and an explicit revocation acts immediately.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 3A · Reproduced premature expiry | [Server.sweep](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cpserver/server.go#L192) commits a heartbeat separately before its batch loop. In a booted memory store, advancing the server clock 60 seconds between that heartbeat and the first batch revoked a 30-second lease. [Sweep](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/plane.go#L1040) reads only the previously recorded hold. [Existing outage coverage](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/plane_test.go#L765) resumes with a heartbeat first. |
| Complete | Work | 3B · Unify expiry decisions | `Plane.Sweep` records the heartbeat inside each transaction. The server and simulator use that same entry point. |
| Complete | Test | 3C · Exercise gaps and retries | `TestLeaseHoldAcrossBatchRetryAndReplica` commits 64 drains, rolls back a sweep, retries from another plane after a gap and renews one lease. Both stores passed in [CI](https://github.com/danthegoodman1/wirenet/actions/runs/48989017286/job/150678996728). |
| Complete | Gate | 3D · Verify the recovery window | Memory and PostgreSQL store suites passed in [PR 8](https://github.com/danthegoodman1/wirenet/pull/8). |

## Phase 4 — Give attach one reliable completion point

**Goal** — Return a ready namespace only for the requested workload and a still-live attachment, with its promised resolver listening.

**Scope** — Validate the request against a durable workload binding. After merging a response, verify the interface, host-local key and lease against the newest state. Let the daemon report listener outcomes to the core. Keep one pending reply in the core and recheck liveness when it completes. Preserve the bounded peer wait and existing traffic during outages.

**Testing plan** — Reverse poll and attach delivery, revoke or detach during resolver sync, and coalesce two syncs. Retry after restart with matching and changed network, service, kind and member. Fail a bind, recover it, then test permanent failure and DNS explicitly disabled.

**Completion gate** — Matching retries return the same complete binding. Conflicts and superseded attempts never return success. A successful DNS-enabled reply passes an immediate UDP and TCP lookup. Failed new attaches release their resources.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 4A · Reproduced stale success | Deliver an empty generation 4 poll, then a revision 3 attach. [Merge](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/api/state.go#L317) correctly keeps the network absent. [AttachDone](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/lifecycle.go#L350) still enters configuring and [settled](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/plan.go#L360) returned `Ready=true` with no resolver. |
| Complete | Finding | 4B · Reproduced mismatched retry | After adoption and a fresh poll, reusing workload name `w` for another network, service and kind returned the old interface. [Start](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/lifecycle.go#L42) restores IDs but leaves the request references empty. [Attach](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/lifecycle.go#L209) skips the comparison and never compares kind. |
| Complete | Finding | 4C · Reproduced resolver failure | With the model kernel and real resolver, a missing namespace caused a [listener setup failure](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/resolver/resolver.go#L127), yet attach returned ready with `127.0.0.53`. [The daemon](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/daemon/daemon.go#L460) acknowledges a sync sequence regardless of its per-namespace outcome. |
| Complete | Work | 4D · Validate identity and liveness | `Core.liveBinding`, `sameBinding` and `Interface.ServiceName` validate the merged lease, host key and journaled IDs. Early adopted retries return 503. |
| Complete | Work | 4E · Report resolver outcomes | The core retains the pending reply. `ResolverZones` and `ResolverDone` associate each socket result with an interface revision. `serveZones` retries listener failures. |
| Complete | Test | 4F · Exercise handover races | `TestSupersededAttachCannotAnswerReady`, `TestAdoptedWorkloadChecksItsBinding`, `TestResolverResultCannotReviveRevokedAttach` and `TestAttachNeedsAllResolverListeners` cover stale, missing, conflicting, disabled and failing cases. |
| Complete | Gate | 4G · Verify the public result | Agent, simulator and kernel end-to-end suites passed in [PR 9](https://github.com/danthegoodman1/wirenet/pull/9), including failure cleanup. |

## Phase 5 — Keep remote paths usable

**Goal** — Admit only configurations with a path and recover the path traffic actually uses.

**Scope** — Keep relay-free networks useful on one host. Reject a change that requires a new cross-host edge with no transport. Respect healthy roaming. On a relay loss, check actual endpoints for affected devices even if the preferred relay is unchanged. Keep registration counters increasing across restarts.

**Testing plan** — Exercise attach, rule creation, lifting a deny and gateway changes with zero relays. Force both peers onto their second relay, kill it and send over an existing connection with no reverse traffic to rescue it. Restart the agent during a registration burst with a steady or regressed clock.

**Completion gate** — Invalid topology changes roll back. A healthy roam stays put. The roamed connection survives relay loss within the [failover target](SPEC.md#targets), and a restarted agent's next claim outranks its prior withdrawal.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 5A · Reproduced an unusable backend | Two hosts attached to connected services without relays. [Reconciliation](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/edges.go#L233) wrote an edge with no ports. [Compilation](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/compile/compile.go#L366) emitted a peer with no path. [The agent](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/target.go#L247) skipped the wait and installed slots with an invalid endpoint. |
| Complete | Finding | 5B · Reproduced missed failover | With [spread](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/core_test.go#L271), the chosen relay was r1. Reporting a roam to r2 and then answering only r1 probes left the peer on r2 even after another observation. [Planning](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/plan.go#L223) accepts [every configured path](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/target.go#L353) and sees no change in its choice. |
| Complete | Finding | 5C · Reproduced counter regression | [nextCounter](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/relays.go#L424) advanced 100 times at one timestamp. A fresh core one millisecond later returned a lower value. [Relay commit](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/core/core.go#L561) rejects non-increasing values for the same direction. No backward clock step is required. |
| Complete | Work | 5D · Make path choices explicit | `TestRemoteEdgesRequireTransport` checks transactional rejection and co-location. `TestFailedRelayLosesEvenRoamedEndpoints` checks observed roaming and loss. |
| Complete | Work | 5E · Reserve counters durably | `ReserveCounters` orders a durable journal reservation before the first send. The simulator retains the upper bound across restarts. |
| Complete | Test | 5F · Exercise placement and failure | `TestRelayFreeDenyAndGateway` checks rollback. `TestRoamedConnectionFailsOver` verifies both actual endpoints before failure and then echoes on the original connection. [CI](https://github.com/danthegoodman1/wirenet/actions/runs/48989017286/job/150678996768) recovered it in 823 ms. Registration counter recovery and clock regression are covered by the agent tests. |
| Complete | Gate | 5G · Verify delivery | Relay and kernel jobs in [PR 10](https://github.com/danthegoodman1/wirenet/pull/10) passed alongside the agent regressions. |

## Phase 6 — Bound control-plane work under churn

**Goal** — Make one busy network cost roughly its current graph plus the changes being processed.

**Scope** — Replace historical cache entries with one immutable compilation per network, still requiring an exact revision match. Stream candidate pairs in stable order and use service adjacency to skip unrelated pairs. Reuse the host generation read within a poll and defer building relay tables until needed.

**Testing plan** — Compare cold and concurrent polls, many revisions of one network, and sparse networks with a gateway, dormant edges, retained interfaces and 64 drains due together. Compare serialized states and edge allocations with the baseline. Profile heap after GC, allocations, store calls, serialization retries and p99 latency.

**Completion gate** — Retained compilations plateau with a fixed set of networks. Sparse reconciliation allocates no all-pairs slice. Polls cannot skip a change or return a newer snapshot than the transaction read. Attach and convergence stay within [targets](SPEC.md#targets).

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 6A · Reproduced revision retention | [The cache](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/state.go#L181) retained all 4,096 revisions of one network at the [default capacity](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cpserver/server.go#L62). The [220-interface fixture](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/bench_test.go#L20) compiles to 8,000 directed peer records. At 184 bytes per `api.Peer` on amd64, filling that cache with equally sized revisions would retain about 5.6 GiB of peer structs alone. |
| Complete | Finding | 6B · Traced redundant graph work | [One live development machine](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/edges.go#L155) widens service rule reconciliation to the full network. [pairs](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/edges.go#L72) copies two 296-byte interface records per candidate before filtering. With 2,000 connected, agent-built interfaces that is 1,999,000 pairs, about 1.1 GiB before slice growth. [Compilation](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/compile/compile.go#L237) separately scans all connected interfaces per live interface. |
| Complete | Finding | 6C · Traced redundant polling | [A fresh host poll](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cpserver/handlers.go#L588) repeats [HostGeneration](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cp/state.go#L112) in the same snapshot. [Relay polls](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/cpserver/handlers.go#L651) rebuild the entire table even just to park. |
| Complete | Work | 6D · Bound cache and poll work | `cp.LRU` stores one revision per network. `TestCacheKeepsOnlyLatestCompilationPerNetwork` covers 8,192 revisions, stale puts, eviction and zero capacity. `TestPollSnapshotReads` counts one generation read on a fresh host response and one edge read across relay wait and timeout. |
| Complete | Work | 6E · Stream graph changes | `Links.Neighbors` and `scope.pairs` stream matches in allocation order. `TestPairOrder` and `TestEachScopeListsThePairsItCovers` compare direct scans, wildcard, gateway and self-service cases. `finishDrains` scans each affected network once. |
| Complete | Test | 6F · Compare cost and semantics | [Review measurements](SPEC.md#review-measurements) compare fixed inputs on the memory store and PostgreSQL 18. `TestBatchDrainKeepsOtherEdges` checks dormant edges, host and relay wakes, and port and address quarantine. `TestPollSnapshotReads` and `TestPairOrder` check read counts and allocation order. |
| Complete | Gate | 6G · Demonstrate bounded cost | [Lease churn](SPEC.md#control-plane-costs) held live heap at 260,488 and 260,616 bytes after 4,096 and 8,192 successful cycles. The [namespace lab](SPEC.md#namespace-lab) reached 20 of 20 remote peers and settled 30 of 30 clients for each change. Attach and poll p50 rose in the one-host lease fixture. No fleet extrapolation. |

## Phase 7 — Keep relay ports serving within a memory budget

**Goal** — Survive reader failures and make large receive buffers scale with active work.

**Scope** — Repair reader supervision first. Then prototype a small idle receive batch that grows under load and shrinks again, or readiness-driven readers sharing bounded batches. Keep directed ports, batched syscalls, full datagram sizes and durable registration.

**Testing plan** — Inject read errors, close during rebind and force partial sends. Compare idle, bursty and sustained traffic across increasing port counts. Include jumbo frames, registration bursts and one hot edge. Measure heap, RSS, drops, CPU per delivered byte, first packet and recovery time.

**Completion gate** — A desired port has a live reader or an observable retry. Idle ports retain no full-sized batch. Sustained forwarding and registration latency hold against the current relay on the same hosts.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 7A · Reproduced a dead reader | A failing `batchConn.ReadBatch` ended [serve](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/server/server.go#L372). Calling [bind](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/server/server.go#L278) again reported success and retained the same socket without a reader. [The probe loop](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/server/server.go#L597) also exits on any read error. |
| Complete | Finding | 7B · Calculated idle allocation | [Defaults](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/server/server.go#L54) and [per-port allocation](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/relay/server/server.go#L359) reserve 64 × 9,032 payload bytes per direction. Two directions for 10,000 edges require about 10.8 GiB of Go buffers before socket, queue or metadata costs. |
| Complete | Work | 7C · Supervise and account for I/O | `TestReaderFailureRebindsOnlyItsOwnPort` checks partial sends and stale readers. `TestProbeReaderReopensAfterClose` verifies probe recovery and shutdown. |
| Complete | Work | 7D · Bound idle buffers | `packetBatch.resize` grows on full reads and sheds buffers on timeout. `TestQuietReaderReleasesBurstBuffers` exercises widths 2, 4, 8, 11 and 2 with a non-power-of-two ceiling and 14 truncated datagrams. |
| Complete | Test | 7E · Compare before and after | [Reader and registration benchmarks](SPEC.md#relay-costs) cover real idle sockets, bursts, full-width forwarding and jumbo datagrams. [Local path controls](SPEC.md#namespace-lab) report plain TCP, relay and terminating gateway in the same lab. |
| Complete | Gate | 7F · Verify capacity and recovery | At 128 idle ports, median live heap fell from 636,014 to 20,905 bytes per reader. All 4,800 registration acknowledgments arrived per build. Relay throughput held in the short local comparison. Idle p99 rose and one local fresh failover took 1,052 ms. [Methods and limits](SPEC.md#review-measurements). |

## Phase 8 — Give planned removal a real drain interval

**Goal** — Let a runtime remove a backend from new selection while its process and network can still finish existing requests.

**Scope** — Add an explicit, idempotent operation to stop accepting new flows before final detach. Keep immediate detach compatible. Use a single authoritative deadline, preserve established traffic and relay claims while draining, and let revocation or `cutover` end it immediately. This is separate from fleet-wide single-writer coordination.

**Testing plan** — Keep an echo connection open while the backend drains, verify replies in both directions, and direct new connections to a replacement. Repeat over loopback and relay, through a restart, on revocation and at the deadline.

**Completion gate** — The real runtime API demonstrates a working connection through the promised interval, no new flow to the withdrawn backend after convergence, and complete teardown on detach.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 8A · Reproduced concurrent teardown | One [Detach](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/lifecycle.go#L293) emitted release, device deletion and namespace deletion in the same planning pass. [Clients retain peers](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/agent/core/target.go#L86), but the backend loses its device. [The existing kernel test](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/kernel/linux/linux_test.go#L748) swaps addresses on a device it keeps alive. It cannot prove the [drain promise](SPEC.md#convergence) through detach. |
| Complete | Decision | 8B · Specify the runtime contract | `POST /v1/quiesce` and `wirenetctl quiesce` release the name once, keep the workload running and return the same absolute deadline on retry. Final detach stays immediate. |
| Complete | Work | 8C · Separate selection from teardown | `Plane.Quiesce`, migration 0008, `compile.Network` and `Core.target` keep the return path through the deadline. `TestQuiesceDeadlineAndRevocation` covers forced termination, cutover and name reuse. |
| Complete | Test | 8D · Verify real flows | `TestAReplacedBackendKeepsItsConnectionsUntilTheGracePeriodEnds` checks dual-stack echo through an agent restart, new selection, old-address refusal and final teardown. |
| Complete | Gate | 8E · Prove the guarantee | [CI for PR #11](https://github.com/danthegoodman1/wirenet/actions/runs/48987147528) passed PostgreSQL migration, simulation and Linux tests. Local dual-stack echo passed for co-location and relay. |

## Phase 9 — Give every eligible backend a share

**Goal** — Prevent live replicas from silently receiving zero service traffic.

**Scope** — Define a supported backend limit and enforce it atomically. Use one slot-count constant across assignment and nftables. First try retaining rendezvous assignment and giving each omitted backend one slot from the largest owners, with deterministic tie-breaking. Compare with an even split. Document any relaxation of the guarantee that removal moves only the departing backend's slots.

**Testing plan** — Count owners directly across small sets, the reproduced sizes and the supported limit. Check ordering, additions, removals, both families, partially ready views, the first unsupported attach and replacement at capacity.

**Completion gate** — Every eligible backend within the limit owns at least one slot. Each slot has exactly one eligible owner, the two families agree, and the chosen movement bound is verified.

### Status ledger

| Status | Type | Item | Evidence / Gap |
| --- | --- | --- | --- |
| Complete | Finding | 9A · Reproduced zero-share replicas | Calling [Assign](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/slots/slots.go#L22) with the [existing `ids` fixture](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/slots/slots_test.go#L12) left 2 of 200, 76 of 512 and 391 of 1,024 backends with zero slots. Every client with those IDs makes the same choice. [The simulator](https://github.com/danthegoodman1/wirenet/blob/7ec2981fd1b5f0bf15940b8e12d289a985849106/internal/sim/checks.go#L344) calls the production assignment for its expected table. |
| Complete | Decision | 9B · Choose balance and movement guarantees | [Service selection](SPEC.md#service-addresses-and-selection) keeps rendezvous winners and repairs only omitted shares. Movement is bounded by ordinary changes plus omissions before and after. |
| Complete | Work | 9C · Enforce the chosen contract | `slots.Count`, `slots.cover` and `Plane.reconcileEdges` enforce coverage and capacity. Legacy oversized services cannot grow. Member swaps remain possible. |
| Complete | Test | 9D · Check coverage independently | `TestCoverageAndMovement` checks minimal repairs, order independence, removal bounds and legacy tables. The simulator checks installed owners against eligible addresses in both families without calling assignment. |
| Complete | Gate | 9E · Verify cost and coverage | `TestBackendCapacityAndReplacement` exercises the first rejected attach and a swap at the limit. `BenchmarkSlotRewrite` applied 1,200 successful dual-stack Linux transactions. [Measurements and comparison](SPEC.md#service-addresses-and-selection). |
