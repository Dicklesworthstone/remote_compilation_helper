//! `RabsMetadataStore`: the narrow transactional metadata interface, its
//! reference SQLite backend, and the FrankenSQLite differential backend
//! (bead H009; plan §62; risk R59).
//!
//! One generic SQL implementation runs on two engines:
//!
//! - **rusqlite** (bundled C SQLite) — the differential/crash-recovery
//!   TRUTH;
//! - **fsqlite** (FrankenSQLite, pure Rust) — the preferred dogfood,
//!   authoritative only after it passes the identical suite (the H024
//!   gate builds on the harness here).
//!
//! Because both backends share the store logic, the differential harness
//! compares the ENGINES: SQL semantics, constraint behavior, transaction
//! atomicity, and on-disk round-tripping — exactly what the FrankenSQLite
//! gate must prove. The plan's binding constraints encoded here:
//!
//! - one active coordinator authority owns authoritative writes; only it
//!   may create a generation or commit a publication;
//! - `ActionGenerationId` is never reused: a monotone high-water mark
//!   survives tombstoning and store reopen;
//! - the publication row, its serving state, and its durable reachability
//!   pin are written in ONE transaction;
//! - a same-key candidate with a different descriptor digest enters
//!   conflict quarantine — never an overwrite;
//! - attempts are append-only lifecycle records; lease renewals are
//!   strictly monotonic sequence numbers (no wall clocks, risk R127);
//! - migrations are transactional and versioned (`schema_epochs`);
//! - the database never holds large object bytes (digests + scalar
//!   metadata only);
//! - typed digests round-trip with their semantic domain, and a domain
//!   read back that this process never wrote is a fail-closed corruption
//!   error, not a silent re-typing (risk R121).

use std::collections::HashMap;
#[cfg(any(feature = "reference-sqlite", test))]
use std::path::Path;

#[cfg(any(feature = "reference-sqlite", test))]
use crate::startup_reconciliation::MountLock;

use rabs_protocol::descriptor::ActionDescriptor;
use rabs_protocol::generation::{
    ActionGeneration, ActionGenerationId, AttemptAuthority, LeaseRenewal, WorkerBootGeneration,
    WorkerIncarnationId,
};
use rabs_protocol::release_authorization::ReleaseVerdict;
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use rabs_protocol::serving::ServingValidity;
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::{
    WorkerAdmission, WorkerIncarnationFenceRecord, WorkerLeaseBindingRejection, WorkerSessionOffer,
};

/// Current schema version (v8 = the full H038 authoritative table set;
/// v9 = H040 revisioned authority-bound serving state; v10 = H026
/// append-only divergence incidents; v11 = H029 evidence rows name the
/// canonical result manifest they support; v12 = H032 location rows
/// carry their durability state; v13 = H028 provisional-ancestor
/// lineage + adoption edges; v14 = M004 provisional `.rmeta` upload
/// pins + authorized-visibility grants; v15 = M006 dependent-action
/// provisional-consumption obligations; v16 = M017 transitive
/// pin-lineage closure edges + producer contract bindings on pins;
/// v17 = M020 per-edge min-hop depths (I025 transitive-depth bounds)
/// on the lineage closure; v18 = M019 provisional install journal
/// (edge-local records of outputs installed before lineage closure,
/// with ownership-safe recovery state); v19 = L008 native child
/// bindings gating parent build-script publication; v20 = S022 durable
/// worker boot-generation and active-incarnation fencing; v21 = T038
/// durable clone ambiguity plus normalized worker bindings on attempts
/// (every execution lease links through its attempt); v22 = peer
/// authority incarnation fencing (legacy rows require a newer term);
/// v23 = credential-generation fencing (legacy unknown generations fail closed);
/// v26 = immutable action-key headers for complete key reconstruction;
/// v27 = quarantine incidents bound to a verified replacement.
pub const SCHEMA_VERSION: u32 = 27;

const INCIDENT_KIND: &str = "rabs-quarantine-incident-v2";
const RELEASE_KIND: &str = "rabs-quarantine-release-v2";
/// A physical-copy hold created by a serving reader, including historical
/// location flags which predate scoped incidents. This says nothing about the
/// logical object's semantics or an action's provenance.
pub(crate) const LOCATION_INTEGRITY_QUARANTINE_REASON: &str = "location-integrity-unverified";

/// One transactional, versioned migration step.
pub struct Migration {
    /// Version this step migrates TO.
    pub version: u32,
    /// DDL statements applied inside one transaction.
    pub statements: &'static [&'static str],
}

/// The versioned migration set. Digest columns are always the triple
/// `*_algo TEXT, *_domain TEXT, *_bytes BLOB` plus a derived `*_key TEXT`
/// (domain:hex) used for keys/joins; object bytes NEVER appear here.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: &[
            "CREATE TABLE schema_epochs (version INTEGER PRIMARY KEY, applied_seq INTEGER NOT NULL)",
            "CREATE TABLE coordinator_authorities (key TEXT PRIMARY KEY, algo TEXT NOT NULL, \
         domain TEXT NOT NULL, bytes BLOB NOT NULL, cluster_id TEXT NOT NULL, \
         incarnation BLOB NOT NULL, term INTEGER NOT NULL, acquired_seq INTEGER NOT NULL, \
         released INTEGER NOT NULL)",
            "CREATE TABLE action_entries (key TEXT PRIMARY KEY, algo TEXT NOT NULL, \
         domain TEXT NOT NULL, bytes BLOB NOT NULL, key_epoch INTEGER NOT NULL, \
         projection_epoch INTEGER NOT NULL)",
            "CREATE TABLE action_generations (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, \
         action_key TEXT NOT NULL, authority_key TEXT NOT NULL, tombstoned INTEGER NOT NULL)",
            "CREATE TABLE generation_high_water (kind TEXT PRIMARY KEY, value BLOB NOT NULL)",
            "CREATE TABLE action_attempts (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, \
         generation_hex TEXT NOT NULL, worker TEXT NOT NULL, seq INTEGER NOT NULL)",
            "CREATE TABLE execution_leases (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, \
         attempt_hex TEXT NOT NULL, renewal_seq INTEGER NOT NULL, \
         expires_at_seq INTEGER NOT NULL, released INTEGER NOT NULL)",
            "CREATE TABLE action_publications (action_key TEXT PRIMARY KEY, \
         descriptor_algo TEXT NOT NULL, descriptor_domain TEXT NOT NULL, \
         descriptor_bytes BLOB NOT NULL, manifest_algo TEXT NOT NULL, \
         manifest_domain TEXT NOT NULL, manifest_bytes BLOB NOT NULL, \
         winner_generation_hex TEXT NOT NULL, winner_attempt_hex TEXT NOT NULL, \
         result_kind TEXT NOT NULL, pin_hex TEXT NOT NULL)",
            "CREATE TABLE action_serving_states (action_key TEXT PRIMARY KEY, \
         disposition TEXT NOT NULL, version INTEGER NOT NULL)",
            "CREATE TABLE objects (key TEXT PRIMARY KEY, algo TEXT NOT NULL, \
         domain TEXT NOT NULL, bytes BLOB NOT NULL, logical_size INTEGER NOT NULL)",
            "CREATE TABLE object_locations (object_key TEXT NOT NULL, store_path TEXT NOT NULL, \
         verified_seq INTEGER, PRIMARY KEY (object_key, store_path))",
            "CREATE TABLE pins (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, root_key TEXT NOT NULL, \
         owner TEXT NOT NULL, class TEXT NOT NULL, expires_at_seq INTEGER, \
         released INTEGER NOT NULL)",
            "CREATE TABLE observed_input_recipes (action_key TEXT PRIMARY KEY, \
         recipe_algo TEXT NOT NULL, recipe_domain TEXT NOT NULL, recipe_bytes BLOB NOT NULL)",
            "CREATE TABLE key_breakdowns (action_key TEXT NOT NULL, component TEXT NOT NULL, \
         algo TEXT NOT NULL, domain TEXT NOT NULL, bytes BLOB NOT NULL, \
         PRIMARY KEY (action_key, component))",
            "CREATE TABLE trust_states (action_key TEXT PRIMARY KEY, state TEXT NOT NULL, \
         reason TEXT NOT NULL)",
            "CREATE TABLE quarantines (scope TEXT NOT NULL, subject TEXT NOT NULL, \
         reason TEXT NOT NULL, PRIMARY KEY (scope, subject))",
            "CREATE TABLE verification_samples (action_key TEXT NOT NULL, attempt_hex TEXT NOT NULL, \
         passed INTEGER NOT NULL, seq INTEGER NOT NULL, \
         PRIMARY KEY (action_key, attempt_hex, seq))",
            "CREATE TABLE gc_runs (id INTEGER PRIMARY KEY, seq INTEGER NOT NULL, \
         pinned_roots INTEGER NOT NULL, located_objects INTEGER NOT NULL)",
        ],
    },
    Migration {
        // H011: attempts' evidence bundles are append-only associations; the
        // winner's evidence row is written in the SAME transaction as the
        // publication pointer + pin.
        version: 2,
        statements: &[
            "CREATE TABLE action_evidence_index (action_key TEXT NOT NULL, \
         evidence_algo TEXT NOT NULL, evidence_domain TEXT NOT NULL, \
         evidence_bytes BLOB NOT NULL, generation_hex TEXT NOT NULL, \
         attempt_hex TEXT NOT NULL, PRIMARY KEY (action_key, evidence_domain, evidence_bytes))",
        ],
    },
    Migration {
        // H010: object edges (reachability), location EVIDENCE columns
        // (encoding + quarantine status — never identity), and full pin
        // semantics (evidence, renewal lease, durable-vs-ephemeral,
        // reason).
        version: 3,
        statements: &[
            "CREATE TABLE object_edges (parent_key TEXT NOT NULL, child_key TEXT NOT NULL, \
         kind TEXT NOT NULL, PRIMARY KEY (parent_key, child_key, kind))",
            "ALTER TABLE object_locations ADD COLUMN encoding TEXT NOT NULL DEFAULT 'raw'",
            "ALTER TABLE object_locations ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE pins ADD COLUMN evidence TEXT",
            "ALTER TABLE pins ADD COLUMN renewal_seq INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE pins ADD COLUMN durable INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE pins ADD COLUMN reason TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE gc_runs ADD COLUMN reachable_objects INTEGER NOT NULL DEFAULT 0",
        ],
    },
    Migration {
        // H014: planned + actual reclaim receipts, one row per GC run.
        version: 4,
        statements: &[
            "CREATE TABLE gc_receipts (id INTEGER PRIMARY KEY, seq INTEGER NOT NULL, \
         mode TEXT NOT NULL, planned INTEGER NOT NULL, reclaimed INTEGER NOT NULL, \
         skipped INTEGER NOT NULL, truncated INTEGER NOT NULL)",
        ],
    },
    Migration {
        // H022: mark → tombstone → grace → recheck → unlink. A tombstone
        // is a marked location awaiting its grace window; deletion is
        // NEVER immediate.
        version: 5,
        statements: &["CREATE TABLE gc_tombstones (object_key TEXT NOT NULL, \
         store_path TEXT NOT NULL, marked_seq INTEGER NOT NULL, \
         grace_until_seq INTEGER NOT NULL, PRIMARY KEY (object_key, store_path))"],
    },
    Migration {
        // H034: result digests survive blob eviction so a post-eviction
        // recomputation can be compared — mismatch is a divergence
        // incident, never a silent replacement.
        version: 6,
        statements: &[
            "CREATE TABLE eviction_tombstones (action_key TEXT PRIMARY KEY, \
         semantic_algo TEXT NOT NULL, semantic_domain TEXT NOT NULL, \
         semantic_bytes BLOB NOT NULL, observable_algo TEXT NOT NULL, \
         observable_domain TEXT NOT NULL, observable_bytes BLOB NOT NULL, \
         evicted_seq INTEGER NOT NULL)",
        ],
    },
    Migration {
        // H037: consumed operator-reset generations — the ONLY path that
        // resumes serving over lost/rolled-back authoritative state.
        version: 7,
        statements: &[
            "CREATE TABLE operator_resets (generation INTEGER PRIMARY KEY, \
         applied_seq INTEGER NOT NULL)",
        ],
    },
    Migration {
        // H038: the remainder of the full authoritative table set.
        // Incarnations and peer terms fence stale writers; edge handoffs
        // model at most ONE active row with exactly one NAMED
        // predecessor; trust evaluations are the append-only versioned
        // ledger behind the mutable `trust_states` row. Deterministic
        // failures remain `ResultKind` publications — there is
        // deliberately NO failure table in this set.
        version: 8,
        statements: &[
            "CREATE TABLE peer_authority_high_water (peer_id TEXT PRIMARY KEY, \
         term INTEGER NOT NULL, observed_seq INTEGER NOT NULL)",
            "CREATE TABLE worker_incarnation_fences (worker TEXT PRIMARY KEY, \
         incarnation BLOB NOT NULL)",
            "CREATE TABLE edge_incarnation_fences (edge_id TEXT PRIMARY KEY, \
         incarnation BLOB NOT NULL)",
            "CREATE TABLE edge_handoffs (edge_id TEXT PRIMARY KEY, \
         active_incarnation BLOB NOT NULL, predecessor_incarnation BLOB NOT NULL, \
         begun_seq INTEGER NOT NULL, resolved INTEGER NOT NULL)",
            "CREATE TABLE action_trust_evaluations (action_key TEXT NOT NULL, \
         version INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, \
         evaluated_seq INTEGER NOT NULL, PRIMARY KEY (action_key, version))",
            "CREATE TABLE operations (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, \
         kind TEXT NOT NULL, state TEXT NOT NULL, updated_seq INTEGER NOT NULL)",
            "CREATE TABLE edge_subscribers (edge_id TEXT NOT NULL, subscriber TEXT NOT NULL, \
         registered_seq INTEGER NOT NULL, PRIMARY KEY (edge_id, subscriber))",
            "CREATE TABLE manifests (key TEXT PRIMARY KEY, algo TEXT NOT NULL, \
         domain TEXT NOT NULL, bytes BLOB NOT NULL, kind TEXT NOT NULL, \
         entry_count INTEGER NOT NULL)",
            "CREATE TABLE worker_sessions (worker TEXT NOT NULL, incarnation BLOB NOT NULL, \
         started_seq INTEGER NOT NULL, ended_seq INTEGER, \
         PRIMARY KEY (worker, started_seq))",
            "CREATE TABLE worker_capabilities (worker TEXT NOT NULL, capability TEXT NOT NULL, \
         PRIMARY KEY (worker, capability))",
            "CREATE TABLE worker_health_samples (worker TEXT NOT NULL, seq INTEGER NOT NULL, \
         healthy INTEGER NOT NULL, detail TEXT NOT NULL, PRIMARY KEY (worker, seq))",
            "CREATE TABLE decision_receipts (kind TEXT NOT NULL, subject TEXT NOT NULL, \
         seq INTEGER NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, \
         PRIMARY KEY (kind, subject, seq))",
            "CREATE TABLE provenance_edges (from_key TEXT NOT NULL, to_key TEXT NOT NULL, \
         kind TEXT NOT NULL, PRIMARY KEY (from_key, to_key, kind))",
            "CREATE TABLE determinism_audits (action_key TEXT NOT NULL, \
         attempt_hex TEXT NOT NULL, seq INTEGER NOT NULL, verdict TEXT NOT NULL, \
         PRIMARY KEY (action_key, attempt_hex, seq))",
            "CREATE TABLE materialization_records (id_hex TEXT PRIMARY KEY, id BLOB NOT NULL, \
         root_key TEXT NOT NULL, dest_path TEXT NOT NULL, state TEXT NOT NULL, \
         updated_seq INTEGER NOT NULL)",
        ],
    },
    Migration {
        // H040: revisioned authority-bound serving state with a durable
        // conservative validity window (R126). Blocking quarantines are
        // NAMED rows in a junction table — a reason string is never the
        // gate. Legacy rows carry state_revision 0, so every H040 write
        // (revision >= 1) supersedes them.
        version: 9,
        statements: &[
            "ALTER TABLE action_serving_states ADD COLUMN state_revision INTEGER NOT NULL \
         DEFAULT 0",
            "ALTER TABLE action_serving_states ADD COLUMN authority_key TEXT NOT NULL \
         DEFAULT ''",
            "ALTER TABLE action_serving_states ADD COLUMN evaluated_at_micros INTEGER NOT NULL \
         DEFAULT 0",
            "ALTER TABLE action_serving_states ADD COLUMN max_age_micros INTEGER",
            "ALTER TABLE action_serving_states ADD COLUMN clock_uncertainty_micros INTEGER \
         NOT NULL DEFAULT 0",
            "ALTER TABLE action_serving_states ADD COLUMN clock_epoch INTEGER NOT NULL \
         DEFAULT 0",
            "CREATE TABLE serving_blocking_quarantines (action_key TEXT NOT NULL, \
         scope TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY (action_key, scope, subject))",
        ],
    },
    Migration {
        // H026: same-key divergence incidents (I34; risk R63). Append-only:
        // one row per admitted divergence observation, keyed by
        // (action_key, seq); a conflicting rewrite of an existing key is a
        // typed refusal. Both candidates' manifest/evidence keys and the
        // candidate-preservation pin are NAMED in the row, so the incident
        // is auditable after the offer path returns.
        version: 10,
        statements: &[
            "CREATE TABLE divergence_incidents (action_key TEXT NOT NULL, \
         seq INTEGER NOT NULL, class TEXT NOT NULL, \
         committed_manifest_key TEXT NOT NULL, candidate_manifest_key TEXT NOT NULL, \
         candidate_evidence_key TEXT NOT NULL, candidate_pin_hex TEXT NOT NULL, \
         generation_hex TEXT NOT NULL, attempt_hex TEXT NOT NULL, detail TEXT NOT NULL, \
         PRIMARY KEY (action_key, seq))",
        ],
    },
    Migration {
        // H029: every evidence row NAMES the canonical result manifest it
        // supports (I37; risks R80/R115). Evidence for a divergence
        // candidate binds to the CANDIDATE manifest, so listing evidence
        // for the committed canonical result can never conflate the two.
        // Legacy rows carry '' (pre-H029 attribution is unknown, never
        // guessed).
        version: 11,
        statements: &[
            "ALTER TABLE action_evidence_index ADD COLUMN manifest_key TEXT NOT NULL DEFAULT ''",
        ],
    },
    Migration {
        // H032: a location row states whether its copy satisfied the FULL
        // durability policy (file + directory fsync) when recorded.
        // Commit acknowledgement gates on durable locations, so a
        // committed pointer can never name an object that only exists in
        // volatile page cache. Legacy rows default to 0: durability is
        // never assumed retroactively.
        version: 12,
        statements: &["ALTER TABLE object_locations ADD COLUMN durable INTEGER NOT NULL DEFAULT 0"],
    },
    Migration {
        // H028: provisional-ancestor lineage (I32; risk R64). A committed
        // consumer NAMES every producer whose provisional output it
        // consumed — rows are written in the SAME transaction as the
        // publication pointer, so the transitive closure walk at a later
        // dependent's commit reads durable truth, never offer-time
        // claims. Adoption edges are the coordinator's explicit,
        // authority-gated declaration that a consumed losing-attempt
        // object is compatible with the winning attempt's committed
        // object for the same logical output.
        version: 13,
        statements: &[
            "CREATE TABLE provisional_ancestry (consumer_action_key TEXT NOT NULL, \
         producer_action_key TEXT NOT NULL, role TEXT NOT NULL, \
         virtual_path BLOB NOT NULL, object_key TEXT NOT NULL, \
         adopted INTEGER NOT NULL, \
         PRIMARY KEY (consumer_action_key, producer_action_key, role, virtual_path))",
            "CREATE TABLE adoption_edges (producer_action_key TEXT NOT NULL, \
         role TEXT NOT NULL, virtual_path BLOB NOT NULL, \
         from_object_key TEXT NOT NULL, to_object_key TEXT NOT NULL, \
         PRIMARY KEY (producer_action_key, role, virtual_path, from_object_key))",
        ],
    },
    Migration {
        // M004: provisional `.rmeta` upload pins (plan §65). One row per
        // candidate pin binding an early metadata object to its full
        // producer identity tuple; grants name the ONLY readers (dependent
        // attempts + the awaiting edge/subscriber) — visibility is closed
        // by default and every read is authorized against this table.
        version: 14,
        statements: &[
            "CREATE TABLE provisional_pins (pin_key TEXT PRIMARY KEY, \
         authority_key TEXT NOT NULL, action_key TEXT NOT NULL, \
         generation_hex TEXT NOT NULL, attempt_hex TEXT NOT NULL, \
         lease_hex TEXT NOT NULL, role INTEGER NOT NULL, \
         virtual_path BLOB NOT NULL, obj_algo TEXT NOT NULL, \
         obj_domain TEXT NOT NULL, obj_bytes BLOB NOT NULL, \
         object_key TEXT NOT NULL, protective_pin_hex TEXT NOT NULL, \
         renewal_seq INTEGER NOT NULL DEFAULT 0, adopted_object_key TEXT, \
         invalidated_reason TEXT, released INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE provisional_pin_grants (pin_key TEXT NOT NULL, \
         grantee_kind TEXT NOT NULL, grantee_id TEXT NOT NULL, \
         granted_seq INTEGER NOT NULL, \
         PRIMARY KEY (pin_key, grantee_kind, grantee_id))",
        ],
    },
    Migration {
        // M006: dependent-action provisional obligations. Consuming a
        // provisional output creates ONE row binding the consumer attempt
        // to the producer lineage (action/generation/attempt, logical
        // output, exact object). Open rows block the descendant's terminal
        // paths; resolved rows record the satisfying commit; cancelled
        // rows permanently refuse it (producer lineage failed/superseded).
        version: 15,
        statements: &[
            "CREATE TABLE provisional_obligations (consumer_worker TEXT NOT NULL, \
         consumer_attempt_hex TEXT NOT NULL, pin_key TEXT NOT NULL, \
         producer_action_key TEXT NOT NULL, producer_generation_hex TEXT NOT NULL, \
         producer_attempt_hex TEXT NOT NULL, role INTEGER NOT NULL, \
         virtual_path BLOB NOT NULL, object_key TEXT NOT NULL, \
         status TEXT NOT NULL DEFAULT 'open', resolution_object_key TEXT, \
         created_seq INTEGER NOT NULL, \
         PRIMARY KEY (consumer_worker, consumer_attempt_hex, pin_key))",
        ],
    },
    Migration {
        // M017: transitive pin-lineage closure + producer contract
        // bindings. Every prepared descendant pin materializes the FULL
        // transitive ancestor-pin closure at open time (edges written in
        // the SAME transaction as the pin row, so a tear can never leave
        // a pin without its recorded ancestry), and each pin binds the
        // toolchain/event contract digests its producer ran under — the
        // equality a different-winning-attempt adoption must prove.
        version: 16,
        statements: &[
            "ALTER TABLE provisional_pins ADD COLUMN toolchain_contract_key \
         TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE provisional_pins ADD COLUMN event_contract_key \
         TEXT NOT NULL DEFAULT ''",
            "CREATE TABLE provisional_pin_lineage (descendant_pin_key TEXT NOT NULL, \
         ancestor_pin_key TEXT NOT NULL, \
         PRIMARY KEY (descendant_pin_key, ancestor_pin_key))",
            "CREATE INDEX idx_provisional_pin_lineage_ancestor \
         ON provisional_pin_lineage (ancestor_pin_key)",
        ],
    },
    Migration {
        // M020: per-edge min-hop depths on the materialized closure
        // (I025). Depth is computed at pin-open time by layered BFS over
        // the ancestors' own recorded depths and lets the terminal-gate
        // layer bound lineage-waiting wrappers by TRANSITIVE DEPTH, not
        // just count. Legacy (v16) rows read as depth 1 — a conservative
        // underestimate only for pre-M020 pins, which never carried
        // multi-hop closures anyway.
        version: 17,
        statements: &["ALTER TABLE provisional_pin_lineage ADD COLUMN \
         min_hops INTEGER NOT NULL DEFAULT 1"],
    },
    Migration {
        // M019: provisional install journal (R86). Edge-local record of
        // EVERY output installed to a real path before its lineage
        // closed, keyed by (pin, consumer attempt, exact path) so
        // recovery can be ownership-safe: a path is removed only when
        // its CURRENT bytes still hash to the recorded object AND the
        // path is one this operation recorded; anything else is marked
        // dirty for Cargo revalidation — never guess-deleted.
        version: 18,
        statements: &[
            "CREATE TABLE provisional_install_journal (pin_key TEXT NOT NULL, \
         consumer_worker TEXT NOT NULL, consumer_attempt_hex TEXT NOT NULL, \
         installed_path BLOB NOT NULL, obj_algo TEXT NOT NULL, \
         obj_domain TEXT NOT NULL, obj_bytes BLOB NOT NULL, object_key TEXT NOT NULL, \
         installed_seq INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'installed', \
         PRIMARY KEY (pin_key, consumer_attempt_hex, installed_path))",
            "CREATE INDEX idx_provisional_install_state \
         ON provisional_install_journal (state)",
        ],
    },
    Migration {
        // L008: native child bindings. A build-script (parent) action
        // declares the native child actions whose outputs it consumes;
        // the parent's publication is refused while any binding stays
        // `bound` (child unresolved) and flips to `satisfied` — with an
        // idempotent provenance edge — once the child result commits.
        version: 19,
        statements: &[
            "CREATE TABLE native_child_bindings (parent_action_key TEXT NOT NULL, \
         child_action_key TEXT NOT NULL, bound_seq INTEGER NOT NULL, \
         state TEXT NOT NULL DEFAULT 'bound', \
         PRIMARY KEY (parent_action_key, child_action_key))",
        ],
    },
    Migration {
        // S022/I47: a worker incarnation is random, so it is NOT an
        // ordered high-water value. The durable ordering fence is the
        // worker's boot generation; the random incarnation names the
        // one live session admitted for that identity/generation. Old
        // rows conservatively remain active at generation zero until an
        // exact-incarnation release or a newer boot supersedes them.
        version: 20,
        statements: &[
            "ALTER TABLE worker_incarnation_fences ADD COLUMN \
         highest_boot_generation BLOB NOT NULL DEFAULT X'0000000000000000'",
            "ALTER TABLE worker_incarnation_fences ADD COLUMN \
         active INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE worker_incarnation_fences ADD COLUMN \
         operator_reenrollment_generation BLOB NOT NULL DEFAULT X'0000000000000000'",
        ],
    },
    Migration {
        // T038/I47: clone detection fences BOTH contenders until a fresh
        // proof selects one. Attempts created before this migration remain
        // NULL-bound and therefore can never acquire/renew a live lease or
        // publish; silently defaulting them to a current worker would turn
        // unknown legacy provenance into authority.
        version: 21,
        statements: &[
            "ALTER TABLE worker_incarnation_fences ADD COLUMN \
         clone_ambiguous INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE action_generations ADD COLUMN per_key_ordinal BLOB",
            "ALTER TABLE action_attempts ADD COLUMN worker_boot_generation BLOB",
            "ALTER TABLE action_attempts ADD COLUMN worker_incarnation BLOB",
            "ALTER TABLE action_attempts ADD COLUMN execution_lease_hex TEXT",
        ],
    },
    Migration {
        version: 22,
        statements: &["ALTER TABLE peer_authority_high_water ADD COLUMN incarnation BLOB"],
    },
    Migration {
        version: 23,
        statements: &[
            "ALTER TABLE peer_authority_high_water ADD COLUMN credential_generation INTEGER",
        ],
    },
    Migration {
        // T010/bd-iuorn: `pins` is append-only. A released pin is marked
        // and kept, and nothing anywhere deletes from it, so the table
        // grows by one row per pin lifecycle forever. Live PROTECTION
        // stays flat — `gc_snapshot` selects `released = 0` — but it
        // finds those few live rows by scanning a table sized by every
        // lifecycle the deployment has EVER run, so GC cost grows with
        // history rather than with live work.
        //
        // Index the selected column so the collector reads live pins
        // instead of history. Same shape as
        // `idx_provisional_install_state` over `(state)`; deliberately
        // NOT a partial index, so no engine needs to support the
        // `WHERE` form for the A002 differential lanes to agree.
        version: 24,
        statements: &["CREATE INDEX idx_pins_released ON pins (released)"],
    },
    Migration {
        // T011: the durable landing site for the stock-differential
        // corpus gate's verdict. `rabs-replay` mints it, this store
        // keeps it, and the coordinator consults it before serving —
        // the three cannot call each other directly, because rabs-cas
        // must not depend on the replay harness (A002).
        //
        // Keyed by BUILD, one row per build, because a verdict is a
        // statement about a binary. Recording a second verdict for the
        // same build replaces it: a fresh corpus run supersedes an
        // older one rather than accumulating rows whose precedence
        // would then need its own rule.
        //
        // The validity columns mirror `action_serving_states` exactly,
        // so a release verdict expires under the same clock discipline
        // as a publication rather than under a second notion of time.
        version: 25,
        statements: &["CREATE TABLE release_verdicts ( \
         build TEXT PRIMARY KEY, \
         corpus TEXT NOT NULL, \
         replayed INTEGER NOT NULL, \
         explained INTEGER NOT NULL, \
         evaluated_at_micros INTEGER NOT NULL, \
         max_age_micros INTEGER, \
         clock_uncertainty_micros INTEGER NOT NULL, \
         clock_epoch INTEGER NOT NULL)"],
    },
    Migration {
        // The component rows alone omit the epochs and semantic action-class
        // tag that also enter the key. Retain the exact descriptor header at
        // admission; a historical missing header cannot be inferred from a
        // runtime policy-class receipt or invented during migration.
        version: 26,
        statements: &[
            "CREATE TABLE action_key_headers (action_key TEXT PRIMARY KEY, \
         key_epoch INTEGER NOT NULL, projection_epoch INTEGER NOT NULL, \
         action_class_tag INTEGER NOT NULL)",
        ],
    },
    Migration {
        // Zero marks an unbound legacy hold. Only a fresh verification can
        // bind it. Keep all v1 evidence as history, never release authority.
        version: 27,
        statements: &["ALTER TABLE quarantines ADD COLUMN incident INTEGER NOT NULL DEFAULT 0"],
    },
];

impl std::fmt::Display for StoreError {
    /// Delegates to the derived [`Debug`] output: the enum is closed over by
    /// this crate's tests, every variant is information-carrying, and a
    /// hand-written arm list would silently rot as M019/M020 add variants.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "store error: {self:?}")
    }
}

impl std::error::Error for StoreError {}

/// Typed store errors (comparable so the differential harness can assert
/// both backends fail IDENTICALLY).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Engine-level failure (SQL error, I/O), carried verbatim.
    Backend(String),
    /// A different unreleased authority already holds the slot.
    AuthorityHeld {
        /// Digest key of the current holder.
        holder: String,
    },
    /// Boot cannot repurpose a store previously owned by another cluster,
    /// including when that cluster's authority was already released.
    AuthorityClusterMismatch {
        /// Cluster retained in the authority history.
        recorded: String,
        /// Cluster requested by this boot.
        requested: String,
    },
    /// A replacement boot must advance beyond every retained authority term.
    AuthorityTermNotAboveHighWater,
    /// The presented authority is not the active one.
    NotActiveAuthority,
    /// Generation id at or below the high-water mark (ids are NEVER
    /// reused, even after tombstoning).
    GenerationIdNotAboveHighWater,
    /// The durable global generation identity cannot advance without reuse.
    GenerationIdentityExhausted,
    /// The action's durable ordinal cannot advance without wrapping.
    GenerationOrdinalExhausted,
    /// Attempt id already recorded (attempts are append-only).
    DuplicateAttempt,
    /// Execution lease id already exists.
    DuplicateLease,
    /// Referenced generation does not exist.
    UnknownGeneration,
    /// Referenced generation was closed and may issue no new/renewed work.
    GenerationTombstoned,
    /// Referenced lease does not exist.
    UnknownLease,
    /// The lease row names a different attempt than the presented full
    /// attempt authority.
    LeaseAttemptMismatch,
    /// The attempt row is legacy/unbound or disagrees with the presented
    /// generation/worker tuple.
    AttemptAuthorityMismatch,
    /// A pre-v21 generation or attempt lacks the authority columns needed
    /// to prove a lease binding; legacy uncertainty always fails closed.
    LegacyUnboundAuthority,
    /// No durable worker fence exists for the attempt's worker.
    UnknownWorkerFence,
    /// The attempt's bound worker tuple is stale, inactive, or ambiguous.
    WorkerLeaseRejected(WorkerLeaseBindingRejection),
    /// The renewal sequence carried by an authority-bearing message does
    /// not equal the store's last accepted value.
    LeaseRenewalMismatch,
    /// Lease already released.
    LeaseReleased,
    /// The coordinator's own monotonic deadline has elapsed. Expiry never
    /// grants publication or permits a late renewal to revive the attempt.
    LeaseExpired,
    /// Renewal sequence not strictly greater than the stored one.
    NonMonotonicRenewal,
    /// Referenced pin does not exist.
    UnknownPin,
    /// Pin release attempted by a non-owner.
    PinOwnerMismatch,
    /// Pin already released.
    PinReleased,
    /// Pin renewal sequence not strictly greater than the stored one.
    NonMonotonicPinRenewal,
    /// Operator-reset generation not strictly greater than every
    /// recorded one (replayed or stale proof).
    StaleOperatorReset,
    /// Peer authority term below the recorded per-peer high-water
    /// (a stale view of that peer; H038).
    StalePeerAuthority,
    /// Edge incarnation below the recorded fence, or a handoff whose
    /// active incarnation does not exceed its named predecessor.
    StaleEdgeIncarnation,
    /// An unresolved handoff with different content already exists for
    /// this edge (at most ONE active handoff per edge).
    EdgeHandoffActive,
    /// An adoption edge for this (producer, role, path, from-object)
    /// already exists with a DIFFERENT target object (H028; edges are
    /// never patched).
    AdoptionEdgeConflict,
    /// The handoff's named predecessor is not the edge's fenced
    /// incarnation.
    EdgeHandoffPredecessorMismatch,
    /// No unresolved handoff row matches (edge, active incarnation).
    UnknownEdgeHandoff,
    /// Trust-evaluation version not strictly greater than the stored
    /// maximum for the action (evaluations are append-only history).
    NonMonotonicTrustEvaluation,
    /// Operation id already recorded.
    DuplicateOperation,
    /// Referenced operation does not exist.
    UnknownOperation,
    /// A manifest row exists under this digest with different metadata
    /// (same-digest/different-content is an incident, never an
    /// overwrite).
    ManifestDivergence,
    /// An append-only row exists under this key with different content;
    /// carries the table name for diagnosis.
    AppendConflict(String),
    /// Referenced materialization record does not exist.
    UnknownMaterialization,
    /// Serving-state revision not strictly greater than the stored one
    /// (replayed or stale evaluation; H040).
    StaleServingRevision,
    /// An ordinary serving writer attempted to weaken quarantine without
    /// the verified incident-repair flow. A newer revision is not a receipt.
    QuarantineRequiresRepair,
    /// A named blocking quarantine row does not exist — references are
    /// the authority, so dangling ones are refused at write.
    UnknownQuarantineReference,
    /// A digest domain was read back that this process never wrote —
    /// fail-closed (R121), never silently re-typed.
    DomainNotInterned(String),
    /// Structural corruption (wrong column shape, bad enum tag).
    Corruption(String),
}

/// Outcome of a publication commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    /// Publication + serving state + pin written in one transaction.
    Committed,
    /// Same key, same descriptor digest: idempotent no-op.
    IdempotentDuplicate,
    /// Same key, DIFFERENT descriptor digest: quarantined, original row
    /// untouched.
    ConflictQuarantined,
}

/// Coordinator authority row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityRow {
    /// Canonical digest of the full authority.
    pub digest: TypedDigest,
    /// Cluster identity.
    pub cluster_id: String,
    /// Coordinator incarnation id.
    pub incarnation: u128,
    /// Election/lock term.
    pub term: u64,
    /// Logical sequence at acquisition.
    pub acquired_seq: u64,
}

/// Action-cache entry row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEntryRow {
    /// The action key.
    pub action_key: TypedDigest,
    /// Key epoch (retained for inspection/migration; plan §62).
    pub key_epoch: u32,
    /// Projection epoch.
    pub projection_epoch: u32,
}

/// Publication submitted for coordinator-only commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRow {
    /// The action key being answered.
    pub action_key: TypedDigest,
    /// Canonical descriptor digest (conflict identity).
    pub descriptor_digest: TypedDigest,
    /// Canonical result-manifest digest.
    pub manifest_digest: TypedDigest,
    /// Winning attempt's evidence-bundle digest (recorded in the SAME
    /// transaction as the publication pointer; H011).
    pub evidence_digest: TypedDigest,
    /// Winning generation id.
    pub winner_generation: u128,
    /// Winning attempt id.
    pub winner_attempt: u128,
    /// `"success"` or `"deterministic-failure"` (one publication path for
    /// both; I16).
    pub result_kind: ResultKindTag,
    /// Pin id created in the same transaction as the publication.
    pub pin_id: u128,
    /// Pin owner recorded for the publication reachability root.
    pub pin_owner: String,
    /// Verified provisional-ancestor lineage, written in the SAME
    /// transaction as the publication pointer (H028; I32). Empty when
    /// the result consumed no provisional outputs.
    pub provisional_ancestors: Vec<ProvisionalAncestorRow>,
}

/// Whether a publication's pin still protects its canonical manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationPinState {
    /// No row for the publication's pin id.
    Missing,
    /// The pin was explicitly retired.
    Released,
    /// The id exists but does not protect this manifest indefinitely.
    Mismatched,
    /// An unreleased, durable publication pin on this manifest.
    Live,
}

/// One verified provisional-ancestor lineage row (H028): the consumer
/// consumed `object_key` as the producer's `(role, virtual_path)`
/// provisional output; `adopted` records that compatibility went through
/// an explicit adoption edge rather than exact-object identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalAncestorRow {
    /// Digest key of the producer action.
    pub producer_action_key: String,
    /// Role tag of the consumed logical output.
    pub role: String,
    /// Canonical virtual path bytes of the consumed logical output.
    pub virtual_path: Vec<u8>,
    /// Digest key of the exact object the consumer consumed.
    pub object_key: String,
    /// Whether an explicit adoption edge (not exact-object identity)
    /// established compatibility.
    pub adopted: bool,
}

/// One provisional-upload pin row (M004; plan §65): an early `.rmeta`
/// object bound to its full producer identity tuple
/// `(authority, action key, generation, attempt, lease, logical output)`.
/// State columns are read-side facts: `adopted_object_key` records a
/// winner adoption (§65.1), `invalidated_reason` a producer failure or
/// supersession, `released` the post-drain close. The contract keys
/// (M017) bind the toolchain/event contracts the producer ran under;
/// empty on pre-v16 rows, and a different-winning-attempt adoption
/// refuses fail-closed against an unbound pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalPinRecord {
    /// Canonical digest key of the identity tuple.
    pub pin_key: String,
    /// Digest key of the minting coordinator authority.
    pub authority_key: String,
    /// Digest key of the producer action.
    pub action_key: String,
    /// Producer generation id (hex).
    pub generation_hex: String,
    /// Producer attempt id (hex).
    pub attempt_hex: String,
    /// Producer execution lease id (hex).
    pub lease_hex: String,
    /// Role tag of the logical output.
    pub role_tag: i64,
    /// Canonical virtual path bytes.
    pub virtual_path: Vec<u8>,
    /// The pinned object (domain-restored digest).
    pub object: TypedDigest,
    /// Derived digest key of [`Self::object`].
    pub object_key: String,
    /// Hex id of the protective row in `pins` keeping this object
    /// GC-safe while the candidate pin is live.
    pub protective_pin_hex: String,
    /// Monotonic renewal sequence.
    pub renewal_seq: u64,
    /// Object key of the committed result that adopted this pin, if any.
    pub adopted_object_key: Option<String>,
    /// Why the producer lineage failed/superseded/lost authority, if it did.
    pub invalidated_reason: Option<String>,
    /// Whether the pin is closed (drained or invalidated).
    pub released: bool,
    /// Digest key of the producer's toolchain contract (F007); empty when
    /// the pin predates v16 or the caller bound no contracts.
    pub toolchain_contract_key: String,
    /// Digest key of the producer's event contract; same binding rules.
    pub event_contract_key: String,
}

/// Insert payload for a new provisional-upload pin. Identity scalars are
/// raw values (hex encoding happens at the SQL boundary); the object is a
/// full typed digest so its domain is interned on write (R121).
///
/// M017: `ancestor_pin_keys` is the COMPLETE transitive ancestor-pin
/// closure of the producing attempt, computed by the caller and written
/// in the SAME transaction as the pin row — a prepared descendant always
/// carries its full lineage, and no tear can strip it. Each entry pairs
/// the ancestor key with its MIN-HOP distance from the new pin (M020):
/// 1 for direct ancestors, min-over-parents otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalPinInsert {
    /// Canonical digest key of the identity tuple.
    pub pin_key: String,
    /// Digest key of the minting coordinator authority.
    pub authority_key: String,
    /// Digest key of the producer action.
    pub action_key: String,
    /// Producer generation id.
    pub generation: u128,
    /// Producer attempt id.
    pub attempt: u128,
    /// Producer execution lease id.
    pub lease: u128,
    /// Role tag of the logical output.
    pub role_tag: i64,
    /// Canonical virtual path bytes.
    pub virtual_path: Vec<u8>,
    /// The pinned object.
    pub object: TypedDigest,
    /// Deterministic id of the protective `pins` row (derived from the
    /// pin digest by the caller).
    pub protective_pin_id: u128,
    /// Human-auditable reason stored with the protective pin.
    pub reason: String,
    /// Digest key of the producer's toolchain contract (F007); empty when
    /// unbound — different-winner adoption then refuses fail-closed.
    pub toolchain_contract_key: String,
    /// Digest key of the producer's event contract; empty when unbound.
    pub event_contract_key: String,
    /// Complete transitive ancestor-pin closure (M017): (ancestor key,
    /// min-hop distance from this pin) pairs, sorted for deterministic
    /// SQL ordering. Distances feed I025 transitive-depth bounds.
    pub ancestor_pin_keys: Vec<(String, u64)>,
}
/// One dependent-action provisional-consumption obligation (M006; plan
/// §65): the consumer attempt consumed `object_key` as the producer
/// tuple's provisional `(role, virtual_path)` output. Status lifecycle:
/// `open` (blocks descendant terminal paths) → `resolved` (producer
/// committed/adoption satisfied the lineage with `resolution_object_key`)
/// or `cancelled` (producer failed/superseded — the descendant is refused,
/// never published).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalObligationRow {
    /// Worker running the consuming attempt.
    pub consumer_worker: String,
    /// Consuming attempt id (hex).
    pub consumer_attempt_hex: String,
    /// Canonical key of the consumed provisional pin.
    pub pin_key: String,
    /// Digest key of the producer action.
    pub producer_action_key: String,
    /// Producer generation id (hex).
    pub producer_generation_hex: String,
    /// Producer attempt id (hex).
    pub producer_attempt_hex: String,
    /// Role tag of the consumed logical output.
    pub role_tag: i64,
    /// Canonical virtual path bytes.
    pub virtual_path: Vec<u8>,
    /// Digest key of the exact object consumed.
    pub object_key: String,
    /// Lifecycle status (`open` | `resolved` | `cancelled`).
    pub status: String,
    /// Object key of the commit that resolved the obligation, if resolved.
    pub resolution_object_key: Option<String>,
    /// Coordinator sequence at consumption.
    pub created_seq: u64,
}

/// Insert payload for one consumption obligation (identity scalars raw;
/// encoding at the SQL boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalObligationInsert {
    /// Worker running the consuming attempt.
    pub consumer_worker: String,
    /// Consuming attempt id.
    pub consumer_attempt: u128,
    /// Canonical key of the consumed provisional pin.
    pub pin_key: String,
    /// Digest key of the producer action.
    pub producer_action_key: String,
    /// Producer generation id.
    pub producer_generation: u128,
    /// Producer attempt id.
    pub producer_attempt: u128,
    /// Role tag of the consumed logical output.
    pub role_tag: i64,
    /// Canonical virtual path bytes.
    pub virtual_path: Vec<u8>,
    /// Digest key of the exact object consumed.
    pub object_key: String,
    /// Coordinator sequence at consumption.
    pub created_seq: u64,
}

/// One provisional install-journal row (M019/R86): an output this
/// operation installed to a REAL path before its lineage closed.
/// `object` is the identity the installed bytes had at record time;
/// recovery removes the path only when current bytes still hash to it,
/// otherwise marks the row dirty for Cargo revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalInstallRecord {
    /// Pin whose lineage the installed output belonged to.
    pub pin_key: String,
    /// Worker running the consuming/installing attempt.
    pub consumer_worker: String,
    /// Installing attempt id (hex).
    pub consumer_attempt_hex: String,
    /// Exact recorded path bytes (full path; recovery never touches
    /// anything not recorded verbatim).
    pub installed_path: Vec<u8>,
    /// Identity of the installed bytes at record time.
    pub object: TypedDigest,
    /// Derived digest key of [`Self::object`].
    pub object_key: String,
    /// Coordinator sequence at install.
    pub installed_seq: u64,
    /// Lifecycle state (`installed` | `removed` | `dirty`).
    pub state: String,
}

/// Insert payload for one provisional install journal row (identity
/// scalars raw; encoding at the SQL boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalInstallInsert {
    /// Pin whose lineage the installed output belongs to.
    pub pin_key: String,
    /// Worker running the installing attempt.
    pub consumer_worker: String,
    /// Installing attempt id.
    pub consumer_attempt: u128,
    /// Exact recorded path bytes.
    pub installed_path: Vec<u8>,
    /// Identity of the installed bytes (recomputed from disk by the
    /// caller at record time — journal what IS there).
    pub object: TypedDigest,
    /// Coordinator sequence at install.
    pub installed_seq: u64,
}

/// Result kind tag persisted with a publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKindTag {
    /// Successful result.
    Success,
    /// Admitted deterministic failure.
    DeterministicFailure,
}

impl ResultKindTag {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::DeterministicFailure => "deterministic-failure",
        }
    }
}

/// Quarantine scope: distinct selection rules per scope (risk R51).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuarantineScope {
    /// One stored location is suspect.
    Location,
    /// A logical object/manifest is suspect.
    LogicalObject,
    /// An action entry is suspect.
    ActionEntry,
}

impl QuarantineScope {
    /// Canonical SQL/wire scope string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Location => "location",
            Self::LogicalObject => "logical-object",
            Self::ActionEntry => "action-entry",
        }
    }

    /// Parse a canonical scope string.
    #[must_use]
    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "location" => Some(Self::Location),
            "logical-object" => Some(Self::LogicalObject),
            "action-entry" => Some(Self::ActionEntry),
            _ => None,
        }
    }
}

/// Existence + tombstone state of a generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerationState {
    /// Whether the generation is tombstoned.
    pub tombstoned: bool,
}

/// Observable lease state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseState {
    /// Whether the lease has been released.
    pub released: bool,
    /// Last accepted renewal sequence.
    pub renewal_seq: u64,
    /// Deadline on the granting coordinator's own monotonic millisecond clock.
    /// The schema's historical `expires_at_seq` column stores this value; it
    /// is independent of receipt sequences and peer/wall-clock timestamps.
    pub expires_at_own_monotonic_ms: u64,
}

/// One pin row as the lease layer sees it (H041).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRow {
    /// Pin root digest key.
    pub root_key: String,
    /// Owner identity string.
    pub owner: String,
    /// Pin class (e.g. `"action-publication"`).
    pub class: String,
    /// Expiry sequence, if any.
    pub expires_at_seq: Option<u64>,
    /// Whether the pin has been released.
    pub released: bool,
    /// Last accepted renewal sequence.
    pub renewal_seq: u64,
}

/// One tombstoned location awaiting (or past) its grace window (H022).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcTombstoneRow {
    /// Object digest key.
    pub object_key: String,
    /// Store path of the marked copy.
    pub store_path: String,
    /// Sequence at marking.
    pub marked_seq: u64,
    /// First sequence at which unlink may proceed.
    pub grace_until_seq: u64,
}

/// One planned-vs-actual GC reclaim receipt (H014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReceiptRow {
    /// Logical sequence of the run.
    pub seq: u64,
    /// `"normal"` or `"emergency"`.
    pub mode: String,
    /// Locations the plan intended to reclaim.
    pub planned: u64,
    /// Locations actually reclaimed.
    pub reclaimed: u64,
    /// Planned locations skipped at execution time.
    pub skipped: u64,
    /// Whether the plan was truncated by the reclaim budget.
    pub truncated: bool,
}

/// Physical work accompanying a GC receipt. These counters are committed with
/// the ordinary receipt, so history can distinguish files from metadata rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalGcReceiptRow {
    /// Planned/actual file counts; `reclaimed` counts successful unlinks.
    pub gc: GcReceiptRow,
    /// Stored representation lengths, not logical bytes or freed disk blocks.
    pub unlinked_bytes: u64,
    /// Already-missing physical locations rolled forward under a durable intent.
    pub recovered_locations: u64,
    /// Metadata location rows retired, including members of a reclaimed pack.
    pub retired_locations: u64,
}

/// GC snapshot: what the collector must preserve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcSnapshot {
    /// Unreleased pin roots (digest keys).
    pub pinned_roots: Vec<String>,
    /// Objects with at least one recorded location (digest keys).
    pub located_objects: Vec<String>,
    /// Closure of the unreleased pin roots over logical and current storage
    /// dependencies (digest keys, sorted): what GC must preserve beyond roots.
    pub reachable_from_pins: Vec<String>,
    /// Current pack-member -> raw-backing object dependencies (digest keys).
    /// Derived from location rows in this same snapshot, never added to the
    /// immutable logical-object graph. Runtime and policy protections must
    /// follow these edges as well as durable pin reachability.
    pub storage_dependencies: Vec<(String, String)>,
}

/// One row of a reconciliation scan (checked against filesystem reality).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationRow {
    /// Object digest key.
    pub object_key: String,
    /// Recorded store path.
    pub store_path: String,
    /// Last verification sequence, if any.
    pub verified_seq: Option<u64>,
    /// Storage encoding of this copy (location EVIDENCE, never identity).
    pub encoding: String,
    /// Whether this location (this COPY, not the object) is quarantined.
    pub quarantined: bool,
}

/// One versioned trust evaluation (H038). The mutable `trust_states`
/// row is the CURRENT state; this is the append-only ledger behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEvaluationRow {
    /// Strictly increasing evaluation version for the action.
    pub version: u32,
    /// Evaluated trust state.
    pub state: String,
    /// Why this evaluation was reached.
    pub reason: String,
    /// Logical sequence of the evaluation.
    pub evaluated_seq: u64,
}

/// The unresolved handoff for an edge: exactly one active incarnation
/// and exactly one NAMED predecessor (H038).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeHandoffRow {
    /// Incarnation taking over the edge.
    pub active_incarnation: u128,
    /// The named predecessor incarnation being replaced.
    pub predecessor_incarnation: u128,
    /// Logical sequence when the handoff began.
    pub begun_seq: u64,
}

/// One revisioned, authority-bound serving-state record (H040). The
/// legacy `disposition`-only rows read back with `state_revision` 0 and
/// an empty authority key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServingRecordRow {
    /// Serving disposition string (`"servable"`, `"evidence-pending"`,
    /// `"quarantined"`, ...).
    pub disposition: String,
    /// Monotonic revision; replays are refused, never overwritten.
    pub state_revision: u64,
    /// Digest key of the authority that evaluated this state.
    pub authority_key: String,
    /// Conservative durable validity window (R126).
    pub validity: ServingValidity,
    /// NAMED blocking quarantine rows (scope tag, subject), sorted. The
    /// references are the gate — a reason string never is.
    pub blocking: Vec<(String, String)>,
}

/// One append-only same-key divergence incident (H026; I34/R63). The
/// committed candidate stays the published row; the offered candidate is
/// preserved under the named pin — neither is ever patched in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceIncidentRow {
    /// Action key (digest key form) the divergence was observed on.
    pub action_key: String,
    /// Logical sequence of the observation (part of the primary key).
    pub seq: u64,
    /// Divergence class tag (`"semantic"`, `"observable-only"`,
    /// `"projection-completeness"`).
    pub class: String,
    /// Manifest digest key of the already-committed candidate.
    pub committed_manifest_key: String,
    /// Manifest digest key of the offered (losing) candidate.
    pub candidate_manifest_key: String,
    /// Evidence-bundle digest key of the offered candidate.
    pub candidate_evidence_key: String,
    /// Hex id of the durable candidate-preservation pin.
    pub candidate_pin_hex: String,
    /// Offering generation id, hex.
    pub generation_hex: String,
    /// Offering attempt id, hex.
    pub attempt_hex: String,
    /// Human-readable incident detail.
    pub detail: String,
}

/// One recorded verification sample (H033 trust-evaluation input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationSampleRow {
    /// Attempt id, hex.
    pub attempt_hex: String,
    /// Whether the verification passed.
    pub passed: bool,
    /// Logical sequence of the sample.
    pub seq: u64,
}

/// The narrow transactional metadata interface (plan §62). Every method
/// is one transaction in the backing engine.
pub trait RabsMetadataStore {
    /// Applied schema version.
    fn schema_version(&mut self) -> Result<u32, StoreError>;

    /// Raw read-only SQL over the store backend (`?1..?N` placeholders).
    /// Escape hatch for operator surfaces (e.g. `rch rabs gc` receipts)
    /// whose schemas are owned by the rch crate, not by typed methods here.
    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError>;

    /// Declare a digest domain this process is prepared to read back.
    ///
    /// Restoring a stored digest requires the READING process to already
    /// know its domain as a `&'static str` (R121: a domain a process
    /// never named cannot be silently re-typed on read — the read fails
    /// with [`StoreError::DomainNotInterned`]). Writes intern implicitly,
    /// which is enough within one incarnation; a FRESH process that must
    /// read rows an earlier incarnation wrote — the coordinator reading
    /// back the authority it left behind, at boot, before it has written
    /// anything — declares them here first.
    ///
    /// This does not weaken the fence: the caller can only pass a
    /// `'static` domain its own code holds, so an unknown domain in the
    /// database still cannot be restored.
    fn intern_domain(&mut self, domain: &'static str);

    /// Acquire the coordinator authority slot. Refused while a DIFFERENT
    /// unreleased authority holds it; re-acquiring the same digest is
    /// idempotent.
    fn acquire_authority(&mut self, row: &AuthorityRow) -> Result<(), StoreError>;

    /// Release an authority (by digest).
    fn release_authority(&mut self, digest: &TypedDigest) -> Result<(), StoreError>;

    /// The active (unreleased) authority, if any.
    fn active_authority(&mut self) -> Result<Option<AuthorityRow>, StoreError>;

    /// Highest retained coordinator term, including released incarnations.
    /// An empty store returns zero; mixed or foreign cluster history refuses.
    fn authority_term_high_water(&mut self, cluster_id: &str) -> Result<u64, StoreError>;

    /// Atomically replace the prior boot authority with a strictly newer term
    /// belonging to the same historical cluster. The caller must hold the
    /// store's exclusive process lock; this is not cross-host election or an
    /// operator-reset bypass. Any refusal leaves the prior authority intact.
    fn replace_authority_for_boot(&mut self, row: &AuthorityRow) -> Result<(), StoreError>;

    /// Insert or update an action entry.
    fn upsert_action_entry(&mut self, row: &ActionEntryRow) -> Result<(), StoreError>;

    /// Look up an action entry.
    fn lookup_action(&mut self, key: &TypedDigest) -> Result<Option<ActionEntryRow>, StoreError>;

    /// Create a generation. Coordinator-only; the id must be strictly
    /// above the never-reuse high-water mark.
    fn create_generation(
        &mut self,
        authority: &TypedDigest,
        id: u128,
        action_key: &TypedDigest,
    ) -> Result<(), StoreError>;

    /// Create a generation with its full v21 authority binding. Unlike
    /// [`Self::create_generation`], this persists the diagnostic ordinal;
    /// only bound generations may receive live execution leases.
    fn create_bound_generation(
        &mut self,
        authority: &TypedDigest,
        generation: &ActionGeneration,
        action_key: &TypedDigest,
    ) -> Result<(), StoreError>;

    /// Allocate and insert a bound generation atomically. The global identity
    /// and per-key ordinal advance from durable history, including tombstones,
    /// independently of process clocks and coordinator restarts.
    fn allocate_bound_generation(
        &mut self,
        authority: &TypedDigest,
        action_key: &TypedDigest,
    ) -> Result<ActionGeneration, StoreError>;

    /// Tombstone a generation (the id stays burned forever).
    fn tombstone_generation(&mut self, id: u128) -> Result<(), StoreError>;

    /// G020/R120: on a coordinator term/incarnation change, close every
    /// still-ACTIVE generation created under any authority other than
    /// `active`. Returns how many generations were closed. Idempotent:
    /// already-tombstoned generations are left alone, and the active
    /// authority's own generations are never touched. Publication-eligible
    /// work reissues only in fresh generations minted under `active`
    /// (whose ids sit above the never-reuse high-water mark).
    fn close_generations_for_other_authorities(
        &mut self,
        active: &TypedDigest,
    ) -> Result<u64, StoreError>;

    /// Record an attempt without granting an execution lease (append-only;
    /// duplicate id is an error). This observational/recovery seam leaves
    /// the v21 authority-binding columns NULL, so the row can never pass a
    /// lease or publication gate. Live admission must use
    /// [`Self::admit_attempt_lease`].
    fn record_attempt(
        &mut self,
        id: u128,
        generation: u128,
        worker: &str,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// Atomically record an attempt and acquire its execution lease after
    /// validating the full authority, generation, and exact active,
    /// non-ambiguous worker tuple. The deadline is measured only on the
    /// granting coordinator's own monotonic clock; `recorded_seq` is unrelated
    /// causal history. The live coordinator derives the deadline from a TTL.
    fn admit_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        recorded_seq: u64,
        expires_at_own_monotonic_ms: u64,
    ) -> Result<(), StoreError>;

    /// Renew an execution lease after revalidating its normalized
    /// lease-to-attempt link and the attempt's exact current worker fence.
    /// The authority carries the last accepted sequence; `renewal` must
    /// name the same lease and advance it strictly (a durable CAS). The current
    /// lease and its replacement deadline must both be live on the coordinator's
    /// own monotonic clock; late renewal never resurrects expired authority.
    fn renew_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        renewal: LeaseRenewal,
        expires_at_own_monotonic_ms: u64,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError>;

    /// Release a lease.
    fn release_lease(&mut self, id: u128) -> Result<(), StoreError>;

    /// Coordinator-only atomic publication commit (row + serving state +
    /// winner evidence row + reachability pin in ONE transaction;
    /// conflicts quarantine). Live offer admission supplies
    /// `attempt_authority` and a coordinator-owned monotonic clock callback
    /// so the exact lease deadline and worker fence are revalidated inside
    /// this same transaction. The clock is sampled again before commit;
    /// elapsed validation time cannot extend a lease. `None` is the narrow
    /// metadata repair/fixture seam and grants no worker-originated right.
    /// A row alone cannot prove which objects the manifest references.
    /// Physical collection defers until the complete closure is known.
    fn commit_publication(
        &mut self,
        authority: &TypedDigest,
        attempt_authority: Option<(&AttemptAuthority, &dyn Fn() -> u64)>,
        row: &PublicationRow,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_publication_with_closure(authority, attempt_authority, row, &[])
    }

    /// Live admission supplies every verified child of the manifest. The
    /// reachability edges must commit or roll back with the publication pin.
    fn commit_publication_with_closure(
        &mut self,
        authority: &TypedDigest,
        attempt_authority: Option<(&AttemptAuthority, &dyn Fn() -> u64)>,
        row: &PublicationRow,
        children: &[TypedDigest],
    ) -> Result<CommitOutcome, StoreError>;

    /// Append an evidence-bundle association for an action, bound to the
    /// canonical result manifest (digest key) the evidence supports
    /// (H029; I37). Append-only and first-writer-wins: re-appending the
    /// same evidence digest is an idempotent no-op that NEVER rewrites
    /// the original (manifest, generation, attempt) attribution.
    fn append_evidence(
        &mut self,
        action: &TypedDigest,
        manifest_key: &str,
        evidence: &TypedDigest,
        generation: u128,
        attempt: u128,
    ) -> Result<(), StoreError>;

    /// Append candidate evidence only while its exact lease is live. Action,
    /// generation, and attempt attribution come from the validated authority;
    /// checks before and after the write share its transaction.
    fn append_evidence_for_attempt(
        &mut self,
        authority: &AttemptAuthority,
        manifest_key: &str,
        evidence: &TypedDigest,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError> {
        self.append_evidence_with_closure(
            authority,
            manifest_key,
            evidence,
            std::slice::from_ref(evidence),
            own_monotonic_now_ms,
        )
    }

    /// Retain the verified objects of a matching re-offer atomically with
    /// its evidence, including evidence from a new attempt.
    fn append_evidence_with_closure(
        &mut self,
        authority: &AttemptAuthority,
        manifest_key: &str,
        evidence: &TypedDigest,
        children: &[TypedDigest],
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError>;

    /// Whether a publication row exists for an action key.
    fn has_publication(&mut self, action: &TypedDigest) -> Result<bool, StoreError>;

    /// The committed manifest digest key for an action, if published.
    fn published_manifest_key(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<String>, StoreError>;

    /// [`Self::published_manifest_key`] addressed by the action's digest
    /// KEY string (H028 transitive walk: recorded lineage rows carry
    /// keys, not typed digests — R121).
    fn published_manifest_key_str(
        &mut self,
        action_key: &str,
    ) -> Result<Option<String>, StoreError>;

    /// Whether a generation exists, and whether it is tombstoned.
    fn generation_state(&mut self, id: u128) -> Result<Option<GenerationState>, StoreError>;

    /// Whether an attempt exists under the given generation.
    fn attempt_exists(&mut self, id: u128, generation: u128) -> Result<bool, StoreError>;

    /// Lease state (released flag, renewal sequence, own-clock deadline).
    fn lease_state(&mut self, id: u128) -> Result<Option<LeaseState>, StoreError>;

    /// Revalidate one authority-bearing attempt/lease against the durable
    /// normalized binding and the worker's current non-ambiguous fence.
    /// The returned state belongs to this exact attempt and lease and must be
    /// strictly before its deadline on the granting coordinator's clock.
    fn validate_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        own_monotonic_now_ms: u64,
    ) -> Result<LeaseState, StoreError>;

    /// Whether an object has at least one recorded location.
    fn object_located(&mut self, object: &TypedDigest) -> Result<bool, StoreError>;

    /// Every NON-QUARANTINED stored copy of an object, as
    /// `(store_path, encoding, durable)`, ordered by path so the answer
    /// is stable. A reader (materialization, manifest reload) needs the
    /// path, not just the boolean — and must never be handed a
    /// quarantined copy, which is exactly why this filters the same way
    /// [`RabsMetadataStore::object_located`] does.
    fn object_locations(
        &mut self,
        object: &TypedDigest,
    ) -> Result<Vec<(String, String, bool)>, StoreError>;

    /// Record object metadata (digest + logical size; never bytes).
    fn record_object(&mut self, id: &TypedDigest, logical_size: u64) -> Result<(), StoreError>;

    /// Record a stored location for an object. `encoding` names the
    /// stored representation of this COPY (location evidence — it never
    /// changes the object's logical identity). `durable` states whether
    /// this copy satisfied the FULL durability policy (file + directory
    /// fsync) when recorded (H032) — a claim about THIS copy, never
    /// inferred. Refreshing an existing location preserves its quarantine;
    /// ordinary ingestion or index reconstruction is not incident repair.
    fn add_location(
        &mut self,
        object: &TypedDigest,
        store_path: &str,
        verified_seq: Option<u64>,
        encoding: &str,
        durable: bool,
    ) -> Result<(), StoreError>;

    /// Record an object's metadata and one stored copy in a single
    /// transaction. A failed write or commit leaves both rows unchanged;
    /// refreshing a copy preserves its existing quarantine. The caller
    /// must finish verifying and publishing the bytes, including file and
    /// directory fsync when `durable` is true, before calling this method.
    /// This reduces metadata commits without weakening storage durability.
    fn record_object_location(
        &mut self,
        object: &TypedDigest,
        logical_size: u64,
        store_path: &str,
        verified_seq: Option<u64>,
        encoding: &str,
        durable: bool,
    ) -> Result<(), StoreError>;

    /// Register the members of one published pack atomically. Each member
    /// retains its logical identity and existing location quarantine. The
    /// durability claim applies to this pack file only.
    fn record_pack_locations(
        &mut self,
        pack_path: &str,
        members: &[(&TypedDigest, &crate::pack::PackMember)],
        durable: bool,
    ) -> Result<(), StoreError>;

    /// Whether the object has at least one durable, non-quarantined
    /// location (H032: the commit-gate durability check).
    fn object_durably_located(&mut self, object: &TypedDigest) -> Result<bool, StoreError>;

    /// Quarantine one location and start a new, inspectable repair incident.
    /// Passing `false` cannot clear a current hold, including legacy flags:
    /// release requires [`Self::release_quarantine_with_receipt`]. Location
    /// quarantine is evidence about a COPY: the object row and its edges are
    /// untouched by construction.
    fn set_location_quarantined(
        &mut self,
        object: &TypedDigest,
        store_path: &str,
        quarantined: bool,
    ) -> Result<(), StoreError>;

    /// Record a reachability edge between two objects.
    fn add_object_edge(
        &mut self,
        parent: &TypedDigest,
        child: &TypedDigest,
        kind: &str,
    ) -> Result<(), StoreError> {
        self.add_object_edges(parent, std::slice::from_ref(child), kind)
    }

    /// Record one manifest's reachability edges in a single transaction.
    /// A failed insert rolls back the entire batch. Existing edges of other
    /// kinds and children outside this batch remain untouched.
    fn add_object_edges(
        &mut self,
        parent: &TypedDigest,
        children: &[TypedDigest],
        kind: &str,
    ) -> Result<(), StoreError>;

    /// Create a pin with full H010 semantics.
    #[allow(clippy::too_many_arguments)]
    fn create_pin(
        &mut self,
        id: u128,
        root: &TypedDigest,
        owner: &str,
        class: &str,
        expires_at_seq: Option<u64>,
        evidence: Option<&str>,
        durable: bool,
        reason: &str,
    ) -> Result<(), StoreError>;

    /// Renew a pin's lease: `renewal_seq` must be strictly greater than
    /// the stored one; released pins refuse renewal.
    fn renew_pin(&mut self, id: u128, renewal_seq: u64) -> Result<(), StoreError>;

    /// Full pin row by id (H041 lease judgments).
    fn pin_row(&mut self, id: u128) -> Result<Option<PinRow>, StoreError>;

    /// Release a pin; the owner must match.
    fn release_pin(&mut self, id: u128, owner: &str) -> Result<(), StoreError>;

    /// Store the observed-input recipe digest for an action.
    fn put_recipe(&mut self, action: &TypedDigest, recipe: &TypedDigest) -> Result<(), StoreError>;

    /// Store one component of a key breakdown.
    fn put_key_breakdown(
        &mut self,
        action: &TypedDigest,
        component: &str,
        digest: &TypedDigest,
    ) -> Result<(), StoreError>;

    /// Atomically retain the descriptor's canonical key header, complete set of
    /// key-component digests, and live runtime-class receipt under its computed
    /// action key. Requires the active coordinator authority. Identical retries
    /// and matching partial historical records are accepted; conflicting retained
    /// headers, bytes, or class decisions are never overwritten. The trusted
    /// admission path derives `runtime_class` from this descriptor, rather than
    /// accepting a socket-supplied class flag.
    fn record_action_key_provenance(
        &mut self,
        authority: &TypedDigest,
        descriptor: &ActionDescriptor,
        runtime_class: &str,
    ) -> Result<(), StoreError>;

    /// Set trust state for an action.
    fn set_trust(
        &mut self,
        action: &TypedDigest,
        state: &str,
        reason: &str,
    ) -> Result<(), StoreError>;

    /// Add a scoped quarantine row.
    fn add_quarantine(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
        reason: &str,
    ) -> Result<(), StoreError>;

    /// Verify the replacement for a scrub incident and persist its scoped
    /// receipt. Byte checks cannot resolve semantic or trust incidents.
    fn verify_quarantine_repair(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
    ) -> Result<String, StoreError>;

    /// Release only after rechecking the incident, namespace and exact
    /// verified replacement in one transaction. Returns `Ok(true)` when
    /// a quarantine row was released, `Ok(false)` when no matching quarantine row
    /// existed, or `Err(StoreError::QuarantineRequiresRepair)` when the repair
    /// receipt is missing.
    fn release_quarantine_with_receipt(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
        repair_receipt_id: &str,
        seq: u64,
    ) -> Result<bool, StoreError>;

    /// Record a verification sample.
    fn record_verification_sample(
        &mut self,
        action: &TypedDigest,
        attempt: u128,
        passed: bool,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// Canonical evidence-ID keys (`domain:hex`) recorded for an action,
    /// sorted (H033 evidence-set input). Keys, not typed digests, so a
    /// fresh process can enumerate history without re-typing domains it
    /// never wrote (R121).
    fn list_evidence_keys(&mut self, action: &TypedDigest) -> Result<Vec<String>, StoreError>;

    /// Canonical evidence-ID keys (`domain:hex`) bound to ONE canonical
    /// result manifest (digest key), sorted (H029; I37). Divergence
    /// candidates' evidence binds to the candidate manifest, so this view
    /// never conflates evidence across same-key candidates.
    fn list_evidence_keys_for_manifest(
        &mut self,
        manifest_key: &str,
    ) -> Result<Vec<String>, StoreError>;

    /// All verification samples recorded for an action, ordered by
    /// (attempt, seq).
    fn list_verification_samples(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Vec<VerificationSampleRow>, StoreError>;

    /// The worker that ran an attempt (addressed by hex id), if the
    /// attempt exists.
    fn attempt_worker_by_hex(&mut self, attempt_hex: &str) -> Result<Option<String>, StoreError>;

    /// Take a GC snapshot. Writable stores also record the run.
    fn gc_snapshot(&mut self, seq: u64) -> Result<GcSnapshot, StoreError>;

    /// List location rows for reconciliation against the filesystem.
    fn reconciliation_scan(&mut self) -> Result<Vec<ReconciliationRow>, StoreError>;

    /// Remove one location row (GC reclaim). Works on digest KEYS because
    /// GC plans over snapshot keys, never typed digests. Returns whether
    /// a row was removed.
    fn remove_location_by_key(
        &mut self,
        object_key: &str,
        store_path: &str,
    ) -> Result<bool, StoreError>;

    /// Record a planned-vs-actual GC reclaim receipt (H014).
    fn record_gc_receipt(&mut self, receipt: &GcReceiptRow) -> Result<(), StoreError>;

    /// Mark a location with a tombstone (H022 phase 1): idempotent —
    /// re-marking keeps the ORIGINAL grace deadline.
    fn add_gc_tombstone(
        &mut self,
        object_key: &str,
        store_path: &str,
        marked_seq: u64,
        grace_until_seq: u64,
    ) -> Result<(), StoreError>;

    /// Tombstones whose grace window has elapsed at `now_seq`.
    fn due_gc_tombstones(&mut self, now_seq: u64) -> Result<Vec<GcTombstoneRow>, StoreError>;

    /// Remove a tombstone (after unlink, or as a rescue). Returns whether
    /// a row was removed.
    fn remove_gc_tombstone(
        &mut self,
        object_key: &str,
        store_path: &str,
    ) -> Result<bool, StoreError>;

    /// All publications as (action key, pin hex) pairs (H013 integrity
    /// sweep input).
    fn list_publications(&mut self) -> Result<Vec<(String, String)>, StoreError>;

    /// Action keys whose publication names a `winner_generation` that has
    /// no surviving `action_generations` row for that action (R113 lineage loss).
    ///
    /// A store with publications must be able to account for the
    /// generations that produced them. This is the PRECISE form of that
    /// check: a count-based rule ("are there any generations at all")
    /// misses partial row loss, where some generations survive and the
    /// winner's does not.
    ///
    /// # Errors
    /// Store errors.
    fn publications_missing_their_generation(&mut self) -> Result<Vec<String>, StoreError>;

    /// Check the canonical pin and whether the winner's generation,
    /// attempt and manifest have a matching evidence association. A
    /// divergent candidate can also have evidence under the same action.
    fn publication_bindings(
        &mut self,
        action_key: &str,
    ) -> Result<(PublicationPinState, bool), StoreError>;

    /// Released flag of a pin addressed by hex id, if it exists.
    fn pin_released_by_hex(&mut self, pin_hex: &str) -> Result<Option<bool>, StoreError>;

    /// Whether a serving-state row exists for an action key.
    fn has_serving_state_key(&mut self, action_key: &str) -> Result<bool, StoreError>;

    /// Whether at least one evidence row exists for an action key.
    fn has_evidence_key(&mut self, action_key: &str) -> Result<bool, StoreError>;

    /// Total authority rows ever recorded (released or not).
    fn authority_count(&mut self) -> Result<u64, StoreError>;

    /// Total generation rows.
    fn generation_count(&mut self) -> Result<u64, StoreError>;

    /// Whether the generation never-reuse high-water mark exists.
    fn has_generation_high_water(&mut self) -> Result<bool, StoreError>;

    /// Retain a published result's projection digests across blob
    /// eviction (H034). Overwrites an existing tombstone for the key.
    fn record_eviction_tombstone(
        &mut self,
        action: &TypedDigest,
        semantic: &TypedDigest,
        observable: &TypedDigest,
        evicted_seq: u64,
    ) -> Result<(), StoreError>;

    /// The retained (semantic, observable) digests for an action, if a
    /// tombstone exists.
    fn eviction_tombstone(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<(TypedDigest, TypedDigest)>, StoreError>;

    /// Consume (remove) an eviction tombstone. Returns whether one
    /// existed.
    fn consume_eviction_tombstone(&mut self, action: &TypedDigest) -> Result<bool, StoreError>;

    /// Record a consumed operator-reset generation (H037). The
    /// generation must be strictly greater than every recorded one —
    /// replayed or stale proofs are refused.
    fn record_operator_reset(&mut self, generation: u64, seq: u64) -> Result<(), StoreError>;

    /// Apply a signature-verified operator reset (H037/S020): atomically
    /// consume `generation` into the reset ledger and rewrite `peer_id`'s
    /// high-water to the offered (credential_generation, term, incarnation).
    /// The CALLER must have verified the cluster-root reset signature;
    /// this API only enforces ledger monotonicity and atomicity. A
    /// generation not strictly above the ledger refuses (replayed proof),
    /// and a non-strictly-increasing pair is rejected outright.
    fn apply_operator_reset_to_peer(
        &mut self,
        authority: &TypedDigest,
        peer_id: &str,
        reset_generation: u64,
        credential_generation: u64,
        term: u64,
        incarnation: u128,
    ) -> Result<(), StoreError>;

    /// Highest consumed operator-reset generation, if any.
    fn highest_operator_reset(&mut self) -> Result<Option<u64>, StoreError>;

    /// Serving disposition for an action key, if a row exists.
    fn serving_disposition_key(&mut self, action_key: &str) -> Result<Option<String>, StoreError>;

    /// Set the serving disposition for an action key. A changed disposition
    /// atomically advances its H040 revision while preserving validity,
    /// authority, and blocking references. Restating the same disposition is
    /// idempotent; a stale prepared renewal cannot erase a newer quarantine.
    /// Ordinary writes cannot weaken either full or presentation quarantine.
    fn set_serving_disposition_key(
        &mut self,
        action_key: &str,
        disposition: &str,
    ) -> Result<(), StoreError>;

    /// Accept a candidate's serving-state change under its exact live lease.
    /// The action comes from the authority, and expiry during the transaction
    /// rolls back the disposition write. Successful commit is the divergence
    /// acceptance point; diagnostic recording may follow that accepted decision.
    fn set_serving_disposition_for_attempt(
        &mut self,
        authority: &AttemptAuthority,
        disposition: &str,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError>;

    // --- H038: fences, peer high-water, handoffs (authoritative
    // coordination state; writes require the ACTIVE authority) ---

    /// Record an authenticated peer's credential generation, term and incarnation.
    /// Compare generation first, then term; equal pairs require the same incarnation.
    /// The caller must verify the credential chain before recording a new generation.
    /// Legacy rows with unknown generations fail closed; no reset bypass is implied.
    fn record_peer_authority_high_water(
        &mut self,
        authority: &TypedDigest,
        peer_id: &str,
        credential_generation: u64,
        term: u64,
        incarnation: u128,
        observed_seq: u64,
    ) -> Result<(), StoreError>;

    /// The recorded (credential generation, term, `observed_seq`) for a peer.
    fn peer_authority_high_water(
        &mut self,
        peer_id: &str,
    ) -> Result<Option<(u64, u64, u64)>, StoreError>;

    /// Atomically admit a worker session under the active coordinator:
    /// evaluate the durable boot-generation/incarnation fence, advance
    /// it on admission, and append the open session row in the SAME
    /// transaction. Rejections are typed [`WorkerAdmission`] values.
    /// Stale/identity refusals write nothing; clone ambiguity atomically
    /// persists the ambiguity and revokes that worker's live leases while
    /// appending no session row.
    fn admit_worker_session(
        &mut self,
        authority: &TypedDigest,
        offer: &WorkerSessionOffer,
        started_seq: u64,
    ) -> Result<WorkerAdmission, StoreError>;

    /// End the exact admitted worker session and clear the active
    /// incarnation in the SAME transaction. A stale/different session
    /// cannot clear the current incarnation and returns `false`.
    fn release_worker_session(
        &mut self,
        authority: &TypedDigest,
        worker: &PeerId,
        incarnation: WorkerIncarnationId,
        started_seq: u64,
        ended_seq: u64,
    ) -> Result<bool, StoreError>;

    /// The durable worker fence row, if this identity has ever been
    /// admitted.
    fn worker_incarnation_fence(
        &mut self,
        worker: &PeerId,
    ) -> Result<Option<WorkerIncarnationFenceRecord>, StoreError>;

    /// Advance an edge's ordered incarnation fence. A lower incarnation
    /// is refused as stale; equality is an idempotent no-op.
    fn advance_edge_fence(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        incarnation: u128,
    ) -> Result<(), StoreError>;

    /// The fenced incarnation for an edge, if any.
    fn edge_fence(&mut self, edge_id: &str) -> Result<Option<u128>, StoreError>;

    /// Begin an edge handoff: at most ONE unresolved handoff per edge;
    /// the predecessor must be NAMED and must match the edge's fenced
    /// incarnation when a fence exists; the active incarnation must
    /// exceed the predecessor. Identical re-begin is idempotent.
    fn begin_edge_handoff(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        active_incarnation: u128,
        predecessor_incarnation: u128,
        begun_seq: u64,
    ) -> Result<(), StoreError>;

    /// Resolve the unresolved handoff matching (edge, active) and
    /// advance the edge fence to the active incarnation in the SAME
    /// transaction.
    fn resolve_edge_handoff(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        active_incarnation: u128,
    ) -> Result<(), StoreError>;

    /// The unresolved handoff for an edge, if any.
    fn active_edge_handoff(&mut self, edge_id: &str) -> Result<Option<EdgeHandoffRow>, StoreError>;

    // --- H038: versioned trust evaluations (authority-gated ledger) ---

    /// Append a trust evaluation; the version must be strictly greater
    /// than the stored maximum for the action.
    fn append_trust_evaluation(
        &mut self,
        authority: &TypedDigest,
        action: &TypedDigest,
        row: &TrustEvaluationRow,
    ) -> Result<(), StoreError>;

    /// The highest-version trust evaluation for an action, if any.
    fn latest_trust_evaluation(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<TrustEvaluationRow>, StoreError>;

    // --- H038: operations (creation is the authoritative admission) ---

    /// Create an operation lifecycle record (coordinator-only;
    /// duplicate ids refused).
    fn create_operation(
        &mut self,
        authority: &TypedDigest,
        id: u128,
        kind: &str,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// Update an existing operation's state.
    fn update_operation_state(&mut self, id: u128, state: &str, seq: u64)
    -> Result<(), StoreError>;

    /// Current state of an operation, if it exists.
    fn operation_state(&mut self, id: u128) -> Result<Option<String>, StoreError>;

    // --- H038: edge subscribers, manifests, worker records,
    // receipts/audits/provenance, materializations (observational
    // lifecycle; conflicting rewrites are typed refusals, never silent
    // overwrites) ---

    /// Register an edge subscriber. Idempotent: the FIRST registration
    /// sequence wins; re-registration is a no-op.
    fn register_edge_subscriber(
        &mut self,
        edge_id: &str,
        subscriber: &str,
        registered_seq: u64,
    ) -> Result<(), StoreError>;

    /// Remove an edge subscriber. Returns whether a row was removed.
    fn remove_edge_subscriber(
        &mut self,
        edge_id: &str,
        subscriber: &str,
    ) -> Result<bool, StoreError>;

    /// Subscribers registered for an edge, ordered.
    fn list_edge_subscribers(&mut self, edge_id: &str) -> Result<Vec<String>, StoreError>;

    /// Record manifest metadata (digest + kind + entry count; never
    /// manifest bytes). Identical re-record is idempotent; different
    /// content under the same digest is a divergence incident.
    fn record_manifest(
        &mut self,
        manifest: &TypedDigest,
        kind: &str,
        entry_count: u64,
    ) -> Result<(), StoreError>;

    /// Recorded (kind, entry count) for a manifest digest, if any.
    fn manifest_meta(
        &mut self,
        manifest: &TypedDigest,
    ) -> Result<Option<(String, u64)>, StoreError>;

    /// Record a worker session journal row without granting authority.
    /// This is an append-only recovery/fixture seam; live coordinator
    /// admission must use [`Self::admit_worker_session`] so the fence and
    /// journal change atomically. A conflicting rewrite of the same
    /// (worker, start) is refused.
    fn record_worker_session(
        &mut self,
        worker: &str,
        incarnation: u128,
        started_seq: u64,
    ) -> Result<(), StoreError>;

    /// Mark only the journal row ended; this does not clear an active
    /// authority fence. Live teardown must use
    /// [`Self::release_worker_session`]. Returns whether an open session
    /// row was updated.
    fn end_worker_session(
        &mut self,
        worker: &str,
        started_seq: u64,
        ended_seq: u64,
    ) -> Result<bool, StoreError>;

    /// Record a worker capability (idempotent).
    fn record_worker_capability(
        &mut self,
        worker: &str,
        capability: &str,
    ) -> Result<(), StoreError>;

    /// Capabilities recorded for a worker, ordered.
    fn list_worker_capabilities(&mut self, worker: &str) -> Result<Vec<String>, StoreError>;

    /// Record a worker health sample (append-only; conflicting rewrite
    /// refused).
    fn record_worker_health_sample(
        &mut self,
        worker: &str,
        seq: u64,
        healthy: bool,
        detail: &str,
    ) -> Result<(), StoreError>;

    /// Record a decision receipt (append-only; conflicting rewrite
    /// refused).
    fn record_decision_receipt(
        &mut self,
        kind: &str,
        subject: &str,
        seq: u64,
        decision: &str,
        reason: &str,
    ) -> Result<(), StoreError>;

    /// Record a provenance edge between two digests (idempotent).
    fn add_provenance_edge(
        &mut self,
        from: &TypedDigest,
        to: &TypedDigest,
        kind: &str,
    ) -> Result<(), StoreError>;

    /// Record a determinism-audit verdict (append-only; conflicting
    /// rewrite refused).
    fn record_determinism_audit(
        &mut self,
        action: &TypedDigest,
        attempt: u128,
        seq: u64,
        verdict: &str,
    ) -> Result<(), StoreError>;

    /// Create a materialization record. Identical re-create is
    /// idempotent; a different-content duplicate id is refused.
    fn create_materialization(
        &mut self,
        id: u128,
        root: &TypedDigest,
        dest_path: &str,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// Update an existing materialization's state.
    fn update_materialization_state(
        &mut self,
        id: u128,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// Current state of a materialization record, if it exists.
    fn materialization_state(&mut self, id: u128) -> Result<Option<String>, StoreError>;

    // --- H040: revisioned authority-bound serving state ---

    /// Write a serving-state record in ONE transaction: the revision
    /// must be strictly greater than the stored one (legacy rows are
    /// revision 0, so H040 records start at 1); every named blocking
    /// quarantine must exist; the record is stamped with the ACTIVE
    /// authority's digest key. Existing blocking references must be retained:
    /// an ordinary renewal cannot release quarantine by omitting a reference.
    /// The reference set and row are updated atomically.
    fn put_serving_record(
        &mut self,
        authority: &TypedDigest,
        action_key: &str,
        disposition: &str,
        state_revision: u64,
        validity: &ServingValidity,
        blocking: &[(QuarantineScope, String)],
    ) -> Result<(), StoreError>;

    /// The full serving record for an action key, if a row exists
    /// (legacy rows read back at revision 0 with defaults).
    fn serving_record(&mut self, action_key: &str) -> Result<Option<ServingRecordRow>, StoreError>;

    // --- T011: durable stock-differential release verdicts ---

    /// Record the corpus gate's verdict for one build, replacing any
    /// earlier verdict for that same build.
    ///
    /// Replacement rather than append is deliberate: a newer corpus run
    /// over the same binary supersedes the older one, and keeping both
    /// would require a precedence rule whose only correct answer is
    /// "the newest", which is what a replace already is.
    ///
    /// Deliberately NOT authority-gated, unlike the publication writes
    /// nearby. A release verdict is produced by CI or an operator
    /// BEFORE and OUTSIDE any coordinator term — requiring the active
    /// authority would mean the gate could only be recorded by the very
    /// process whose right to serve it governs.
    ///
    /// # Errors
    /// [`StoreError`] on a backend failure, or
    /// [`StoreError::Corruption`] if a count exceeds the storable
    /// range.
    fn record_release_verdict(&mut self, verdict: &ReleaseVerdict) -> Result<(), StoreError>;

    /// The recorded verdict for `build`, if any. Returns the row as
    /// stored; whether it AUTHORIZES anything is decided by
    /// [`rabs_protocol::release_authorization::authorization`], never
    /// here — a store that answered "authorized" would be a second
    /// place for that policy to live.
    ///
    /// # Errors
    /// [`StoreError`] on a backend failure or a malformed row.
    fn release_verdict(&mut self, build: &str) -> Result<Option<ReleaseVerdict>, StoreError>;

    // --- H026: same-key divergence incidents + served-consumer
    // provenance (append-only; coordinator-authority-gated writes) ---

    /// Append a divergence incident (H026). Requires the ACTIVE
    /// authority. Identical re-record of an existing (action, seq) row is
    /// idempotent; a conflicting rewrite is a typed refusal — incidents
    /// are never patched.
    fn record_divergence_incident(
        &mut self,
        authority: &TypedDigest,
        row: &DivergenceIncidentRow,
    ) -> Result<(), StoreError>;

    /// All divergence incidents recorded for an action key, ordered by
    /// sequence.
    fn list_divergence_incidents(
        &mut self,
        action_key: &str,
    ) -> Result<Vec<DivergenceIncidentRow>, StoreError>;

    /// Record an explicit adoption edge (H028): the coordinator's
    /// authority-gated declaration that `from_object_key` (a consumed
    /// losing-attempt output) is compatible with `to_object_key` (the
    /// winning attempt's committed object) for the producer's
    /// `(role, virtual_path)` logical output. Idempotent per
    /// (producer, role, path, from) — a conflicting rewrite to a
    /// DIFFERENT target is a typed refusal.
    fn record_adoption_edge(
        &mut self,
        authority: &TypedDigest,
        producer_action_key: &str,
        role: &str,
        virtual_path: &[u8],
        from_object_key: &str,
        to_object_key: &str,
    ) -> Result<(), StoreError>;

    /// Whether an adoption edge exists for exactly this
    /// (producer, role, path, from → to) tuple (H028 commit check).
    fn has_adoption_edge(
        &mut self,
        producer_action_key: &str,
        role: &str,
        virtual_path: &[u8],
        from_object_key: &str,
        to_object_key: &str,
    ) -> Result<bool, StoreError>;
    /// Record (idempotently) that a dependent attempt consumed a
    /// provisional output, creating its DirectProducerCommit obligation
    /// (M006). Repeat reads of the same output by the same attempt do not
    /// duplicate the row.
    fn record_provisional_consumption(
        &mut self,
        consumption: &ProvisionalObligationInsert,
    ) -> Result<(), StoreError>;

    /// All NON-resolved obligations of one consumer attempt, ordered by
    /// (status, pin key): `open` rows block terminal paths, `cancelled`
    /// rows refuse them.
    fn list_open_provisional_obligations(
        &mut self,
        consumer_worker: &str,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError>;

    /// Resolve every open obligation on one pin (producer committed /
    /// adoption satisfied the lineage); returns how many rows resolved.
    fn resolve_provisional_obligations(
        &mut self,
        pin_key: &str,
        resolution_object_key: &str,
    ) -> Result<usize, StoreError>;

    /// Cancel every open obligation on one pin (producer lineage failed /
    /// superseded / lost authority); returns how many rows cancelled.
    fn cancel_provisional_obligations(&mut self, pin_key: &str) -> Result<usize, StoreError>;

    /// Number of OPEN (unresolved, uncancelled) obligations on one pin —
    /// the consumer-debt figure the §65 drain/GC rule gates on.
    fn count_open_provisional_obligations(&mut self, pin_key: &str) -> Result<usize, StoreError>;

    /// Record (idempotently) one provisional output installed to a real
    /// path before lineage closure (M019/R86). The journal is the
    /// ownership truth for recovery: paths absent from it are never
    /// touched.
    fn insert_provisional_install(
        &mut self,
        install: &ProvisionalInstallInsert,
    ) -> Result<(), StoreError>;

    /// Journal rows for the given pins, ANY state, ordered by
    /// (pin key, attempt, path) — the recovery sweep's input.
    fn list_provisional_installs_for_pins(
        &mut self,
        pin_keys: &[String],
    ) -> Result<Vec<ProvisionalInstallRecord>, StoreError>;

    /// Journal rows in ONE state (e.g. `dirty` for the Cargo
    /// revalidation audit), ordered by (pin key, attempt, path).
    fn list_provisional_installs_by_state(
        &mut self,
        state: &str,
    ) -> Result<Vec<ProvisionalInstallRecord>, StoreError>;

    /// Transition one journal row's state (`installed` → `removed` |
    /// `dirty`). Unknown rows are a typed error — recovery never
    /// invents bookkeeping.
    fn set_provisional_install_state(
        &mut self,
        pin_key: &str,
        consumer_attempt_hex: &str,
        installed_path: &[u8],
        state: &str,
    ) -> Result<(), StoreError>;

    /// Bind native child actions to a parent build-script action
    /// (L008). Idempotent per (parent, child); children are appended to
    /// any existing set.
    fn bind_native_children(
        &mut self,
        parent_action_key: &str,
        child_action_keys: &[String],
        bound_seq: u64,
    ) -> Result<(), StoreError>;

    /// All native child bindings of one parent action with their
    /// states (`bound` | `satisfied`), ordered by child key.
    fn list_native_child_bindings(
        &mut self,
        parent_action_key: &str,
    ) -> Result<Vec<(String, String)>, StoreError>;

    /// Transition one binding's state (`bound` → `satisfied`). Unknown
    /// rows are a typed error.
    fn set_native_child_binding_state(
        &mut self,
        parent_action_key: &str,
        child_action_key: &str,
        state: &str,
    ) -> Result<(), StoreError>;
    /// Open provisional pins minted by ONE action generation (M007
    /// generation-failure invalidation trigger), ordered by pin key.
    fn list_open_provisional_pins_for_action_generation(
        &mut self,
        action_key: &str,
        generation_hex: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError>;

    /// Open provisional pins of an action across ALL generations (M007
    /// supersession trigger), ordered by pin key.
    fn list_open_provisional_pins_for_action(
        &mut self,
        action_key: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError>;

    /// Open provisional pins minted under one coordinator authority
    /// (M007 authority-loss trigger), ordered by pin key.
    fn list_open_provisional_pins_for_authority(
        &mut self,
        authority_key: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError>;

    /// ALL consumption obligations on one pin — every status — the M007
    /// causal-trace record of which dependents started from this output.
    fn list_provisional_obligations_for_pin(
        &mut self,
        pin_key: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError>;

    /// Ancestor pin keys of one provisional pin with their min-hop
    /// distances (M017/M020): the materialized transitive closure
    /// recorded at open time, ordered by key.
    fn list_provisional_pin_ancestors(
        &mut self,
        descendant_pin_key: &str,
    ) -> Result<Vec<(String, u64)>, StoreError>;

    /// Longest min-hop chain in one pin's recorded closure — the pin's
    /// transitive lineage depth (M020/I025). Zero for a root producer.
    fn provisional_pin_closure_depth(
        &mut self,
        descendant_pin_key: &str,
    ) -> Result<u64, StoreError>;

    /// Descendant pin keys whose recorded closure contains this pin
    /// (M017) — the reverse edge that makes lineage invalidation cascade
    /// transitively. Ordered by key.
    fn list_provisional_pin_descendants(
        &mut self,
        ancestor_pin_key: &str,
    ) -> Result<Vec<String>, StoreError>;

    /// All NON-resolved obligations of ONE consuming attempt regardless
    /// of worker (M017): attempt ids are globally unique, so lineage
    /// closure walks key on the attempt alone. Ordered by pin key.
    fn list_open_provisional_obligations_by_attempt(
        &mut self,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError>;

    /// ALL obligations of ONE consuming attempt regardless of worker or
    /// status (M020): the terminal-delivery gate verifies each row's
    /// final state, including that `resolved` rows resolved to the EXACT
    /// consumed object. Ordered by (status, pin key).
    fn list_provisional_obligations_by_attempt_all(
        &mut self,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError>;

    /// The recorded provisional-ancestor lineage of a committed consumer
    /// (H028), ordered by (producer, role, path) — input to the
    /// transitive closure walk at a dependent's commit.
    fn list_provisional_ancestors(
        &mut self,
        consumer_action_key: &str,
    ) -> Result<Vec<ProvisionalAncestorRow>, StoreError>;

    /// One provisional-upload pin row by canonical key (M004).
    fn provisional_pin_row(
        &mut self,
        pin_key: &str,
    ) -> Result<Option<ProvisionalPinRecord>, StoreError>;

    /// Register a provisional-upload pin AND its protective `pins` row in
    /// ONE transaction (M004): the object is GC-safe from the instant the
    /// registry row exists, and no tear can leave one without the other.
    fn insert_provisional_pin(&mut self, pin: &ProvisionalPinInsert) -> Result<(), StoreError>;

    /// Grant one reader visibility of a provisional output (M004). The
    /// grant table IS the authorization truth; readers absent from it are
    /// refused.
    fn record_provisional_grant(
        &mut self,
        pin_key: &str,
        grantee_kind: &str,
        grantee_id: &str,
        granted_seq: u64,
    ) -> Result<(), StoreError>;

    /// Grants of one provisional pin, ordered by (kind, id).
    fn list_provisional_grants(
        &mut self,
        pin_key: &str,
    ) -> Result<Vec<(String, String, u64)>, StoreError>;

    /// Monotonically renew a provisional pin's sequence; refuses closed
    /// pins and stale sequences.
    fn renew_provisional_pin(&mut self, pin_key: &str, renewal_seq: u64) -> Result<(), StoreError>;

    /// Close a provisional pin: mark it released (recording WHY when the
    /// producer lineage failed/superseded/lost authority) so reads refuse
    /// immediately. Closing happens BEFORE the protective pin is released
    /// by the caller — a tear between the two fails toward retention.
    fn close_provisional_pin(
        &mut self,
        pin_key: &str,
        invalidation_reason: Option<&str>,
    ) -> Result<(), StoreError>;

    /// Record a winner adoption (§65.1) on a provisional pin. Callers
    /// MUST have verified exact-object compatibility first; this only
    /// persists the resolution.
    fn adopt_provisional_pin(
        &mut self,
        pin_key: &str,
        committed_object_key: &str,
    ) -> Result<(), StoreError>;
    /// Record that a consumer was served this action's published result
    /// (a `served-to` provenance edge; idempotent). This is what H026
    /// escalation later enumerates — serving paths must call it when they
    /// hand a result to a consumer.
    fn record_served_consumer(
        &mut self,
        action_key: &str,
        consumer: &str,
    ) -> Result<(), StoreError>;

    /// Consumers previously served this action's result, from `served-to`
    /// provenance edges, ordered.
    fn list_served_consumers(&mut self, action_key: &str) -> Result<Vec<String>, StoreError>;

    /// Deterministic dump of every table for differential comparison.
    fn differential_snapshot(&mut self) -> Result<Vec<String>, StoreError>;
}

// ---------------------------------------------------------------------
// SQL engine abstraction: one store logic, two engines.
// ---------------------------------------------------------------------

/// A bound SQL value (the subset the schema uses; floats deliberately
/// excluded from authoritative metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlValue {
    /// SQL NULL.
    Null,
    /// 64-bit integer.
    Int(i64),
    /// UTF-8 text.
    Text(String),
    /// Byte blob.
    Blob(Vec<u8>),
}

/// Engine backing a live store. This identifies the connection, independent
/// of which other engines were linked or qualified for authoritative use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlBackend {
    Rusqlite,
    FrankenSqlite,
    /// An external engine or adapter that does not identify a built-in engine.
    Custom,
}

/// Minimal SQL engine surface the store needs. `?1..?N` placeholders.
pub trait SqlEngine {
    fn backend(&self) -> SqlBackend {
        SqlBackend::Custom
    }

    /// Execute a statement; returns affected-row count.
    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError>;
    /// Run a query; returns all rows.
    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError>;
}

/// The generic SQL-backed store.
pub struct SqlMetadataStore<E: SqlEngine> {
    engine: E,
    /// Domains this process has written, interned so reads can restore
    /// `&'static str` domains fail-closed (R121).
    domains: HashMap<String, &'static str>,
    // Drop the database before releasing any offline inspection guard.
    #[cfg(any(feature = "reference-sqlite", test))]
    access: StoreAccess,
}

#[cfg(any(feature = "reference-sqlite", test))]
enum StoreAccess {
    Normal,
    Inspection {
        _guard: Option<MountLock>,
    },
    Maintenance,
    #[cfg(unix)]
    Reclamation {
        owner: std::sync::Arc<()>,
    },
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Canonical `domain:hex` key for a typed digest (table keys/joins).
#[must_use]
pub fn digest_key(d: &TypedDigest) -> String {
    format!("{}:{}", d.domain, hex(&d.bytes))
}

const fn algo_tag(a: DigestAlgorithm) -> &'static str {
    match a {
        DigestAlgorithm::Sha256V1 => "sha256-v1",
    }
}

fn u128_blob(v: u128) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn u64_blob(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn u128_hex(v: u128) -> String {
    hex(&v.to_be_bytes())
}

impl<E: SqlEngine> SqlMetadataStore<E> {
    /// Open the store over an engine, applying all pending migrations in one
    /// transaction. A failed upgrade preserves the previously applied schema.
    pub fn open(engine: E) -> Result<Self, StoreError> {
        let mut store = Self {
            engine,
            domains: HashMap::new(),
            #[cfg(any(feature = "reference-sqlite", test))]
            access: StoreAccess::Normal,
        };
        store.apply_migrations()?;
        Ok(store)
    }

    /// Report the engine actually in use, including after a gate fallback.
    #[must_use]
    pub fn backend(&self) -> SqlBackend {
        self.engine.backend()
    }

    /// Highest durable operation update sequence, clamped to the initial
    /// sequence floor used by operator tooling.
    ///
    /// This narrow query keeps cross-crate diagnostics from receiving a
    /// mutable SQL escape hatch around authority and clone fencing.
    pub fn operation_update_high_water(&mut self) -> Result<u64, StoreError> {
        let rows = self
            .engine
            .query("SELECT COALESCE(MAX(updated_seq), 1) FROM operations", &[])?;
        let [row] = rows.as_slice() else {
            return Err(StoreError::Corruption(
                "operation update high-water row count".into(),
            ));
        };
        let [value] = row.as_slice() else {
            return Err(StoreError::Corruption(
                "operation update high-water shape".into(),
            ));
        };
        Ok(expect_u64(value, "operation update high-water")?.max(1))
    }

    /// Crate-internal engine access for reconciliation, authority-gate,
    /// crash-injection, and corruption fixtures. External callers cannot
    /// bypass the transactional metadata API with arbitrary SQL.
    pub(crate) fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    fn apply_migrations(&mut self) -> Result<(), StoreError> {
        let applied: u32 = {
            let has_epochs = !self
                .engine
                .query(
                    "SELECT name FROM sqlite_master WHERE type = 'table' \
                     AND name = 'schema_epochs'",
                    &[],
                )?
                .is_empty();
            if has_epochs {
                let rows = self
                    .engine
                    .query("SELECT MAX(version) FROM schema_epochs", &[])?;
                match rows.first().and_then(|r| r.first()) {
                    Some(SqlValue::Int(v)) => u32::try_from(*v)
                        .map_err(|_| StoreError::Corruption("negative schema version".into()))?,
                    _ => 0,
                }
            } else {
                0
            }
        };
        if applied > SCHEMA_VERSION {
            return Err(StoreError::Corruption(format!(
                "unsupported future CAS schema {applied}"
            )));
        }
        let Some(first_pending) = MIGRATIONS
            .iter()
            .position(|migration| migration.version > applied)
        else {
            return Ok(());
        };
        // No caller can use the store until every pending step has succeeded.
        // Commit the complete upgrade once, rather than paying a durability
        // barrier for each historical version on every fresh daemon boot.
        self.engine.execute("BEGIN", &[])?;
        let result = (|| -> Result<(), StoreError> {
            for migration in &MIGRATIONS[first_pending..] {
                for statement in migration.statements {
                    self.engine.execute(statement, &[])?;
                }
                self.engine.execute(
                    "INSERT INTO schema_epochs (version, applied_seq) VALUES (?1, ?2)",
                    &[
                        SqlValue::Int(i64::from(migration.version)),
                        SqlValue::Int(0),
                    ],
                )?;
            }
            self.engine.execute("COMMIT", &[])?;
            Ok(())
        })();
        if result.is_err() {
            // Include COMMIT failures: a busy/failed commit may leave the
            // transaction open. Dropping the engine remains the final fallback.
            let _ = self.engine.execute("ROLLBACK", &[]);
        }
        result
    }

    fn intern(&mut self, domain: &'static str) {
        self.domains.entry(domain.to_owned()).or_insert(domain);
    }

    fn restore_domain(&self, domain: &str) -> Result<&'static str, StoreError> {
        self.domains
            .get(domain)
            .copied()
            .ok_or_else(|| StoreError::DomainNotInterned(domain.to_owned()))
    }

    fn restore_digest(
        &self,
        algo: &SqlValue,
        domain: &SqlValue,
        bytes: &SqlValue,
    ) -> Result<TypedDigest, StoreError> {
        let (SqlValue::Text(algo), SqlValue::Text(domain), SqlValue::Blob(bytes)) =
            (algo, domain, bytes)
        else {
            return Err(StoreError::Corruption("digest column shape".into()));
        };
        if algo != "sha256-v1" {
            return Err(StoreError::Corruption(format!("unknown algorithm {algo}")));
        }
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corruption("digest not 32 bytes".into()))?;
        Ok(TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: self.restore_domain(domain)?,
            bytes,
        })
    }

    fn digest_params(d: &TypedDigest) -> [SqlValue; 3] {
        [
            SqlValue::Text(algo_tag(d.algorithm).to_owned()),
            SqlValue::Text(d.domain.to_owned()),
            SqlValue::Blob(d.bytes.to_vec()),
        ]
    }

    fn in_txn<T>(
        &mut self,
        body: impl FnOnce(&mut E) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        // Maintenance already owns one IMMEDIATE transaction. Preserve the
        // individual method's rollback boundary without committing the pass.
        #[cfg(any(feature = "reference-sqlite", test))]
        let nested = matches!(self.access, StoreAccess::Maintenance);
        #[cfg(not(any(feature = "reference-sqlite", test)))]
        let nested = false;
        let (begin, commit) = if nested {
            ("SAVEPOINT cas_method", "RELEASE cas_method")
        } else {
            ("BEGIN", "COMMIT")
        };
        self.engine.execute(begin, &[])?;
        let result = body(&mut self.engine).and_then(|value| {
            self.engine.execute(commit, &[])?;
            Ok(value)
        });
        if result.is_err() {
            // A busy or failed COMMIT can leave the transaction open too.
            // Never let a later operation inherit unacknowledged writes.
            if nested {
                let _ = self.engine.execute("ROLLBACK TO cas_method", &[]);
                let _ = self.engine.execute("RELEASE cas_method", &[]);
            } else {
                let _ = self.engine.execute("ROLLBACK", &[]);
            }
        }
        result
    }

    // Keep the high-water mark after release. Receipt sequence numbers in
    // this namespace are per subject across ALL scopes. Caller-provided
    // scrub/GC sequences can repeat, so they cannot identify an incident.
    fn start_quarantine(
        engine: &mut E,
        scope: QuarantineScope,
        subject: &str,
        reason: &str,
    ) -> Result<i64, StoreError> {
        let subject = SqlValue::Text(subject.into());
        let kind = SqlValue::Text(INCIDENT_KIND.into());
        let high = engine.query(
            "SELECT COALESCE(MAX(seq), 0) FROM decision_receipts WHERE kind = ?1 AND subject = ?2",
            &[kind.clone(), subject.clone()],
        )?;
        let incident = match high.first().and_then(|row| row.first()) {
            Some(SqlValue::Int(last)) if *last >= 0 && *last < i64::MAX => last + 1,
            _ => {
                return Err(StoreError::Corruption(
                    "quarantine incident sequence".into(),
                ));
            }
        };
        let scope_name = SqlValue::Text(scope.as_str().into());
        let reason = SqlValue::Text(reason.into());
        engine.execute(
            "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                kind,
                subject.clone(),
                SqlValue::Int(incident),
                scope_name.clone(),
                reason.clone(),
            ],
        )?;
        if scope == QuarantineScope::Location {
            engine.execute(
                "UPDATE object_locations SET quarantined = 1 WHERE store_path = ?1",
                std::slice::from_ref(&subject),
            )?;
        }
        engine.execute(
            "INSERT OR REPLACE INTO quarantines (scope, subject, reason, incident) \
             VALUES (?1, ?2, ?3, ?4)",
            &[scope_name, subject, reason, SqlValue::Int(incident)],
        )?;
        Ok(incident)
    }

    fn current_quarantine(
        engine: &mut E,
        scope: QuarantineScope,
        subject: &str,
    ) -> Result<Option<(i64, String)>, StoreError> {
        let rows = engine.query(
            "SELECT incident, reason FROM quarantines WHERE scope = ?1 AND subject = ?2",
            &[
                SqlValue::Text(scope.as_str().into()),
                SqlValue::Text(subject.into()),
            ],
        )?;
        let Some(row) = rows.first() else {
            // Older serving readers only set object_locations.quarantined.
            // Keep that protection visible without mutating on inspection.
            // A successful repair verification binds it to a fresh incident;
            // a failed verification rolls the adoption back with its proof.
            if scope == QuarantineScope::Location
                && !engine
                    .query(
                        "SELECT 1 FROM object_locations \
                         WHERE store_path = ?1 AND quarantined != 0 LIMIT 1",
                        &[SqlValue::Text(subject.into())],
                    )?
                    .is_empty()
            {
                return Ok(Some((0, LOCATION_INTEGRITY_QUARANTINE_REASON.into())));
            }
            return Ok(None);
        };
        let [SqlValue::Int(incident), SqlValue::Text(reason)] = row.as_slice() else {
            return Err(StoreError::Corruption("quarantine incident".into()));
        };
        Ok(Some((*incident, reason.clone())))
    }

    /// Only copy-integrity incidents can be resolved by re-reading object bytes.
    /// A valid file alone cannot resolve a collision, an invalid manifest,
    /// a trust decision or a divergent action.
    fn byte_repair_incident(
        engine: &mut E,
        scope: QuarantineScope,
        subject: &str,
        incident: i64,
        reason: &str,
    ) -> Result<i64, StoreError> {
        if !matches!(
            (scope, reason),
            (QuarantineScope::Location, "scrub-checksum-mismatch")
                | (
                    QuarantineScope::Location,
                    LOCATION_INTEGRITY_QUARANTINE_REASON
                )
                | (QuarantineScope::LogicalObject, "scrub-all-replicas-corrupt")
        ) {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        if incident == 0 {
            // Legacy rows acquire an identity only if verification commits.
            return Self::start_quarantine(engine, scope, subject, reason);
        }
        let rows = engine.query(
            "SELECT 1 FROM decision_receipts WHERE kind = ?1 AND subject = ?2 \
             AND seq = ?3 AND decision = ?4 AND reason = ?5",
            &[
                SqlValue::Text(INCIDENT_KIND.into()),
                SqlValue::Text(subject.into()),
                SqlValue::Int(incident),
                SqlValue::Text(scope.as_str().into()),
                SqlValue::Text(reason.into()),
            ],
        )?;
        if rows.len() != 1 {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        Ok(incident)
    }

    /// Return the receipt ID and the *specific* verified replica. A logical
    /// repair requires an independently usable location. Location repairs
    /// must never clear another object's flag at an ambiguous store path.
    fn verified_replacement(
        engine: &mut E,
        scope: QuarantineScope,
        subject: &str,
        incident: i64,
        required_path: Option<&str>,
    ) -> Result<(String, String), StoreError> {
        use sha2::{Digest as _, Sha256};
        let clusters = engine.query(
            "SELECT DISTINCT cluster_id FROM coordinator_authorities LIMIT 2",
            &[],
        )?;
        let namespace = match clusters.as_slice() {
            [] => "unbound".to_owned(),
            [row] => match row.as_slice() {
                [SqlValue::Text(name)] if !name.is_empty() => format!("cluster:{name}"),
                _ => return Err(StoreError::QuarantineRequiresRepair),
            },
            _ => return Err(StoreError::QuarantineRequiresRepair),
        };
        let sql = match scope {
            QuarantineScope::Location => {
                "SELECT object_key, store_path, encoding, quarantined FROM object_locations \
                 WHERE store_path = ?1 LIMIT 2"
            }
            QuarantineScope::LogicalObject => {
                "SELECT object_key, store_path, encoding, quarantined FROM object_locations \
                 WHERE object_key = ?1 AND quarantined = 0 ORDER BY store_path"
            }
            QuarantineScope::ActionEntry => return Err(StoreError::QuarantineRequiresRepair),
        };
        let rows = engine.query(sql, &[SqlValue::Text(subject.into())])?;
        if scope == QuarantineScope::Location && rows.len() != 1 {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        for row in &rows {
            let [
                SqlValue::Text(key),
                SqlValue::Text(path),
                SqlValue::Text(encoding),
                SqlValue::Int(flag),
            ] = row.as_slice()
            else {
                return Err(StoreError::Corruption("quarantine replica".into()));
            };
            if required_path.is_some_and(|required| required != path)
                || *flag != i64::from(scope == QuarantineScope::Location)
                || (scope == QuarantineScope::LogicalObject
                    && Self::current_quarantine(engine, QuarantineScope::Location, path)?.is_some())
                || !crate::materialization::verified_repair_bytes(path, encoding, key)
            {
                continue;
            }
            let mut hash = Sha256::new();
            hash.update(b"rabs-quarantine-repair-v2\0");
            hash.update(incident.to_be_bytes());
            for field in [
                namespace.as_str(),
                scope.as_str(),
                subject,
                key,
                path,
                encoding,
            ] {
                hash.update((field.len() as u64).to_be_bytes());
                hash.update(field.as_bytes());
            }
            let id = format!("repair-v2-{}", hex(&hash.finalize()));
            return Ok((id, path.clone()));
        }
        Err(StoreError::QuarantineRequiresRepair)
    }

    /// Row helpers never open transactions: the public operation owns the
    /// complete commit and rollback boundary, including compound writes.
    fn record_object_row(
        engine: &mut E,
        id: &TypedDigest,
        logical_size: i64,
    ) -> Result<(), StoreError> {
        let [algo, domain, bytes] = Self::digest_params(id);
        engine.execute(
            "INSERT OR REPLACE INTO objects (key, algo, domain, bytes, logical_size) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                SqlValue::Text(digest_key(id)),
                algo,
                domain,
                bytes,
                SqlValue::Int(logical_size),
            ],
        )?;
        Ok(())
    }

    fn record_location_row(
        engine: &mut E,
        object: &TypedDigest,
        store_path: &str,
        verified_seq: Option<i64>,
        encoding: &str,
        durable: bool,
    ) -> Result<(), StoreError> {
        let key = digest_key(object);
        let path = store_path.to_owned();
        // Location refreshes carry storage/verification observations, not
        // permission to release a prior containment decision. Preserve the
        // flag in the same transaction as the refresh so neither stale
        // inventories nor duplicate puts can clear it.
        let existing = engine.query(
            "SELECT quarantined FROM object_locations WHERE object_key = ?1 AND store_path = ?2",
            &[SqlValue::Text(key.clone()), SqlValue::Text(path.clone())],
        )?;
        let quarantined = if let Some(row) = existing.first() {
            let [value] = row.as_slice() else {
                return Err(StoreError::Corruption("location quarantine shape".into()));
            };
            expect_u64(value, "quarantined")? != 0
        } else {
            // Re-registering a retired replica must not bypass a path hold.
            Self::current_quarantine(engine, QuarantineScope::Location, store_path)?.is_some()
        };
        engine.execute(
            "INSERT OR REPLACE INTO object_locations \
             (object_key, store_path, verified_seq, encoding, quarantined, durable) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                SqlValue::Text(key),
                SqlValue::Text(path),
                verified_seq.map_or(SqlValue::Null, SqlValue::Int),
                SqlValue::Text(encoding.to_owned()),
                SqlValue::Int(i64::from(quarantined)),
                SqlValue::Int(i64::from(durable)),
            ],
        )?;
        Ok(())
    }

    fn active_authority_key(engine: &mut E) -> Result<Option<String>, StoreError> {
        let rows = engine.query(
            "SELECT key FROM coordinator_authorities WHERE released = 0",
            &[],
        )?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] => match row.first() {
                Some(SqlValue::Text(k)) => Ok(Some(k.clone())),
                _ => Err(StoreError::Corruption("authority key shape".into())),
            },
            _ => Err(StoreError::Corruption(
                "more than one active authority".into(),
            )),
        }
    }

    fn retained_authority_term(engine: &mut E, cluster_id: &str) -> Result<u64, StoreError> {
        // INTEGER affinity does not exclude REAL values. MIN/MAX alone can
        // hide a corrupt fractional term between two valid integer endpoints.
        if !engine
            .query(
                "SELECT 1 FROM coordinator_authorities \
                 WHERE typeof(term) != 'integer' OR term <= 0 LIMIT 1",
                &[],
            )?
            .is_empty()
        {
            return Err(StoreError::Corruption(
                "invalid authority history term".into(),
            ));
        }
        // Keep the returned allocation bounded even if corrupt history names
        // many clusters. All history counts: a released row is still a fence.
        let rows = engine.query(
            "SELECT cluster_id, MIN(term), MAX(term) FROM coordinator_authorities \
             GROUP BY cluster_id LIMIT 2",
            &[],
        )?;
        let row = match rows.as_slice() {
            [] => return Ok(0),
            [row] => row,
            _ => {
                return Err(StoreError::Corruption(
                    "more than one recorded coordinator cluster".into(),
                ));
            }
        };
        let [SqlValue::Text(recorded), minimum, maximum] = row.as_slice() else {
            return Err(StoreError::Corruption("authority history shape".into()));
        };
        if recorded != cluster_id {
            return Err(StoreError::AuthorityClusterMismatch {
                recorded: recorded.clone(),
                requested: cluster_id.to_owned(),
            });
        }
        let minimum = expect_u64(minimum, "minimum authority term")?;
        let maximum = expect_u64(maximum, "maximum authority term")?;
        if minimum == 0 || minimum > maximum {
            return Err(StoreError::Corruption(
                "authority term history range".into(),
            ));
        }
        Ok(maximum)
    }

    fn require_active(engine: &mut E, authority: &TypedDigest) -> Result<(), StoreError> {
        match Self::active_authority_key(engine)? {
            Some(active) if active == digest_key(authority) => Ok(()),
            _ => Err(StoreError::NotActiveAuthority),
        }
    }

    fn attempt_authority_digest(authority: &AttemptAuthority) -> TypedDigest {
        rabs_key::authority_binding::coordinator_authority_digest(&authority.coordinator)
    }

    fn require_attempt_context(
        engine: &mut E,
        authority: &AttemptAuthority,
    ) -> Result<TypedDigest, StoreError> {
        let coordinator = Self::attempt_authority_digest(authority);
        Self::require_active(engine, &coordinator)?;
        if authority.action_generation.created_under_authority_digest != coordinator {
            return Err(StoreError::AttemptAuthorityMismatch);
        }
        let rows = engine.query(
            "SELECT action_key, authority_key, tombstoned, per_key_ordinal \
             FROM action_generations WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(
                authority.action_generation.generation_id.0,
            ))],
        )?;
        let Some(row) = rows.first() else {
            return Err(StoreError::UnknownGeneration);
        };
        if rows.len() != 1 {
            return Err(StoreError::Corruption(
                "duplicate action generation rows".into(),
            ));
        }
        let [action_key, authority_key, tombstoned, ordinal] = row.as_slice() else {
            return Err(StoreError::Corruption(
                "action generation binding shape".into(),
            ));
        };
        if expect_u64(tombstoned, "generation tombstoned")? != 0 {
            return Err(StoreError::GenerationTombstoned);
        }
        let stored_ordinal = match ordinal {
            SqlValue::Null => return Err(StoreError::LegacyUnboundAuthority),
            value => expect_u64_blob(value, "generation ordinal")?,
        };
        if expect_text(action_key, "generation action key")? != digest_key(&authority.action_key)
            || expect_text(authority_key, "generation authority")? != digest_key(&coordinator)
            || stored_ordinal != authority.action_generation.per_key_ordinal
        {
            return Err(StoreError::AttemptAuthorityMismatch);
        }
        Ok(coordinator)
    }

    fn require_worker_lease_binding(
        engine: &mut E,
        worker: &PeerId,
        boot_generation: WorkerBootGeneration,
        incarnation: WorkerIncarnationId,
    ) -> Result<(), StoreError> {
        let rows = engine.query(
            "SELECT highest_boot_generation, incarnation, active, \
             operator_reenrollment_generation, clone_ambiguous \
             FROM worker_incarnation_fences WHERE worker = ?1",
            &[SqlValue::Text(worker.0.clone())],
        )?;
        let Some(row) = rows.first() else {
            return Err(StoreError::UnknownWorkerFence);
        };
        if rows.len() != 1 {
            return Err(StoreError::Corruption("duplicate worker fence rows".into()));
        }
        let fence = decode_worker_incarnation_fence(&worker.0, row)?;
        fence
            .validate_lease_binding(worker, boot_generation, incarnation)
            .map_err(StoreError::WorkerLeaseRejected)
    }

    fn revoke_worker_leases(engine: &mut E, worker: &str) -> Result<(), StoreError> {
        engine.execute(
            "UPDATE execution_leases SET released = 1 \
             WHERE released = 0 AND attempt_hex IN \
             (SELECT id_hex FROM action_attempts WHERE worker = ?1)",
            &[SqlValue::Text(worker.to_owned())],
        )?;
        Ok(())
    }

    fn require_live_attempt(
        engine: &mut E,
        authority: &AttemptAuthority,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError> {
        let state = Self::bound_lease_state(engine, authority)?;
        if state.released {
            return Err(StoreError::LeaseReleased);
        }
        if own_monotonic_now_ms() >= state.expires_at_own_monotonic_ms {
            return Err(StoreError::LeaseExpired);
        }
        if state.renewal_seq != authority.lease_renewal_seq.0 {
            return Err(StoreError::LeaseRenewalMismatch);
        }
        Ok(())
    }

    /// Reuse the caller's transaction so a publication can never become
    /// visible between writing its pin and recording what the pin protects.
    fn insert_object_edges(
        engine: &mut E,
        parent_key: &str,
        children: &[TypedDigest],
        kind: &str,
    ) -> Result<(), StoreError> {
        let mut params = [
            SqlValue::Text(parent_key.to_owned()),
            SqlValue::Null,
            SqlValue::Text(kind.to_owned()),
        ];
        for child in children {
            params[1] = SqlValue::Text(digest_key(child));
            engine.execute(
                "INSERT OR REPLACE INTO object_edges (parent_key, child_key, kind) \
                 VALUES (?1, ?2, ?3)",
                &params,
            )?;
        }
        Ok(())
    }

    fn append_evidence_row(
        engine: &mut E,
        action: &TypedDigest,
        manifest_key: &str,
        evidence: &TypedDigest,
        generation: u128,
        attempt: u128,
    ) -> Result<bool, StoreError> {
        let [algo, domain, bytes] = Self::digest_params(evidence);
        // Append-only, first-writer-wins: re-append never rewrites the
        // original manifest, generation, or attempt attribution (H029; I37).
        let inserted = engine.execute(
            "INSERT OR IGNORE INTO action_evidence_index \
             (action_key, evidence_algo, evidence_domain, evidence_bytes, \
              generation_hex, attempt_hex, manifest_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                SqlValue::Text(digest_key(action)),
                algo,
                domain,
                bytes,
                SqlValue::Text(u128_hex(generation)),
                SqlValue::Text(u128_hex(attempt)),
                SqlValue::Text(manifest_key.to_owned()),
            ],
        )?;
        Ok(inserted != 0)
    }

    pub(crate) fn require_quarantine_preserved(
        current: &str,
        proposed: &str,
    ) -> Result<(), StoreError> {
        if (current == "quarantined" && proposed != "quarantined")
            || (current == "presentation-quarantined"
                && !matches!(proposed, "presentation-quarantined" | "quarantined"))
        {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        Ok(())
    }

    fn set_serving_disposition_row(
        engine: &mut E,
        action_key: &str,
        disposition: &str,
    ) -> Result<(), StoreError> {
        let rows = engine.query(
            "SELECT disposition, state_revision FROM action_serving_states WHERE action_key = ?1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        if let Some(row) = rows.first() {
            let [stored_disposition, stored_revision] = row.as_slice() else {
                return Err(StoreError::Corruption(
                    "serving disposition row shape".into(),
                ));
            };
            let stored_disposition = expect_text(stored_disposition, "disposition")?;
            Self::require_quarantine_preserved(&stored_disposition, disposition)?;
            let revision = expect_u64(stored_revision, "state_revision")?;
            let revision = if stored_disposition == disposition {
                revision
            } else {
                revision
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Corruption("serving revision exhausted".into()))?
            };
            let revision = to_seq(revision, "state_revision")?;
            // The disposition and its revision land in ONE transaction.
            // In particular, quarantine must fence renewals prepared before
            // this write even if later incident bookkeeping never lands.
            engine.execute(
                "UPDATE action_serving_states SET disposition = ?2, state_revision = ?3 \
                 WHERE action_key = ?1",
                &[
                    SqlValue::Text(action_key.to_owned()),
                    SqlValue::Text(disposition.to_owned()),
                    SqlValue::Int(revision),
                ],
            )?;
        } else {
            engine.execute(
                "INSERT INTO action_serving_states (action_key, disposition, version, state_revision) \
                 VALUES (?1, ?2, 1, 0)",
                &[
                    SqlValue::Text(action_key.to_owned()),
                    SqlValue::Text(disposition.to_owned()),
                ],
            )?;
        }
        Ok(())
    }

    fn bound_lease_state(
        engine: &mut E,
        authority: &AttemptAuthority,
    ) -> Result<LeaseState, StoreError> {
        Self::require_attempt_context(engine, authority)?;
        let rows = engine.query(
            "SELECT l.attempt_hex, l.released, l.renewal_seq, l.expires_at_seq, \
                    a.generation_hex, a.worker, a.worker_boot_generation, \
                    a.worker_incarnation, a.execution_lease_hex \
             FROM execution_leases l \
             LEFT JOIN action_attempts a ON a.id_hex = l.attempt_hex \
             WHERE l.id_hex = ?1",
            &[SqlValue::Text(u128_hex(authority.execution_lease_id.0))],
        )?;
        let Some(row) = rows.first() else {
            return Err(StoreError::UnknownLease);
        };
        if rows.len() != 1 {
            return Err(StoreError::Corruption(
                "duplicate execution lease rows".into(),
            ));
        }
        let [
            attempt_hex,
            released,
            renewal_seq,
            expires_at_seq,
            generation_hex,
            worker,
            boot,
            incarnation,
            attempt_lease_hex,
        ] = row.as_slice()
        else {
            return Err(StoreError::Corruption("bound lease row shape".into()));
        };
        if expect_text(attempt_hex, "lease attempt")? != u128_hex(authority.attempt_id.0) {
            return Err(StoreError::LeaseAttemptMismatch);
        }
        let (stored_boot, stored_incarnation, stored_attempt_lease) =
            match (boot, incarnation, attempt_lease_hex) {
                (SqlValue::Null, _, _) | (_, SqlValue::Null, _) | (_, _, SqlValue::Null) => {
                    return Err(StoreError::LegacyUnboundAuthority);
                }
                (boot, incarnation, attempt_lease) => (
                    expect_u64_blob(boot, "attempt worker boot generation")?,
                    expect_u128(incarnation, "attempt worker incarnation")?,
                    expect_text(attempt_lease, "attempt execution lease")?,
                ),
            };
        if expect_text(generation_hex, "attempt generation")?
            != u128_hex(authority.action_generation.generation_id.0)
            || expect_text(worker, "attempt worker")? != authority.worker_peer_id.0
            || stored_boot != authority.worker_boot_generation.0
            || stored_incarnation != authority.worker_incarnation_id.0
            || stored_attempt_lease != u128_hex(authority.execution_lease_id.0)
        {
            return Err(StoreError::AttemptAuthorityMismatch);
        }
        Self::require_worker_lease_binding(
            engine,
            &authority.worker_peer_id,
            authority.worker_boot_generation,
            authority.worker_incarnation_id,
        )?;
        Ok(LeaseState {
            released: expect_u64(released, "released")? != 0,
            renewal_seq: expect_u64(renewal_seq, "renewal_seq")?,
            expires_at_own_monotonic_ms: expect_u64(expires_at_seq, "expires_at_seq")?,
        })
    }

    /// The never-reuse generation high-water (I51/R108).
    ///
    /// The stored row is the fast path, but it is only a row, and a
    /// rollback can lose it while the `action_generations` rows it was
    /// summarising survive. Reading 0 in that case silently downgraded
    /// the fence from a monotone watermark to primary-key uniqueness, so
    /// an id BELOW the lost watermark that was never minted became
    /// mintable again — the R108 ABA window, opened by a loss R113 was
    /// written to catch (bd-9nnqm).
    ///
    /// So the watermark is the MAXIMUM of the two sources. The stored
    /// row still covers ids whose rows were evicted or compacted away,
    /// and the surviving rows still cover a lost row. Neither alone is
    /// sufficient; the maximum is monotone under losing either.
    ///
    /// `action_generations.id` is a big-endian 16-byte blob, so SQL
    /// `MAX` over it orders numerically.
    fn generation_high_water(engine: &mut E) -> Result<u128, StoreError> {
        fn decode(value: &SqlValue) -> Result<u128, StoreError> {
            match value {
                SqlValue::Blob(b) => {
                    let bytes: [u8; 16] = b
                        .as_slice()
                        .try_into()
                        .map_err(|_| StoreError::Corruption("high-water not 16 bytes".into()))?;
                    Ok(u128::from_be_bytes(bytes))
                }
                SqlValue::Null => Ok(0),
                _ => Err(StoreError::Corruption("high-water shape".into())),
            }
        }

        let stored = engine.query(
            "SELECT value FROM generation_high_water WHERE kind = 'action-generation'",
            &[],
        )?;
        let stored = match stored.first().and_then(|r| r.first()) {
            None => 0,
            Some(value) => decode(value)?,
        };

        let observed = engine.query("SELECT MAX(id) FROM action_generations", &[])?;
        let observed = match observed.first().and_then(|r| r.first()) {
            None => 0,
            Some(value) => decode(value)?,
        };

        Ok(stored.max(observed))
    }

    /// Shared row mapper for `provisional_pins` SELECTs (single source of
    /// truth for the 19-column shape; R121 domain restore included).
    fn map_provisional_pin_row(
        &self,
        row: &[SqlValue],
    ) -> Result<ProvisionalPinRecord, StoreError> {
        let [
            pin,
            authority,
            action,
            generation,
            attempt,
            lease,
            role,
            path,
            algo,
            domain,
            bytes,
            object,
            protective,
            renewal,
            adopted,
            invalidation,
            released,
            toolchain_contract,
            event_contract,
        ] = row
        else {
            return Err(StoreError::Corruption("provisional pin shape".into()));
        };
        Ok(ProvisionalPinRecord {
            pin_key: expect_text(pin, "provisional pin key")?,
            authority_key: expect_text(authority, "provisional authority")?,
            action_key: expect_text(action, "provisional action")?,
            generation_hex: expect_text(generation, "provisional generation")?,
            attempt_hex: expect_text(attempt, "provisional attempt")?,
            lease_hex: expect_text(lease, "provisional lease")?,
            role_tag: match role {
                SqlValue::Int(v) => *v,
                _ => return Err(StoreError::Corruption("provisional role shape".into())),
            },
            virtual_path: match path {
                SqlValue::Blob(b) => b.clone(),
                _ => return Err(StoreError::Corruption("provisional path shape".into())),
            },
            object: self.restore_digest(algo, domain, bytes)?,
            object_key: expect_text(object, "provisional object")?,
            protective_pin_hex: expect_text(protective, "provisional protective pin")?,
            renewal_seq: expect_u64(renewal, "provisional renewal")?,
            adopted_object_key: expect_opt_text(adopted, "provisional adoption")?,
            invalidated_reason: expect_opt_text(invalidation, "provisional invalidation")?,
            released: expect_u64(released, "provisional released")? != 0,
            toolchain_contract_key: expect_text(
                toolchain_contract,
                "provisional toolchain contract",
            )?,
            event_contract_key: expect_text(event_contract, "provisional event contract")?,
        })
    }

    /// Shared row mapper for `provisional_obligations` SELECTs (single
    /// source of truth for the 12-column shape).
    fn map_obligation_row(row: &[SqlValue]) -> Result<ProvisionalObligationRow, StoreError> {
        let [
            worker,
            attempt_hex,
            pin,
            action,
            generation,
            producer,
            role,
            path,
            object,
            status,
            resolution,
            created,
        ] = row
        else {
            return Err(StoreError::Corruption("obligation row shape".into()));
        };
        Ok(ProvisionalObligationRow {
            consumer_worker: expect_text(worker, "obligation worker")?,
            consumer_attempt_hex: expect_text(attempt_hex, "obligation attempt")?,
            pin_key: expect_text(pin, "obligation pin")?,
            producer_action_key: expect_text(action, "obligation action")?,
            producer_generation_hex: expect_text(generation, "obligation generation")?,
            producer_attempt_hex: expect_text(producer, "obligation producer")?,
            role_tag: match role {
                SqlValue::Int(v) => *v,
                _ => return Err(StoreError::Corruption("obligation role shape".into())),
            },
            virtual_path: match path {
                SqlValue::Blob(b) => b.clone(),
                _ => return Err(StoreError::Corruption("obligation path shape".into())),
            },
            object_key: expect_text(object, "obligation object")?,
            status: expect_text(status, "obligation status")?,
            resolution_object_key: expect_opt_text(resolution, "obligation resolution")?,
            created_seq: expect_u64(created, "obligation seq")?,
        })
    }

    /// Shared row mapper for `provisional_install_journal` SELECTs
    /// (single source of truth for the 10-column shape; R121 domain
    /// restore included).
    fn map_install_row(&self, row: &[SqlValue]) -> Result<ProvisionalInstallRecord, StoreError> {
        let [
            pin,
            worker,
            attempt_hex,
            path,
            algo,
            domain,
            bytes,
            object_key,
            seq,
            state,
        ] = row
        else {
            return Err(StoreError::Corruption("install journal shape".into()));
        };
        Ok(ProvisionalInstallRecord {
            pin_key: expect_text(pin, "install pin")?,
            consumer_worker: expect_text(worker, "install worker")?,
            consumer_attempt_hex: expect_text(attempt_hex, "install attempt")?,
            installed_path: match path {
                SqlValue::Blob(b) => b.clone(),
                _ => return Err(StoreError::Corruption("install path shape".into())),
            },
            object: self.restore_digest(algo, domain, bytes)?,
            object_key: expect_text(object_key, "install object")?,
            installed_seq: expect_u64(seq, "install seq")?,
            state: expect_text(state, "install state")?,
        })
    }
}

fn expect_u64(v: &SqlValue, what: &str) -> Result<u64, StoreError> {
    match v {
        SqlValue::Int(i) => {
            u64::try_from(*i).map_err(|_| StoreError::Corruption(format!("negative {what}")))
        }
        _ => Err(StoreError::Corruption(format!("{what} shape"))),
    }
}

fn expect_u128(v: &SqlValue, what: &str) -> Result<u128, StoreError> {
    match v {
        SqlValue::Blob(b) => {
            let bytes: [u8; 16] = b
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corruption(format!("{what} not 16 bytes")))?;
            Ok(u128::from_be_bytes(bytes))
        }
        _ => Err(StoreError::Corruption(format!("{what} shape"))),
    }
}

fn expect_u64_blob(v: &SqlValue, what: &str) -> Result<u64, StoreError> {
    match v {
        SqlValue::Blob(b) => {
            let bytes: [u8; 8] = b
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corruption(format!("{what} not 8 bytes")))?;
            Ok(u64::from_be_bytes(bytes))
        }
        _ => Err(StoreError::Corruption(format!("{what} shape"))),
    }
}

fn decode_worker_incarnation_fence(
    worker: &str,
    row: &[SqlValue],
) -> Result<WorkerIncarnationFenceRecord, StoreError> {
    let [
        highest_boot_generation,
        incarnation,
        active,
        operator_reenrollment_generation,
        clone_ambiguous,
    ] = row
    else {
        return Err(StoreError::Corruption("worker fence shape".into()));
    };
    let incarnation = WorkerIncarnationId(expect_u128(incarnation, "worker incarnation")?);
    let active_incarnation = match expect_u64(active, "worker fence active")? {
        0 => None,
        1 => Some(incarnation),
        other => {
            return Err(StoreError::Corruption(format!(
                "worker fence active flag {other}"
            )));
        }
    };
    Ok(WorkerIncarnationFenceRecord {
        worker_peer_id: PeerId(worker.to_owned()),
        highest_boot_generation: WorkerBootGeneration(expect_u64_blob(
            highest_boot_generation,
            "worker boot generation",
        )?),
        active_incarnation,
        clone_ambiguous: match expect_u64(clone_ambiguous, "clone ambiguous")? {
            0 => false,
            1 => true,
            other => {
                return Err(StoreError::Corruption(format!(
                    "clone ambiguous flag {other}"
                )));
            }
        },
        operator_reenrollment_generation: expect_u64_blob(
            operator_reenrollment_generation,
            "worker reenrollment generation",
        )?,
    })
}

fn expect_text(v: &SqlValue, what: &str) -> Result<String, StoreError> {
    match v {
        SqlValue::Text(t) => Ok(t.clone()),
        _ => Err(StoreError::Corruption(format!("{what} shape"))),
    }
}

fn expect_opt_text(v: &SqlValue, what: &str) -> Result<Option<String>, StoreError> {
    match v {
        SqlValue::Null => Ok(None),
        SqlValue::Text(t) => Ok(Some(t.clone())),
        _ => Err(StoreError::Corruption(format!("{what} shape"))),
    }
}

fn to_seq(v: u64, what: &str) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::Corruption(format!("{what} out of range")))
}

/// Decode `(evidence_domain, evidence_bytes)` rows into sorted
/// `domain:hex` keys (shared by the per-action and per-manifest listings).
fn evidence_key_rows(rows: &[Vec<SqlValue>]) -> Result<Vec<String>, StoreError> {
    rows.iter()
        .map(|row| {
            let [domain, bytes] = row.as_slice() else {
                return Err(StoreError::Corruption("evidence row shape".into()));
            };
            let SqlValue::Blob(bytes) = bytes else {
                return Err(StoreError::Corruption("evidence bytes shape".into()));
            };
            Ok(format!(
                "{}:{}",
                expect_text(domain, "evidence domain")?,
                hex(bytes)
            ))
        })
        .collect()
}

impl<E: SqlEngine> RabsMetadataStore for SqlMetadataStore<E> {
    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError> {
        self.engine.query(sql, params)
    }

    fn schema_version(&mut self) -> Result<u32, StoreError> {
        let rows = self
            .engine
            .query("SELECT MAX(version) FROM schema_epochs", &[])?;
        match rows.first().and_then(|r| r.first()) {
            Some(SqlValue::Int(v)) => u32::try_from(*v)
                .map_err(|_| StoreError::Corruption("negative schema version".into())),
            _ => Err(StoreError::Corruption("missing schema_epochs".into())),
        }
    }

    fn intern_domain(&mut self, domain: &'static str) {
        self.intern(domain);
    }

    fn acquire_authority(&mut self, row: &AuthorityRow) -> Result<(), StoreError> {
        self.intern(row.digest.domain);
        let key = digest_key(&row.digest);
        let [algo, domain, bytes] = SqlMetadataStore::<E>::digest_params(&row.digest);
        let cluster = row.cluster_id.clone();
        let incarnation = u128_blob(row.incarnation);
        let term = i64::try_from(row.term)
            .map_err(|_| StoreError::Corruption("term out of range".into()))?;
        let acquired = i64::try_from(row.acquired_seq)
            .map_err(|_| StoreError::Corruption("acquired_seq out of range".into()))?;
        self.in_txn(move |engine| {
            match SqlMetadataStore::<E>::active_authority_key(engine)? {
                Some(active) if active == key => return Ok(()), // idempotent
                Some(active) => return Err(StoreError::AuthorityHeld { holder: active }),
                None => {}
            }
            engine.execute(
                "INSERT OR REPLACE INTO coordinator_authorities \
                 (key, algo, domain, bytes, cluster_id, incarnation, term, acquired_seq, released) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                &[
                    SqlValue::Text(key),
                    algo,
                    domain,
                    bytes,
                    SqlValue::Text(cluster),
                    SqlValue::Blob(incarnation),
                    SqlValue::Int(term),
                    SqlValue::Int(acquired),
                ],
            )?;
            Ok(())
        })
    }

    fn release_authority(&mut self, digest: &TypedDigest) -> Result<(), StoreError> {
        let key = digest_key(digest);
        self.in_txn(move |engine| {
            engine.execute(
                "UPDATE coordinator_authorities SET released = 1 WHERE key = ?1",
                &[SqlValue::Text(key)],
            )?;
            Ok(())
        })
    }

    fn active_authority(&mut self) -> Result<Option<AuthorityRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT algo, domain, bytes, cluster_id, incarnation, term, acquired_seq \
             FROM coordinator_authorities WHERE released = 0",
            &[],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if rows.len() > 1 {
            return Err(StoreError::Corruption(
                "more than one active authority".into(),
            ));
        }
        let [algo, domain, bytes, cluster, incarnation, term, acquired] = row.as_slice() else {
            return Err(StoreError::Corruption("authority row shape".into()));
        };
        let digest = self.restore_digest(algo, domain, bytes)?;
        let SqlValue::Text(cluster) = cluster else {
            return Err(StoreError::Corruption("cluster_id shape".into()));
        };
        let SqlValue::Blob(incarnation) = incarnation else {
            return Err(StoreError::Corruption("incarnation shape".into()));
        };
        let incarnation_bytes: [u8; 16] = incarnation
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corruption("incarnation not 16 bytes".into()))?;
        Ok(Some(AuthorityRow {
            digest,
            cluster_id: cluster.clone(),
            incarnation: u128::from_be_bytes(incarnation_bytes),
            term: expect_u64(term, "term")?,
            acquired_seq: expect_u64(acquired, "acquired_seq")?,
        }))
    }

    fn authority_term_high_water(&mut self, cluster_id: &str) -> Result<u64, StoreError> {
        Self::retained_authority_term(&mut self.engine, cluster_id)
    }

    fn replace_authority_for_boot(&mut self, row: &AuthorityRow) -> Result<(), StoreError> {
        // Preserve the active row's ordinary shape/domain checks before any
        // replacement. The transaction rechecks slot cardinality and history.
        self.active_authority()?;
        self.intern(row.digest.domain);
        let key = digest_key(&row.digest);
        let [algo, domain, bytes] = Self::digest_params(&row.digest);
        let term = to_seq(row.term, "authority term")?;
        let acquired = to_seq(row.acquired_seq, "authority acquired_seq")?;
        let cluster = row.cluster_id.clone();
        let incarnation = u128_blob(row.incarnation);
        self.in_txn(move |engine| {
            let prior = Self::active_authority_key(engine)?;
            if row.term <= Self::retained_authority_term(engine, &cluster)? {
                return Err(StoreError::AuthorityTermNotAboveHighWater);
            }
            if let Some(prior) = prior {
                engine.execute(
                    "UPDATE coordinator_authorities SET released = 1 WHERE key = ?1",
                    &[SqlValue::Text(prior)],
                )?;
            }
            // Never overwrite history, even if a caller reuses a digest. An
            // insertion or commit failure rolls back the prior release too.
            engine.execute(
                "INSERT INTO coordinator_authorities \
                 (key, algo, domain, bytes, cluster_id, incarnation, term, acquired_seq, released) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                &[
                    SqlValue::Text(key),
                    algo,
                    domain,
                    bytes,
                    SqlValue::Text(cluster),
                    SqlValue::Blob(incarnation),
                    SqlValue::Int(term),
                    SqlValue::Int(acquired),
                ],
            )?;
            Ok(())
        })
    }

    fn upsert_action_entry(&mut self, row: &ActionEntryRow) -> Result<(), StoreError> {
        self.intern(row.action_key.domain);
        let key = digest_key(&row.action_key);
        let [algo, domain, bytes] = SqlMetadataStore::<E>::digest_params(&row.action_key);
        let key_epoch = i64::from(row.key_epoch);
        let projection_epoch = i64::from(row.projection_epoch);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO action_entries \
                 (key, algo, domain, bytes, key_epoch, projection_epoch) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    SqlValue::Text(key),
                    algo,
                    domain,
                    bytes,
                    SqlValue::Int(key_epoch),
                    SqlValue::Int(projection_epoch),
                ],
            )?;
            Ok(())
        })
    }

    fn lookup_action(&mut self, key: &TypedDigest) -> Result<Option<ActionEntryRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT algo, domain, bytes, key_epoch, projection_epoch \
             FROM action_entries WHERE key = ?1",
            &[SqlValue::Text(digest_key(key))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [algo, domain, bytes, key_epoch, projection_epoch] = row.as_slice() else {
            return Err(StoreError::Corruption("action entry shape".into()));
        };
        let action_key = self.restore_digest(algo, domain, bytes)?;
        let key_epoch = u32::try_from(expect_u64(key_epoch, "key_epoch")?)
            .map_err(|_| StoreError::Corruption("key_epoch out of range".into()))?;
        let projection_epoch = u32::try_from(expect_u64(projection_epoch, "projection_epoch")?)
            .map_err(|_| StoreError::Corruption("projection_epoch out of range".into()))?;
        Ok(Some(ActionEntryRow {
            action_key,
            key_epoch,
            projection_epoch,
        }))
    }

    fn create_generation(
        &mut self,
        authority: &TypedDigest,
        id: u128,
        action_key: &TypedDigest,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let action = digest_key(action_key);
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let high_water = SqlMetadataStore::<E>::generation_high_water(engine)?;
            if id <= high_water {
                return Err(StoreError::GenerationIdNotAboveHighWater);
            }
            engine.execute(
                "INSERT INTO action_generations (id_hex, id, action_key, authority_key, tombstoned) \
                 VALUES (?1, ?2, ?3, ?4, 0)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(action),
                    SqlValue::Text(digest_key(&authority)),
                ],
            )?;
            engine.execute(
                "INSERT OR REPLACE INTO generation_high_water (kind, value) \
                 VALUES ('action-generation', ?1)",
                &[SqlValue::Blob(u128_blob(id))],
            )?;
            Ok(())
        })
    }
    fn create_bound_generation(
        &mut self,
        authority: &TypedDigest,
        generation: &ActionGeneration,
        action_key: &TypedDigest,
    ) -> Result<(), StoreError> {
        if generation.created_under_authority_digest != *authority {
            return Err(StoreError::AttemptAuthorityMismatch);
        }
        let authority = authority.clone();
        let action = digest_key(action_key);
        let generation = generation.clone();
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let id = generation.generation_id.0;
            let high_water = SqlMetadataStore::<E>::generation_high_water(engine)?;
            if id <= high_water {
                return Err(StoreError::GenerationIdNotAboveHighWater);
            }
            engine.execute(
                "INSERT INTO action_generations \
                 (id_hex, id, action_key, authority_key, tombstoned, per_key_ordinal) \
                 VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(action),
                    SqlValue::Text(digest_key(&authority)),
                    SqlValue::Blob(u64_blob(generation.per_key_ordinal)),
                ],
            )?;
            engine.execute(
                "INSERT OR REPLACE INTO generation_high_water (kind, value) \
                 VALUES ('action-generation', ?1)",
                &[SqlValue::Blob(u128_blob(id))],
            )?;
            Ok(())
        })
    }

    fn allocate_bound_generation(
        &mut self,
        authority: &TypedDigest,
        action_key: &TypedDigest,
    ) -> Result<ActionGeneration, StoreError> {
        let authority = authority.clone();
        let action = digest_key(action_key);
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let id = SqlMetadataStore::<E>::generation_high_water(engine)?
                .checked_add(1)
                .ok_or(StoreError::GenerationIdentityExhausted)?;
            // Fixed-width big-endian blobs have numeric byte ordering. Validate
            // every non-NULL row's representation before trusting the maximum;
            // an older corrupt row must not hide behind a valid larger ordinal.
            // Legacy NULL ordinals have no live lease authority (migration 21).
            let malformed = engine.query(
                "SELECT per_key_ordinal FROM action_generations \
                 WHERE action_key = ?1 AND per_key_ordinal IS NOT NULL \
                 AND (typeof(per_key_ordinal) != 'blob' OR length(per_key_ordinal) != 8) \
                 LIMIT 1",
                &[SqlValue::Text(action.clone())],
            )?;
            if !malformed.is_empty() {
                return Err(StoreError::Corruption(
                    "generation ordinal representation".into(),
                ));
            }
            let rows = engine.query(
                "SELECT per_key_ordinal FROM action_generations \
                 WHERE action_key = ?1 AND per_key_ordinal IS NOT NULL \
                 ORDER BY per_key_ordinal DESC LIMIT 1",
                &[SqlValue::Text(action.clone())],
            )?;
            let previous = match rows.as_slice() {
                [] => 0,
                [row] => match row.as_slice() {
                    [value] => expect_u64_blob(value, "generation ordinal")?,
                    _ => return Err(StoreError::Corruption("generation ordinal shape".into())),
                },
                _ => {
                    return Err(StoreError::Corruption(
                        "generation ordinal row count".into(),
                    ));
                }
            };
            let ordinal = previous
                .checked_add(1)
                .ok_or(StoreError::GenerationOrdinalExhausted)?;
            let generation = ActionGeneration {
                generation_id: ActionGenerationId(id),
                per_key_ordinal: ordinal,
                created_under_authority_digest: authority.clone(),
            };
            engine.execute(
                "INSERT INTO action_generations \
                 (id_hex, id, action_key, authority_key, tombstoned, per_key_ordinal) \
                 VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(action),
                    SqlValue::Text(digest_key(&authority)),
                    SqlValue::Blob(u64_blob(ordinal)),
                ],
            )?;
            engine.execute(
                "INSERT OR REPLACE INTO generation_high_water (kind, value) \
                 VALUES ('action-generation', ?1)",
                &[SqlValue::Blob(u128_blob(id))],
            )?;
            Ok(generation)
        })
    }

    fn close_generations_for_other_authorities(
        &mut self,
        active: &TypedDigest,
    ) -> Result<u64, StoreError> {
        let active = digest_key(active);
        self.in_txn(move |engine| {
            let closed = engine.execute(
                "UPDATE action_generations SET tombstoned = 1 \
                 WHERE tombstoned = 0 AND authority_key != ?1",
                &[SqlValue::Text(active)],
            )?;
            u64::try_from(closed)
                .map_err(|_| StoreError::Corruption("generation close count out of range".into()))
        })
    }
    fn tombstone_generation(&mut self, id: u128) -> Result<(), StoreError> {
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE action_generations SET tombstoned = 1 WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            if changed == 0 {
                return Err(StoreError::UnknownGeneration);
            }
            Ok(())
        })
    }

    fn record_attempt(
        &mut self,
        id: u128,
        generation: u128,
        worker: &str,
        seq: u64,
    ) -> Result<(), StoreError> {
        let worker = worker.to_owned();
        let seq =
            i64::try_from(seq).map_err(|_| StoreError::Corruption("seq out of range".into()))?;
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT id_hex FROM action_attempts WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            if !existing.is_empty() {
                return Err(StoreError::DuplicateAttempt);
            }
            let generation_exists = engine.query(
                "SELECT id_hex FROM action_generations WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(generation))],
            )?;
            if generation_exists.is_empty() {
                return Err(StoreError::UnknownGeneration);
            }
            engine.execute(
                "INSERT INTO action_attempts (id_hex, id, generation_hex, worker, seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(u128_hex(generation)),
                    SqlValue::Text(worker),
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn admit_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        recorded_seq: u64,
        expires_at_own_monotonic_ms: u64,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let recorded = i64::try_from(recorded_seq)
            .map_err(|_| StoreError::Corruption("recorded_seq out of range".into()))?;
        let renewal = i64::try_from(authority.lease_renewal_seq.0)
            .map_err(|_| StoreError::Corruption("renewal_seq out of range".into()))?;
        let expires = i64::try_from(expires_at_own_monotonic_ms)
            .map_err(|_| StoreError::Corruption("expires_at_seq out of range".into()))?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_attempt_context(engine, &authority)?;
            SqlMetadataStore::<E>::require_worker_lease_binding(
                engine,
                &authority.worker_peer_id,
                authority.worker_boot_generation,
                authority.worker_incarnation_id,
            )?;
            let attempt_id = authority.attempt_id.0;
            if !engine
                .query(
                    "SELECT id_hex FROM action_attempts WHERE id_hex = ?1",
                    &[SqlValue::Text(u128_hex(attempt_id))],
                )?
                .is_empty()
            {
                return Err(StoreError::DuplicateAttempt);
            }
            let lease_id = authority.execution_lease_id.0;
            if !engine
                .query(
                    "SELECT id_hex FROM execution_leases WHERE id_hex = ?1",
                    &[SqlValue::Text(u128_hex(lease_id))],
                )?
                .is_empty()
            {
                return Err(StoreError::DuplicateLease);
            }
            engine.execute(
                "INSERT INTO action_attempts \
                 (id_hex, id, generation_hex, worker, seq, \
                  worker_boot_generation, worker_incarnation, execution_lease_hex) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlValue::Text(u128_hex(attempt_id)),
                    SqlValue::Blob(u128_blob(attempt_id)),
                    SqlValue::Text(u128_hex(authority.action_generation.generation_id.0)),
                    SqlValue::Text(authority.worker_peer_id.0.clone()),
                    SqlValue::Int(recorded),
                    SqlValue::Blob(u64_blob(authority.worker_boot_generation.0)),
                    SqlValue::Blob(u128_blob(authority.worker_incarnation_id.0)),
                    SqlValue::Text(u128_hex(lease_id)),
                ],
            )?;
            engine.execute(
                "INSERT INTO execution_leases \
                 (id_hex, id, attempt_hex, renewal_seq, expires_at_seq, released) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                &[
                    SqlValue::Text(u128_hex(lease_id)),
                    SqlValue::Blob(u128_blob(lease_id)),
                    SqlValue::Text(u128_hex(attempt_id)),
                    SqlValue::Int(renewal),
                    SqlValue::Int(expires),
                ],
            )?;
            Ok(())
        })
    }

    fn renew_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        renewal: LeaseRenewal,
        expires_at_own_monotonic_ms: u64,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let expires = i64::try_from(expires_at_own_monotonic_ms)
            .map_err(|_| StoreError::Corruption("expires_at_seq out of range".into()))?;
        self.in_txn(move |engine| {
            let state = SqlMetadataStore::<E>::bound_lease_state(engine, &authority)?;
            if state.released {
                return Err(StoreError::LeaseReleased);
            }
            let now = own_monotonic_now_ms();
            if now >= state.expires_at_own_monotonic_ms || expires_at_own_monotonic_ms <= now {
                return Err(StoreError::LeaseExpired);
            }
            if renewal.lease != authority.execution_lease_id {
                return Err(StoreError::LeaseAttemptMismatch);
            }
            if authority.lease_renewal_seq.0 != state.renewal_seq {
                return Err(StoreError::LeaseRenewalMismatch);
            }
            if renewal.seq.0 <= state.renewal_seq {
                return Err(StoreError::NonMonotonicRenewal);
            }
            let renewal_seq = i64::try_from(renewal.seq.0)
                .map_err(|_| StoreError::Corruption("renewal_seq out of range".into()))?;
            engine.execute(
                "UPDATE execution_leases SET renewal_seq = ?1, expires_at_seq = ?2 \
                 WHERE id_hex = ?3",
                &[
                    SqlValue::Int(renewal_seq),
                    SqlValue::Int(expires),
                    SqlValue::Text(u128_hex(authority.execution_lease_id.0)),
                ],
            )?;
            // A delayed transaction cannot use an earlier clock sample to
            // re-arm authority after either the old or new deadline elapsed.
            let now = own_monotonic_now_ms();
            if now >= state.expires_at_own_monotonic_ms || now >= expires_at_own_monotonic_ms {
                return Err(StoreError::LeaseExpired);
            }
            Ok(())
        })
    }

    fn release_lease(&mut self, id: u128) -> Result<(), StoreError> {
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE execution_leases SET released = 1 WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            if changed == 0 {
                return Err(StoreError::UnknownLease);
            }
            Ok(())
        })
    }

    fn commit_publication_with_closure(
        &mut self,
        authority: &TypedDigest,
        attempt_authority: Option<(&AttemptAuthority, &dyn Fn() -> u64)>,
        row: &PublicationRow,
        children: &[TypedDigest],
    ) -> Result<CommitOutcome, StoreError> {
        self.intern(row.action_key.domain);
        self.intern(row.descriptor_digest.domain);
        self.intern(row.manifest_digest.domain);
        self.intern(row.evidence_digest.domain);
        let authority = authority.clone();
        let attempt_authority = attempt_authority.map(|(attempt, now)| (attempt.clone(), now));
        let row = row.clone();
        self.in_txn(move |engine| {
            let lease_clock_and_deadline = match &attempt_authority {
                Some((attempt, own_monotonic_now_ms)) => {
                    if SqlMetadataStore::<E>::attempt_authority_digest(attempt) != authority
                        || row.action_key != attempt.action_key
                        || row.winner_generation != attempt.action_generation.generation_id.0
                        || row.winner_attempt != attempt.attempt_id.0
                    {
                        return Err(StoreError::AttemptAuthorityMismatch);
                    }
                    let state = SqlMetadataStore::<E>::bound_lease_state(engine, attempt)?;
                    if state.released {
                        return Err(StoreError::LeaseReleased);
                    }
                    if own_monotonic_now_ms() >= state.expires_at_own_monotonic_ms {
                        return Err(StoreError::LeaseExpired);
                    }
                    if state.renewal_seq != attempt.lease_renewal_seq.0 {
                        return Err(StoreError::LeaseRenewalMismatch);
                    }
                    Some((own_monotonic_now_ms, state.expires_at_own_monotonic_ms))
                }
                None => {
                    SqlMetadataStore::<E>::require_active(engine, &authority)?;
                    None
                }
            };
            let require_live_lease = || {
                if let Some((clock, deadline)) = lease_clock_and_deadline
                    && clock() >= deadline
                {
                    return Err(StoreError::LeaseExpired);
                }
                Ok(())
            };
            let action = digest_key(&row.action_key);
            let existing = engine.query(
                "SELECT descriptor_domain, descriptor_bytes FROM action_publications \
                 WHERE action_key = ?1",
                &[SqlValue::Text(action.clone())],
            )?;
            require_live_lease()?;
            if let Some(existing_row) = existing.first() {
                let [domain, bytes] = existing_row.as_slice() else {
                    return Err(StoreError::Corruption("publication row shape".into()));
                };
                let (SqlValue::Text(domain), SqlValue::Blob(bytes)) = (domain, bytes) else {
                    return Err(StoreError::Corruption("publication digest shape".into()));
                };
                let same = domain == row.descriptor_digest.domain
                    && bytes.as_slice() == row.descriptor_digest.bytes.as_slice();
                if same {
                    return Ok(CommitOutcome::IdempotentDuplicate);
                }
                // Different descriptor for the same key: quarantine, never
                // overwrite.
                Self::start_quarantine(
                    engine,
                    QuarantineScope::ActionEntry,
                    &action,
                    "publication descriptor conflict",
                )?;
                require_live_lease()?;
                return Ok(CommitOutcome::ConflictQuarantined);
            }
            let [d_algo, d_domain, d_bytes] =
                SqlMetadataStore::<E>::digest_params(&row.descriptor_digest);
            let [m_algo, m_domain, m_bytes] =
                SqlMetadataStore::<E>::digest_params(&row.manifest_digest);
            engine.execute(
                "INSERT INTO action_publications \
                 (action_key, descriptor_algo, descriptor_domain, descriptor_bytes, \
                  manifest_algo, manifest_domain, manifest_bytes, \
                  winner_generation_hex, winner_attempt_hex, result_kind, pin_hex) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                &[
                    SqlValue::Text(action.clone()),
                    d_algo,
                    d_domain,
                    d_bytes,
                    m_algo,
                    m_domain,
                    m_bytes,
                    SqlValue::Text(u128_hex(row.winner_generation)),
                    SqlValue::Text(u128_hex(row.winner_attempt)),
                    SqlValue::Text(row.result_kind.as_str().to_owned()),
                    SqlValue::Text(u128_hex(row.pin_id)),
                ],
            )?;
            // A pre-existing serving row may carry an operator quarantine or
            // an H040 revision. Publication is not permission to erase either.
            let serving_exists = engine.query(
                "SELECT 1 FROM action_serving_states WHERE action_key = ?1",
                &[SqlValue::Text(action.clone())],
            )?;
            if serving_exists.is_empty() {
                engine.execute(
                    "INSERT INTO action_serving_states (action_key, disposition, version) \
                     VALUES (?1, 'servable', 1)",
                    &[SqlValue::Text(action.clone())],
                )?;
            } else {
                Self::set_serving_disposition_row(engine, &action, "servable")?;
            }
            // The winner's evidence association, SAME transaction (H011),
            // bound to the committed canonical manifest (H029; I37) and
            // append-only (OR IGNORE: never rewrite prior attribution).
            let manifest = digest_key(&row.manifest_digest);
            if !Self::append_evidence_row(
                engine,
                &row.action_key,
                &manifest,
                &row.evidence_digest,
                row.winner_generation,
                row.winner_attempt,
            )? {
                // A previous association is immutable. It can stand in for
                // this insert only if it already describes this very winner.
                let [algo, domain, bytes] = Self::digest_params(&row.evidence_digest);
                let matching = engine.query(
                    "SELECT 1 FROM action_evidence_index WHERE action_key = ?1 \
                     AND evidence_algo = ?2 AND evidence_domain = ?3 AND evidence_bytes = ?4 \
                     AND generation_hex = ?5 AND attempt_hex = ?6 AND manifest_key = ?7",
                    &[
                        SqlValue::Text(action),
                        algo,
                        domain,
                        bytes,
                        SqlValue::Text(u128_hex(row.winner_generation)),
                        SqlValue::Text(u128_hex(row.winner_attempt)),
                        SqlValue::Text(manifest.clone()),
                    ],
                )?;
                if matching.is_empty() {
                    return Err(StoreError::Corruption(
                        "publication evidence belongs to a different winner".into(),
                    ));
                }
            }
            Self::insert_object_edges(engine, &manifest, children, "action-publication")?;
            // The durable publication reachability pin, SAME transaction.
            engine.execute(
                "INSERT INTO pins (id_hex, id, root_key, owner, class, expires_at_seq, released, \
                 evidence, renewal_seq, durable, reason) \
                 VALUES (?1, ?2, ?3, ?4, 'action-publication', NULL, 0, ?5, 0, 1, \
                 'publication reachability root')",
                &[
                    SqlValue::Text(u128_hex(row.pin_id)),
                    SqlValue::Blob(u128_blob(row.pin_id)),
                    SqlValue::Text(manifest),
                    SqlValue::Text(row.pin_owner.clone()),
                    SqlValue::Text(digest_key(&row.action_key)),
                ],
            )?;
            // The verified provisional-ancestor lineage, SAME transaction
            // (H028; I32): a dependent's later commit walks these rows as
            // durable truth.
            for ancestor in &row.provisional_ancestors {
                engine.execute(
                    "INSERT OR IGNORE INTO provisional_ancestry \
                     (consumer_action_key, producer_action_key, role, virtual_path, \
                      object_key, adopted) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    &[
                        SqlValue::Text(digest_key(&row.action_key)),
                        SqlValue::Text(ancestor.producer_action_key.clone()),
                        SqlValue::Text(ancestor.role.clone()),
                        SqlValue::Blob(ancestor.virtual_path.clone()),
                        SqlValue::Text(ancestor.object_key.clone()),
                        SqlValue::Int(i64::from(ancestor.adopted)),
                    ],
                )?;
            }
            // Roll back the complete pointer/evidence/pin transaction if its
            // writes outlived the lease. A stale admission sample is no grant.
            require_live_lease()?;
            Ok(CommitOutcome::Committed)
        })
    }

    fn append_evidence(
        &mut self,
        action: &TypedDigest,
        manifest_key: &str,
        evidence: &TypedDigest,
        generation: u128,
        attempt: u128,
    ) -> Result<(), StoreError> {
        self.intern(evidence.domain);
        self.in_txn(|engine| {
            Self::append_evidence_row(engine, action, manifest_key, evidence, generation, attempt)
                .map(|_| ())
        })
    }

    fn append_evidence_with_closure(
        &mut self,
        authority: &AttemptAuthority,
        manifest_key: &str,
        evidence: &TypedDigest,
        children: &[TypedDigest],
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError> {
        self.intern(evidence.domain);
        self.in_txn(|engine| {
            Self::require_live_attempt(engine, authority, own_monotonic_now_ms)?;
            let inserted = Self::append_evidence_row(
                engine,
                &authority.action_key,
                manifest_key,
                evidence,
                authority.action_generation.generation_id.0,
                authority.attempt_id.0,
            )?;
            // A re-offer can reference different evidence. It cannot certify
            // the original winner's closure on a store from an older release.
            if inserted {
                Self::insert_object_edges(engine, manifest_key, children, "action-evidence")?;
            }
            Self::require_live_attempt(engine, authority, own_monotonic_now_ms)
        })
    }

    fn has_publication(&mut self, action: &TypedDigest) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT action_key FROM action_publications WHERE action_key = ?1",
            &[SqlValue::Text(digest_key(action))],
        )?;
        Ok(!rows.is_empty())
    }

    fn published_manifest_key(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<String>, StoreError> {
        self.published_manifest_key_str(&digest_key(action))
    }

    fn published_manifest_key_str(
        &mut self,
        action_key: &str,
    ) -> Result<Option<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT manifest_domain, manifest_bytes FROM action_publications WHERE action_key = ?1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [SqlValue::Text(domain), SqlValue::Blob(bytes)] = row.as_slice() else {
            return Err(StoreError::Corruption("publication manifest shape".into()));
        };
        Ok(Some(format!("{}:{}", domain, hex(bytes))))
    }

    fn generation_state(&mut self, id: u128) -> Result<Option<GenerationState>, StoreError> {
        let rows = self.engine.query(
            "SELECT tombstoned FROM action_generations WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(id))],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(GenerationState {
                tombstoned: expect_u64(v, "tombstoned")? != 0,
            })),
        }
    }

    fn attempt_exists(&mut self, id: u128, generation: u128) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT id_hex FROM action_attempts WHERE id_hex = ?1 AND generation_hex = ?2",
            &[
                SqlValue::Text(u128_hex(id)),
                SqlValue::Text(u128_hex(generation)),
            ],
        )?;
        Ok(!rows.is_empty())
    }

    fn lease_state(&mut self, id: u128) -> Result<Option<LeaseState>, StoreError> {
        let rows = self.engine.query(
            "SELECT released, renewal_seq, expires_at_seq FROM execution_leases WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(id))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [released, renewal_seq, expires_at_seq] = row.as_slice() else {
            return Err(StoreError::Corruption("lease state shape".into()));
        };
        Ok(Some(LeaseState {
            released: expect_u64(released, "released")? != 0,
            renewal_seq: expect_u64(renewal_seq, "renewal_seq")?,
            expires_at_own_monotonic_ms: expect_u64(expires_at_seq, "expires_at_seq")?,
        }))
    }

    fn validate_attempt_lease(
        &mut self,
        authority: &AttemptAuthority,
        own_monotonic_now_ms: u64,
    ) -> Result<LeaseState, StoreError> {
        let state = SqlMetadataStore::<E>::bound_lease_state(&mut self.engine, authority)?;
        if state.released {
            return Err(StoreError::LeaseReleased);
        }
        if own_monotonic_now_ms >= state.expires_at_own_monotonic_ms {
            return Err(StoreError::LeaseExpired);
        }
        if state.renewal_seq != authority.lease_renewal_seq.0 {
            return Err(StoreError::LeaseRenewalMismatch);
        }
        Ok(state)
    }

    fn object_located(&mut self, object: &TypedDigest) -> Result<bool, StoreError> {
        // A quarantined location is suspect COPY evidence: it does not
        // count as availability (the object's identity is untouched).
        let rows = self.engine.query(
            "SELECT object_key FROM object_locations \
             WHERE object_key = ?1 AND quarantined = 0 LIMIT 1",
            &[SqlValue::Text(digest_key(object))],
        )?;
        Ok(!rows.is_empty())
    }

    fn object_locations(
        &mut self,
        object: &TypedDigest,
    ) -> Result<Vec<(String, String, bool)>, StoreError> {
        let rows = self.engine.query(
            "SELECT store_path, encoding, durable FROM object_locations \
             WHERE object_key = ?1 AND quarantined = 0 ORDER BY store_path",
            &[SqlValue::Text(digest_key(object))],
        )?;
        rows.iter()
            .map(|row| {
                let [path, encoding, durable] = row.as_slice() else {
                    return Err(StoreError::Corruption("object location shape".into()));
                };
                Ok((
                    expect_text(path, "store_path")?,
                    expect_text(encoding, "encoding")?,
                    expect_u64(durable, "durable")? != 0,
                ))
            })
            .collect()
    }

    fn record_object(&mut self, id: &TypedDigest, logical_size: u64) -> Result<(), StoreError> {
        self.intern(id.domain);
        let size = to_seq(logical_size, "logical_size")?;
        self.in_txn(|engine| Self::record_object_row(engine, id, size))
    }

    fn add_location(
        &mut self,
        object: &TypedDigest,
        store_path: &str,
        verified_seq: Option<u64>,
        encoding: &str,
        durable: bool,
    ) -> Result<(), StoreError> {
        let verified = verified_seq
            .map(|seq| to_seq(seq, "verified_seq"))
            .transpose()?;
        self.in_txn(|engine| {
            Self::record_location_row(engine, object, store_path, verified, encoding, durable)
        })
    }

    fn record_object_location(
        &mut self,
        object: &TypedDigest,
        logical_size: u64,
        store_path: &str,
        verified_seq: Option<u64>,
        encoding: &str,
        durable: bool,
    ) -> Result<(), StoreError> {
        self.intern(object.domain);
        let size = to_seq(logical_size, "logical_size")?;
        let verified = verified_seq
            .map(|seq| to_seq(seq, "verified_seq"))
            .transpose()?;
        self.in_txn(|engine| {
            Self::record_object_row(engine, object, size)?;
            Self::record_location_row(engine, object, store_path, verified, encoding, durable)
        })
    }

    fn record_pack_locations(
        &mut self,
        pack_path: &str,
        members: &[(&TypedDigest, &crate::pack::PackMember)],
        durable: bool,
    ) -> Result<(), StoreError> {
        if members.is_empty() {
            return Ok(());
        }
        for (id, member) in members {
            if digest_key(id) != member.key {
                return Err(StoreError::Corruption(
                    "pack member identity mismatch".into(),
                ));
            }
            self.intern(id.domain);
        }
        self.in_txn(|engine| {
            for (id, member) in members {
                Self::record_object_row(engine, id, to_seq(member.length, "logical_size")?)?;
                Self::record_location_row(
                    engine,
                    id,
                    &format!("{pack_path}#{}", member.offset),
                    None,
                    crate::pack::PACK_PROFILE_V1,
                    durable,
                )?;
            }
            Ok(())
        })
    }

    fn object_durably_located(&mut self, object: &TypedDigest) -> Result<bool, StoreError> {
        // Same quarantine rule as `object_located`, plus the H032 gate:
        // only a copy recorded as satisfying the FULL durability policy
        // counts.
        let rows = self.engine.query(
            "SELECT object_key FROM object_locations \
             WHERE object_key = ?1 AND quarantined = 0 AND durable = 1 LIMIT 1",
            &[SqlValue::Text(digest_key(object))],
        )?;
        Ok(!rows.is_empty())
    }

    fn set_location_quarantined(
        &mut self,
        object: &TypedDigest,
        store_path: &str,
        quarantined: bool,
    ) -> Result<(), StoreError> {
        let key = digest_key(object);
        let path = store_path.to_owned();
        self.in_txn(move |engine| {
            let incident = Self::current_quarantine(engine, QuarantineScope::Location, &path)?;
            if !quarantined && incident.is_some() {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            if quarantined {
                // Every serving path must create the same operator-visible
                // lifecycle as scrub. Preserve stronger explicit reasons, and
                // invalidate any proof from an earlier failure of this copy.
                let reason = incident
                    .as_ref()
                    .map_or(LOCATION_INTEGRITY_QUARANTINE_REASON, |(_, reason)| reason);
                Self::start_quarantine(engine, QuarantineScope::Location, &path, reason)?;
            }
            let changed = engine.execute(
                "UPDATE object_locations SET quarantined = ?1 \
                 WHERE object_key = ?2 AND store_path = ?3",
                &[
                    SqlValue::Int(i64::from(quarantined)),
                    SqlValue::Text(key),
                    SqlValue::Text(path),
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::Corruption("unknown location".into()));
            }
            Ok(())
        })
    }

    fn add_object_edges(
        &mut self,
        parent: &TypedDigest,
        children: &[TypedDigest],
        kind: &str,
    ) -> Result<(), StoreError> {
        if children.is_empty() {
            return Ok(());
        }
        self.in_txn(|engine| Self::insert_object_edges(engine, &digest_key(parent), children, kind))
    }

    fn create_pin(
        &mut self,
        id: u128,
        root: &TypedDigest,
        owner: &str,
        class: &str,
        expires_at_seq: Option<u64>,
        evidence: Option<&str>,
        durable: bool,
        reason: &str,
    ) -> Result<(), StoreError> {
        let root = digest_key(root);
        let owner = owner.to_owned();
        let class = class.to_owned();
        let evidence = match evidence {
            None => SqlValue::Null,
            Some(e) => SqlValue::Text(e.to_owned()),
        };
        let reason = reason.to_owned();
        let expires = match expires_at_seq {
            None => SqlValue::Null,
            Some(v) => SqlValue::Int(
                i64::try_from(v)
                    .map_err(|_| StoreError::Corruption("expires_at_seq out of range".into()))?,
            ),
        };
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT INTO pins (id_hex, id, root_key, owner, class, expires_at_seq, released, \
                 evidence, renewal_seq, durable, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 0, ?8, ?9)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(root),
                    SqlValue::Text(owner),
                    SqlValue::Text(class),
                    expires,
                    evidence,
                    SqlValue::Int(i64::from(durable)),
                    SqlValue::Text(reason),
                ],
            )?;
            Ok(())
        })
    }

    fn renew_pin(&mut self, id: u128, renewal_seq: u64) -> Result<(), StoreError> {
        self.in_txn(move |engine| {
            let rows = engine.query(
                "SELECT renewal_seq, released FROM pins WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            let Some(row) = rows.first() else {
                return Err(StoreError::UnknownPin);
            };
            let [stored_seq, released] = row.as_slice() else {
                return Err(StoreError::Corruption("pin row shape".into()));
            };
            if expect_u64(released, "released")? != 0 {
                return Err(StoreError::PinReleased);
            }
            if renewal_seq <= expect_u64(stored_seq, "renewal_seq")? {
                return Err(StoreError::NonMonotonicPinRenewal);
            }
            let renewal = i64::try_from(renewal_seq)
                .map_err(|_| StoreError::Corruption("renewal_seq out of range".into()))?;
            engine.execute(
                "UPDATE pins SET renewal_seq = ?1 WHERE id_hex = ?2",
                &[SqlValue::Int(renewal), SqlValue::Text(u128_hex(id))],
            )?;
            Ok(())
        })
    }

    fn release_pin(&mut self, id: u128, owner: &str) -> Result<(), StoreError> {
        let owner = owner.to_owned();
        self.in_txn(move |engine| {
            let rows = engine.query(
                "SELECT owner FROM pins WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            let Some(row) = rows.first() else {
                return Err(StoreError::UnknownPin);
            };
            match row.first() {
                Some(SqlValue::Text(stored)) if *stored == owner => {}
                Some(SqlValue::Text(_)) => return Err(StoreError::PinOwnerMismatch),
                _ => return Err(StoreError::Corruption("pin owner shape".into())),
            }
            engine.execute(
                "UPDATE pins SET released = 1 WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            Ok(())
        })
    }

    fn put_recipe(&mut self, action: &TypedDigest, recipe: &TypedDigest) -> Result<(), StoreError> {
        self.intern(recipe.domain);
        let action = digest_key(action);
        let [algo, domain, bytes] = SqlMetadataStore::<E>::digest_params(recipe);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO observed_input_recipes \
                 (action_key, recipe_algo, recipe_domain, recipe_bytes) VALUES (?1, ?2, ?3, ?4)",
                &[SqlValue::Text(action), algo, domain, bytes],
            )?;
            Ok(())
        })
    }

    fn put_key_breakdown(
        &mut self,
        action: &TypedDigest,
        component: &str,
        digest: &TypedDigest,
    ) -> Result<(), StoreError> {
        self.intern(digest.domain);
        let action = digest_key(action);
        let component = component.to_owned();
        let [algo, domain, bytes] = SqlMetadataStore::<E>::digest_params(digest);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO key_breakdowns \
                 (action_key, component, algo, domain, bytes) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(action),
                    SqlValue::Text(component),
                    algo,
                    domain,
                    bytes,
                ],
            )?;
            Ok(())
        })
    }

    fn record_action_key_provenance(
        &mut self,
        authority: &TypedDigest,
        descriptor: &ActionDescriptor,
        runtime_class: &str,
    ) -> Result<(), StoreError> {
        const COMPONENT_COUNT: usize = 12;
        const CLASS_KIND: &str = "rabs-live-action-class-v1";
        const CLASS_REASON: &str = "semantic class bound to the submitted action descriptor";

        // The canonical descriptor traversal supplies names, domains, and bytes
        // together. Never accept an independently asserted key or breakdown.
        let breakdown = rabs_key::action_key::compute_action_key(descriptor);
        if breakdown.components.len() != COMPONENT_COUNT {
            return Err(StoreError::Corruption(
                "unsupported action key component count".into(),
            ));
        }
        self.intern(breakdown.final_key.domain);
        for component in &breakdown.components {
            self.intern(component.digest.domain);
        }
        let action = digest_key(&breakdown.final_key);
        let authority = authority.clone();
        let runtime_class = runtime_class.to_owned();
        self.in_txn(move |engine| {
            Self::require_active(engine, &authority)?;
            let expected_header = [
                SqlValue::Int(i64::from(breakdown.key_epoch)),
                SqlValue::Int(i64::from(breakdown.projection_epoch)),
                SqlValue::Int(i64::from(breakdown.action_class_tag)),
            ];
            let headers = engine.query(
                "SELECT key_epoch, projection_epoch, action_class_tag FROM action_key_headers \
                 WHERE action_key = ?1 LIMIT 2",
                &[SqlValue::Text(action.clone())],
            )?;
            match headers.as_slice() {
                [] => {}
                [row] if row.as_slice() == expected_header.as_slice() => {}
                [_] => return Err(StoreError::AppendConflict("action_key_headers".into())),
                _ => return Err(StoreError::Corruption("duplicate action-key header".into())),
            }
            // The primary key bounds this seek to one action. One extra row
            // detects legacy extras without loading an unbounded history.
            let retained = engine.query(
                "SELECT component, algo, domain, bytes FROM key_breakdowns \
                 WHERE action_key = ?1 ORDER BY component LIMIT 13",
                &[SqlValue::Text(action.clone())],
            )?;
            if retained.len() > COMPONENT_COUNT {
                return Err(StoreError::AppendConflict("key_breakdowns".into()));
            }
            let mut present = [false; COMPONENT_COUNT];
            for row in &retained {
                let [name, algo, domain, bytes] = row.as_slice() else {
                    return Err(StoreError::Corruption("key breakdown shape".into()));
                };
                let name = expect_text(name, "key component")?;
                let Some(index) = breakdown
                    .components
                    .iter()
                    .position(|component| component.name == name)
                else {
                    return Err(StoreError::AppendConflict("key_breakdowns".into()));
                };
                if present[index] {
                    return Err(StoreError::Corruption("duplicate key component".into()));
                }
                let expected = Self::digest_params(&breakdown.components[index].digest);
                if [algo, domain, bytes] != [&expected[0], &expected[1], &expected[2]] {
                    return Err(StoreError::AppendConflict("key_breakdowns".into()));
                }
                present[index] = true;
            }
            let receipts = engine.query(
                "SELECT decision, reason FROM decision_receipts \
                 WHERE kind = ?1 AND subject = ?2 AND seq = 0 LIMIT 2",
                &[
                    SqlValue::Text(CLASS_KIND.to_owned()),
                    SqlValue::Text(action.clone()),
                ],
            )?;
            match receipts.as_slice() {
                [] => {}
                [row] => {
                    let [decision, reason] = row.as_slice() else {
                        return Err(StoreError::Corruption("class receipt shape".into()));
                    };
                    if expect_text(decision, "runtime class")? != runtime_class
                        || expect_text(reason, "class reason")? != CLASS_REASON
                    {
                        return Err(StoreError::AppendConflict("decision_receipts".into()));
                    }
                }
                _ => return Err(StoreError::Corruption("duplicate class receipt".into())),
            }
            // Validate all retained facts before inserting. Partial historical
            // data may be completed, but no existing row is replaced or deleted.
            for (index, component) in breakdown.components.iter().enumerate() {
                if present[index] {
                    continue;
                }
                let [algo, domain, bytes] = Self::digest_params(&component.digest);
                engine.execute(
                    "INSERT INTO key_breakdowns (action_key, component, algo, domain, bytes) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    &[
                        SqlValue::Text(action.clone()),
                        SqlValue::Text(component.name.to_owned()),
                        algo,
                        domain,
                        bytes,
                    ],
                )?;
            }
            if receipts.is_empty() {
                engine.execute(
                    "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
                     VALUES (?1, ?2, 0, ?3, ?4)",
                    &[
                        SqlValue::Text(CLASS_KIND.to_owned()),
                        SqlValue::Text(action.clone()),
                        SqlValue::Text(runtime_class),
                        SqlValue::Text(CLASS_REASON.to_owned()),
                    ],
                )?;
            }
            if headers.is_empty() {
                let [key_epoch, projection_epoch, action_class_tag] = expected_header;
                engine.execute(
                    "INSERT INTO action_key_headers \
                     (action_key, key_epoch, projection_epoch, action_class_tag) \
                     VALUES (?1, ?2, ?3, ?4)",
                    &[
                        SqlValue::Text(action),
                        key_epoch,
                        projection_epoch,
                        action_class_tag,
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn set_trust(
        &mut self,
        action: &TypedDigest,
        state: &str,
        reason: &str,
    ) -> Result<(), StoreError> {
        let action = digest_key(action);
        let state = state.to_owned();
        let reason = reason.to_owned();
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO trust_states (action_key, state, reason) \
                 VALUES (?1, ?2, ?3)",
                &[
                    SqlValue::Text(action),
                    SqlValue::Text(state),
                    SqlValue::Text(reason),
                ],
            )?;
            Ok(())
        })
    }

    fn add_quarantine(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
        reason: &str,
    ) -> Result<(), StoreError> {
        self.in_txn(|engine| {
            // A subsequent scrub cannot downgrade a collision or trust hold.
            if matches!(
                reason,
                "scrub-checksum-mismatch" | "scrub-all-replicas-corrupt"
            ) && let Some((_, prior)) = Self::current_quarantine(engine, scope, subject)?
                && prior != reason
                && !(scope == QuarantineScope::Location
                    && prior == LOCATION_INTEGRITY_QUARANTINE_REASON)
            {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            Self::start_quarantine(engine, scope, subject, reason)?;
            Ok(())
        })
    }

    fn verify_quarantine_repair(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
    ) -> Result<String, StoreError> {
        self.in_txn(|engine| {
            let (incident, reason) = Self::current_quarantine(engine, scope, subject)?
                .ok_or(StoreError::QuarantineRequiresRepair)?;
            let incident = Self::byte_repair_incident(engine, scope, subject, incident, &reason)?;
            let (id, path) = Self::verified_replacement(engine, scope, subject, incident, None)?;
            let kind = SqlValue::Text(crate::materialization::REPAIR_RECEIPT_KIND.into());
            let existing = engine.query(
                "SELECT decision, reason FROM decision_receipts \
                 WHERE kind = ?1 AND subject = ?2 AND seq = ?3",
                &[
                    kind.clone(),
                    SqlValue::Text(subject.into()),
                    SqlValue::Int(incident),
                ],
            )?;
            let mut generation = incident;
            if let Some(row) = existing.first() {
                if matches!(row.as_slice(), [SqlValue::Text(old_id), SqlValue::Text(old_path)]
                    if *old_id == id && *old_path == path)
                {
                    return Ok(id);
                }
                // A different replacement is a new decision. Never overwrite
                // the original receipt or let it authorize the new copy.
                generation = Self::start_quarantine(engine, scope, subject, &reason)?;
            }
            let id = if generation == incident {
                id
            } else {
                Self::verified_replacement(engine, scope, subject, generation, Some(&path))?.0
            };
            engine.execute(
                "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    kind,
                    SqlValue::Text(subject.into()),
                    SqlValue::Int(generation),
                    SqlValue::Text(id.clone()),
                    SqlValue::Text(path),
                ],
            )?;
            Ok(id)
        })
    }

    fn release_quarantine_with_receipt(
        &mut self,
        scope: QuarantineScope,
        subject: &str,
        repair_receipt_id: &str,
        seq: u64,
    ) -> Result<bool, StoreError> {
        if repair_receipt_id.trim().is_empty() {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        let seq = to_seq(seq, "release sequence")?;
        self.in_txn(|engine| {
            let Some((incident, reason)) = Self::current_quarantine(engine, scope, subject)? else {
                return Ok(false);
            };
            if incident <= 0 {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            Self::byte_repair_incident(engine, scope, subject, incident, &reason)?;
            let scope_str = scope.as_str().to_owned();
            let repair = engine.query(
                "SELECT reason FROM decision_receipts WHERE kind = ?1 AND subject = ?2 \
                 AND seq = ?3 AND decision = ?4",
                &[
                    SqlValue::Text(crate::materialization::REPAIR_RECEIPT_KIND.into()),
                    SqlValue::Text(subject.into()),
                    SqlValue::Int(incident),
                    SqlValue::Text(repair_receipt_id.into()),
                ],
            )?;
            let Some(SqlValue::Text(path)) = repair.first().and_then(|row| row.first()) else {
                return Err(StoreError::QuarantineRequiresRepair);
            };
            let (id, _) = Self::verified_replacement(engine, scope, subject, incident, Some(path))?;
            if id != repair_receipt_id {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            let subject = subject.to_owned();
            if engine.execute(
                "DELETE FROM quarantines WHERE scope = ?1 AND subject = ?2 AND incident = ?3",
                &[
                    SqlValue::Text(scope_str.clone()),
                    SqlValue::Text(subject.clone()),
                    SqlValue::Int(incident),
                ],
            )? != 1 {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            engine.execute(
                "DELETE FROM serving_blocking_quarantines WHERE scope = ?1 AND subject = ?2",
                &[
                    SqlValue::Text(scope_str.clone()),
                    SqlValue::Text(subject.clone()),
                ],
            )?;
            if scope == QuarantineScope::Location
                && engine.execute(
                    "UPDATE object_locations SET quarantined = 0 WHERE store_path = ?1 AND quarantined = 1",
                    &[SqlValue::Text(subject.clone())],
                )? != 1
            {
                return Err(StoreError::QuarantineRequiresRepair);
            }
            engine.execute(
                "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(RELEASE_KIND.into()),
                    SqlValue::Text(subject),
                    SqlValue::Int(incident),
                    SqlValue::Text(id),
                    SqlValue::Text(format!("{scope_str} seq={seq}")),
                ],
            )?;
            Ok(true)
        })
    }

    fn record_verification_sample(
        &mut self,
        action: &TypedDigest,
        attempt: u128,
        passed: bool,
        seq: u64,
    ) -> Result<(), StoreError> {
        let action = digest_key(action);
        let seq =
            i64::try_from(seq).map_err(|_| StoreError::Corruption("seq out of range".into()))?;
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO verification_samples (action_key, attempt_hex, passed, seq) \
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(action),
                    SqlValue::Text(u128_hex(attempt)),
                    SqlValue::Int(i64::from(passed)),
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn list_evidence_keys(&mut self, action: &TypedDigest) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT evidence_domain, evidence_bytes FROM action_evidence_index \
             WHERE action_key = ?1 ORDER BY evidence_domain, evidence_bytes",
            &[SqlValue::Text(digest_key(action))],
        )?;
        evidence_key_rows(&rows)
    }

    fn list_evidence_keys_for_manifest(
        &mut self,
        manifest_key: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT evidence_domain, evidence_bytes FROM action_evidence_index \
             WHERE manifest_key = ?1 ORDER BY evidence_domain, evidence_bytes",
            &[SqlValue::Text(manifest_key.to_owned())],
        )?;
        evidence_key_rows(&rows)
    }

    fn list_verification_samples(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Vec<VerificationSampleRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT attempt_hex, passed, seq FROM verification_samples \
             WHERE action_key = ?1 ORDER BY attempt_hex, seq",
            &[SqlValue::Text(digest_key(action))],
        )?;
        rows.iter()
            .map(|row| {
                let [attempt_hex, passed, seq] = row.as_slice() else {
                    return Err(StoreError::Corruption("verification sample shape".into()));
                };
                Ok(VerificationSampleRow {
                    attempt_hex: expect_text(attempt_hex, "attempt_hex")?,
                    passed: expect_u64(passed, "passed")? != 0,
                    seq: expect_u64(seq, "seq")?,
                })
            })
            .collect()
    }

    fn attempt_worker_by_hex(&mut self, attempt_hex: &str) -> Result<Option<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT worker FROM action_attempts WHERE id_hex = ?1",
            &[SqlValue::Text(attempt_hex.to_owned())],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(expect_text(v, "worker")?)),
        }
    }

    fn gc_snapshot(&mut self, seq: u64) -> Result<GcSnapshot, StoreError> {
        let seq =
            i64::try_from(seq).map_err(|_| StoreError::Corruption("seq out of range".into()))?;
        let read = |engine: &mut E| {
            let pinned = engine.query(
                "SELECT root_key FROM pins WHERE released = 0 ORDER BY root_key",
                &[],
            )?;
            let locations = engine.query(
                "SELECT object_key, store_path, encoding FROM object_locations \
                 ORDER BY object_key, store_path",
                &[],
            )?;
            let text_col = |rows: Vec<Vec<SqlValue>>| -> Result<Vec<String>, StoreError> {
                rows.into_iter()
                    .map(|row| match row.into_iter().next() {
                        Some(SqlValue::Text(t)) => Ok(t),
                        _ => Err(StoreError::Corruption("gc column shape".into())),
                    })
                    .collect()
            };
            let pinned_roots = text_col(pinned)?;
            let mut located_objects = std::collections::BTreeSet::new();
            let mut raw_locations: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            let mut members = Vec::new();
            for row in locations {
                let [
                    SqlValue::Text(object),
                    SqlValue::Text(path),
                    SqlValue::Text(encoding),
                ] = row.as_slice()
                else {
                    return Err(StoreError::Corruption("GC location shape".into()));
                };
                located_objects.insert(object.clone());
                if encoding == crate::blob_store::RAW_PROFILE_V1 {
                    raw_locations
                        .entry(path.clone())
                        .or_default()
                        .push(object.clone());
                } else if encoding == crate::pack::PACK_PROFILE_V1 {
                    let (backing, _) =
                        crate::pack::parse_member_location(path).ok_or_else(|| {
                            StoreError::Corruption("malformed pack member location".into())
                        })?;
                    members.push((object.clone(), backing.to_owned()));
                }
            }
            let located_objects: Vec<String> = located_objects.into_iter().collect();
            let mut storage_dependencies = std::collections::BTreeSet::new();
            for (member, backing_path) in members {
                // Metadata-only GC may have retired the backing row before
                // a member row (including one added after its plan). An
                // unindexed physical path is not a physical-GC candidate, so
                // this is an orphan, not permission to unlink its bytes or to
                // wedge future GC. Reindexing a raw backing restores these
                // dependencies in the next consistent snapshot.
                let Some(backings) = raw_locations.get(&backing_path) else {
                    continue;
                };
                for backing in backings {
                    storage_dependencies.insert((member.clone(), backing.clone()));
                }
            }
            let storage_dependencies: Vec<(String, String)> =
                storage_dependencies.into_iter().collect();
            // Reachability closure over logical edges plus current storage
            // dependencies from unreleased pins (cycle-safe via visited set).
            let edges = engine.query(
                "SELECT parent_key, child_key FROM object_edges ORDER BY parent_key, child_key",
                &[],
            )?;
            let mut children: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            for row in edges {
                let [SqlValue::Text(parent), SqlValue::Text(child)] = row.as_slice() else {
                    return Err(StoreError::Corruption("edge row shape".into()));
                };
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(child.clone());
            }
            for (member, backing) in &storage_dependencies {
                children
                    .entry(member.clone())
                    .or_default()
                    .push(backing.clone());
            }
            let mut reachable: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            let mut frontier: Vec<String> = pinned_roots.clone();
            while let Some(key) = frontier.pop() {
                if !reachable.insert(key.clone()) {
                    continue;
                }
                if let Some(next) = children.get(&key) {
                    frontier.extend(next.iter().cloned());
                }
            }
            Ok(GcSnapshot {
                pinned_roots,
                located_objects,
                reachable_from_pins: reachable.into_iter().collect(),
                storage_dependencies,
            })
        };
        #[cfg(any(feature = "reference-sqlite", test))]
        if matches!(self.access, StoreAccess::Inspection { .. }) {
            return read(&mut self.engine);
        }
        self.in_txn(move |engine| {
            let snapshot = read(engine)?;
            let pinned_count = i64::try_from(snapshot.pinned_roots.len())
                .map_err(|_| StoreError::Corruption("pin count".into()))?;
            let located_count = i64::try_from(snapshot.located_objects.len())
                .map_err(|_| StoreError::Corruption("location count".into()))?;
            let reachable_count = i64::try_from(snapshot.reachable_from_pins.len())
                .map_err(|_| StoreError::Corruption("reachable count".into()))?;
            engine.execute(
                "INSERT INTO gc_runs (seq, pinned_roots, located_objects, reachable_objects) \
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Int(seq),
                    SqlValue::Int(pinned_count),
                    SqlValue::Int(located_count),
                    SqlValue::Int(reachable_count),
                ],
            )?;
            Ok(snapshot)
        })
    }

    fn reconciliation_scan(&mut self) -> Result<Vec<ReconciliationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT object_key, store_path, verified_seq, encoding, quarantined \
             FROM object_locations ORDER BY object_key, store_path",
            &[],
        )?;
        rows.into_iter()
            .map(|row| {
                let [key, path, verified, encoding, quarantined] = row.as_slice() else {
                    return Err(StoreError::Corruption("location row shape".into()));
                };
                let (SqlValue::Text(key), SqlValue::Text(path), SqlValue::Text(encoding)) =
                    (key, path, encoding)
                else {
                    return Err(StoreError::Corruption("location column shape".into()));
                };
                let verified_seq = match verified {
                    SqlValue::Null => None,
                    other => Some(expect_u64(other, "verified_seq")?),
                };
                Ok(ReconciliationRow {
                    object_key: key.clone(),
                    store_path: path.clone(),
                    verified_seq,
                    encoding: encoding.clone(),
                    quarantined: expect_u64(quarantined, "quarantined")? != 0,
                })
            })
            .collect()
    }

    fn remove_location_by_key(
        &mut self,
        object_key: &str,
        store_path: &str,
    ) -> Result<bool, StoreError> {
        let object_key = object_key.to_owned();
        let store_path = store_path.to_owned();
        self.in_txn(move |engine| {
            let removed = engine.execute(
                "DELETE FROM object_locations WHERE object_key = ?1 AND store_path = ?2",
                &[SqlValue::Text(object_key), SqlValue::Text(store_path)],
            )?;
            Ok(removed > 0)
        })
    }

    fn record_gc_receipt(&mut self, receipt: &GcReceiptRow) -> Result<(), StoreError> {
        let to_int = |v: u64, what: &str| -> Result<i64, StoreError> {
            i64::try_from(v).map_err(|_| StoreError::Corruption(format!("{what} out of range")))
        };
        let seq = to_int(receipt.seq, "seq")?;
        let planned = to_int(receipt.planned, "planned")?;
        let reclaimed = to_int(receipt.reclaimed, "reclaimed")?;
        let skipped = to_int(receipt.skipped, "skipped")?;
        let mode = receipt.mode.clone();
        let truncated = i64::from(receipt.truncated);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT INTO gc_receipts (seq, mode, planned, reclaimed, skipped, truncated) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    SqlValue::Int(seq),
                    SqlValue::Text(mode),
                    SqlValue::Int(planned),
                    SqlValue::Int(reclaimed),
                    SqlValue::Int(skipped),
                    SqlValue::Int(truncated),
                ],
            )?;
            Ok(())
        })
    }

    fn add_gc_tombstone(
        &mut self,
        object_key: &str,
        store_path: &str,
        marked_seq: u64,
        grace_until_seq: u64,
    ) -> Result<(), StoreError> {
        let object_key = object_key.to_owned();
        let store_path = store_path.to_owned();
        let marked = i64::try_from(marked_seq)
            .map_err(|_| StoreError::Corruption("marked_seq out of range".into()))?;
        let grace = i64::try_from(grace_until_seq)
            .map_err(|_| StoreError::Corruption("grace_until_seq out of range".into()))?;
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT object_key FROM gc_tombstones WHERE object_key = ?1 AND store_path = ?2",
                &[
                    SqlValue::Text(object_key.clone()),
                    SqlValue::Text(store_path.clone()),
                ],
            )?;
            if !existing.is_empty() {
                // Idempotent re-mark keeps the ORIGINAL deadline.
                return Ok(());
            }
            engine.execute(
                "INSERT INTO gc_tombstones (object_key, store_path, marked_seq, grace_until_seq) \
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(object_key),
                    SqlValue::Text(store_path),
                    SqlValue::Int(marked),
                    SqlValue::Int(grace),
                ],
            )?;
            Ok(())
        })
    }

    fn due_gc_tombstones(&mut self, now_seq: u64) -> Result<Vec<GcTombstoneRow>, StoreError> {
        // Clamp: any u64 beyond i64::MAX is later than every storable
        // deadline, so the clamp is semantically exact.
        let now = i64::try_from(now_seq).unwrap_or(i64::MAX);
        let rows = self.engine.query(
            "SELECT object_key, store_path, marked_seq, grace_until_seq FROM gc_tombstones \
             WHERE grace_until_seq <= ?1 ORDER BY object_key, store_path",
            &[SqlValue::Int(now)],
        )?;
        rows.into_iter()
            .map(|row| {
                let [key, path, marked, grace] = row.as_slice() else {
                    return Err(StoreError::Corruption("tombstone row shape".into()));
                };
                let (SqlValue::Text(key), SqlValue::Text(path)) = (key, path) else {
                    return Err(StoreError::Corruption("tombstone column shape".into()));
                };
                Ok(GcTombstoneRow {
                    object_key: key.clone(),
                    store_path: path.clone(),
                    marked_seq: expect_u64(marked, "marked_seq")?,
                    grace_until_seq: expect_u64(grace, "grace_until_seq")?,
                })
            })
            .collect()
    }

    fn remove_gc_tombstone(
        &mut self,
        object_key: &str,
        store_path: &str,
    ) -> Result<bool, StoreError> {
        let object_key = object_key.to_owned();
        let store_path = store_path.to_owned();
        self.in_txn(move |engine| {
            let removed = engine.execute(
                "DELETE FROM gc_tombstones WHERE object_key = ?1 AND store_path = ?2",
                &[SqlValue::Text(object_key), SqlValue::Text(store_path)],
            )?;
            Ok(removed > 0)
        })
    }

    fn list_publications(&mut self) -> Result<Vec<(String, String)>, StoreError> {
        let rows = self.engine.query(
            "SELECT action_key, pin_hex FROM action_publications ORDER BY action_key",
            &[],
        )?;
        rows.into_iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Text(action), SqlValue::Text(pin)] => Ok((action.clone(), pin.clone())),
                _ => Err(StoreError::Corruption("publication list shape".into())),
            })
            .collect()
    }

    fn publications_missing_their_generation(&mut self) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT p.action_key FROM action_publications p \
             LEFT JOIN action_generations g ON g.id_hex = p.winner_generation_hex \
             WHERE g.id_hex IS NULL OR g.action_key != p.action_key ORDER BY p.action_key",
            &[],
        )?;
        rows.into_iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Text(action)] => Ok(action.clone()),
                _ => Err(StoreError::Corruption(
                    "orphaned-publication list shape".into(),
                )),
            })
            .collect()
    }

    fn publication_bindings(
        &mut self,
        action_key: &str,
    ) -> Result<(PublicationPinState, bool), StoreError> {
        use SqlValue::{Blob, Int, Null, Text};

        let rows = self.engine.query(
            "SELECT p.manifest_domain, p.manifest_bytes, p.winner_generation_hex, \
                    p.winner_attempt_hex, i.released, i.root_key, i.class, i.durable, \
                    i.expires_at_seq, i.evidence \
             FROM action_publications p LEFT JOIN pins i ON i.id_hex = p.pin_hex \
             WHERE p.action_key = ?1",
            &[Text(action_key.to_owned())],
        )?;
        let Some(
            [
                Text(domain),
                Blob(bytes),
                Text(generation),
                Text(attempt),
                pin @ ..,
            ],
        ) = rows.first().map(Vec::as_slice)
        else {
            return Err(StoreError::Corruption("publication binding shape".into()));
        };
        let manifest = format!("{}:{}", domain, hex(bytes));
        let pin = match pin {
            [Null, ..] => PublicationPinState::Missing,
            [Int(1), ..] => PublicationPinState::Released,
            [
                Int(0),
                Text(root),
                Text(class),
                Int(1),
                Null,
                Text(evidence),
            ] if root == &manifest && class == "action-publication" && evidence == action_key => {
                PublicationPinState::Live
            }
            _ => PublicationPinState::Mismatched,
        };
        let winner = self.engine.query(
            "SELECT 1 FROM action_evidence_index WHERE action_key = ?1 \
             AND generation_hex = ?2 AND attempt_hex = ?3 AND manifest_key = ?4 LIMIT 1",
            &[
                Text(action_key.to_owned()),
                Text(generation.clone()),
                Text(attempt.clone()),
                Text(manifest),
            ],
        )?;
        Ok((pin, !winner.is_empty()))
    }

    fn pin_row(&mut self, id: u128) -> Result<Option<PinRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT root_key, owner, class, expires_at_seq, released, renewal_seq \
             FROM pins WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(id))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [root_key, owner, class, expires, released, renewal] = row.as_slice() else {
            return Err(StoreError::Corruption("pin row shape".into()));
        };
        let (SqlValue::Text(root_key), SqlValue::Text(owner), SqlValue::Text(class)) =
            (root_key, owner, class)
        else {
            return Err(StoreError::Corruption("pin column shape".into()));
        };
        let expires_at_seq = match expires {
            SqlValue::Null => None,
            other => Some(expect_u64(other, "expires_at_seq")?),
        };
        Ok(Some(PinRow {
            root_key: root_key.clone(),
            owner: owner.clone(),
            class: class.clone(),
            expires_at_seq,
            released: expect_u64(released, "released")? != 0,
            renewal_seq: expect_u64(renewal, "renewal_seq")?,
        }))
    }

    fn pin_released_by_hex(&mut self, pin_hex: &str) -> Result<Option<bool>, StoreError> {
        let rows = self.engine.query(
            "SELECT released FROM pins WHERE id_hex = ?1",
            &[SqlValue::Text(pin_hex.to_owned())],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(expect_u64(v, "released")? != 0)),
        }
    }

    fn has_serving_state_key(&mut self, action_key: &str) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT action_key FROM action_serving_states WHERE action_key = ?1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        Ok(!rows.is_empty())
    }

    fn has_evidence_key(&mut self, action_key: &str) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT action_key FROM action_evidence_index WHERE action_key = ?1 LIMIT 1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        Ok(!rows.is_empty())
    }

    fn authority_count(&mut self) -> Result<u64, StoreError> {
        let rows = self
            .engine
            .query("SELECT COUNT(*) FROM coordinator_authorities", &[])?;
        match rows.first().and_then(|r| r.first()) {
            Some(v) => expect_u64(v, "authority count"),
            None => Err(StoreError::Corruption("count shape".into())),
        }
    }

    fn generation_count(&mut self) -> Result<u64, StoreError> {
        let rows = self
            .engine
            .query("SELECT COUNT(*) FROM action_generations", &[])?;
        match rows.first().and_then(|r| r.first()) {
            Some(v) => expect_u64(v, "generation count"),
            None => Err(StoreError::Corruption("count shape".into())),
        }
    }

    fn has_generation_high_water(&mut self) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT kind FROM generation_high_water WHERE kind = 'action-generation'",
            &[],
        )?;
        Ok(!rows.is_empty())
    }

    fn record_eviction_tombstone(
        &mut self,
        action: &TypedDigest,
        semantic: &TypedDigest,
        observable: &TypedDigest,
        evicted_seq: u64,
    ) -> Result<(), StoreError> {
        self.intern(semantic.domain);
        self.intern(observable.domain);
        let action = digest_key(action);
        let [s_algo, s_domain, s_bytes] = SqlMetadataStore::<E>::digest_params(semantic);
        let [o_algo, o_domain, o_bytes] = SqlMetadataStore::<E>::digest_params(observable);
        let seq = i64::try_from(evicted_seq)
            .map_err(|_| StoreError::Corruption("evicted_seq out of range".into()))?;
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR REPLACE INTO eviction_tombstones \
                 (action_key, semantic_algo, semantic_domain, semantic_bytes, \
                  observable_algo, observable_domain, observable_bytes, evicted_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlValue::Text(action),
                    s_algo,
                    s_domain,
                    s_bytes,
                    o_algo,
                    o_domain,
                    o_bytes,
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn eviction_tombstone(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<(TypedDigest, TypedDigest)>, StoreError> {
        let rows = self.engine.query(
            "SELECT semantic_algo, semantic_domain, semantic_bytes, \
             observable_algo, observable_domain, observable_bytes \
             FROM eviction_tombstones WHERE action_key = ?1",
            &[SqlValue::Text(digest_key(action))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [s_algo, s_domain, s_bytes, o_algo, o_domain, o_bytes] = row.as_slice() else {
            return Err(StoreError::Corruption("eviction tombstone shape".into()));
        };
        let semantic = self.restore_digest(s_algo, s_domain, s_bytes)?;
        let observable = self.restore_digest(o_algo, o_domain, o_bytes)?;
        Ok(Some((semantic, observable)))
    }

    fn consume_eviction_tombstone(&mut self, action: &TypedDigest) -> Result<bool, StoreError> {
        let action = digest_key(action);
        self.in_txn(move |engine| {
            let removed = engine.execute(
                "DELETE FROM eviction_tombstones WHERE action_key = ?1",
                &[SqlValue::Text(action)],
            )?;
            Ok(removed > 0)
        })
    }

    fn record_operator_reset(&mut self, generation: u64, seq: u64) -> Result<(), StoreError> {
        let generation_int = i64::try_from(generation)
            .map_err(|_| StoreError::Corruption("reset generation out of range".into()))?;
        let seq =
            i64::try_from(seq).map_err(|_| StoreError::Corruption("seq out of range".into()))?;
        self.in_txn(move |engine| {
            let rows = engine.query("SELECT MAX(generation) FROM operator_resets", &[])?;
            if let Some(SqlValue::Int(highest)) = rows.first().and_then(|r| r.first())
                && generation_int <= *highest
            {
                return Err(StoreError::StaleOperatorReset);
            }
            engine.execute(
                "INSERT INTO operator_resets (generation, applied_seq) VALUES (?1, ?2)",
                &[SqlValue::Int(generation_int), SqlValue::Int(seq)],
            )?;
            Ok(())
        })
    }

    fn highest_operator_reset(&mut self) -> Result<Option<u64>, StoreError> {
        let rows = self
            .engine
            .query("SELECT MAX(generation) FROM operator_resets", &[])?;
        match rows.first().and_then(|r| r.first()) {
            Some(SqlValue::Int(v)) => {
                Ok(Some(u64::try_from(*v).map_err(|_| {
                    StoreError::Corruption("negative reset generation".into())
                })?))
            }
            _ => Ok(None),
        }
    }

    fn serving_disposition_key(&mut self, action_key: &str) -> Result<Option<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT disposition FROM action_serving_states WHERE action_key = ?1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(SqlValue::Text(d)) => Ok(Some(d.clone())),
            Some(_) => Err(StoreError::Corruption("disposition shape".into())),
        }
    }

    fn set_serving_disposition_key(
        &mut self,
        action_key: &str,
        disposition: &str,
    ) -> Result<(), StoreError> {
        self.in_txn(|engine| Self::set_serving_disposition_row(engine, action_key, disposition))
    }

    fn set_serving_disposition_for_attempt(
        &mut self,
        authority: &AttemptAuthority,
        disposition: &str,
        own_monotonic_now_ms: &dyn Fn() -> u64,
    ) -> Result<(), StoreError> {
        self.in_txn(|engine| {
            Self::require_live_attempt(engine, authority, own_monotonic_now_ms)?;
            Self::set_serving_disposition_row(
                engine,
                &digest_key(&authority.action_key),
                disposition,
            )?;
            Self::require_live_attempt(engine, authority, own_monotonic_now_ms)
        })
    }
    fn apply_operator_reset_to_peer(
        &mut self,
        authority: &TypedDigest,
        peer_id: &str,
        reset_generation: u64,
        credential_generation: u64,
        term: u64,
        incarnation: u128,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let peer = peer_id.to_owned();
        let reset_int = i64::try_from(reset_generation)
            .map_err(|_| StoreError::Corruption("reset generation out of range".into()))?;
        let term_int = to_seq(term, "term")?;
        let generation_int = to_seq(credential_generation, "credential_generation")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let ledger = engine.query("SELECT MAX(generation) FROM operator_resets", &[])?;
            if let Some(SqlValue::Int(highest)) = ledger.first().and_then(|r| r.first())
                && reset_int <= *highest
            {
                return Err(StoreError::StaleOperatorReset);
            }
            engine.execute(
                "INSERT INTO operator_resets (generation, applied_seq) VALUES (?1, ?2)",
                &[SqlValue::Int(reset_int), SqlValue::Int(reset_int)],
            )?;
            engine.execute(
                "INSERT OR REPLACE INTO peer_authority_high_water \
                 (peer_id, term, observed_seq, incarnation, credential_generation) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(peer),
                    SqlValue::Int(term_int),
                    SqlValue::Int(reset_int),
                    SqlValue::Blob(incarnation.to_be_bytes().to_vec()),
                    SqlValue::Int(generation_int),
                ],
            )?;
            Ok(())
        })
    }

    fn record_peer_authority_high_water(
        &mut self,
        authority: &TypedDigest,
        peer_id: &str,
        credential_generation: u64,
        term: u64,
        incarnation: u128,
        observed_seq: u64,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let peer = peer_id.to_owned();
        let term_int = to_seq(term, "term")?;
        let generation_int = to_seq(credential_generation, "credential_generation")?;
        let observed = to_seq(observed_seq, "observed_seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let rows = engine.query(
                "SELECT term, incarnation, credential_generation FROM peer_authority_high_water WHERE peer_id = ?1",
                &[SqlValue::Text(peer.clone())],
            )?;
            if let Some(row) = rows.first() {
                let stored = expect_u64(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("peer high-water shape".into()))?,
                    "peer term",
                )?;
                let stored_generation = match row.get(2) {
                    Some(SqlValue::Null) => return Err(StoreError::StalePeerAuthority),
                    Some(value) => expect_u64(value, "peer credential generation")?,
                    None => return Err(StoreError::Corruption("peer high-water shape".into())),
                };
                // Terms restart with each credential generation. Only a
                // strictly newer pair may advance the stored high-water mark.
                match (credential_generation, term).cmp(&(stored_generation, stored)) {
                    std::cmp::Ordering::Less => return Err(StoreError::StalePeerAuthority),
                    std::cmp::Ordering::Equal => {
                        return match row.get(1) {
                            Some(SqlValue::Blob(bytes)) if bytes.as_slice() == incarnation.to_be_bytes() => Ok(()),
                            _ => Err(StoreError::StalePeerAuthority),
                        };
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }
            engine.execute(
                "INSERT OR REPLACE INTO peer_authority_high_water \
                 (peer_id, term, observed_seq, incarnation, credential_generation) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(peer),
                    SqlValue::Int(term_int),
                    SqlValue::Int(observed),
                    SqlValue::Blob(incarnation.to_be_bytes().to_vec()),
                    SqlValue::Int(generation_int),
                ],
            )?;
            Ok(())
        })
    }

    fn peer_authority_high_water(
        &mut self,
        peer_id: &str,
    ) -> Result<Option<(u64, u64, u64)>, StoreError> {
        let rows = self.engine.query(
            "SELECT credential_generation, term, observed_seq FROM peer_authority_high_water WHERE peer_id = ?1",
            &[SqlValue::Text(peer_id.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [generation, term, observed] = row.as_slice() else {
            return Err(StoreError::Corruption("peer high-water shape".into()));
        };
        if matches!(generation, SqlValue::Null) {
            return Err(StoreError::StalePeerAuthority);
        }
        Ok(Some((
            expect_u64(generation, "peer credential generation")?,
            expect_u64(term, "peer term")?,
            expect_u64(observed, "observed_seq")?,
        )))
    }

    fn admit_worker_session(
        &mut self,
        authority: &TypedDigest,
        offer: &WorkerSessionOffer,
        started_seq: u64,
    ) -> Result<WorkerAdmission, StoreError> {
        let authority = authority.clone();
        let offer = offer.clone();
        let worker = offer.worker_peer_id.0.clone();
        let started = to_seq(started_seq, "started_seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let rows = engine.query(
                "SELECT highest_boot_generation, incarnation, active, \
                 operator_reenrollment_generation, clone_ambiguous \
                 FROM worker_incarnation_fences \
                 WHERE worker = ?1",
                &[SqlValue::Text(worker.clone())],
            )?;
            let (admission, fence, revoke_prior_leases) = match rows.as_slice() {
                [] => (
                    WorkerAdmission::AdmitNewGeneration,
                    WorkerIncarnationFenceRecord {
                        worker_peer_id: offer.worker_peer_id.clone(),
                        highest_boot_generation: offer.boot_generation,
                        active_incarnation: Some(offer.incarnation),
                        clone_ambiguous: false,
                        operator_reenrollment_generation: offer
                            .reenrollment_proof
                            .unwrap_or_default(),
                    },
                    false,
                ),
                [row] => {
                    let prior_incarnation =
                        WorkerIncarnationId(expect_u128(&row[1], "worker incarnation")?);
                    let mut fence = decode_worker_incarnation_fence(&worker, row)?;
                    let admission = fence.evaluate(&offer);
                    let revoke_prior_leases = match admission {
                        WorkerAdmission::AdmitNewGeneration => {
                            fence.highest_boot_generation = offer.boot_generation;
                            fence.active_incarnation = Some(offer.incarnation);
                            fence.clone_ambiguous = false;
                            true
                        }
                        WorkerAdmission::AdmitReconnect => false,
                        WorkerAdmission::AdmitResume => {
                            fence.active_incarnation = Some(offer.incarnation);
                            prior_incarnation != offer.incarnation
                        }
                        WorkerAdmission::AdmitViaReenrollment => {
                            let proof = offer.reenrollment_proof.ok_or_else(|| {
                                StoreError::Corruption(
                                    "reenrollment admission without proof".into(),
                                )
                            })?;
                            // `evaluate` admits re-enrollment only at or
                            // above the durable global high-water. Never
                            // lower it: an old clone at the former mark
                            // must remain stale after operator recovery.
                            fence.highest_boot_generation = offer.boot_generation;
                            fence.active_incarnation = Some(offer.incarnation);
                            fence.clone_ambiguous = false;
                            fence.operator_reenrollment_generation = proof;
                            true
                        }
                        WorkerAdmission::RejectCloneAmbiguity => {
                            engine.execute(
                                "UPDATE worker_incarnation_fences \
                                 SET clone_ambiguous = 1 WHERE worker = ?1",
                                &[SqlValue::Text(worker.clone())],
                            )?;
                            SqlMetadataStore::<E>::revoke_worker_leases(engine, &worker)?;
                            return Ok(admission);
                        }
                        WorkerAdmission::RejectStaleBootGeneration
                        | WorkerAdmission::RejectIdentityMismatch => return Ok(admission),
                    };
                    (admission, fence, revoke_prior_leases)
                }
                _ => {
                    return Err(StoreError::Corruption("duplicate worker fence rows".into()));
                }
            };

            if revoke_prior_leases {
                SqlMetadataStore::<E>::revoke_worker_leases(engine, &worker)?;
            }

            let active_incarnation = fence.active_incarnation.ok_or_else(|| {
                StoreError::Corruption("admitted worker fence is inactive".into())
            })?;
            let existing = engine.query(
                "SELECT incarnation, ended_seq FROM worker_sessions \
                 WHERE worker = ?1 AND started_seq = ?2",
                &[SqlValue::Text(worker.clone()), SqlValue::Int(started)],
            )?;
            let insert_session = match existing.as_slice() {
                [] => true,
                [row] => {
                    let [stored_incarnation, ended_seq] = row.as_slice() else {
                        return Err(StoreError::Corruption("worker session shape".into()));
                    };
                    if expect_u128(stored_incarnation, "session incarnation")?
                        == active_incarnation.0
                        && matches!(ended_seq, SqlValue::Null)
                    {
                        false
                    } else {
                        return Err(StoreError::AppendConflict("worker_sessions".into()));
                    }
                }
                _ => {
                    return Err(StoreError::Corruption(
                        "duplicate worker session rows".into(),
                    ));
                }
            };

            engine.execute(
                "INSERT OR REPLACE INTO worker_incarnation_fences \
                 (worker, incarnation, highest_boot_generation, active, \
                  operator_reenrollment_generation, clone_ambiguous) \
                 VALUES (?1, ?2, ?3, 1, ?4, ?5)",
                &[
                    SqlValue::Text(worker.clone()),
                    SqlValue::Blob(u128_blob(active_incarnation.0)),
                    SqlValue::Blob(u64_blob(fence.highest_boot_generation.0)),
                    SqlValue::Blob(u64_blob(fence.operator_reenrollment_generation)),
                    SqlValue::Int(i64::from(fence.clone_ambiguous)),
                ],
            )?;
            if insert_session {
                engine.execute(
                    "INSERT INTO worker_sessions \
                     (worker, incarnation, started_seq, ended_seq) VALUES (?1, ?2, ?3, NULL)",
                    &[
                        SqlValue::Text(worker),
                        SqlValue::Blob(u128_blob(active_incarnation.0)),
                        SqlValue::Int(started),
                    ],
                )?;
            }
            Ok(admission)
        })
    }

    fn release_worker_session(
        &mut self,
        authority: &TypedDigest,
        worker: &PeerId,
        incarnation: WorkerIncarnationId,
        started_seq: u64,
        ended_seq: u64,
    ) -> Result<bool, StoreError> {
        let authority = authority.clone();
        let worker = worker.0.clone();
        let started = to_seq(started_seq, "started_seq")?;
        let ended = to_seq(ended_seq, "ended_seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let rows = engine.query(
                "SELECT highest_boot_generation, incarnation, active, \
                 operator_reenrollment_generation, clone_ambiguous \
                 FROM worker_incarnation_fences \
                 WHERE worker = ?1",
                &[SqlValue::Text(worker.clone())],
            )?;
            let fence = match rows.as_slice() {
                [] => return Ok(false),
                [row] => decode_worker_incarnation_fence(&worker, row)?,
                _ => {
                    return Err(StoreError::Corruption("duplicate worker fence rows".into()));
                }
            };
            if fence.active_incarnation != Some(incarnation) {
                return Ok(false);
            }
            let ended_session = engine.execute(
                "UPDATE worker_sessions SET ended_seq = ?1 \
                 WHERE worker = ?2 AND incarnation = ?3 AND started_seq = ?4 \
                 AND ended_seq IS NULL",
                &[
                    SqlValue::Int(ended),
                    SqlValue::Text(worker.clone()),
                    SqlValue::Blob(u128_blob(incarnation.0)),
                    SqlValue::Int(started),
                ],
            )?;
            if ended_session == 0 {
                return Ok(false);
            }
            let remaining = engine.query(
                "SELECT COUNT(*) FROM worker_sessions \
                 WHERE worker = ?1 AND incarnation = ?2 AND ended_seq IS NULL",
                &[
                    SqlValue::Text(worker.clone()),
                    SqlValue::Blob(u128_blob(incarnation.0)),
                ],
            )?;
            let remaining = match remaining.as_slice() {
                [row] => match row.as_slice() {
                    [value] => expect_u64(value, "open worker session count")?,
                    _ => {
                        return Err(StoreError::Corruption(
                            "open worker session count shape".into(),
                        ));
                    }
                },
                _ => {
                    return Err(StoreError::Corruption(
                        "open worker session count shape".into(),
                    ));
                }
            };
            if remaining > 0 {
                return Ok(true);
            }
            let cleared = engine.execute(
                "UPDATE worker_incarnation_fences SET active = 0 \
                 WHERE worker = ?1 AND incarnation = ?2 AND active = 1",
                &[
                    SqlValue::Text(worker),
                    SqlValue::Blob(u128_blob(incarnation.0)),
                ],
            )?;
            if cleared != 1 {
                return Err(StoreError::Corruption(
                    "worker session ended without clearing its fence".into(),
                ));
            }
            Ok(true)
        })
    }

    fn worker_incarnation_fence(
        &mut self,
        worker: &PeerId,
    ) -> Result<Option<WorkerIncarnationFenceRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT highest_boot_generation, incarnation, active, \
             operator_reenrollment_generation, clone_ambiguous \
             FROM worker_incarnation_fences \
             WHERE worker = ?1",
            &[SqlValue::Text(worker.0.clone())],
        )?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] => decode_worker_incarnation_fence(&worker.0, row).map(Some),
            _ => Err(StoreError::Corruption("duplicate worker fence rows".into())),
        }
    }

    fn advance_edge_fence(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        incarnation: u128,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let edge = edge_id.to_owned();
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let rows = engine.query(
                "SELECT incarnation FROM edge_incarnation_fences WHERE edge_id = ?1",
                &[SqlValue::Text(edge.clone())],
            )?;
            if let Some(row) = rows.first() {
                let stored = expect_u128(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("edge fence shape".into()))?,
                    "edge fence",
                )?;
                if incarnation < stored {
                    return Err(StoreError::StaleEdgeIncarnation);
                }
                if incarnation == stored {
                    return Ok(()); // idempotent
                }
            }
            engine.execute(
                "INSERT OR REPLACE INTO edge_incarnation_fences (edge_id, incarnation) \
                 VALUES (?1, ?2)",
                &[SqlValue::Text(edge), SqlValue::Blob(u128_blob(incarnation))],
            )?;
            Ok(())
        })
    }

    fn edge_fence(&mut self, edge_id: &str) -> Result<Option<u128>, StoreError> {
        let rows = self.engine.query(
            "SELECT incarnation FROM edge_incarnation_fences WHERE edge_id = ?1",
            &[SqlValue::Text(edge_id.to_owned())],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(expect_u128(v, "edge fence")?)),
        }
    }

    fn begin_edge_handoff(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        active_incarnation: u128,
        predecessor_incarnation: u128,
        begun_seq: u64,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let edge = edge_id.to_owned();
        let begun = to_seq(begun_seq, "begun_seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            // At most one handoff row per edge; only a RESOLVED row may
            // be replaced.
            let rows = engine.query(
                "SELECT active_incarnation, predecessor_incarnation, resolved \
                 FROM edge_handoffs WHERE edge_id = ?1",
                &[SqlValue::Text(edge.clone())],
            )?;
            if let Some(row) = rows.first() {
                let [active, predecessor, resolved] = row.as_slice() else {
                    return Err(StoreError::Corruption("edge handoff shape".into()));
                };
                if expect_u64(resolved, "resolved")? == 0 {
                    if expect_u128(active, "active incarnation")? == active_incarnation
                        && expect_u128(predecessor, "predecessor incarnation")?
                            == predecessor_incarnation
                    {
                        return Ok(()); // idempotent re-begin
                    }
                    return Err(StoreError::EdgeHandoffActive);
                }
            }
            // The NAMED predecessor must be the fenced incarnation when
            // a fence exists.
            let fence = engine.query(
                "SELECT incarnation FROM edge_incarnation_fences WHERE edge_id = ?1",
                &[SqlValue::Text(edge.clone())],
            )?;
            if let Some(v) = fence.first().and_then(|r| r.first())
                && expect_u128(v, "edge fence")? != predecessor_incarnation
            {
                return Err(StoreError::EdgeHandoffPredecessorMismatch);
            }
            if active_incarnation <= predecessor_incarnation {
                return Err(StoreError::StaleEdgeIncarnation);
            }
            engine.execute(
                "INSERT OR REPLACE INTO edge_handoffs \
                 (edge_id, active_incarnation, predecessor_incarnation, begun_seq, resolved) \
                 VALUES (?1, ?2, ?3, ?4, 0)",
                &[
                    SqlValue::Text(edge),
                    SqlValue::Blob(u128_blob(active_incarnation)),
                    SqlValue::Blob(u128_blob(predecessor_incarnation)),
                    SqlValue::Int(begun),
                ],
            )?;
            Ok(())
        })
    }

    fn resolve_edge_handoff(
        &mut self,
        authority: &TypedDigest,
        edge_id: &str,
        active_incarnation: u128,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let edge = edge_id.to_owned();
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let rows = engine.query(
                "SELECT active_incarnation, resolved FROM edge_handoffs WHERE edge_id = ?1",
                &[SqlValue::Text(edge.clone())],
            )?;
            let Some(row) = rows.first() else {
                return Err(StoreError::UnknownEdgeHandoff);
            };
            let [active, resolved] = row.as_slice() else {
                return Err(StoreError::Corruption("edge handoff shape".into()));
            };
            if expect_u64(resolved, "resolved")? != 0
                || expect_u128(active, "active incarnation")? != active_incarnation
            {
                return Err(StoreError::UnknownEdgeHandoff);
            }
            engine.execute(
                "UPDATE edge_handoffs SET resolved = 1 WHERE edge_id = ?1",
                &[SqlValue::Text(edge.clone())],
            )?;
            // Fence advance in the SAME transaction: the handoff is not
            // resolved unless the edge is fenced at the new incarnation.
            engine.execute(
                "INSERT OR REPLACE INTO edge_incarnation_fences (edge_id, incarnation) \
                 VALUES (?1, ?2)",
                &[
                    SqlValue::Text(edge),
                    SqlValue::Blob(u128_blob(active_incarnation)),
                ],
            )?;
            Ok(())
        })
    }

    fn active_edge_handoff(&mut self, edge_id: &str) -> Result<Option<EdgeHandoffRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT active_incarnation, predecessor_incarnation, begun_seq \
             FROM edge_handoffs WHERE edge_id = ?1 AND resolved = 0",
            &[SqlValue::Text(edge_id.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [active, predecessor, begun] = row.as_slice() else {
            return Err(StoreError::Corruption("edge handoff shape".into()));
        };
        Ok(Some(EdgeHandoffRow {
            active_incarnation: expect_u128(active, "active incarnation")?,
            predecessor_incarnation: expect_u128(predecessor, "predecessor incarnation")?,
            begun_seq: expect_u64(begun, "begun_seq")?,
        }))
    }

    fn append_trust_evaluation(
        &mut self,
        authority: &TypedDigest,
        action: &TypedDigest,
        row: &TrustEvaluationRow,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let action = digest_key(action);
        let row = row.clone();
        let evaluated = to_seq(row.evaluated_seq, "evaluated_seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let stored = engine.query(
                "SELECT MAX(version) FROM action_trust_evaluations WHERE action_key = ?1",
                &[SqlValue::Text(action.clone())],
            )?;
            if let Some(SqlValue::Int(max)) = stored.first().and_then(|r| r.first())
                && u64::from(row.version) <= u64::try_from(*max).unwrap_or(0)
            {
                return Err(StoreError::NonMonotonicTrustEvaluation);
            }
            engine.execute(
                "INSERT INTO action_trust_evaluations \
                 (action_key, version, state, reason, evaluated_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(action),
                    SqlValue::Int(i64::from(row.version)),
                    SqlValue::Text(row.state),
                    SqlValue::Text(row.reason),
                    SqlValue::Int(evaluated),
                ],
            )?;
            Ok(())
        })
    }

    fn latest_trust_evaluation(
        &mut self,
        action: &TypedDigest,
    ) -> Result<Option<TrustEvaluationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT version, state, reason, evaluated_seq FROM action_trust_evaluations \
             WHERE action_key = ?1 ORDER BY version DESC LIMIT 1",
            &[SqlValue::Text(digest_key(action))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [version, state, reason, evaluated] = row.as_slice() else {
            return Err(StoreError::Corruption("trust evaluation shape".into()));
        };
        Ok(Some(TrustEvaluationRow {
            version: u32::try_from(expect_u64(version, "version")?)
                .map_err(|_| StoreError::Corruption("version out of range".into()))?,
            state: expect_text(state, "state")?,
            reason: expect_text(reason, "reason")?,
            evaluated_seq: expect_u64(evaluated, "evaluated_seq")?,
        }))
    }

    fn create_operation(
        &mut self,
        authority: &TypedDigest,
        id: u128,
        kind: &str,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let kind = kind.to_owned();
        let state = state.to_owned();
        let seq = to_seq(seq, "seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let existing = engine.query(
                "SELECT id_hex FROM operations WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            if !existing.is_empty() {
                return Err(StoreError::DuplicateOperation);
            }
            engine.execute(
                "INSERT INTO operations (id_hex, id, kind, state, updated_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(kind),
                    SqlValue::Text(state),
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn update_operation_state(
        &mut self,
        id: u128,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError> {
        let state = state.to_owned();
        let seq = to_seq(seq, "seq")?;
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE operations SET state = ?1, updated_seq = ?2 WHERE id_hex = ?3",
                &[
                    SqlValue::Text(state),
                    SqlValue::Int(seq),
                    SqlValue::Text(u128_hex(id)),
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::UnknownOperation);
            }
            Ok(())
        })
    }

    fn operation_state(&mut self, id: u128) -> Result<Option<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT state FROM operations WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(id))],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(expect_text(v, "operation state")?)),
        }
    }

    fn register_edge_subscriber(
        &mut self,
        edge_id: &str,
        subscriber: &str,
        registered_seq: u64,
    ) -> Result<(), StoreError> {
        let edge = edge_id.to_owned();
        let subscriber = subscriber.to_owned();
        let seq = to_seq(registered_seq, "registered_seq")?;
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO edge_subscribers (edge_id, subscriber, registered_seq) \
                 VALUES (?1, ?2, ?3)",
                &[
                    SqlValue::Text(edge),
                    SqlValue::Text(subscriber),
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn remove_edge_subscriber(
        &mut self,
        edge_id: &str,
        subscriber: &str,
    ) -> Result<bool, StoreError> {
        let edge = edge_id.to_owned();
        let subscriber = subscriber.to_owned();
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "DELETE FROM edge_subscribers WHERE edge_id = ?1 AND subscriber = ?2",
                &[SqlValue::Text(edge), SqlValue::Text(subscriber)],
            )?;
            Ok(changed > 0)
        })
    }

    fn list_edge_subscribers(&mut self, edge_id: &str) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT subscriber FROM edge_subscribers WHERE edge_id = ?1 ORDER BY subscriber",
            &[SqlValue::Text(edge_id.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                expect_text(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("subscriber shape".into()))?,
                    "subscriber",
                )
            })
            .collect()
    }

    fn record_manifest(
        &mut self,
        manifest: &TypedDigest,
        kind: &str,
        entry_count: u64,
    ) -> Result<(), StoreError> {
        self.intern(manifest.domain);
        let key = digest_key(manifest);
        let [algo, domain, bytes] = SqlMetadataStore::<E>::digest_params(manifest);
        let kind = kind.to_owned();
        let count = to_seq(entry_count, "entry_count")?;
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT kind, entry_count FROM manifests WHERE key = ?1",
                &[SqlValue::Text(key.clone())],
            )?;
            if let Some(row) = existing.first() {
                let [stored_kind, stored_count] = row.as_slice() else {
                    return Err(StoreError::Corruption("manifest row shape".into()));
                };
                if expect_text(stored_kind, "manifest kind")? == kind
                    && expect_u64(stored_count, "entry_count")? == entry_count
                {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::ManifestDivergence);
            }
            engine.execute(
                "INSERT INTO manifests (key, algo, domain, bytes, kind, entry_count) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    SqlValue::Text(key),
                    algo,
                    domain,
                    bytes,
                    SqlValue::Text(kind),
                    SqlValue::Int(count),
                ],
            )?;
            Ok(())
        })
    }

    fn manifest_meta(
        &mut self,
        manifest: &TypedDigest,
    ) -> Result<Option<(String, u64)>, StoreError> {
        let rows = self.engine.query(
            "SELECT kind, entry_count FROM manifests WHERE key = ?1",
            &[SqlValue::Text(digest_key(manifest))],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [kind, count] = row.as_slice() else {
            return Err(StoreError::Corruption("manifest row shape".into()));
        };
        Ok(Some((
            expect_text(kind, "manifest kind")?,
            expect_u64(count, "entry_count")?,
        )))
    }

    fn record_worker_session(
        &mut self,
        worker: &str,
        incarnation: u128,
        started_seq: u64,
    ) -> Result<(), StoreError> {
        let worker = worker.to_owned();
        let started = to_seq(started_seq, "started_seq")?;
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT incarnation FROM worker_sessions WHERE worker = ?1 AND started_seq = ?2",
                &[SqlValue::Text(worker.clone()), SqlValue::Int(started)],
            )?;
            if let Some(row) = existing.first() {
                let stored = expect_u128(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("worker session shape".into()))?,
                    "session incarnation",
                )?;
                if stored == incarnation {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("worker_sessions".into()));
            }
            engine.execute(
                "INSERT INTO worker_sessions (worker, incarnation, started_seq, ended_seq) \
                 VALUES (?1, ?2, ?3, NULL)",
                &[
                    SqlValue::Text(worker),
                    SqlValue::Blob(u128_blob(incarnation)),
                    SqlValue::Int(started),
                ],
            )?;
            Ok(())
        })
    }

    fn end_worker_session(
        &mut self,
        worker: &str,
        started_seq: u64,
        ended_seq: u64,
    ) -> Result<bool, StoreError> {
        let worker = worker.to_owned();
        let started = to_seq(started_seq, "started_seq")?;
        let ended = to_seq(ended_seq, "ended_seq")?;
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE worker_sessions SET ended_seq = ?1 \
                 WHERE worker = ?2 AND started_seq = ?3 AND ended_seq IS NULL",
                &[
                    SqlValue::Int(ended),
                    SqlValue::Text(worker),
                    SqlValue::Int(started),
                ],
            )?;
            Ok(changed > 0)
        })
    }

    fn record_worker_capability(
        &mut self,
        worker: &str,
        capability: &str,
    ) -> Result<(), StoreError> {
        let worker = worker.to_owned();
        let capability = capability.to_owned();
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO worker_capabilities (worker, capability) \
                 VALUES (?1, ?2)",
                &[SqlValue::Text(worker), SqlValue::Text(capability)],
            )?;
            Ok(())
        })
    }

    fn list_worker_capabilities(&mut self, worker: &str) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT capability FROM worker_capabilities WHERE worker = ?1 ORDER BY capability",
            &[SqlValue::Text(worker.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                expect_text(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("capability shape".into()))?,
                    "capability",
                )
            })
            .collect()
    }

    fn record_worker_health_sample(
        &mut self,
        worker: &str,
        seq: u64,
        healthy: bool,
        detail: &str,
    ) -> Result<(), StoreError> {
        let worker = worker.to_owned();
        let seq = to_seq(seq, "seq")?;
        let detail = detail.to_owned();
        let healthy_int = i64::from(healthy);
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT healthy, detail FROM worker_health_samples \
                 WHERE worker = ?1 AND seq = ?2",
                &[SqlValue::Text(worker.clone()), SqlValue::Int(seq)],
            )?;
            if let Some(row) = existing.first() {
                let [stored_healthy, stored_detail] = row.as_slice() else {
                    return Err(StoreError::Corruption("health sample shape".into()));
                };
                if expect_u64(stored_healthy, "healthy")? == u64::from(healthy)
                    && expect_text(stored_detail, "detail")? == detail
                {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("worker_health_samples".into()));
            }
            engine.execute(
                "INSERT INTO worker_health_samples (worker, seq, healthy, detail) \
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(worker),
                    SqlValue::Int(seq),
                    SqlValue::Int(healthy_int),
                    SqlValue::Text(detail),
                ],
            )?;
            Ok(())
        })
    }

    fn record_decision_receipt(
        &mut self,
        kind: &str,
        subject: &str,
        seq: u64,
        decision: &str,
        reason: &str,
    ) -> Result<(), StoreError> {
        if matches!(
            kind,
            INCIDENT_KIND | RELEASE_KIND | crate::materialization::REPAIR_RECEIPT_KIND
        ) {
            return Err(StoreError::QuarantineRequiresRepair);
        }
        let kind = kind.to_owned();
        let subject = subject.to_owned();
        let seq = to_seq(seq, "seq")?;
        let decision = decision.to_owned();
        let reason = reason.to_owned();
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT decision, reason FROM decision_receipts \
                 WHERE kind = ?1 AND subject = ?2 AND seq = ?3",
                &[
                    SqlValue::Text(kind.clone()),
                    SqlValue::Text(subject.clone()),
                    SqlValue::Int(seq),
                ],
            )?;
            if let Some(row) = existing.first() {
                let [stored_decision, stored_reason] = row.as_slice() else {
                    return Err(StoreError::Corruption("decision receipt shape".into()));
                };
                if expect_text(stored_decision, "decision")? == decision
                    && expect_text(stored_reason, "reason")? == reason
                {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("decision_receipts".into()));
            }
            engine.execute(
                "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(kind),
                    SqlValue::Text(subject),
                    SqlValue::Int(seq),
                    SqlValue::Text(decision),
                    SqlValue::Text(reason),
                ],
            )?;
            Ok(())
        })
    }

    fn add_provenance_edge(
        &mut self,
        from: &TypedDigest,
        to: &TypedDigest,
        kind: &str,
    ) -> Result<(), StoreError> {
        let from = digest_key(from);
        let to = digest_key(to);
        let kind = kind.to_owned();
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO provenance_edges (from_key, to_key, kind) \
                 VALUES (?1, ?2, ?3)",
                &[
                    SqlValue::Text(from),
                    SqlValue::Text(to),
                    SqlValue::Text(kind),
                ],
            )?;
            Ok(())
        })
    }

    fn record_determinism_audit(
        &mut self,
        action: &TypedDigest,
        attempt: u128,
        seq: u64,
        verdict: &str,
    ) -> Result<(), StoreError> {
        let action = digest_key(action);
        let seq = to_seq(seq, "seq")?;
        let verdict = verdict.to_owned();
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT verdict FROM determinism_audits \
                 WHERE action_key = ?1 AND attempt_hex = ?2 AND seq = ?3",
                &[
                    SqlValue::Text(action.clone()),
                    SqlValue::Text(u128_hex(attempt)),
                    SqlValue::Int(seq),
                ],
            )?;
            if let Some(row) = existing.first() {
                let stored = expect_text(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("determinism audit shape".into()))?,
                    "verdict",
                )?;
                if stored == verdict {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("determinism_audits".into()));
            }
            engine.execute(
                "INSERT INTO determinism_audits (action_key, attempt_hex, seq, verdict) \
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(action),
                    SqlValue::Text(u128_hex(attempt)),
                    SqlValue::Int(seq),
                    SqlValue::Text(verdict),
                ],
            )?;
            Ok(())
        })
    }

    fn create_materialization(
        &mut self,
        id: u128,
        root: &TypedDigest,
        dest_path: &str,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError> {
        let root = digest_key(root);
        let dest = dest_path.to_owned();
        let state = state.to_owned();
        let seq = to_seq(seq, "seq")?;
        self.in_txn(move |engine| {
            let existing = engine.query(
                "SELECT root_key, dest_path FROM materialization_records WHERE id_hex = ?1",
                &[SqlValue::Text(u128_hex(id))],
            )?;
            if let Some(row) = existing.first() {
                let [stored_root, stored_dest] = row.as_slice() else {
                    return Err(StoreError::Corruption("materialization shape".into()));
                };
                if expect_text(stored_root, "root_key")? == root
                    && expect_text(stored_dest, "dest_path")? == dest
                {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("materialization_records".into()));
            }
            engine.execute(
                "INSERT INTO materialization_records \
                 (id_hex, id, root_key, dest_path, state, updated_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    SqlValue::Text(u128_hex(id)),
                    SqlValue::Blob(u128_blob(id)),
                    SqlValue::Text(root),
                    SqlValue::Text(dest),
                    SqlValue::Text(state),
                    SqlValue::Int(seq),
                ],
            )?;
            Ok(())
        })
    }

    fn update_materialization_state(
        &mut self,
        id: u128,
        state: &str,
        seq: u64,
    ) -> Result<(), StoreError> {
        let state = state.to_owned();
        let seq = to_seq(seq, "seq")?;
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE materialization_records SET state = ?1, updated_seq = ?2 \
                 WHERE id_hex = ?3",
                &[
                    SqlValue::Text(state),
                    SqlValue::Int(seq),
                    SqlValue::Text(u128_hex(id)),
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::UnknownMaterialization);
            }
            Ok(())
        })
    }

    fn materialization_state(&mut self, id: u128) -> Result<Option<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT state FROM materialization_records WHERE id_hex = ?1",
            &[SqlValue::Text(u128_hex(id))],
        )?;
        match rows.first().and_then(|r| r.first()) {
            None => Ok(None),
            Some(v) => Ok(Some(expect_text(v, "materialization state")?)),
        }
    }

    fn put_serving_record(
        &mut self,
        authority: &TypedDigest,
        action_key: &str,
        disposition: &str,
        state_revision: u64,
        validity: &ServingValidity,
        blocking: &[(QuarantineScope, String)],
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let action_key = action_key.to_owned();
        let disposition = disposition.to_owned();
        let revision = to_seq(state_revision, "state_revision")?;
        let evaluated_at = validity.evaluated_at_unix_micros;
        let max_age = validity
            .maximum_age_micros
            .map(|v| to_seq(v, "max_age_micros"))
            .transpose()?;
        let uncertainty = to_seq(
            validity.clock_uncertainty_micros,
            "clock_uncertainty_micros",
        )?;
        let epoch = to_seq(validity.coordinator_clock_epoch, "clock_epoch")?;
        let blocking: Vec<(String, String)> = blocking
            .iter()
            .map(|(scope, subject)| (scope.as_str().to_owned(), subject.clone()))
            .collect();
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let stored = engine.query(
                "SELECT state_revision, disposition FROM action_serving_states WHERE action_key = ?1",
                &[SqlValue::Text(action_key.clone())],
            )?;
            let stored_revision = match stored.first().and_then(|r| r.first()) {
                None => None,
                Some(v) => Some(expect_u64(v, "state_revision")?),
            };
            // Legacy rows are revision 0; H040 records start at 1.
            if state_revision == 0 || stored_revision.is_some_and(|s| state_revision <= s) {
                return Err(StoreError::StaleServingRevision);
            }
            if let Some(row) = stored.first() {
                let [_, current] = row.as_slice() else {
                    return Err(StoreError::Corruption("serving revision row shape".into()));
                };
                Self::require_quarantine_preserved(&expect_text(current, "disposition")?, &disposition)?;
            }
            // The named reference is the action's durable association with
            // a quarantined location or logical object. Once omitted, the
            // serving gate cannot rediscover that dependency from an action
            // quarantine row. Check inside this write transaction so a
            // newer renewal, including one based on stale state, cannot
            // discard any existing blocker without explicit incident repair.
            let existing_blocking = engine.query(
                "SELECT scope, subject FROM serving_blocking_quarantines WHERE action_key = ?1",
                &[SqlValue::Text(action_key.clone())],
            )?;
            for row in &existing_blocking {
                let [scope, subject] = row.as_slice() else {
                    return Err(StoreError::Corruption("blocking reference shape".into()));
                };
                let reference = (
                    expect_text(scope, "scope")?,
                    expect_text(subject, "subject")?,
                );
                if !blocking.contains(&reference) {
                    return Err(StoreError::QuarantineRequiresRepair);
                }
            }
            // Every NAMED blocking quarantine must exist (references are
            // the authority; dangling ones are refused at write).
            for (scope, subject) in &blocking {
                let exists = engine.query(
                    "SELECT scope FROM quarantines WHERE scope = ?1 AND subject = ?2",
                    &[
                        SqlValue::Text(scope.clone()),
                        SqlValue::Text(subject.clone()),
                    ],
                )?;
                if exists.is_empty() {
                    return Err(StoreError::UnknownQuarantineReference);
                }
            }
            engine.execute(
                "INSERT OR REPLACE INTO action_serving_states \
                 (action_key, disposition, version, state_revision, authority_key, \
                  evaluated_at_micros, max_age_micros, clock_uncertainty_micros, clock_epoch) \
                 VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlValue::Text(action_key.clone()),
                    SqlValue::Text(disposition),
                    SqlValue::Int(revision),
                    SqlValue::Text(digest_key(&authority)),
                    SqlValue::Int(evaluated_at),
                    max_age.map_or(SqlValue::Null, SqlValue::Int),
                    SqlValue::Int(uncertainty),
                    SqlValue::Int(epoch),
                ],
            )?;
            // Replace the reference set atomically with the row.
            engine.execute(
                "DELETE FROM serving_blocking_quarantines WHERE action_key = ?1",
                &[SqlValue::Text(action_key.clone())],
            )?;
            for (scope, subject) in &blocking {
                engine.execute(
                    "INSERT OR IGNORE INTO serving_blocking_quarantines \
                     (action_key, scope, subject) VALUES (?1, ?2, ?3)",
                    &[
                        SqlValue::Text(action_key.clone()),
                        SqlValue::Text(scope.clone()),
                        SqlValue::Text(subject.clone()),
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn serving_record(&mut self, action_key: &str) -> Result<Option<ServingRecordRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT disposition, state_revision, authority_key, evaluated_at_micros, \
             max_age_micros, clock_uncertainty_micros, clock_epoch \
             FROM action_serving_states WHERE action_key = ?1",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [
            disposition,
            revision,
            authority_key,
            evaluated_at,
            max_age,
            uncertainty,
            epoch,
        ] = row.as_slice()
        else {
            return Err(StoreError::Corruption("serving record shape".into()));
        };
        let evaluated_at = match evaluated_at {
            SqlValue::Int(v) => *v,
            _ => return Err(StoreError::Corruption("evaluated_at_micros shape".into())),
        };
        let max_age = match max_age {
            SqlValue::Null => None,
            SqlValue::Int(_) => Some(expect_u64(max_age, "max_age_micros")?),
            _ => return Err(StoreError::Corruption("max_age_micros shape".into())),
        };
        let blocking_rows = self.engine.query(
            "SELECT scope, subject FROM serving_blocking_quarantines \
             WHERE action_key = ?1 ORDER BY scope, subject",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        let blocking = blocking_rows
            .iter()
            .map(|row| {
                let [scope, subject] = row.as_slice() else {
                    return Err(StoreError::Corruption("blocking reference shape".into()));
                };
                Ok((
                    expect_text(scope, "scope")?,
                    expect_text(subject, "subject")?,
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(Some(ServingRecordRow {
            disposition: expect_text(disposition, "disposition")?,
            state_revision: expect_u64(revision, "state_revision")?,
            authority_key: expect_text(authority_key, "authority_key")?,
            validity: ServingValidity {
                evaluated_at_unix_micros: evaluated_at,
                maximum_age_micros: max_age,
                clock_uncertainty_micros: expect_u64(uncertainty, "clock_uncertainty_micros")?,
                coordinator_clock_epoch: expect_u64(epoch, "clock_epoch")?,
            },
            blocking,
        }))
    }

    fn record_release_verdict(&mut self, verdict: &ReleaseVerdict) -> Result<(), StoreError> {
        let replayed = to_seq(verdict.replayed, "replayed")?;
        let explained = to_seq(verdict.explained, "explained")?;
        let uncertainty = to_seq(
            verdict.validity.clock_uncertainty_micros,
            "clock_uncertainty_micros",
        )?;
        let epoch = to_seq(verdict.validity.coordinator_clock_epoch, "clock_epoch")?;
        let max_age = match verdict.validity.maximum_age_micros {
            None => SqlValue::Null,
            Some(age) => SqlValue::Int(to_seq(age, "max_age_micros")?),
        };
        let build = verdict.build.clone();
        let corpus = verdict.corpus.clone();
        let evaluated_at = verdict.validity.evaluated_at_unix_micros;
        // Delete-then-insert rather than an upsert: `ON CONFLICT ... DO
        // UPDATE` appears nowhere else in this store, because the A002
        // differential lanes require every statement to mean the same
        // thing on each engine, and the upsert form is the one most
        // likely to diverge. The pair is atomic inside the transaction,
        // so no reader can observe the gap.
        self.in_txn(move |engine| {
            engine.execute(
                "DELETE FROM release_verdicts WHERE build = ?1",
                &[SqlValue::Text(build.clone())],
            )?;
            engine.execute(
                "INSERT INTO release_verdicts (build, corpus, replayed, explained, \
                 evaluated_at_micros, max_age_micros, clock_uncertainty_micros, clock_epoch) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlValue::Text(build),
                    SqlValue::Text(corpus),
                    SqlValue::Int(replayed),
                    SqlValue::Int(explained),
                    SqlValue::Int(evaluated_at),
                    max_age,
                    SqlValue::Int(uncertainty),
                    SqlValue::Int(epoch),
                ],
            )?;
            Ok(())
        })
    }

    fn release_verdict(&mut self, build: &str) -> Result<Option<ReleaseVerdict>, StoreError> {
        let rows = self.engine.query(
            "SELECT corpus, replayed, explained, evaluated_at_micros, max_age_micros, \
             clock_uncertainty_micros, clock_epoch FROM release_verdicts WHERE build = ?1",
            &[SqlValue::Text(build.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let [
            corpus,
            replayed,
            explained,
            evaluated_at,
            max_age,
            uncertainty,
            epoch,
        ] = row.as_slice()
        else {
            return Err(StoreError::Corruption("release verdict shape".into()));
        };
        let evaluated_at = match evaluated_at {
            SqlValue::Int(v) => *v,
            _ => return Err(StoreError::Corruption("evaluated_at_micros shape".into())),
        };
        let maximum_age_micros = match max_age {
            SqlValue::Null => None,
            SqlValue::Int(_) => Some(expect_u64(max_age, "max_age_micros")?),
            _ => return Err(StoreError::Corruption("max_age_micros shape".into())),
        };
        Ok(Some(ReleaseVerdict {
            build: build.to_owned(),
            corpus: expect_text(corpus, "corpus")?,
            replayed: expect_u64(replayed, "replayed")?,
            explained: expect_u64(explained, "explained")?,
            validity: ServingValidity {
                evaluated_at_unix_micros: evaluated_at,
                maximum_age_micros,
                clock_uncertainty_micros: expect_u64(uncertainty, "clock_uncertainty_micros")?,
                coordinator_clock_epoch: expect_u64(epoch, "clock_epoch")?,
            },
        }))
    }

    fn record_divergence_incident(
        &mut self,
        authority: &TypedDigest,
        row: &DivergenceIncidentRow,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let row = row.clone();
        let seq = to_seq(row.seq, "seq")?;
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let existing = engine.query(
                "SELECT class, committed_manifest_key, candidate_manifest_key, \
                 candidate_evidence_key, candidate_pin_hex, generation_hex, attempt_hex, \
                 detail FROM divergence_incidents WHERE action_key = ?1 AND seq = ?2",
                &[SqlValue::Text(row.action_key.clone()), SqlValue::Int(seq)],
            )?;
            if let Some(stored) = existing.first() {
                let same = stored.len() == 8
                    && expect_text(&stored[0], "class")? == row.class
                    && expect_text(&stored[1], "committed_manifest_key")?
                        == row.committed_manifest_key
                    && expect_text(&stored[2], "candidate_manifest_key")?
                        == row.candidate_manifest_key
                    && expect_text(&stored[3], "candidate_evidence_key")?
                        == row.candidate_evidence_key
                    && expect_text(&stored[4], "candidate_pin_hex")? == row.candidate_pin_hex
                    && expect_text(&stored[5], "generation_hex")? == row.generation_hex
                    && expect_text(&stored[6], "attempt_hex")? == row.attempt_hex
                    && expect_text(&stored[7], "detail")? == row.detail;
                if same {
                    return Ok(()); // idempotent
                }
                return Err(StoreError::AppendConflict("divergence_incidents".into()));
            }
            engine.execute(
                "INSERT INTO divergence_incidents (action_key, seq, class, \
                 committed_manifest_key, candidate_manifest_key, candidate_evidence_key, \
                 candidate_pin_hex, generation_hex, attempt_hex, detail) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                &[
                    SqlValue::Text(row.action_key),
                    SqlValue::Int(seq),
                    SqlValue::Text(row.class),
                    SqlValue::Text(row.committed_manifest_key),
                    SqlValue::Text(row.candidate_manifest_key),
                    SqlValue::Text(row.candidate_evidence_key),
                    SqlValue::Text(row.candidate_pin_hex),
                    SqlValue::Text(row.generation_hex),
                    SqlValue::Text(row.attempt_hex),
                    SqlValue::Text(row.detail),
                ],
            )?;
            Ok(())
        })
    }

    fn list_divergence_incidents(
        &mut self,
        action_key: &str,
    ) -> Result<Vec<DivergenceIncidentRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT seq, class, committed_manifest_key, candidate_manifest_key, \
             candidate_evidence_key, candidate_pin_hex, generation_hex, attempt_hex, detail \
             FROM divergence_incidents WHERE action_key = ?1 ORDER BY seq",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                let [
                    seq,
                    class,
                    committed,
                    candidate,
                    evidence,
                    pin,
                    generation,
                    attempt,
                    detail,
                ] = row.as_slice()
                else {
                    return Err(StoreError::Corruption("divergence incident shape".into()));
                };
                Ok(DivergenceIncidentRow {
                    action_key: action_key.to_owned(),
                    seq: expect_u64(seq, "seq")?,
                    class: expect_text(class, "class")?,
                    committed_manifest_key: expect_text(committed, "committed_manifest_key")?,
                    candidate_manifest_key: expect_text(candidate, "candidate_manifest_key")?,
                    candidate_evidence_key: expect_text(evidence, "candidate_evidence_key")?,
                    candidate_pin_hex: expect_text(pin, "candidate_pin_hex")?,
                    generation_hex: expect_text(generation, "generation_hex")?,
                    attempt_hex: expect_text(attempt, "attempt_hex")?,
                    detail: expect_text(detail, "detail")?,
                })
            })
            .collect()
    }

    fn record_adoption_edge(
        &mut self,
        authority: &TypedDigest,
        producer_action_key: &str,
        role: &str,
        virtual_path: &[u8],
        from_object_key: &str,
        to_object_key: &str,
    ) -> Result<(), StoreError> {
        let authority = authority.clone();
        let producer = producer_action_key.to_owned();
        let role = role.to_owned();
        let path = virtual_path.to_vec();
        let from = from_object_key.to_owned();
        let to = to_object_key.to_owned();
        self.in_txn(move |engine| {
            SqlMetadataStore::<E>::require_active(engine, &authority)?;
            let existing = engine.query(
                "SELECT to_object_key FROM adoption_edges \
                 WHERE producer_action_key = ?1 AND role = ?2 AND virtual_path = ?3 \
                 AND from_object_key = ?4",
                &[
                    SqlValue::Text(producer.clone()),
                    SqlValue::Text(role.clone()),
                    SqlValue::Blob(path.clone()),
                    SqlValue::Text(from.clone()),
                ],
            )?;
            if let Some(row) = existing.first() {
                let [existing_to] = row.as_slice() else {
                    return Err(StoreError::Corruption("adoption edge shape".into()));
                };
                // Idempotent re-record; a rewrite to a DIFFERENT target
                // is a typed refusal — edges are never patched.
                return if expect_text(existing_to, "adoption target")? == to {
                    Ok(())
                } else {
                    Err(StoreError::AdoptionEdgeConflict)
                };
            }
            engine.execute(
                "INSERT INTO adoption_edges (producer_action_key, role, virtual_path, \
                 from_object_key, to_object_key) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlValue::Text(producer),
                    SqlValue::Text(role),
                    SqlValue::Blob(path),
                    SqlValue::Text(from),
                    SqlValue::Text(to),
                ],
            )?;
            Ok(())
        })
    }

    fn has_adoption_edge(
        &mut self,
        producer_action_key: &str,
        role: &str,
        virtual_path: &[u8],
        from_object_key: &str,
        to_object_key: &str,
    ) -> Result<bool, StoreError> {
        let rows = self.engine.query(
            "SELECT producer_action_key FROM adoption_edges \
             WHERE producer_action_key = ?1 AND role = ?2 AND virtual_path = ?3 \
             AND from_object_key = ?4 AND to_object_key = ?5 LIMIT 1",
            &[
                SqlValue::Text(producer_action_key.to_owned()),
                SqlValue::Text(role.to_owned()),
                SqlValue::Blob(virtual_path.to_vec()),
                SqlValue::Text(from_object_key.to_owned()),
                SqlValue::Text(to_object_key.to_owned()),
            ],
        )?;
        Ok(!rows.is_empty())
    }

    fn list_provisional_ancestors(
        &mut self,
        consumer_action_key: &str,
    ) -> Result<Vec<ProvisionalAncestorRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT producer_action_key, role, virtual_path, object_key, adopted \
             FROM provisional_ancestry WHERE consumer_action_key = ?1 \
             ORDER BY producer_action_key, role, virtual_path",
            &[SqlValue::Text(consumer_action_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                let [producer, role, path, object, adopted] = row.as_slice() else {
                    return Err(StoreError::Corruption("provisional ancestry shape".into()));
                };
                let SqlValue::Blob(path) = path else {
                    return Err(StoreError::Corruption("ancestry path shape".into()));
                };
                Ok(ProvisionalAncestorRow {
                    producer_action_key: expect_text(producer, "ancestry producer")?,
                    role: expect_text(role, "ancestry role")?,
                    virtual_path: path.clone(),
                    object_key: expect_text(object, "ancestry object")?,
                    adopted: expect_u64(adopted, "ancestry adopted")? != 0,
                })
            })
            .collect()
    }

    fn provisional_pin_row(
        &mut self,
        pin_key: &str,
    ) -> Result<Option<ProvisionalPinRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT pin_key, authority_key, action_key, generation_hex, attempt_hex, \
             lease_hex, role, virtual_path, obj_algo, obj_domain, obj_bytes, object_key, \
             protective_pin_hex, renewal_seq, adopted_object_key, invalidated_reason, \
             released, toolchain_contract_key, event_contract_key \
             FROM provisional_pins WHERE pin_key = ?1",
            &[SqlValue::Text(pin_key.to_owned())],
        )?;
        rows.first()
            .map(|row| self.map_provisional_pin_row(row))
            .transpose()
    }

    fn insert_provisional_pin(&mut self, pin: &ProvisionalPinInsert) -> Result<(), StoreError> {
        let row = pin.clone();
        // R121: intern the object's domain so later reads in THIS process
        // can restore the typed digest fail-closed.
        self.intern(row.object.domain);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT INTO provisional_pins (pin_key, authority_key, action_key, \
                 generation_hex, attempt_hex, lease_hex, role, virtual_path, obj_algo, \
                 obj_domain, obj_bytes, object_key, protective_pin_hex, renewal_seq, \
                 adopted_object_key, invalidated_reason, released, \
                 toolchain_contract_key, event_contract_key) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, \
                 NULL, NULL, 0, ?14, ?15)",
                &[
                    SqlValue::Text(row.pin_key.clone()),
                    SqlValue::Text(row.authority_key.clone()),
                    SqlValue::Text(row.action_key.clone()),
                    SqlValue::Text(u128_hex(row.generation)),
                    SqlValue::Text(u128_hex(row.attempt)),
                    SqlValue::Text(u128_hex(row.lease)),
                    SqlValue::Int(row.role_tag),
                    SqlValue::Blob(row.virtual_path.clone()),
                    SqlValue::Text(algo_tag(row.object.algorithm).to_owned()),
                    SqlValue::Text(row.object.domain.to_owned()),
                    SqlValue::Blob(row.object.bytes.to_vec()),
                    SqlValue::Text(digest_key(&row.object)),
                    SqlValue::Text(u128_hex(row.protective_pin_id)),
                    SqlValue::Text(row.toolchain_contract_key.clone()),
                    SqlValue::Text(row.event_contract_key.clone()),
                ],
            )?;
            // The GC-protective twin in `pins` (H010 semantics): same
            // transaction, so the registry row and the protection root are
            // born together.
            engine.execute(
                "INSERT INTO pins (id_hex, id, root_key, owner, class, expires_at_seq, \
                 released, evidence, renewal_seq, durable, reason) \
                 VALUES (?1, ?2, ?3, 'coordinator', 'provisional-metadata', NULL, 0, \
                 NULL, 0, 1, ?4)",
                &[
                    SqlValue::Text(u128_hex(row.protective_pin_id)),
                    SqlValue::Blob(row.protective_pin_id.to_be_bytes().to_vec()),
                    SqlValue::Text(digest_key(&row.object)),
                    SqlValue::Text(row.reason),
                ],
            )?;
            // M017: the materialized transitive ancestor closure is born
            // in the SAME transaction as the pin — a tear can never leave
            // a prepared descendant without its recorded lineage.
            for (ancestor_key, min_hops) in &row.ancestor_pin_keys {
                engine.execute(
                    "INSERT OR IGNORE INTO provisional_pin_lineage \
                     (descendant_pin_key, ancestor_pin_key, min_hops) VALUES (?1, ?2, ?3)",
                    &[
                        SqlValue::Text(row.pin_key.clone()),
                        SqlValue::Text(ancestor_key.clone()),
                        SqlValue::Int(*min_hops as i64),
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn list_provisional_pin_ancestors(
        &mut self,
        descendant_pin_key: &str,
    ) -> Result<Vec<(String, u64)>, StoreError> {
        let rows = self.engine.query(
            "SELECT ancestor_pin_key, min_hops FROM provisional_pin_lineage \
             WHERE descendant_pin_key = ?1 ORDER BY ancestor_pin_key",
            &[SqlValue::Text(descendant_pin_key.to_owned())],
        )?;
        rows.into_iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Text(k), SqlValue::Int(h)] => {
                    Ok((k.clone(), u64::try_from(*h).unwrap_or(0)))
                }
                _ => Err(StoreError::Corruption("pin lineage ancestor shape".into())),
            })
            .collect()
    }

    fn provisional_pin_closure_depth(
        &mut self,
        descendant_pin_key: &str,
    ) -> Result<u64, StoreError> {
        let rows = self.engine.query(
            "SELECT COALESCE(MAX(min_hops), 0) FROM provisional_pin_lineage \
             WHERE descendant_pin_key = ?1",
            &[SqlValue::Text(descendant_pin_key.to_owned())],
        )?;
        match rows.first().map(Vec::as_slice) {
            Some([SqlValue::Int(h)]) => Ok(u64::try_from(*h).unwrap_or(0)),
            _ => Err(StoreError::Corruption("pin lineage depth shape".into())),
        }
    }

    fn list_provisional_pin_descendants(
        &mut self,
        ancestor_pin_key: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT descendant_pin_key FROM provisional_pin_lineage \
             WHERE ancestor_pin_key = ?1 ORDER BY descendant_pin_key",
            &[SqlValue::Text(ancestor_pin_key.to_owned())],
        )?;
        rows.into_iter()
            .map(|row| match row.first() {
                Some(SqlValue::Text(k)) => Ok(k.clone()),
                _ => Err(StoreError::Corruption(
                    "pin lineage descendant shape".into(),
                )),
            })
            .collect()
    }

    fn record_provisional_grant(
        &mut self,
        pin_key: &str,
        grantee_kind: &str,
        grantee_id: &str,
        granted_seq: u64,
    ) -> Result<(), StoreError> {
        let (pin_key, kind, id) = (
            pin_key.to_owned(),
            grantee_kind.to_owned(),
            grantee_id.to_owned(),
        );
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO provisional_pin_grants \
                 (pin_key, grantee_kind, grantee_id, granted_seq) VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(pin_key),
                    SqlValue::Text(kind),
                    SqlValue::Text(id),
                    SqlValue::Int(granted_seq as i64),
                ],
            )?;
            Ok(())
        })
    }

    fn list_provisional_grants(
        &mut self,
        pin_key: &str,
    ) -> Result<Vec<(String, String, u64)>, StoreError> {
        let rows = self.engine.query(
            "SELECT grantee_kind, grantee_id, granted_seq FROM provisional_pin_grants \
             WHERE pin_key = ?1 ORDER BY grantee_kind, grantee_id",
            &[SqlValue::Text(pin_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                let [kind, id, seq] = row.as_slice() else {
                    return Err(StoreError::Corruption("provisional grant shape".into()));
                };
                Ok((
                    expect_text(kind, "grant kind")?,
                    expect_text(id, "grant id")?,
                    expect_u64(seq, "grant seq")?,
                ))
            })
            .collect()
    }

    fn renew_provisional_pin(&mut self, pin_key: &str, renewal_seq: u64) -> Result<(), StoreError> {
        let pin_key = pin_key.to_owned();
        self.in_txn(move |engine| {
            let rows = engine.query(
                "SELECT renewal_seq, released FROM provisional_pins WHERE pin_key = ?1",
                &[SqlValue::Text(pin_key.clone())],
            )?;
            let Some(row) = rows.first() else {
                return Err(StoreError::UnknownPin);
            };
            let [stored, released] = row.as_slice() else {
                return Err(StoreError::Corruption("provisional renewal shape".into()));
            };
            if expect_u64(released, "released")? != 0 {
                return Err(StoreError::PinReleased);
            }
            if renewal_seq <= expect_u64(stored, "renewal")? {
                return Err(StoreError::NonMonotonicPinRenewal);
            }
            engine.execute(
                "UPDATE provisional_pins SET renewal_seq = ?1 WHERE pin_key = ?2",
                &[SqlValue::Int(renewal_seq as i64), SqlValue::Text(pin_key)],
            )?;
            Ok(())
        })
    }

    fn close_provisional_pin(
        &mut self,
        pin_key: &str,
        invalidation_reason: Option<&str>,
    ) -> Result<(), StoreError> {
        let pin_key = pin_key.to_owned();
        let reason = invalidation_reason.map(str::to_owned);
        self.in_txn(move |engine| {
            // Idempotent close; the protective pin is left for the caller
            // to release AFTER this commit (fail toward retention on tear).
            let changed = engine.execute(
                "UPDATE provisional_pins SET released = 1, invalidated_reason = \
                 COALESCE(?1, invalidated_reason) WHERE pin_key = ?2 AND released = 0",
                &[
                    reason.map(SqlValue::Text).unwrap_or(SqlValue::Null),
                    SqlValue::Text(pin_key.clone()),
                ],
            )?;
            if changed == 0
                && engine
                    .query(
                        "SELECT 1 FROM provisional_pins WHERE pin_key = ?1",
                        &[SqlValue::Text(pin_key)],
                    )?
                    .is_empty()
            {
                return Err(StoreError::UnknownPin);
            }
            Ok(())
        })
    }

    fn adopt_provisional_pin(
        &mut self,
        pin_key: &str,
        committed_object_key: &str,
    ) -> Result<(), StoreError> {
        let pin_key = pin_key.to_owned();
        let committed = committed_object_key.to_owned();
        self.in_txn(move |engine| {
            let changed = engine.execute(
                "UPDATE provisional_pins SET adopted_object_key = ?1 \
                 WHERE pin_key = ?2 AND adopted_object_key IS NULL",
                &[SqlValue::Text(committed), SqlValue::Text(pin_key.clone())],
            )?;
            if changed == 0
                && engine
                    .query(
                        "SELECT 1 FROM provisional_pins WHERE pin_key = ?1",
                        &[SqlValue::Text(pin_key)],
                    )?
                    .is_empty()
            {
                return Err(StoreError::UnknownPin);
            }
            Ok(())
        })
    }

    fn record_provisional_consumption(
        &mut self,
        consumption: &ProvisionalObligationInsert,
    ) -> Result<(), StoreError> {
        let row = consumption.clone();
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO provisional_obligations (consumer_worker, \
                 consumer_attempt_hex, pin_key, producer_action_key, \
                 producer_generation_hex, producer_attempt_hex, role, virtual_path, \
                 object_key, status, resolution_object_key, created_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', NULL, ?10)",
                &[
                    SqlValue::Text(row.consumer_worker),
                    SqlValue::Text(u128_hex(row.consumer_attempt)),
                    SqlValue::Text(row.pin_key),
                    SqlValue::Text(row.producer_action_key),
                    SqlValue::Text(u128_hex(row.producer_generation)),
                    SqlValue::Text(u128_hex(row.producer_attempt)),
                    SqlValue::Int(row.role_tag),
                    SqlValue::Blob(row.virtual_path),
                    SqlValue::Text(row.object_key),
                    SqlValue::Int(to_seq(row.created_seq, "consumption seq")?),
                ],
            )?;
            Ok(())
        })
    }

    fn list_open_provisional_obligations(
        &mut self,
        consumer_worker: &str,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT consumer_worker, consumer_attempt_hex, pin_key, producer_action_key, \
             producer_generation_hex, producer_attempt_hex, role, virtual_path, object_key, \
             status, resolution_object_key, created_seq FROM provisional_obligations \
             WHERE consumer_worker = ?1 AND consumer_attempt_hex = ?2 AND status != 'resolved' \
             ORDER BY status, pin_key",
            &[
                SqlValue::Text(consumer_worker.to_owned()),
                SqlValue::Text(consumer_attempt_hex.to_owned()),
            ],
        )?;
        rows.iter()
            .map(|row| {
                let [
                    worker,
                    attempt_hex,
                    pin,
                    action,
                    generation,
                    producer,
                    role,
                    path,
                    object,
                    status,
                    resolution,
                    created,
                ] = row.as_slice()
                else {
                    return Err(StoreError::Corruption("obligation row shape".into()));
                };
                Ok(ProvisionalObligationRow {
                    consumer_worker: expect_text(worker, "obligation worker")?,
                    consumer_attempt_hex: expect_text(attempt_hex, "obligation attempt")?,
                    pin_key: expect_text(pin, "obligation pin")?,
                    producer_action_key: expect_text(action, "obligation action")?,
                    producer_generation_hex: expect_text(generation, "obligation generation")?,
                    producer_attempt_hex: expect_text(producer, "obligation producer")?,
                    role_tag: match role {
                        SqlValue::Int(v) => *v,
                        _ => return Err(StoreError::Corruption("obligation role shape".into())),
                    },
                    virtual_path: match path {
                        SqlValue::Blob(b) => b.clone(),
                        _ => return Err(StoreError::Corruption("obligation path shape".into())),
                    },
                    object_key: expect_text(object, "obligation object")?,
                    status: expect_text(status, "obligation status")?,
                    resolution_object_key: expect_opt_text(resolution, "obligation resolution")?,
                    created_seq: expect_u64(created, "obligation seq")?,
                })
            })
            .collect()
    }

    fn resolve_provisional_obligations(
        &mut self,
        pin_key: &str,
        resolution_object_key: &str,
    ) -> Result<usize, StoreError> {
        let (pin_key, resolved) = (pin_key.to_owned(), resolution_object_key.to_owned());
        self.in_txn(move |engine| {
            engine.execute(
                "UPDATE provisional_obligations SET status = 'resolved', \
                 resolution_object_key = ?1 WHERE pin_key = ?2 AND status = 'open'",
                &[SqlValue::Text(resolved), SqlValue::Text(pin_key)],
            )
        })
    }

    fn cancel_provisional_obligations(&mut self, pin_key: &str) -> Result<usize, StoreError> {
        let pin_key = pin_key.to_owned();
        self.in_txn(move |engine| {
            engine.execute(
                "UPDATE provisional_obligations SET status = 'cancelled' \
                 WHERE pin_key = ?1 AND status = 'open'",
                &[SqlValue::Text(pin_key)],
            )
        })
    }

    fn record_served_consumer(
        &mut self,
        action_key: &str,
        consumer: &str,
    ) -> Result<(), StoreError> {
        let action_key = action_key.to_owned();
        let consumer = consumer.to_owned();
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO provenance_edges (from_key, to_key, kind) \
                 VALUES (?1, ?2, 'served-to')",
                &[SqlValue::Text(action_key), SqlValue::Text(consumer)],
            )?;
            Ok(())
        })
    }

    fn list_served_consumers(&mut self, action_key: &str) -> Result<Vec<String>, StoreError> {
        let rows = self.engine.query(
            "SELECT to_key FROM provenance_edges \
             WHERE from_key = ?1 AND kind = 'served-to' ORDER BY to_key",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| {
                expect_text(
                    row.first()
                        .ok_or_else(|| StoreError::Corruption("served consumer shape".into()))?,
                    "consumer",
                )
            })
            .collect()
    }

    fn differential_snapshot(&mut self) -> Result<Vec<String>, StoreError> {
        // Deterministic dump: every table, every column, ordered rows.
        const DUMPS: &[(&str, &str)] = &[
            (
                "schema_epochs",
                "SELECT version, applied_seq FROM schema_epochs ORDER BY version",
            ),
            (
                "coordinator_authorities",
                "SELECT key, algo, domain, bytes, cluster_id, incarnation, term, acquired_seq, \
                 released FROM coordinator_authorities ORDER BY key",
            ),
            (
                "action_entries",
                "SELECT key, algo, domain, bytes, key_epoch, projection_epoch \
                 FROM action_entries ORDER BY key",
            ),
            (
                "action_key_headers",
                "SELECT action_key, key_epoch, projection_epoch, action_class_tag \
                 FROM action_key_headers ORDER BY action_key",
            ),
            (
                "action_generations",
                "SELECT id_hex, id, action_key, authority_key, tombstoned, per_key_ordinal \
                 FROM action_generations ORDER BY id_hex",
            ),
            (
                "generation_high_water",
                "SELECT kind, value FROM generation_high_water ORDER BY kind",
            ),
            (
                "action_attempts",
                "SELECT id_hex, id, generation_hex, worker, seq, worker_boot_generation, \
                 worker_incarnation, execution_lease_hex FROM action_attempts \
                 ORDER BY id_hex",
            ),
            (
                "execution_leases",
                "SELECT id_hex, id, attempt_hex, renewal_seq, expires_at_seq, released \
                 FROM execution_leases ORDER BY id_hex",
            ),
            (
                "action_publications",
                "SELECT action_key, descriptor_algo, descriptor_domain, descriptor_bytes, \
                 manifest_algo, manifest_domain, manifest_bytes, winner_generation_hex, \
                 winner_attempt_hex, result_kind, pin_hex FROM action_publications \
                 ORDER BY action_key",
            ),
            (
                "action_serving_states",
                "SELECT action_key, disposition, version, state_revision, authority_key, \
                 evaluated_at_micros, max_age_micros, clock_uncertainty_micros, clock_epoch \
                 FROM action_serving_states ORDER BY action_key",
            ),
            (
                "serving_blocking_quarantines",
                "SELECT action_key, scope, subject FROM serving_blocking_quarantines \
                 ORDER BY action_key, scope, subject",
            ),
            (
                "objects",
                "SELECT key, algo, domain, bytes, logical_size FROM objects ORDER BY key",
            ),
            (
                "object_locations",
                "SELECT object_key, store_path, verified_seq, encoding, quarantined, durable \
                 FROM object_locations ORDER BY object_key, store_path",
            ),
            (
                "object_edges",
                "SELECT parent_key, child_key, kind FROM object_edges \
                 ORDER BY parent_key, child_key, kind",
            ),
            (
                "pins",
                "SELECT id_hex, id, root_key, owner, class, expires_at_seq, released, \
                 evidence, renewal_seq, durable, reason FROM pins ORDER BY id_hex",
            ),
            (
                "observed_input_recipes",
                "SELECT action_key, recipe_algo, recipe_domain, recipe_bytes \
                 FROM observed_input_recipes ORDER BY action_key",
            ),
            (
                "key_breakdowns",
                "SELECT action_key, component, algo, domain, bytes FROM key_breakdowns \
                 ORDER BY action_key, component",
            ),
            (
                "trust_states",
                "SELECT action_key, state, reason FROM trust_states ORDER BY action_key",
            ),
            (
                "quarantines",
                "SELECT scope, subject, reason, incident FROM quarantines ORDER BY scope, subject",
            ),
            (
                "verification_samples",
                "SELECT action_key, attempt_hex, passed, seq FROM verification_samples \
                 ORDER BY action_key, attempt_hex, seq",
            ),
            (
                "gc_runs",
                "SELECT id, seq, pinned_roots, located_objects, reachable_objects \
                 FROM gc_runs ORDER BY id",
            ),
            (
                "operator_resets",
                "SELECT generation, applied_seq FROM operator_resets ORDER BY generation",
            ),
            (
                "eviction_tombstones",
                "SELECT action_key, semantic_algo, semantic_domain, semantic_bytes, \
                 observable_algo, observable_domain, observable_bytes, evicted_seq \
                 FROM eviction_tombstones ORDER BY action_key",
            ),
            (
                "gc_tombstones",
                "SELECT object_key, store_path, marked_seq, grace_until_seq \
                 FROM gc_tombstones ORDER BY object_key, store_path",
            ),
            (
                "gc_receipts",
                "SELECT id, seq, mode, planned, reclaimed, skipped, truncated \
                 FROM gc_receipts ORDER BY id",
            ),
            (
                "action_evidence_index",
                "SELECT action_key, evidence_algo, evidence_domain, evidence_bytes, \
                 generation_hex, attempt_hex, manifest_key FROM action_evidence_index \
                 ORDER BY action_key, evidence_domain, evidence_bytes",
            ),
            (
                "peer_authority_high_water",
                "SELECT peer_id, term, observed_seq, incarnation, credential_generation FROM peer_authority_high_water \
                 ORDER BY peer_id",
            ),
            (
                "worker_incarnation_fences",
                "SELECT worker, incarnation, highest_boot_generation, active, \
                 operator_reenrollment_generation, clone_ambiguous \
                 FROM worker_incarnation_fences \
                 ORDER BY worker",
            ),
            (
                "edge_incarnation_fences",
                "SELECT edge_id, incarnation FROM edge_incarnation_fences ORDER BY edge_id",
            ),
            (
                "edge_handoffs",
                "SELECT edge_id, active_incarnation, predecessor_incarnation, begun_seq, \
                 resolved FROM edge_handoffs ORDER BY edge_id",
            ),
            (
                "action_trust_evaluations",
                "SELECT action_key, version, state, reason, evaluated_seq \
                 FROM action_trust_evaluations ORDER BY action_key, version",
            ),
            (
                "operations",
                "SELECT id_hex, id, kind, state, updated_seq FROM operations ORDER BY id_hex",
            ),
            (
                "edge_subscribers",
                "SELECT edge_id, subscriber, registered_seq FROM edge_subscribers \
                 ORDER BY edge_id, subscriber",
            ),
            (
                "manifests",
                "SELECT key, algo, domain, bytes, kind, entry_count FROM manifests \
                 ORDER BY key",
            ),
            (
                "worker_sessions",
                "SELECT worker, incarnation, started_seq, ended_seq FROM worker_sessions \
                 ORDER BY worker, started_seq",
            ),
            (
                "worker_capabilities",
                "SELECT worker, capability FROM worker_capabilities \
                 ORDER BY worker, capability",
            ),
            (
                "native_child_bindings",
                "SELECT parent_action_key, child_action_key, bound_seq, state \
                 FROM native_child_bindings \
                 ORDER BY parent_action_key, child_action_key",
            ),
            (
                "worker_health_samples",
                "SELECT worker, seq, healthy, detail FROM worker_health_samples \
                 ORDER BY worker, seq",
            ),
            (
                "decision_receipts",
                "SELECT kind, subject, seq, decision, reason FROM decision_receipts \
                 ORDER BY kind, subject, seq",
            ),
            (
                "provenance_edges",
                "SELECT from_key, to_key, kind FROM provenance_edges \
                 ORDER BY from_key, to_key, kind",
            ),
            (
                "determinism_audits",
                "SELECT action_key, attempt_hex, seq, verdict FROM determinism_audits \
                 ORDER BY action_key, attempt_hex, seq",
            ),
            (
                "materialization_records",
                "SELECT id_hex, id, root_key, dest_path, state, updated_seq \
                 FROM materialization_records ORDER BY id_hex",
            ),
            (
                "divergence_incidents",
                "SELECT action_key, seq, class, committed_manifest_key, \
                 candidate_manifest_key, candidate_evidence_key, candidate_pin_hex, \
                 generation_hex, attempt_hex, detail FROM divergence_incidents \
                 ORDER BY action_key, seq",
            ),
            (
                "provisional_ancestry",
                "SELECT consumer_action_key, producer_action_key, role, virtual_path, \
                 object_key, adopted FROM provisional_ancestry \
                 ORDER BY consumer_action_key, producer_action_key, role, virtual_path",
            ),
            (
                "adoption_edges",
                "SELECT producer_action_key, role, virtual_path, from_object_key, \
                 to_object_key FROM adoption_edges \
                 ORDER BY producer_action_key, role, virtual_path, from_object_key",
            ),
            (
                "provisional_pins",
                "SELECT pin_key, authority_key, action_key, generation_hex, attempt_hex, \
                 lease_hex, role, virtual_path, obj_algo, obj_domain, obj_bytes, object_key, \
                 protective_pin_hex, renewal_seq, adopted_object_key, invalidated_reason, \
                 released, toolchain_contract_key, event_contract_key \
                 FROM provisional_pins ORDER BY pin_key",
            ),
            (
                "provisional_pin_grants",
                "SELECT pin_key, grantee_kind, grantee_id, granted_seq \
                 FROM provisional_pin_grants ORDER BY pin_key, grantee_kind, grantee_id",
            ),
            (
                "provisional_pin_lineage",
                "SELECT descendant_pin_key, ancestor_pin_key, min_hops \
                 FROM provisional_pin_lineage \
                 ORDER BY descendant_pin_key, ancestor_pin_key",
            ),
            (
                "provisional_install_journal",
                "SELECT pin_key, consumer_worker, consumer_attempt_hex, installed_path, \
                 obj_algo, obj_domain, obj_bytes, object_key, installed_seq, state \
                 FROM provisional_install_journal \
                 ORDER BY pin_key, consumer_attempt_hex, installed_path",
            ),
            (
                "provisional_obligations",
                "SELECT consumer_worker, consumer_attempt_hex, pin_key, producer_action_key, \
                 producer_generation_hex, producer_attempt_hex, role, virtual_path, object_key, \
                 status, resolution_object_key, created_seq FROM provisional_obligations \
                 ORDER BY consumer_worker, consumer_attempt_hex, pin_key",
            ),
        ];
        let mut lines = Vec::new();
        for (table, sql) in DUMPS {
            for row in self.engine.query(sql, &[])? {
                let mut line = String::new();
                line.push_str(table);
                for value in &row {
                    line.push('|');
                    match value {
                        SqlValue::Null => line.push_str("NULL"),
                        SqlValue::Int(i) => {
                            use std::fmt::Write;
                            let _ = write!(line, "{i}");
                        }
                        SqlValue::Text(t) => line.push_str(t),
                        SqlValue::Blob(b) => line.push_str(&hex(b)),
                    }
                }
                lines.push(line);
            }
        }
        Ok(lines)
    }

    fn count_open_provisional_obligations(&mut self, pin_key: &str) -> Result<usize, StoreError> {
        let rows = self.engine.query(
            "SELECT COUNT(*) FROM provisional_obligations \
             WHERE pin_key = ?1 AND status = 'open'",
            &[SqlValue::Text(pin_key.to_owned())],
        )?;
        let Some(row) = rows.first() else {
            return Ok(0);
        };
        expect_u64(
            row.first()
                .ok_or_else(|| StoreError::Corruption("obligation count shape".into()))?,
            "obligation count",
        )
        .map(|v| v as usize)
    }

    fn list_open_provisional_pins_for_action_generation(
        &mut self,
        action_key: &str,
        generation_hex: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT pin_key, authority_key, action_key, generation_hex, attempt_hex, \
             lease_hex, role, virtual_path, obj_algo, obj_domain, obj_bytes, object_key, \
             protective_pin_hex, renewal_seq, adopted_object_key, invalidated_reason, \
             released, toolchain_contract_key, event_contract_key \
             FROM provisional_pins \
             WHERE action_key = ?1 AND generation_hex = ?2 AND released = 0 ORDER BY pin_key",
            &[
                SqlValue::Text(action_key.to_owned()),
                SqlValue::Text(generation_hex.to_owned()),
            ],
        )?;
        rows.iter()
            .map(|row| self.map_provisional_pin_row(row))
            .collect()
    }

    fn list_open_provisional_pins_for_action(
        &mut self,
        action_key: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT pin_key, authority_key, action_key, generation_hex, attempt_hex, \
             lease_hex, role, virtual_path, obj_algo, obj_domain, obj_bytes, object_key, \
             protective_pin_hex, renewal_seq, adopted_object_key, invalidated_reason, \
             released, toolchain_contract_key, event_contract_key \
             FROM provisional_pins WHERE action_key = ?1 AND released = 0 \
             ORDER BY pin_key",
            &[SqlValue::Text(action_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| self.map_provisional_pin_row(row))
            .collect()
    }

    fn list_open_provisional_pins_for_authority(
        &mut self,
        authority_key: &str,
    ) -> Result<Vec<ProvisionalPinRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT pin_key, authority_key, action_key, generation_hex, attempt_hex, \
             lease_hex, role, virtual_path, obj_algo, obj_domain, obj_bytes, object_key, \
             protective_pin_hex, renewal_seq, adopted_object_key, invalidated_reason, \
             released, toolchain_contract_key, event_contract_key \
             FROM provisional_pins WHERE authority_key = ?1 AND released = 0 \
             ORDER BY pin_key",
            &[SqlValue::Text(authority_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| self.map_provisional_pin_row(row))
            .collect()
    }

    fn list_open_provisional_obligations_by_attempt(
        &mut self,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT consumer_worker, consumer_attempt_hex, pin_key, producer_action_key, \
             producer_generation_hex, producer_attempt_hex, role, virtual_path, object_key, \
             status, resolution_object_key, created_seq FROM provisional_obligations \
             WHERE consumer_attempt_hex = ?1 AND status != 'resolved' \
             ORDER BY pin_key",
            &[SqlValue::Text(consumer_attempt_hex.to_owned())],
        )?;
        rows.iter()
            .map(|row| Self::map_obligation_row(row))
            .collect()
    }

    fn list_provisional_obligations_by_attempt_all(
        &mut self,
        consumer_attempt_hex: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT consumer_worker, consumer_attempt_hex, pin_key, producer_action_key, \
             producer_generation_hex, producer_attempt_hex, role, virtual_path, object_key, \
             status, resolution_object_key, created_seq FROM provisional_obligations \
             WHERE consumer_attempt_hex = ?1 \
             ORDER BY status, pin_key",
            &[SqlValue::Text(consumer_attempt_hex.to_owned())],
        )?;
        rows.iter()
            .map(|row| Self::map_obligation_row(row))
            .collect()
    }

    fn insert_provisional_install(
        &mut self,
        install: &ProvisionalInstallInsert,
    ) -> Result<(), StoreError> {
        let row = install.clone();
        // R121: intern the object's domain for fail-closed restoration.
        self.intern(row.object.domain);
        self.in_txn(move |engine| {
            engine.execute(
                "INSERT OR IGNORE INTO provisional_install_journal \
                 (pin_key, consumer_worker, consumer_attempt_hex, installed_path, \
                 obj_algo, obj_domain, obj_bytes, object_key, installed_seq, state) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'installed')",
                &[
                    SqlValue::Text(row.pin_key),
                    SqlValue::Text(row.consumer_worker),
                    SqlValue::Text(u128_hex(row.consumer_attempt)),
                    SqlValue::Blob(row.installed_path),
                    SqlValue::Text(algo_tag(row.object.algorithm).to_owned()),
                    SqlValue::Text(row.object.domain.to_owned()),
                    SqlValue::Blob(row.object.bytes.to_vec()),
                    SqlValue::Text(digest_key(&row.object)),
                    SqlValue::Int(row.installed_seq as i64),
                ],
            )?;
            Ok(())
        })
    }

    fn list_provisional_installs_for_pins(
        &mut self,
        pin_keys: &[String],
    ) -> Result<Vec<ProvisionalInstallRecord>, StoreError> {
        if pin_keys.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = (0..pin_keys.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let params: Vec<SqlValue> = pin_keys
            .iter()
            .map(|key| SqlValue::Text(key.clone()))
            .collect();
        let rows = self.engine.query(
            &format!(
                "SELECT pin_key, consumer_worker, consumer_attempt_hex, installed_path, \
                 obj_algo, obj_domain, obj_bytes, object_key, installed_seq, state \
                 FROM provisional_install_journal WHERE pin_key IN ({placeholders}) \
                 ORDER BY pin_key, consumer_attempt_hex, installed_path"
            ),
            &params,
        )?;
        rows.iter()
            .map(|row| Self::map_install_row(self, row))
            .collect()
    }

    fn list_provisional_installs_by_state(
        &mut self,
        state: &str,
    ) -> Result<Vec<ProvisionalInstallRecord>, StoreError> {
        let rows = self.engine.query(
            "SELECT pin_key, consumer_worker, consumer_attempt_hex, installed_path, \
             obj_algo, obj_domain, obj_bytes, object_key, installed_seq, state \
             FROM provisional_install_journal WHERE state = ?1 \
             ORDER BY pin_key, consumer_attempt_hex, installed_path",
            &[SqlValue::Text(state.to_owned())],
        )?;
        rows.iter()
            .map(|row| Self::map_install_row(self, row))
            .collect()
    }

    fn set_provisional_install_state(
        &mut self,
        pin_key: &str,
        consumer_attempt_hex: &str,
        installed_path: &[u8],
        state: &str,
    ) -> Result<(), StoreError> {
        let (pin_key, attempt_hex, path, state) = (
            pin_key.to_owned(),
            consumer_attempt_hex.to_owned(),
            installed_path.to_vec(),
            state.to_owned(),
        );
        self.in_txn(move |engine| {
            let affected = engine.execute(
                "UPDATE provisional_install_journal SET state = ?4 \
                 WHERE pin_key = ?1 AND consumer_attempt_hex = ?2 AND installed_path = ?3",
                &[
                    SqlValue::Text(pin_key),
                    SqlValue::Text(attempt_hex),
                    SqlValue::Blob(path),
                    SqlValue::Text(state),
                ],
            )?;
            if affected == 0 {
                return Err(StoreError::UnknownPin);
            }
            Ok(())
        })
    }

    fn bind_native_children(
        &mut self,
        parent_action_key: &str,
        child_action_keys: &[String],
        bound_seq: u64,
    ) -> Result<(), StoreError> {
        let parent = parent_action_key.to_owned();
        let children: Vec<String> = child_action_keys.to_vec();
        self.in_txn(move |engine| {
            for child in children {
                engine.execute(
                    "INSERT OR IGNORE INTO native_child_bindings \
                     (parent_action_key, child_action_key, bound_seq, state) \
                     VALUES (?1, ?2, ?3, 'bound')",
                    &[
                        SqlValue::Text(parent.clone()),
                        SqlValue::Text(child),
                        SqlValue::Int(bound_seq as i64),
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn list_native_child_bindings(
        &mut self,
        parent_action_key: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let rows = self.engine.query(
            "SELECT child_action_key, state FROM native_child_bindings \
             WHERE parent_action_key = ?1 ORDER BY child_action_key",
            &[SqlValue::Text(parent_action_key.to_owned())],
        )?;
        rows.into_iter()
            .map(|row| match row.as_slice() {
                [SqlValue::Text(child), SqlValue::Text(state)] => {
                    Ok((child.clone(), state.clone()))
                }
                _ => Err(StoreError::Corruption("native child binding shape".into())),
            })
            .collect()
    }

    fn set_native_child_binding_state(
        &mut self,
        parent_action_key: &str,
        child_action_key: &str,
        state: &str,
    ) -> Result<(), StoreError> {
        let (parent, child, state) = (
            parent_action_key.to_owned(),
            child_action_key.to_owned(),
            state.to_owned(),
        );
        self.in_txn(move |engine| {
            let affected = engine.execute(
                "UPDATE native_child_bindings SET state = ?3 \
                 WHERE parent_action_key = ?1 AND child_action_key = ?2",
                &[
                    SqlValue::Text(parent),
                    SqlValue::Text(child),
                    SqlValue::Text(state),
                ],
            )?;
            if affected == 0 {
                return Err(StoreError::UnknownPin);
            }
            Ok(())
        })
    }

    fn list_provisional_obligations_for_pin(
        &mut self,
        pin_key: &str,
    ) -> Result<Vec<ProvisionalObligationRow>, StoreError> {
        let rows = self.engine.query(
            "SELECT consumer_worker, consumer_attempt_hex, pin_key, producer_action_key, \
             producer_generation_hex, producer_attempt_hex, role, virtual_path, object_key, \
             status, resolution_object_key, created_seq FROM provisional_obligations \
             WHERE pin_key = ?1 ORDER BY consumer_worker, consumer_attempt_hex",
            &[SqlValue::Text(pin_key.to_owned())],
        )?;
        rows.iter()
            .map(|row| Self::map_obligation_row(row))
            .collect()
    }
}

// ---------------------------------------------------------------------
// Engine: rusqlite (reference TRUTH).
// ---------------------------------------------------------------------

/// The reference SQLite engine (bundled C SQLite via rusqlite).
#[cfg(any(feature = "reference-sqlite", test))]
pub struct RusqliteEngine {
    conn: rusqlite::Connection,
}

/// Exclusive offline ownership across separately committed physical-GC steps.
///
/// The SQLite connection retains its exclusive locking mode across commits;
/// this guard additionally binds the mount, index inode, schema and authority
/// namespace. It must outlive the connection and every filesystem operation.
#[cfg(all(unix, any(feature = "reference-sqlite", test)))]
pub struct OfflineReclaimFence {
    root: std::path::PathBuf,
    index: std::fs::File,
    cluster: String,
    term: u64,
    authority: Option<AuthorityRow>,
    owner: std::sync::Arc<()>,
    mount: MountLock,
}

#[cfg(all(unix, any(feature = "reference-sqlite", test)))]
impl OfflineReclaimFence {
    /// Canonical root whose lock and index are held by this owner.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Revalidate ownership immediately before a physical-GC phase. A failed
    /// check retains the remaining candidates and any committed unlink intent.
    pub fn verify(&self, store: &mut SqlMetadataStore<RusqliteEngine>) -> Result<(), StoreError> {
        use std::os::unix::fs::MetadataExt as _;
        let io = |error: std::io::Error| StoreError::Backend(error.to_string());
        if !matches!(
            &store.access,
            StoreAccess::Reclamation { owner } if std::sync::Arc::ptr_eq(owner, &self.owner)
        ) {
            return Err(StoreError::Backend(
                "physical GC metadata connection does not belong to this owner".into(),
            ));
        }
        self.mount.verify(&self.root).map_err(StoreError::Backend)?;
        let root = self.root.symlink_metadata().map_err(io)?;
        let named = self
            .root
            .join("meta.sqlite")
            .symlink_metadata()
            .map_err(io)?;
        let held = self.index.metadata().map_err(io)?;
        if !root.is_dir()
            || root.mode() & 0o077 != 0
            || !named.is_file()
            || !held.is_file()
            || named.nlink() != 1
            || held.nlink() != 1
            || named.uid() != root.uid()
            || (named.dev(), named.ino(), named.uid()) != (held.dev(), held.ino(), held.uid())
        {
            return Err(StoreError::Backend(
                "physical GC mount or metadata identity changed".into(),
            ));
        }
        store.ensure_physical_gc_ready()?;
        let mode: String = store
            .engine
            .conn
            .query_row("PRAGMA locking_mode", [], |row| row.get(0))
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        if mode != "exclusive"
            || store.schema_version()? != SCHEMA_VERSION
            || store.authority_term_high_water(&self.cluster)? != self.term
            || store.active_authority()? != self.authority
        {
            return Err(StoreError::Backend(
                "physical GC database ownership or authority changed".into(),
            ));
        }
        Ok(())
    }

    fn open_index(path: &Path) -> Result<std::fs::File, StoreError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use rustix::fs::{Mode, OFlags};
            rustix::fs::open(
                path,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY,
                Mode::empty(),
            )
            .map(std::fs::File::from)
            .map_err(|error| StoreError::Backend(format!("open physical GC index: {error}")))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = path;
            Err(StoreError::Backend(
                "physical GC cannot safely acquire an index on this platform".into(),
            ))
        }
    }
}

#[cfg(any(feature = "reference-sqlite", test))]
impl SqlMetadataStore<RusqliteEngine> {
    fn existing(engine: RusqliteEngine, access: StoreAccess) -> Result<Self, StoreError> {
        let mut store = Self {
            engine,
            domains: HashMap::new(),
            access,
        };
        let version = store.schema_version()?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::Backend(format!(
                "unsupported CAS schema {version}, expected {SCHEMA_VERSION}. Start the matching daemon to migrate"
            )));
        }
        Ok(store)
    }

    /// One pinned, read-only view for a whole operator command, including GC
    /// planning. The schema query establishes the snapshot before returning.
    pub fn open_inspection(path: &Path) -> Result<Self, StoreError> {
        let (conn, guard) = crate::action_inspection::inspection_connection(path)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        conn.execute_batch("BEGIN DEFERRED")
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        Self::existing(
            RusqliteEngine { conn },
            StoreAccess::Inspection { _guard: guard },
        )
    }

    /// Read a finished copy of an index that nobody writes, such as a backup.
    /// This takes no lock and creates no file next to it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn open_sealed(path: &Path) -> Result<Self, StoreError> {
        let conn = crate::action_inspection::immutable_connection(path)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        Self::existing(
            RusqliteEngine { conn },
            StoreAccess::Inspection { _guard: None },
        )
    }

    /// For streaming reads and interrupts, which the engine trait lacks.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn connection(&self) -> &rusqlite::Connection {
        &self.engine.conn
    }

    /// Generation ids at or below this mark are never issued again.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn generation_mark(&mut self) -> Result<u128, StoreError> {
        Self::generation_high_water(&mut self.engine)
    }

    /// Physical unlink cannot be nested in a transaction: the unlink intent
    /// must already have reached a durable COMMIT before the bytes disappear.
    /// An in-memory or unjournaled database cannot provide that guarantee.
    pub fn ensure_physical_gc_ready(&mut self) -> Result<(), StoreError> {
        if matches!(
            self.access,
            StoreAccess::Inspection { .. } | StoreAccess::Maintenance
        ) || !self.engine.conn.is_autocommit()
        {
            return Err(StoreError::Backend(
                "physical GC requires independently committed metadata writes".into(),
            ));
        }
        let sql = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let synchronous: u32 = self
            .engine
            .conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .map_err(sql)?;
        let journal: String = self
            .engine
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(sql)?;
        if synchronous < 2 || !matches!(journal.as_str(), "wal" | "delete" | "truncate" | "persist")
        {
            return Err(StoreError::Backend(
                "physical GC requires a durable journal and synchronous=FULL or EXTRA".into(),
            ));
        }
        Ok(())
    }

    /// Publish the GC history row and its physical counters atomically. Older
    /// metadata-only receipts have no physical summary and remain distinguishable.
    pub fn record_physical_gc_receipt(
        &mut self,
        receipt: &PhysicalGcReceiptRow,
    ) -> Result<(), StoreError> {
        self.ensure_physical_gc_ready()?;
        let gc = &receipt.gc;
        if gc.mode != "physical-blob-v1" {
            return Err(StoreError::Corruption(
                "invalid physical GC receipt mode".into(),
            ));
        }
        let seq = to_seq(gc.seq, "physical GC sequence")?;
        let planned = to_seq(gc.planned, "physical GC planned")?;
        let reclaimed = to_seq(gc.reclaimed, "physical GC reclaimed")?;
        let skipped = to_seq(gc.skipped, "physical GC skipped")?;
        let detail = format!(
            "{{\"unlinked_files\":{},\"unlinked_bytes\":{},\"recovered_locations\":{},\"retired_locations\":{}}}",
            gc.reclaimed,
            receipt.unlinked_bytes,
            receipt.recovered_locations,
            receipt.retired_locations,
        );
        self.in_txn(|engine| {
            engine.execute(
                "INSERT INTO gc_receipts (seq, mode, planned, reclaimed, skipped, truncated) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    SqlValue::Int(seq),
                    SqlValue::Text(gc.mode.clone()),
                    SqlValue::Int(planned),
                    SqlValue::Int(reclaimed),
                    SqlValue::Int(skipped),
                    SqlValue::Int(i64::from(gc.truncated)),
                ],
            )?;
            engine.execute(
                "INSERT INTO decision_receipts (kind, subject, seq, decision, reason) \
                 VALUES ('rabs-physical-gc-summary-v1', 'gc', ?1, 'completed', ?2)",
                &[SqlValue::Int(seq), SqlValue::Text(detail)],
            )?;
            Ok(())
        })
    }

    /// Own an existing offline CAS while applying physical reclamation.
    ///
    /// Unlike [`Self::with_offline_maintenance`], there is no enclosing
    /// transaction. SQLite's EXCLUSIVE locking mode keeps other connections
    /// excluded across each durable intent/retirement COMMIT. Errors preserve
    /// that committed progress for recovery; they do not pretend to roll back
    /// filesystem effects. The callback must verify the fence before every
    /// irreversible phase, as the shared physical collector does.
    #[cfg(unix)]
    pub fn with_offline_reclamation<T, E: From<StoreError>>(
        root: &Path,
        cluster: &str,
        actor: &str,
        apply: impl FnOnce(&mut Self, &OfflineReclaimFence) -> Result<T, E>,
    ) -> Result<T, E> {
        use rusqlite::{Connection, OpenFlags};
        use std::os::unix::fs::MetadataExt as _;
        let io = |error: std::io::Error| StoreError::Backend(error.to_string());
        let sql = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let root = root.canonicalize().map_err(io)?;
        let mount = MountLock::acquire(&root).map_err(StoreError::Backend)?;
        let path = root.join("meta.sqlite");
        let named = path.symlink_metadata().map_err(io)?;
        if !named.is_file() || named.nlink() != 1 {
            return Err(
                StoreError::Backend("expected an unaliased regular CAS index".into()).into(),
            );
        }
        let index = OfflineReclaimFence::open_index(&path)?;
        let held = index.metadata().map_err(io)?;
        if (named.dev(), named.ino(), named.uid()) != (held.dev(), held.ino(), held.uid()) {
            return Err(StoreError::Backend("CAS index changed while opening".into()).into());
        }
        // Declare the fence before the connection so every return path drops
        // SQLite before releasing the process ownership lock.
        let mut fence = OfflineReclaimFence {
            root,
            index,
            cluster: cluster.to_owned(),
            term: 0,
            authority: None,
            owner: std::sync::Arc::new(()),
            mount,
        };
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql)?;
        conn.busy_timeout(std::time::Duration::from_millis(250))
            .map_err(sql)?;
        conn.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT",
        )
        .map_err(sql)?;
        let mut store = Self::existing(
            RusqliteEngine { conn },
            StoreAccess::Reclamation {
                owner: std::sync::Arc::clone(&fence.owner),
            },
        )?;
        store.intern_domain(crate::publication::AUTHORITY_DIGEST_DOMAIN);
        fence.term = store.authority_term_high_water(cluster)?;
        fence.authority = store.active_authority()?;
        fence.verify(&mut store)?;
        if !crate::startup_reconciliation::authoritative_incompleteness(&mut store)?.is_empty() {
            return Err(StoreError::Backend(
                "physical GC refused: incomplete authoritative CAS metadata".into(),
            )
            .into());
        }
        let value = apply(&mut store, &fence)?;
        fence.verify(&mut store)?;
        let last: i64 = store
            .engine
            .conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM decision_receipts WHERE kind='offline-maintenance'",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        let seq = last
            .checked_add(1)
            .filter(|value| *value > 0)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| StoreError::Corruption("invalid maintenance sequence".into()))?;
        store.record_decision_receipt(
            "offline-maintenance",
            "gc run --physical",
            seq,
            "committed",
            &format!(
                "actor={actor} cluster={cluster} term={} schema={SCHEMA_VERSION}",
                fence.term
            ),
        )?;
        fence.verify(&mut store)?;
        Ok(value)
    }

    /// Apply one operator command under the daemon's mount fence and SQLite
    /// write exclusion. Keep namespace, generation and file identity stable
    /// from the first planning read through the committed decision receipt.
    /// Returning an error drops the transaction without publishing changes.
    pub fn with_offline_maintenance<T, E: From<StoreError>>(
        root: &Path,
        cluster: &str,
        actor: &str,
        command: &str,
        initialize: bool,
        apply: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        use rusqlite::{Connection, OpenFlags};
        let io = |error: std::io::Error| StoreError::Backend(error.to_string());
        let sql = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let root = root.canonicalize().map_err(io)?;
        let guard = MountLock::acquire(&root).map_err(StoreError::Backend)?;
        let path = root.join("meta.sqlite");
        let identity = || -> Result<(u64, u64), StoreError> {
            let meta = path.symlink_metadata().map_err(io)?;
            if !meta.is_file() {
                return Err(StoreError::Backend("expected a regular CAS index".into()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() != 1 || meta.uid() != root.metadata().map_err(io)?.uid() {
                    return Err(StoreError::Backend("ambiguous CAS index ownership".into()));
                }
                Ok((meta.dev(), meta.ino()))
            }
            #[cfg(not(unix))]
            Err(StoreError::Backend(
                "cannot prove offline CAS file identity".into(),
            ))
        };
        if initialize && !guard.index_present(&root).map_err(StoreError::Backend)? {
            // Only explicit release recording can bootstrap a fresh store.
            // Never run migrations on a pre-existing store here.
            std::fs::File::create_new(&path).map_err(io)?;
            let _initialized = Self::open(RusqliteEngine::open(&path)?)?;
        }
        let file = identity()?;
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql)?;
        conn.busy_timeout(std::time::Duration::from_millis(250))
            .map_err(sql)?;
        conn.execute_batch("PRAGMA synchronous=FULL; BEGIN IMMEDIATE")
            .map_err(sql)?;
        let mut store = Self::existing(RusqliteEngine { conn }, StoreAccess::Maintenance)?;
        let term = store.authority_term_high_water(cluster)?;
        let verify = || -> Result<(), StoreError> {
            guard.verify(&root).map_err(StoreError::Backend)?;
            if identity()? != file {
                return Err(StoreError::Backend(
                    "CAS metadata file changed during maintenance".into(),
                ));
            }
            Ok(())
        };
        verify()?;
        let value = apply(&mut store)?;
        if store.authority_term_high_water(cluster)? != term
            || store.schema_version()? != SCHEMA_VERSION
        {
            return Err(
                StoreError::Backend("CAS generation changed during maintenance".into()).into(),
            );
        }
        let last: i64 = store
            .engine
            .conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM decision_receipts WHERE kind='offline-maintenance'",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        let seq = last
            .checked_add(1)
            .filter(|value| *value > 0)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| StoreError::Corruption("invalid maintenance sequence".into()))?;
        store.record_decision_receipt(
            "offline-maintenance",
            command,
            seq,
            "committed",
            &format!(
                "actor={actor} file={file:?} cluster={cluster} term={term} schema={SCHEMA_VERSION}"
            ),
        )?;
        verify()?;
        store.engine.conn.execute_batch("COMMIT").map_err(sql)?;
        Ok(value)
    }
}

#[cfg(any(feature = "reference-sqlite", test))]
impl RusqliteEngine {
    /// Open (or create) a database file with a write-ahead log and
    /// `synchronous=FULL`. Durability is unchanged from the rollback journal
    /// (a commit returns only after the WAL is fsynced), but one fsync
    /// replaces the journal's create, two journal fsyncs, database fsync,
    /// unlink and directory fsync. The live lane commits tens of transactions
    /// per executed compile, so that cycle dominated its per-action cost.
    /// A database that cannot switch (another connection holds it, or the
    /// filesystem lacks shared memory) keeps its existing crash-safe journal.
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let backend = |e: rusqlite::Error| StoreError::Backend(e.to_string());
        let conn = rusqlite::Connection::open(path).map_err(backend)?;
        // The pragma answers the resulting mode; a refusal is not an error.
        let _ = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0));
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(backend)?;
        Ok(Self { conn })
    }

    /// Open an in-memory database.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        rusqlite::Connection::open_in_memory()
            .map(|conn| Self { conn })
            .map_err(|e| StoreError::Backend(e.to_string()))
    }
}

#[cfg(any(feature = "reference-sqlite", test))]
fn to_rusqlite(v: &SqlValue) -> rusqlite::types::Value {
    match v {
        SqlValue::Null => rusqlite::types::Value::Null,
        SqlValue::Int(i) => rusqlite::types::Value::Integer(*i),
        SqlValue::Text(t) => rusqlite::types::Value::Text(t.clone()),
        SqlValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
    }
}

#[cfg(any(feature = "reference-sqlite", test))]
impl SqlEngine for RusqliteEngine {
    fn backend(&self) -> SqlBackend {
        SqlBackend::Rusqlite
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
        let bound = rusqlite::params_from_iter(params.iter().map(to_rusqlite));
        self.conn
            .execute(sql, bound)
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError> {
        let mut statement = self
            .conn
            .prepare(sql)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let column_count = statement.column_count();
        let bound = rusqlite::params_from_iter(params.iter().map(to_rusqlite));
        let mut rows = statement
            .query(bound)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| StoreError::Backend(e.to_string()))?
        {
            let mut cols = Vec::with_capacity(column_count);
            for i in 0..column_count {
                let value: rusqlite::types::Value =
                    row.get(i).map_err(|e| StoreError::Backend(e.to_string()))?;
                cols.push(match value {
                    rusqlite::types::Value::Null => SqlValue::Null,
                    rusqlite::types::Value::Integer(v) => SqlValue::Int(v),
                    rusqlite::types::Value::Real(f) => {
                        return Err(StoreError::Corruption(format!(
                            "unexpected float column {f}"
                        )));
                    }
                    rusqlite::types::Value::Text(t) => SqlValue::Text(t),
                    rusqlite::types::Value::Blob(b) => SqlValue::Blob(b),
                });
            }
            out.push(cols);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------
// Engine: fsqlite (FrankenSQLite dogfood candidate).
// ---------------------------------------------------------------------

/// The FrankenSQLite engine (pure Rust).
#[cfg(feature = "fsqlite")]
pub struct FsqliteEngine {
    conn: fsqlite::AsyncConnection,
}

#[cfg(feature = "fsqlite")]
impl FsqliteEngine {
    /// Open (or create) a database file. The engine requires UTF-8. Lossy
    /// conversion could silently open a different store at the replacement path.
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let path = path.to_str().ok_or_else(|| {
            StoreError::Backend("FrankenSQLite requires a UTF-8 database path".into())
        })?;
        fsqlite::AsyncConnection::open_sync(path)
            .map(|conn| Self { conn })
            .map_err(|e| StoreError::Backend(e.to_string()))
    }
}

#[cfg(feature = "fsqlite")]
impl Drop for FsqliteEngine {
    fn drop(&mut self) {
        // Join the engine worker before callers can reopen the database.
        // Preserve the old Connection Drop behavior: rollback unfinished work
        // and release resources without checkpointing the committed WAL.
        if let Err(error) = self.conn.close_without_checkpoint_sync() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "FrankenSQLite close failed: {error}");
        }
    }
}

#[cfg(feature = "fsqlite")]
fn to_fsqlite(v: &SqlValue) -> fsqlite::SqliteValue {
    match v {
        SqlValue::Null => fsqlite::SqliteValue::Null,
        SqlValue::Int(i) => fsqlite::SqliteValue::Integer(*i),
        SqlValue::Text(t) => fsqlite::SqliteValue::Text(t.as_str().into()),
        SqlValue::Blob(b) => fsqlite::SqliteValue::Blob(b.clone().into()),
    }
}

#[cfg(feature = "fsqlite")]
fn from_fsqlite(v: &fsqlite::SqliteValue) -> Result<SqlValue, StoreError> {
    match v {
        fsqlite::SqliteValue::Null => Ok(SqlValue::Null),
        fsqlite::SqliteValue::Integer(i) => Ok(SqlValue::Int(*i)),
        fsqlite::SqliteValue::Float(f) => Err(StoreError::Corruption(format!(
            "unexpected float column {f}"
        ))),
        fsqlite::SqliteValue::Text(t) => Ok(SqlValue::Text(t.as_str().to_owned())),
        fsqlite::SqliteValue::Blob(b) => Ok(SqlValue::Blob(b.as_ref().to_vec())),
    }
}

#[cfg(feature = "fsqlite")]
impl SqlEngine for FsqliteEngine {
    fn backend(&self) -> SqlBackend {
        SqlBackend::FrankenSqlite
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
        if params.is_empty() {
            return self
                .conn
                .execute_sync(sql)
                .map_err(|e| StoreError::Backend(e.to_string()));
        }
        let bound: Vec<fsqlite::SqliteValue> = params.iter().map(to_fsqlite).collect();
        self.conn
            .execute_with_params_sync(sql, &bound)
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError> {
        let bound: Vec<fsqlite::SqliteValue> = params.iter().map(to_fsqlite).collect();
        let rows = self
            .conn
            .query_with_params_sync(sql, &bound)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|row| row.values().iter().map(from_fsqlite).collect())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
    use rabs_protocol::generation::{
        ActionGenerationId, AttemptId, ExecutionLeaseId, LeaseRenewalSeq,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(all(unix, feature = "fsqlite"))]
    #[test]
    fn frankensqlite_never_redirects_a_non_utf8_database_name() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(OsStr::from_bytes(b"index-\xff.db"));
        assert!(matches!(
            FsqliteEngine::open(&path),
            Err(StoreError::Backend(message)) if message.contains("UTF-8")
        ));
        assert!(root.path().read_dir().unwrap().next().is_none());
    }

    fn fresh_path(tag: &str) -> std::path::PathBuf {
        let n = DB_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("rabs-h009-{}-{}-{}.db", std::process::id(), tag, n))
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn fsqlite_drop_finishes_rollback_before_immediate_reopen() {
        let path = fresh_path("fsqlite-drop-rollback");
        assert!(!path.exists());
        {
            let mut engine = FsqliteEngine::open(&path).unwrap();
            engine
                .execute("CREATE TABLE lifecycle (id INTEGER PRIMARY KEY)", &[])
                .unwrap();
            engine
                .execute("INSERT INTO lifecycle VALUES (?1)", &[SqlValue::Int(1)])
                .unwrap();
            engine.execute("BEGIN", &[]).unwrap();
            engine
                .execute("INSERT INTO lifecycle VALUES (?1)", &[SqlValue::Int(2)])
                .unwrap();
        }
        let mut reopened = FsqliteEngine::open(&path).unwrap();
        assert_eq!(
            reopened
                .query("SELECT id FROM lifecycle ORDER BY id", &[])
                .unwrap(),
            vec![vec![SqlValue::Int(1)]]
        );
        reopened
            .execute("INSERT INTO lifecycle VALUES (?1)", &[SqlValue::Int(3)])
            .unwrap();
        assert_eq!(
            reopened
                .query("SELECT id FROM lifecycle ORDER BY id", &[])
                .unwrap(),
            vec![vec![SqlValue::Int(1)], vec![SqlValue::Int(3)]]
        );
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn fsqlite_drop_preserves_committed_wal_before_reopen() {
        let path = fresh_path("fsqlite-drop-wal");
        assert!(!path.exists());
        let mut wal_path = path.as_os_str().to_os_string();
        wal_path.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_path);
        assert!(!wal_path.exists());
        let wal_before;
        {
            let mut engine = FsqliteEngine::open(&path).unwrap();
            engine.query("PRAGMA journal_mode=WAL", &[]).unwrap();
            engine.execute("PRAGMA wal_autocheckpoint=0", &[]).unwrap();
            engine
                .execute("CREATE TABLE lifecycle (id INTEGER PRIMARY KEY)", &[])
                .unwrap();
            engine
                .execute("INSERT INTO lifecycle VALUES (?1)", &[SqlValue::Int(7)])
                .unwrap();
            wal_before = std::fs::read(&wal_path).unwrap();
            // A WAL header alone is 32 bytes; require committed frame content.
            assert!(wal_before.len() > 32);
        }
        assert_eq!(std::fs::read(&wal_path).unwrap(), wal_before);
        let mut reopened = FsqliteEngine::open(&path).unwrap();
        assert_eq!(
            reopened.query("SELECT id FROM lifecycle", &[]).unwrap(),
            vec![vec![SqlValue::Int(7)]]
        );
    }

    /// Execute real SQL, optionally refusing exactly one mutation before it
    /// reaches the engine. Rollback remains available after the injected error.
    struct MigrationProbe<E> {
        inner: E,
        executed: Vec<String>,
        fail_at: Option<usize>,
    }

    impl<E: SqlEngine> SqlEngine for MigrationProbe<E> {
        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
            let index = self.executed.len();
            self.executed.push(sql.to_owned());
            if self.fail_at == Some(index) {
                return Err(StoreError::Backend("injected migration failure".into()));
            }
            self.inner.execute(sql, params)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<Vec<Vec<SqlValue>>, StoreError> {
            self.inner.query(sql, params)
        }
    }

    fn migration_probe<E>(inner: E, fail_at: Option<usize>) -> MigrationProbe<E> {
        MigrationProbe {
            inner,
            executed: Vec::new(),
            fail_at,
        }
    }

    fn assert_one_migration_commit<E: SqlEngine>(store: &mut SqlMetadataStore<MigrationProbe<E>>) {
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        let statements = &store.engine.executed;
        assert_eq!(statements.iter().filter(|sql| *sql == "BEGIN").count(), 1);
        assert_eq!(statements.iter().filter(|sql| *sql == "COMMIT").count(), 1);
        assert!(!statements.iter().any(|sql| sql == "ROLLBACK"));
        assert_eq!(
            store
                .engine
                .query("SELECT version FROM schema_epochs ORDER BY version", &[])
                .unwrap(),
            (1..=SCHEMA_VERSION)
                .map(|version| vec![SqlValue::Int(i64::from(version))])
                .collect::<Vec<_>>()
        );
    }

    fn migration_batch_behavior<E: SqlEngine>(open: fn(&std::path::Path) -> Result<E, StoreError>) {
        let fresh = fresh_path("migration-single-commit");
        let mut store =
            SqlMetadataStore::open(migration_probe(open(&fresh).unwrap(), None)).unwrap();
        assert_one_migration_commit(&mut store);
        drop(store);
        let store = SqlMetadataStore::open(migration_probe(open(&fresh).unwrap(), None)).unwrap();
        assert!(
            store.engine.executed.is_empty(),
            "current-schema reopen must not write"
        );
        drop(store);

        for version in [0, 19, 20] {
            let pending_writes: usize = MIGRATIONS
                .iter()
                .filter(|migration| migration.version > version)
                .map(|migration| migration.statements.len() + 1)
                .sum();
            // Refuse the final DDL, final epoch insert, or COMMIT itself.
            for fail_at in [pending_writes - 1, pending_writes, pending_writes + 1] {
                let path = fresh_path("migration-rollback");
                let mut engine = open(&path).unwrap();
                match version {
                    19 => seed_v19_worker_fence(&mut engine),
                    20 => seed_v20_attempt_lease(&mut engine),
                    _ => {}
                }
                let queries = [
                    "SELECT * FROM worker_incarnation_fences ORDER BY worker",
                    "SELECT * FROM action_generations ORDER BY id_hex",
                    "SELECT * FROM action_attempts ORDER BY id_hex",
                ];
                let prior_rows = if version == 0 {
                    Vec::new()
                } else {
                    queries
                        .iter()
                        .map(|sql| engine.query(sql, &[]).unwrap())
                        .collect::<Vec<_>>()
                };
                let mut failed = SqlMetadataStore {
                    engine: migration_probe(engine, Some(fail_at)),
                    domains: HashMap::new(),
                    access: StoreAccess::Normal,
                };
                assert_eq!(
                    failed.apply_migrations(),
                    Err(StoreError::Backend("injected migration failure".into()))
                );
                assert_eq!(
                    failed.engine.executed.last().map(String::as_str),
                    Some("ROLLBACK")
                );
                // Verify cleanup before dropping the connection: a still-open
                // migration transaction would reject this new transaction.
                failed.engine.execute("BEGIN", &[]).unwrap();
                failed.engine.execute("ROLLBACK", &[]).unwrap();
                drop(failed);

                // Reopen the actual file before attempting any new migration.
                let mut reopened = open(&path).unwrap();
                if version == 0 {
                    assert!(
                        reopened
                            .query(
                                "SELECT name FROM sqlite_master WHERE name = 'schema_epochs'",
                                &[]
                            )
                            .unwrap()
                            .is_empty()
                    );
                } else {
                    assert_eq!(
                        reopened
                            .query("SELECT MAX(version) FROM schema_epochs", &[])
                            .unwrap(),
                        vec![vec![SqlValue::Int(i64::from(version))]]
                    );
                    for (sql, expected) in queries.iter().zip(&prior_rows) {
                        assert_eq!(
                            &reopened.query(sql, &[]).unwrap(),
                            expected,
                            "version {version}, failure {fail_at}, query {sql}"
                        );
                    }
                }
                let mut retried = SqlMetadataStore::open(migration_probe(reopened, None)).unwrap();
                assert_one_migration_commit(&mut retried);
                if version == 19 {
                    assert_v19_worker_fence_migrated(&mut retried);
                } else if version == 20 {
                    assert_v20_attempt_lease_fails_closed(&mut retried);
                }
            }
        }
    }

    #[test]
    fn pending_migrations_commit_once_and_rollback_reference() {
        migration_batch_behavior(RusqliteEngine::open);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn pending_migrations_commit_once_and_rollback_frankensqlite() {
        migration_batch_behavior(FsqliteEngine::open);
    }

    fn digest(domain: &'static str, tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain,
            bytes: [tag; 32],
        }
    }

    fn authority(tag: u8) -> AuthorityRow {
        AuthorityRow {
            digest: digest("rabs.authority.sha256.v1", tag),
            cluster_id: "cluster-a".to_owned(),
            incarnation: u128::from(tag),
            term: u64::from(tag),
            acquired_seq: 1,
        }
    }

    #[cfg(unix)]
    #[test]
    fn offline_recording_never_replaces_a_lost_index() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = dir.path();
        let index = root.join("meta.sqlite");
        let record = || -> Result<(), StoreError> {
            SqlMetadataStore::with_offline_maintenance(
                root,
                "cluster-a",
                "tester",
                "release-verdict record",
                true,
                |store| store.record_object(&digest("rabs.object.sha256.v1", 1), 100),
            )
        };
        record().unwrap();
        let saved = root.join("saved.sqlite");
        let before = std::fs::read(&index).unwrap();
        std::fs::create_dir_all(root.join("blobs/objects")).unwrap();
        let retained = root.join("blobs/objects/retained");
        std::fs::write(&retained, b"preserve me").unwrap();
        std::fs::rename(&index, &saved).unwrap();
        for _ in 0..2 {
            let err = record().unwrap_err().to_string();
            assert!(
                err.contains("CAS recovery required for a missing index"),
                "{err}"
            );
            assert!(!index.try_exists().unwrap());
            assert_eq!(std::fs::read(&retained).unwrap(), b"preserve me");
            assert_eq!(std::fs::read(&saved).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn offline_maintenance_rejects_legacy_schema_without_upgrading_or_creating_files_on_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("meta.sqlite");
        let inspect = || SqlMetadataStore::open_inspection(&path);
        assert!(inspect().is_err());
        assert_eq!(root.read_dir().unwrap().count(), 0);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_epochs(version INTEGER PRIMARY KEY, applied_seq INTEGER);
             INSERT INTO schema_epochs VALUES (1, 1)",
        )
        .unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        assert!(inspect().is_err());
        assert_eq!(root.read_dir().unwrap().count(), 1);
        let result: Result<(), StoreError> = SqlMetadataStore::with_offline_maintenance(
            root,
            "cluster-a",
            "actor",
            "verify",
            false,
            |_| panic!("legacy write"),
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unsupported CAS schema")
        );
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn offline_maintenance_rolls_back_on_error_namespace_generation_and_lock_replacement() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("meta.sqlite");
        let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        writer.acquire_authority(&authority(1)).unwrap();
        writer.release_authority(&authority(1).digest).unwrap();
        let before = writer.differential_snapshot().unwrap();
        drop(writer);
        for fault in ["aborted", "cluster", "generation", "lock"] {
            let cluster = if fault == "cluster" {
                "wrong"
            } else {
                "cluster-a"
            };
            let result: Result<(), StoreError> = SqlMetadataStore::with_offline_maintenance(
                root,
                cluster,
                "tester",
                "gc run",
                false,
                |store| {
                    assert_ne!(fault, "cluster");
                    assert!(MountLock::acquire(root).is_err());
                    store.record_object(&digest("rabs.object.sha256.v1", 1), 100)?;
                    match fault {
                        "aborted" => return Err(StoreError::Backend("interrupted".to_owned())),
                        "generation" => store.acquire_authority(&authority(2))?,
                        "lock" => {
                            let lock = root.join(crate::startup_reconciliation::MOUNT_LOCK);
                            std::fs::rename(&lock, root.join("former-lock")).unwrap();
                            std::fs::write(&lock, b"replacement").unwrap();
                            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600))
                                .unwrap();
                        }
                        _ => unreachable!(),
                    }
                    Ok(())
                },
            );
            let error = result.unwrap_err();
            match fault {
                "cluster" => assert!(matches!(error, StoreError::AuthorityClusterMismatch { .. })),
                "generation" => assert!(error.to_string().contains("generation changed")),
                "lock" => assert!(error.to_string().contains("mount lock changed")),
                _ => assert!(error.to_string().contains("interrupted")),
            }
            let mut reader = SqlMetadataStore::open_inspection(&path).unwrap();
            assert_eq!(reader.differential_snapshot().unwrap(), before);
        }
    }

    /// The other process of the test below: enter offline maintenance, write,
    /// say so, and wait to be killed before the transaction can commit.
    #[cfg(unix)]
    #[test]
    fn offline_maintenance_subprocess_helper() {
        let Some(root) = std::env::var_os("RABS_TEST_OFFLINE_MAINTENANCE") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let result: Result<(), StoreError> = SqlMetadataStore::with_offline_maintenance(
            &root,
            "cluster-a",
            "killed",
            "gc run",
            false,
            |store| {
                store.record_object(&digest("rabs.object.sha256.v1", 1), 100)?;
                std::fs::write(root.with_extension("written"), b"").unwrap();
                std::thread::sleep(std::time::Duration::from_secs(60));
                Ok(())
            },
        );
        panic!("the owner was not killed: {result:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_killed_offline_owner_changes_nothing_and_the_next_one_can_start() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cas");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("meta.sqlite");
        let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        // A daemon that died without giving up its authority left this lease.
        writer.acquire_authority(&authority(1)).unwrap();
        let before = writer.differential_snapshot().unwrap();
        drop(writer);

        let mut owner = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "metadata_store::tests::offline_maintenance_subprocess_helper",
            ])
            .env("RABS_TEST_OFFLINE_MAINTENANCE", &root)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !root.with_extension("written").exists() {
            assert_eq!(owner.try_wait().unwrap(), None, "the owner ended early");
            assert!(Instant::now() < deadline, "the owner never wrote");
            std::thread::sleep(Duration::from_millis(10));
        }
        let maintain = || -> Result<(), StoreError> {
            SqlMetadataStore::with_offline_maintenance(
                &root,
                "cluster-a",
                "next",
                "verify",
                false,
                |store| store.record_object(&digest("rabs.object.sha256.v1", 2), 100),
            )
        };
        let refused = maintain().unwrap_err().to_string();
        assert!(refused.contains("already mounted"), "{refused}");
        owner.kill().unwrap();
        owner.wait().unwrap();

        let inspect = || SqlMetadataStore::open_inspection(&path).unwrap();
        assert_eq!(inspect().differential_snapshot().unwrap(), before);
        maintain().unwrap();
        let rows = inspect()
            .query(
                "SELECT subject, reason FROM decision_receipts WHERE kind='offline-maintenance'",
                &[],
            )
            .unwrap();
        assert_eq!(rows.len(), 1, "only the finished run has a receipt");
        assert_eq!(rows[0][0], SqlValue::Text("verify".into()));
        assert!(matches!(&rows[0][1], SqlValue::Text(reason)
            if reason.contains("actor=next") && reason.contains("term=1")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn offline_reclamation_keeps_writers_excluded_across_durable_commits_and_errors() {
        for journal in ["wal", "delete", "truncate", "persist"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = root.join("meta.sqlite");
            let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            // Reopening the offline owner interns only the coordinator's
            // production domain. The generic test authority uses a different one.
            let active = AuthorityRow {
                digest: digest(crate::publication::AUTHORITY_DIGEST_DOMAIN, 1),
                ..authority(1)
            };
            writer.acquire_authority(&active).unwrap();
            writer
                .engine
                .conn
                .pragma_update(None, "journal_mode", journal)
                .unwrap();
            drop(writer);
            let result: Result<(), StoreError> = SqlMetadataStore::with_offline_reclamation(
                root,
                "cluster-a",
                "test",
                |store, fence| {
                    fence.verify(store)?;
                    assert_eq!(store.active_authority()?.as_ref(), Some(&active));
                    assert!(MountLock::acquire(root).is_err());
                    let other = rusqlite::Connection::open(&path).unwrap();
                    other.busy_timeout(std::time::Duration::ZERO).unwrap();
                    assert!(other.execute_batch("BEGIN IMMEDIATE").is_err(), "{journal}");
                    store.record_decision_receipt(
                        "physical-gc-test",
                        "durable-before-unlink",
                        1,
                        "intent",
                        "interruption fixture",
                    )?;
                    assert!(store.engine.conn.is_autocommit());
                    fence.verify(store)?;
                    assert!(other.execute_batch("BEGIN IMMEDIATE").is_err(), "{journal}");
                    assert!(
                        other
                            .query_row("SELECT COUNT(*) FROM decision_receipts", [], |row| {
                                row.get::<_, i64>(0)
                            })
                            .is_err(),
                        "exclusive ownership must also block a new reader in {journal}",
                    );
                    Err(StoreError::Backend(
                        "interrupted after durable intent".into(),
                    ))
                },
            );
            assert_eq!(
                result.unwrap_err(),
                StoreError::Backend("interrupted after durable intent".into()),
                "reclamation must reach the injected interruption in {journal}"
            );
            // TRUNCATE/PERSIST may retain a cold rollback-journal file. A
            // writable reopen performs SQLite's normal recovery; the separate
            // read-only inspection contract deliberately refuses such journals.
            let mut inspection =
                SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            assert_eq!(
                inspection
                    .query(
                        "SELECT decision FROM decision_receipts WHERE kind='physical-gc-test'",
                        &[],
                    )
                    .unwrap(),
                vec![vec![SqlValue::Text("intent".into())]],
                "the error must not roll back the already durable intent in {journal}",
            );
            assert!(
                inspection
                    .query(
                        "SELECT seq FROM decision_receipts WHERE kind='offline-maintenance'",
                        &[],
                    )
                    .unwrap()
                    .is_empty(),
                "an interrupted command must not acquire a completed receipt",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn physical_gc_rejects_nested_transactions_and_nondurable_journals() {
        let mut memory = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        assert!(memory.ensure_physical_gc_ready().is_err());
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("meta.sqlite");
        let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        writer.ensure_physical_gc_ready().unwrap();
        writer.engine.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(writer.ensure_physical_gc_ready().is_err());
        writer.engine.conn.execute_batch("ROLLBACK").unwrap();
        writer
            .engine
            .conn
            .pragma_update(None, "synchronous", "NORMAL")
            .unwrap();
        assert!(writer.ensure_physical_gc_ready().is_err());
        writer
            .engine
            .conn
            .pragma_update(None, "synchronous", "FULL")
            .unwrap();
        for journal in ["memory", "off"] {
            writer
                .engine
                .conn
                .pragma_update(None, "journal_mode", journal)
                .unwrap();
            assert!(writer.ensure_physical_gc_ready().is_err());
        }
        writer
            .engine
            .conn
            .pragma_update(None, "journal_mode", "WAL")
            .unwrap();
        drop(writer);
        let nested: Result<(), StoreError> = SqlMetadataStore::with_offline_maintenance(
            dir.path(),
            "cluster-a",
            "test",
            "gc run",
            false,
            |store| {
                assert!(store.ensure_physical_gc_ready().is_err());
                Ok(())
            },
        );
        nested.unwrap();
        let mut inspection = SqlMetadataStore::open_inspection(&path).unwrap();
        assert!(inspection.ensure_physical_gc_ready().is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn offline_reclamation_fences_namespace_authority_and_index_replacement() {
        for fault in ["namespace", "domain", "authority", "index", "root", "mount"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("cas");
            std::fs::create_dir(&root).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = root.join("meta.sqlite");
            let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            let mut active = authority(1);
            if fault != "domain" {
                active.digest = digest(crate::publication::AUTHORITY_DIGEST_DOMAIN, 1);
            }
            writer.acquire_authority(&active).unwrap();
            drop(writer);
            let cluster = if fault == "namespace" {
                "wrong"
            } else {
                "cluster-a"
            };
            let mut entered = false;
            let result: Result<(), StoreError> = SqlMetadataStore::with_offline_reclamation(
                &root,
                cluster,
                "test",
                |store, fence| {
                    assert_ne!(fault, "namespace", "a different namespace cannot enter GC");
                    assert_ne!(fault, "domain", "an unknown authority cannot enter GC");
                    fence.verify(store)?;
                    entered = true;
                    match fault {
                        "authority" => store.release_authority(&active.digest)?,
                        "index" => {
                            std::fs::rename(&path, root.join("retained-index")).unwrap();
                            std::fs::write(&path, b"replaced index").unwrap();
                        }
                        "root" => {
                            std::fs::rename(&root, dir.path().join("retained-root")).unwrap();
                            std::fs::create_dir(&root).unwrap();
                        }
                        "mount" => {
                            let lock = root.join(crate::startup_reconciliation::MOUNT_LOCK);
                            std::fs::rename(&lock, root.join("retained-lock")).unwrap();
                            std::fs::write(&lock, b"replaced lock").unwrap();
                            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600))
                                .unwrap();
                        }
                        _ => unreachable!(),
                    }
                    fence.verify(store)
                },
            );
            let error = result.unwrap_err();
            assert_eq!(entered, !matches!(fault, "namespace" | "domain"), "{error}");
            match fault {
                "namespace" => {
                    assert!(matches!(error, StoreError::AuthorityClusterMismatch { .. }))
                }
                "domain" => assert_eq!(
                    error,
                    StoreError::DomainNotInterned(active.digest.domain.into())
                ),
                _ => {
                    let reason = match fault {
                        "authority" => "physical GC database ownership or authority changed",
                        "index" => "physical GC mount or metadata identity changed",
                        "root" => "CAS root changed after mounting",
                        "mount" => "CAS mount lock changed after mounting",
                        _ => unreachable!(),
                    };
                    assert_eq!(error, StoreError::Backend(reason.into()));
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn offline_reclamation_fence_rejects_another_database_connection() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("meta.sqlite");
        drop(SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap());
        let other_dir = tempfile::tempdir().unwrap();
        let mut other = SqlMetadataStore::open(
            RusqliteEngine::open(&other_dir.path().join("meta.sqlite")).unwrap(),
        )
        .unwrap();
        let result: Result<(), StoreError> = SqlMetadataStore::with_offline_reclamation(
            dir.path(),
            "local",
            "test",
            |store, fence| {
                assert!(
                    fence
                        .verify(&mut other)
                        .unwrap_err()
                        .to_string()
                        .contains("does not belong")
                );
                fence.verify(store)
            },
        );
        result.unwrap();
    }

    #[test]
    fn physical_gc_history_and_byte_counters_commit_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("meta.sqlite");
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        let receipt = PhysicalGcReceiptRow {
            gc: GcReceiptRow {
                seq: 1,
                mode: "physical-blob-v1".into(),
                planned: 3,
                reclaimed: 2,
                skipped: 1,
                truncated: false,
            },
            unlinked_bytes: 512,
            recovered_locations: 1,
            retired_locations: 7,
        };
        store
            .engine
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_physical_summary BEFORE INSERT ON decision_receipts
             WHEN NEW.kind = 'rabs-physical-gc-summary-v1'
             BEGIN SELECT RAISE(ABORT, 'injected history failure'); END",
            )
            .unwrap();
        assert!(store.record_physical_gc_receipt(&receipt).is_err());
        assert!(store.engine.conn.is_autocommit());
        assert!(
            store
                .query("SELECT seq FROM gc_receipts", &[])
                .unwrap()
                .is_empty()
        );
        store
            .engine
            .conn
            .execute_batch("DROP TRIGGER reject_physical_summary")
            .unwrap();
        store.record_physical_gc_receipt(&receipt).unwrap();
        drop(store);
        let mut read = SqlMetadataStore::open_inspection(&path).unwrap();
        assert_eq!(
            read.query("SELECT planned, reclaimed, skipped FROM gc_receipts", &[])
                .unwrap(),
            vec![vec![SqlValue::Int(3), SqlValue::Int(2), SqlValue::Int(1)]],
        );
        assert_eq!(
            read.query(
                "SELECT reason FROM decision_receipts WHERE kind='rabs-physical-gc-summary-v1'", &[],
            ).unwrap(),
            vec![vec![SqlValue::Text(
                "{\"unlinked_files\":2,\"unlinked_bytes\":512,\"recovered_locations\":1,\"retired_locations\":7}".into(),
            )]],
        );
    }

    fn coordinator_authority() -> CoordinatorAuthority {
        CoordinatorAuthority {
            cluster_id: ClusterId("cluster-a".to_owned()),
            credential_generation: 1,
            term: 1,
            incarnation_id: CoordinatorIncarnationId(1),
        }
    }

    fn bound_authority_row() -> AuthorityRow {
        let coordinator = coordinator_authority();
        AuthorityRow {
            digest: rabs_key::authority_binding::coordinator_authority_digest(&coordinator),
            cluster_id: "cluster-a".to_owned(),
            incarnation: 1,
            term: 1,
            acquired_seq: 1,
        }
    }

    fn bound_attempt_authority() -> AttemptAuthority {
        let coordinator = coordinator_authority();
        let created_under = rabs_key::authority_binding::coordinator_authority_digest(&coordinator);
        AttemptAuthority {
            coordinator,
            action_key: digest("rabs.action-key.sha256.v1", 7),
            action_generation: ActionGeneration {
                generation_id: ActionGenerationId(11),
                per_key_ordinal: 1,
                created_under_authority_digest: created_under,
            },
            attempt_id: AttemptId(22),
            execution_lease_id: ExecutionLeaseId(30),
            lease_renewal_seq: LeaseRenewalSeq(1),
            worker_peer_id: PeerId("lease-worker".to_owned()),
            worker_boot_generation: WorkerBootGeneration(3),
            worker_incarnation_id: WorkerIncarnationId(99),
        }
    }

    fn worker_offer(worker: &str, generation: u64, incarnation: u128) -> WorkerSessionOffer {
        WorkerSessionOffer {
            worker_peer_id: PeerId(worker.to_owned()),
            boot_generation: WorkerBootGeneration(generation),
            incarnation: WorkerIncarnationId(incarnation),
            reenrollment_proof: None,
        }
    }

    fn publication(action_tag: u8, descriptor_tag: u8, pin: u128) -> PublicationRow {
        PublicationRow {
            action_key: digest("rabs.action-key.sha256.v1", action_tag),
            descriptor_digest: digest("rabs.descriptor.sha256.v1", descriptor_tag),
            manifest_digest: digest("rabs.result-manifest.sha256.v1", descriptor_tag),
            evidence_digest: digest("rabs.evidence-bundle.sha256.v1", descriptor_tag),
            winner_generation: 10,
            winner_attempt: 20,
            result_kind: ResultKindTag::Success,
            pin_id: pin,
            pin_owner: "coordinator".to_owned(),
            provisional_ancestors: Vec::new(),
        }
    }

    #[test]
    fn publication_cannot_adopt_another_attempts_evidence() {
        for attempt in [20, 21] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            let auth = authority(1);
            store.acquire_authority(&auth).unwrap();
            let row = publication(7, 8, 40);
            store
                .append_evidence(
                    &row.action_key,
                    &digest_key(&row.manifest_digest),
                    &row.evidence_digest,
                    row.winner_generation,
                    attempt,
                )
                .unwrap();
            let before = store.differential_snapshot().unwrap();
            let result = store.commit_publication(&auth.digest, None, &row);
            if attempt == row.winner_attempt {
                assert_eq!(result.unwrap(), CommitOutcome::Committed);
                assert_eq!(
                    store
                        .publication_bindings(&digest_key(&row.action_key))
                        .unwrap(),
                    (PublicationPinState::Live, true)
                );
            } else {
                assert!(matches!(result, Err(StoreError::Corruption(_))));
                assert_eq!(store.differential_snapshot().unwrap(), before);
                assert!(!store.has_publication(&row.action_key).unwrap());
                assert!(store.pin_row(row.pin_id).unwrap().is_none());
            }
        }
    }

    /// Drive one full behavioral pass over any backend. Returns the
    /// differential snapshot so callers can compare backends.
    fn behavioral_pass(store: &mut dyn RabsMetadataStore) -> Vec<String> {
        // H009 migrations: versioned, applied, reported.
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);

        // Single-writer authority.
        let bound_authority = bound_authority_row();
        store.acquire_authority(&bound_authority).unwrap();
        store.acquire_authority(&bound_authority).unwrap(); // idempotent
        assert!(matches!(
            store.acquire_authority(&authority(2)),
            Err(StoreError::AuthorityHeld { .. })
        ));
        assert_eq!(store.active_authority().unwrap().unwrap(), bound_authority);

        // Action entries round-trip.
        let action = ActionEntryRow {
            action_key: digest("rabs.action-key.sha256.v1", 7),
            key_epoch: 3,
            projection_epoch: 4,
        };
        store.upsert_action_entry(&action).unwrap();
        assert_eq!(
            store.lookup_action(&action.action_key).unwrap(),
            Some(action.clone())
        );
        assert_eq!(
            store
                .lookup_action(&digest("rabs.action-key.sha256.v1", 99))
                .unwrap(),
            None
        );

        // Generations: coordinator-only + never-reused ids.
        let active = bound_authority_row().digest;
        let wrong = digest("rabs.authority.sha256.v1", 2);
        assert_eq!(
            store.create_generation(&wrong, 10, &action.action_key),
            Err(StoreError::NotActiveAuthority)
        );
        store
            .create_generation(&active, 10, &action.action_key)
            .unwrap();
        store.tombstone_generation(10).unwrap();
        // Tombstoning does NOT free the id — high-water forbids reuse.
        assert_eq!(
            store.create_generation(&active, 10, &action.action_key),
            Err(StoreError::GenerationIdNotAboveHighWater)
        );
        assert_eq!(
            store.create_generation(&active, 9, &action.action_key),
            Err(StoreError::GenerationIdNotAboveHighWater)
        );
        let attempt_authority = bound_attempt_authority();
        store
            .create_bound_generation(
                &active,
                &attempt_authority.action_generation,
                &action.action_key,
            )
            .unwrap();

        // Attempts: append-only.
        store.record_attempt(20, 11, "worker-a", 5).unwrap();
        assert_eq!(
            store.record_attempt(20, 11, "worker-a", 6),
            Err(StoreError::DuplicateAttempt)
        );
        assert_eq!(
            store.record_attempt(21, 999, "worker-a", 6),
            Err(StoreError::UnknownGeneration)
        );

        // Leases: exact worker binding + durable compare-and-swap renewal,
        // with no renewal after release.
        store
            .admit_worker_session(
                &active,
                &WorkerSessionOffer {
                    worker_peer_id: attempt_authority.worker_peer_id.clone(),
                    boot_generation: attempt_authority.worker_boot_generation,
                    incarnation: attempt_authority.worker_incarnation_id,
                    reenrollment_proof: None,
                },
                4,
            )
            .unwrap();
        store
            .admit_attempt_lease(&attempt_authority, 5, 100)
            .unwrap();
        let renewal = LeaseRenewal {
            lease: attempt_authority.execution_lease_id,
            seq: LeaseRenewalSeq(2),
        };
        store
            .renew_attempt_lease(&attempt_authority, renewal, 200, &|| 10)
            .unwrap();
        assert_eq!(
            store.renew_attempt_lease(&attempt_authority, renewal, 300, &|| 10),
            Err(StoreError::LeaseRenewalMismatch)
        );
        let mut current_authority = attempt_authority.clone();
        current_authority.lease_renewal_seq = LeaseRenewalSeq(2);
        assert_eq!(
            store.renew_attempt_lease(
                &current_authority,
                LeaseRenewal {
                    lease: current_authority.execution_lease_id,
                    seq: LeaseRenewalSeq(2),
                },
                300,
                &|| 10,
            ),
            Err(StoreError::NonMonotonicRenewal)
        );
        let mut unknown = current_authority.clone();
        unknown.execution_lease_id = rabs_protocol::generation::ExecutionLeaseId(31);
        assert_eq!(
            store.renew_attempt_lease(
                &unknown,
                LeaseRenewal {
                    lease: unknown.execution_lease_id,
                    seq: LeaseRenewalSeq(3),
                },
                300,
                &|| 10,
            ),
            Err(StoreError::UnknownLease)
        );
        store.release_lease(30).unwrap();
        assert_eq!(
            store.renew_attempt_lease(
                &current_authority,
                LeaseRenewal {
                    lease: current_authority.execution_lease_id,
                    seq: LeaseRenewalSeq(3),
                },
                300,
                &|| 10,
            ),
            Err(StoreError::LeaseReleased)
        );

        // Publication: coordinator-only, transactional with pin,
        // conflict-quarantined on descriptor mismatch.
        let publication_row = publication(7, 1, 40);
        assert_eq!(
            store.commit_publication(&wrong, None, &publication_row),
            Err(StoreError::NotActiveAuthority)
        );
        assert_eq!(
            store
                .commit_publication(&active, None, &publication_row)
                .unwrap(),
            CommitOutcome::Committed
        );
        assert_eq!(
            store
                .commit_publication(&active, None, &publication_row)
                .unwrap(),
            CommitOutcome::IdempotentDuplicate
        );
        assert_eq!(
            store
                .commit_publication(&active, None, &publication(7, 2, 41))
                .unwrap(),
            CommitOutcome::ConflictQuarantined
        );
        assert!(store.has_publication(&publication_row.action_key).unwrap());
        assert!(
            !store
                .has_publication(&digest("rabs.action-key.sha256.v1", 99))
                .unwrap()
        );
        // Evidence is append-only and idempotent per digest.
        let extra_evidence = digest("rabs.evidence-bundle.sha256.v1", 90);
        let manifest_key = digest_key(&publication_row.manifest_digest);
        store
            .append_evidence(
                &publication_row.action_key,
                &manifest_key,
                &extra_evidence,
                11,
                20,
            )
            .unwrap();
        // Re-append under a DIFFERENT attribution: idempotent no-op, the
        // original (manifest, generation, attempt) row is never rewritten
        // (H029).
        store
            .append_evidence(
                &publication_row.action_key,
                "rabs.canonical-result-manifest.sha256.v1:ff",
                &extra_evidence,
                99,
                98,
            )
            .unwrap();
        let evidence_line = store
            .differential_snapshot()
            .unwrap()
            .into_iter()
            .find(|l| l.starts_with("action_evidence_index|") && l.contains("|5a5a"))
            .expect("extra evidence row present");
        assert!(
            evidence_line.contains(&u128_hex(11)) && evidence_line.contains(&u128_hex(20)),
            "first-writer attribution preserved: {evidence_line}"
        );
        assert!(
            !evidence_line.ends_with(":ff"),
            "re-append must not rebind the manifest: {evidence_line}"
        );
        // Per-manifest listing binds evidence to the canonical result.
        let for_manifest = store
            .list_evidence_keys_for_manifest(&manifest_key)
            .unwrap();
        assert!(for_manifest.contains(&digest_key(&extra_evidence)));
        assert!(
            store
                .list_evidence_keys_for_manifest("rabs.canonical-result-manifest.sha256.v1:ff")
                .unwrap()
                .is_empty()
        );

        // Objects, locations, pins.
        let object = digest("rabs.object.sha256.v1", 50);
        store.record_object(&object, 4096).unwrap();
        store
            .add_location(&object, "/cas/aa/bb", Some(7), "raw", true)
            .unwrap();
        store
            .add_location(&object, "/cas/cc/dd", None, "zstd", false)
            .unwrap();
        store
            .create_pin(
                60,
                &object,
                "operator",
                "administrative",
                Some(500),
                Some("manual hold"),
                false,
                "operator investigation",
            )
            .unwrap();
        assert_eq!(
            store.release_pin(60, "someone-else"),
            Err(StoreError::PinOwnerMismatch)
        );
        assert_eq!(
            store.release_pin(61, "operator"),
            Err(StoreError::UnknownPin)
        );
        // H010: pin lease renewal is strictly monotonic.
        store.renew_pin(60, 2).unwrap();
        assert_eq!(
            store.renew_pin(60, 2),
            Err(StoreError::NonMonotonicPinRenewal)
        );
        assert_eq!(store.renew_pin(62, 1), Err(StoreError::UnknownPin));

        // H010: reachability edges from the pinned root.
        let child = digest("rabs.object.sha256.v1", 51);
        let grandchild = digest("rabs.object.sha256.v1", 52);
        let orphan = digest("rabs.object.sha256.v1", 53);
        store.record_object(&child, 16).unwrap();
        store.record_object(&grandchild, 16).unwrap();
        store.record_object(&orphan, 16).unwrap();
        store
            .add_object_edge(&object, &child, "manifest-entry")
            .unwrap();
        store.add_object_edge(&child, &grandchild, "chunk").unwrap();
        // Cycle back to the root must not loop the traversal.
        store
            .add_object_edge(&grandchild, &object, "back-ref")
            .unwrap();

        // H010: location quarantine is COPY evidence, never identity.
        store
            .set_location_quarantined(&object, "/cas/aa/bb", true)
            .unwrap();
        store
            .add_location(&object, "/cas/aa/bb", Some(8), "raw", true)
            .unwrap();
        assert!(
            store.object_located(&object).unwrap(),
            "second clean copy remains"
        );
        assert!(
            !store.object_durably_located(&object).unwrap(),
            "refreshing the durable copy must not release its quarantine"
        );
        store
            .set_location_quarantined(&object, "/cas/cc/dd", true)
            .unwrap();
        store
            .add_location(&object, "/cas/cc/dd", None, "zstd", false)
            .unwrap();
        assert!(
            !store.object_located(&object).unwrap(),
            "all copies quarantined: object unavailable"
        );
        // The object row and its edges are untouched by construction. A
        // flag setter cannot bypass incident-bound byte verification.
        assert_eq!(
            store.set_location_quarantined(&object, "/cas/aa/bb", false),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert!(!store.object_located(&object).unwrap());

        // Recipes, breakdowns, trust, quarantine, verification.
        store
            .put_recipe(&action.action_key, &digest("rabs.recipe.sha256.v1", 70))
            .unwrap();
        store
            .put_key_breakdown(
                &action.action_key,
                "toolchain",
                &digest("rabs.component.sha256.v1", 71),
            )
            .unwrap();
        store
            .set_trust(&action.action_key, "trusted", "verified twice")
            .unwrap();
        store
            .add_quarantine(QuarantineScope::Location, "/cas/cc/dd", "checksum mismatch")
            .unwrap();
        store
            .record_verification_sample(&action.action_key, 20, true, 8)
            .unwrap();

        // GC snapshot + reconciliation scan.
        let snapshot = store.gc_snapshot(9).unwrap();
        // Publication pin (40) + administrative pin (60) both unreleased.
        assert_eq!(snapshot.pinned_roots.len(), 2);
        assert_eq!(snapshot.located_objects, vec![digest_key(&object)]);
        // H010 reachability: both pin roots plus the object→child→
        // grandchild closure (the cycle edge terminates via the visited
        // set); the orphan is NOT reachable.
        assert_eq!(snapshot.reachable_from_pins.len(), 4);
        assert!(snapshot.reachable_from_pins.contains(&digest_key(&object)));
        assert!(snapshot.reachable_from_pins.contains(&digest_key(&child)));
        assert!(
            snapshot
                .reachable_from_pins
                .contains(&digest_key(&grandchild))
        );
        assert!(!snapshot.reachable_from_pins.contains(&digest_key(&orphan)));
        let scan = store.reconciliation_scan().unwrap();
        assert_eq!(scan.len(), 2);
        assert_eq!(scan[0].verified_seq, Some(8));
        assert_eq!(scan[0].encoding, "raw");
        assert!(scan[0].quarantined);
        assert_eq!(scan[1].verified_seq, None);
        assert_eq!(scan[1].encoding, "zstd");
        assert!(scan[1].quarantined);

        // Peer authority terms fence rollback; equal terms also fence clones.
        assert_eq!(
            store.record_peer_authority_high_water(&wrong, "peer-1", 2, 5, 11, 100),
            Err(StoreError::NotActiveAuthority)
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 100)
            .unwrap();
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 101)
            .unwrap();
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 5, 12, 102),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((2, 5, 100)),
            "a conflicting incarnation must not change the durable mark"
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 4, 11, 102),
            Err(StoreError::StalePeerAuthority)
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 6, 12, 103)
            .unwrap();
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 6, 11, 104),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((2, 6, 103))
        );
        assert_eq!(store.peer_authority_high_water("peer-2").unwrap(), None);
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 1, 999, 12, 105),
            Err(StoreError::StalePeerAuthority),
            "a larger term cannot revive an older credential generation"
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 3, 1, 13, 106)
            .unwrap();
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((3, 1, 106)),
            "a new credential generation opens a new term namespace"
        );

        // S022/I47: BOOT generations are monotone; random incarnation
        // IDs are equality fences, never ordered counters. Admission and
        // the open-session journal append are one transaction.
        let first = worker_offer("worker-a", 3, 11);
        assert_eq!(
            store.admit_worker_session(&wrong, &first, 1_100),
            Err(StoreError::NotActiveAuthority)
        );
        assert_eq!(
            store.admit_worker_session(&active, &first, 1_100),
            Ok(WorkerAdmission::AdmitNewGeneration)
        );
        assert_eq!(
            store.admit_worker_session(&active, &first, 1_100),
            Ok(WorkerAdmission::AdmitReconnect),
            "same session admission is idempotent"
        );
        assert_eq!(
            store.admit_worker_session(&active, &first, 1_101),
            Ok(WorkerAdmission::AdmitReconnect),
            "one incarnation may hold multiple reconnect sessions"
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 2, u128::MAX), 1_102,),
            Ok(WorkerAdmission::RejectStaleBootGeneration)
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 3, 22), 1_103),
            Ok(WorkerAdmission::RejectCloneAmbiguity)
        );
        assert!(
            !store
                .release_worker_session(
                    &active,
                    &PeerId("worker-a".into()),
                    WorkerIncarnationId(22),
                    1_100,
                    1_104,
                )
                .unwrap()
        );
        assert!(
            store
                .release_worker_session(
                    &active,
                    &PeerId("worker-a".into()),
                    WorkerIncarnationId(11),
                    1_100,
                    1_104,
                )
                .unwrap()
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 3, 22), 1_105),
            Ok(WorkerAdmission::RejectCloneAmbiguity),
            "releasing one reconnect must not clear another open session's fence"
        );
        assert!(
            store
                .release_worker_session(
                    &active,
                    &PeerId("worker-a".into()),
                    WorkerIncarnationId(11),
                    1_101,
                    1_106,
                )
                .unwrap()
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 3, 22), 1_107),
            Ok(WorkerAdmission::RejectCloneAmbiguity),
            "session release cannot adjudicate a detected clone"
        );
        let mut rolled_back = worker_offer("worker-a", 1, 99);
        rolled_back.reenrollment_proof = Some(1);
        assert_eq!(
            store.admit_worker_session(&active, &rolled_back, 1_108),
            Ok(WorkerAdmission::RejectStaleBootGeneration),
            "operator proof cannot lower the durable global high-water"
        );
        let mut reenrolled = worker_offer("worker-a", 3, 99);
        reenrolled.reenrollment_proof = Some(1);
        assert_eq!(
            store.admit_worker_session(&active, &reenrolled, 1_109),
            Ok(WorkerAdmission::AdmitViaReenrollment)
        );
        let mut replay = worker_offer("worker-a", 3, 100);
        replay.reenrollment_proof = Some(1);
        assert_eq!(
            store.admit_worker_session(&active, &replay, 1_110),
            Ok(WorkerAdmission::RejectCloneAmbiguity),
            "a consumed operator proof cannot pick a second clone"
        );
        assert_eq!(
            store.worker_incarnation_fence(&PeerId("worker-a".into())),
            Ok(Some(WorkerIncarnationFenceRecord {
                worker_peer_id: PeerId("worker-a".into()),
                highest_boot_generation: WorkerBootGeneration(3),
                active_incarnation: Some(WorkerIncarnationId(99)),
                clone_ambiguous: true,
                operator_reenrollment_generation: 1,
            }))
        );
        assert_eq!(
            store.worker_incarnation_fence(&PeerId("worker-b".into())),
            Ok(None)
        );

        let max_generation = worker_offer("worker-max", u64::MAX, u128::MAX);
        assert_eq!(
            store.admit_worker_session(&active, &max_generation, 1_111),
            Ok(WorkerAdmission::AdmitNewGeneration)
        );
        assert_eq!(
            store
                .worker_incarnation_fence(&PeerId("worker-max".into()))
                .unwrap()
                .unwrap()
                .highest_boot_generation,
            WorkerBootGeneration(u64::MAX),
        );

        // H038: edge handoff — at most one active row, predecessor NAMED
        // and matching the fence, fence advances only at resolve.
        store.advance_edge_fence(&active, "edge-1", 10).unwrap();
        assert_eq!(
            store.advance_edge_fence(&active, "edge-1", 9),
            Err(StoreError::StaleEdgeIncarnation)
        );
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 11, 9, 200),
            Err(StoreError::EdgeHandoffPredecessorMismatch)
        );
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 10, 10, 200),
            Err(StoreError::StaleEdgeIncarnation)
        );
        store
            .begin_edge_handoff(&active, "edge-1", 11, 10, 200)
            .unwrap();
        store
            .begin_edge_handoff(&active, "edge-1", 11, 10, 200)
            .unwrap(); // idempotent re-begin
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 12, 10, 201),
            Err(StoreError::EdgeHandoffActive)
        );
        assert_eq!(
            store.active_edge_handoff("edge-1").unwrap(),
            Some(EdgeHandoffRow {
                active_incarnation: 11,
                predecessor_incarnation: 10,
                begun_seq: 200,
            })
        );
        assert_eq!(
            store.edge_fence("edge-1").unwrap(),
            Some(10),
            "fence advances only at resolve"
        );
        assert_eq!(
            store.resolve_edge_handoff(&active, "edge-1", 12),
            Err(StoreError::UnknownEdgeHandoff)
        );
        store.resolve_edge_handoff(&active, "edge-1", 11).unwrap();
        assert_eq!(store.edge_fence("edge-1").unwrap(), Some(11));
        assert_eq!(store.active_edge_handoff("edge-1").unwrap(), None);
        // The NEXT handoff must name the NEW fence as predecessor.
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 12, 10, 202),
            Err(StoreError::EdgeHandoffPredecessorMismatch)
        );
        store
            .begin_edge_handoff(&active, "edge-1", 12, 11, 202)
            .unwrap();

        // H038: trust evaluations are an authority-gated append-only
        // versioned ledger.
        let evaluation = TrustEvaluationRow {
            version: 1,
            state: "trusted".to_owned(),
            reason: "verified once".to_owned(),
            evaluated_seq: 300,
        };
        assert_eq!(
            store.append_trust_evaluation(&wrong, &action.action_key, &evaluation),
            Err(StoreError::NotActiveAuthority)
        );
        store
            .append_trust_evaluation(&active, &action.action_key, &evaluation)
            .unwrap();
        assert_eq!(
            store.append_trust_evaluation(&active, &action.action_key, &evaluation),
            Err(StoreError::NonMonotonicTrustEvaluation)
        );
        let demotion = TrustEvaluationRow {
            version: 2,
            state: "suspect".to_owned(),
            reason: "divergent recompute".to_owned(),
            evaluated_seq: 301,
        };
        store
            .append_trust_evaluation(&active, &action.action_key, &demotion)
            .unwrap();
        assert_eq!(
            store.latest_trust_evaluation(&action.action_key).unwrap(),
            Some(demotion)
        );

        // H038: operations — coordinator-only creation, duplicates
        // refused.
        assert_eq!(
            store.create_operation(&wrong, 400, "transfer", "running", 310),
            Err(StoreError::NotActiveAuthority)
        );
        store
            .create_operation(&active, 400, "transfer", "running", 310)
            .unwrap();
        assert_eq!(
            store.create_operation(&active, 400, "transfer", "running", 311),
            Err(StoreError::DuplicateOperation)
        );
        store.update_operation_state(400, "done", 312).unwrap();
        assert_eq!(
            store.update_operation_state(401, "done", 312),
            Err(StoreError::UnknownOperation)
        );
        assert_eq!(store.operation_state(400).unwrap(), Some("done".to_owned()));

        // H038: edge subscribers — first registration wins.
        store
            .register_edge_subscriber("edge-1", "sub-a", 320)
            .unwrap();
        store
            .register_edge_subscriber("edge-1", "sub-a", 999)
            .unwrap(); // no-op; seq 320 retained
        store
            .register_edge_subscriber("edge-1", "sub-b", 321)
            .unwrap();
        assert_eq!(
            store.list_edge_subscribers("edge-1").unwrap(),
            vec!["sub-a".to_owned(), "sub-b".to_owned()]
        );
        assert!(store.remove_edge_subscriber("edge-1", "sub-b").unwrap());
        assert!(!store.remove_edge_subscriber("edge-1", "sub-b").unwrap());

        // H038: manifest metadata — divergence under one digest refused.
        let manifest = digest("rabs.result-manifest.sha256.v1", 80);
        store.record_manifest(&manifest, "tree", 12).unwrap();
        store.record_manifest(&manifest, "tree", 12).unwrap();
        assert_eq!(
            store.record_manifest(&manifest, "tree", 13),
            Err(StoreError::ManifestDivergence)
        );
        assert_eq!(
            store.manifest_meta(&manifest).unwrap(),
            Some(("tree".to_owned(), 12))
        );

        // H038: worker sessions / capabilities / health samples.
        store.record_worker_session("worker-a", 3, 330).unwrap();
        store.record_worker_session("worker-a", 3, 330).unwrap();
        assert_eq!(
            store.record_worker_session("worker-a", 4, 330),
            Err(StoreError::AppendConflict("worker_sessions".into()))
        );
        assert!(store.end_worker_session("worker-a", 330, 340).unwrap());
        assert!(!store.end_worker_session("worker-a", 330, 341).unwrap());
        store.record_worker_capability("worker-a", "nix").unwrap();
        store.record_worker_capability("worker-a", "nix").unwrap();
        store.record_worker_capability("worker-a", "cargo").unwrap();
        assert_eq!(
            store.list_worker_capabilities("worker-a").unwrap(),
            vec!["cargo".to_owned(), "nix".to_owned()]
        );
        store
            .record_worker_health_sample("worker-a", 350, true, "ok")
            .unwrap();
        store
            .record_worker_health_sample("worker-a", 350, true, "ok")
            .unwrap();
        assert_eq!(
            store.record_worker_health_sample("worker-a", 350, false, "ok"),
            Err(StoreError::AppendConflict("worker_health_samples".into()))
        );

        // H038: decision receipts, provenance edges, determinism audits.
        store
            .record_decision_receipt("gc", "run-1", 360, "reclaim", "under pressure")
            .unwrap();
        store
            .record_decision_receipt("gc", "run-1", 360, "reclaim", "under pressure")
            .unwrap();
        assert_eq!(
            store.record_decision_receipt("gc", "run-1", 360, "skip", "under pressure"),
            Err(StoreError::AppendConflict("decision_receipts".into()))
        );
        store
            .add_provenance_edge(&object, &child, "derived-from")
            .unwrap();
        store
            .add_provenance_edge(&object, &child, "derived-from")
            .unwrap();
        store
            .record_determinism_audit(&action.action_key, 20, 370, "deterministic")
            .unwrap();
        store
            .record_determinism_audit(&action.action_key, 20, 370, "deterministic")
            .unwrap();
        assert_eq!(
            store.record_determinism_audit(&action.action_key, 20, 370, "divergent"),
            Err(StoreError::AppendConflict("determinism_audits".into()))
        );

        // H038: materialization records.
        store
            .create_materialization(500, &object, "/work/out", "staging", 380)
            .unwrap();
        store
            .create_materialization(500, &object, "/work/out", "staging", 380)
            .unwrap();
        assert_eq!(
            store.create_materialization(500, &object, "/work/other", "staging", 381),
            Err(StoreError::AppendConflict("materialization_records".into()))
        );
        store
            .update_materialization_state(500, "complete", 382)
            .unwrap();
        assert_eq!(
            store.update_materialization_state(501, "complete", 382),
            Err(StoreError::UnknownMaterialization)
        );
        assert_eq!(
            store.materialization_state(500).unwrap(),
            Some("complete".to_owned())
        );

        // Authority release + handover.
        store.release_authority(&active).unwrap();
        assert_eq!(store.active_authority().unwrap(), None);
        store.acquire_authority(&authority(2)).unwrap();

        store.differential_snapshot().unwrap()
    }

    #[test]
    fn h009_reference_backend_full_behavioral_pass() {
        let engine = RusqliteEngine::open_in_memory().unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        let snapshot = behavioral_pass(&mut store);
        assert!(!snapshot.is_empty());
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h009_frankensqlite_backend_full_behavioral_pass() {
        let engine = FsqliteEngine::open(&fresh_path("fsqlite-pass")).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        let snapshot = behavioral_pass(&mut store);
        assert!(!snapshot.is_empty());
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h009_differential_harness_reference_vs_frankensqlite() {
        // THE H009 acceptance: the identical operation script runs on the
        // reference backend and on FrankenSQLite, and every table dumps
        // IDENTICALLY (outcome equality is asserted inside the pass).
        let reference_engine = RusqliteEngine::open(&fresh_path("ref-diff")).unwrap();
        let mut reference = SqlMetadataStore::open(reference_engine).unwrap();
        let candidate_engine = FsqliteEngine::open(&fresh_path("fsq-diff")).unwrap();
        let mut candidate = SqlMetadataStore::open(candidate_engine).unwrap();
        let reference_snapshot = behavioral_pass(&mut reference);
        let candidate_snapshot = behavioral_pass(&mut candidate);
        assert_eq!(reference_snapshot, candidate_snapshot);
    }

    #[test]
    fn h009_generation_high_water_survives_reopen() {
        // Never-reused generation ids must survive a store restart (the
        // high-water outlives active-slot state; plan §62).
        let path = fresh_path("reopen");
        {
            let engine = RusqliteEngine::open(&path).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            store.acquire_authority(&authority(1)).unwrap();
            let action = ActionEntryRow {
                action_key: digest("rabs.action-key.sha256.v1", 7),
                key_epoch: 0,
                projection_epoch: 0,
            };
            store.upsert_action_entry(&action).unwrap();
            store
                .create_generation(
                    &digest("rabs.authority.sha256.v1", 1),
                    42,
                    &action.action_key,
                )
                .unwrap();
        }
        let engine = RusqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        // Migrations are idempotent across reopen.
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        store.acquire_authority(&authority(1)).unwrap();
        assert_eq!(
            store.create_generation(
                &digest("rabs.authority.sha256.v1", 1),
                42,
                &digest("rabs.action-key.sha256.v1", 7),
            ),
            Err(StoreError::GenerationIdNotAboveHighWater)
        );
    }

    fn boot_authority_recovery<E: SqlEngine>(
        open: fn(&std::path::Path) -> Result<E, StoreError>,
        tag: &str,
    ) {
        let path = fresh_path(tag);
        {
            let mut store = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
            assert_eq!(store.authority_term_high_water("cluster-a").unwrap(), 0);
            store.replace_authority_for_boot(&authority(7)).unwrap();
            // This is the durable state left by the old boot path if it died
            // after releasing its predecessor but before acquiring a new term.
            store.release_authority(&authority(7).digest).unwrap();
        }
        let mut store = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
        store.intern_domain("rabs.authority.sha256.v1");
        assert!(store.active_authority().unwrap().is_none());
        assert_eq!(store.authority_term_high_water("cluster-a").unwrap(), 7);
        assert_eq!(
            store.replace_authority_for_boot(&authority(1)),
            Err(StoreError::AuthorityTermNotAboveHighWater)
        );
        let mut foreign = authority(8);
        foreign.cluster_id = "cluster-b".into();
        assert_eq!(
            store.replace_authority_for_boot(&foreign),
            Err(StoreError::AuthorityClusterMismatch {
                recorded: "cluster-a".into(),
                requested: "cluster-b".into(),
            })
        );
        assert!(store.active_authority().unwrap().is_none());
        // Recover an already-reset legacy active term too: active state is
        // not a substitute for the higher term retained in released history.
        store.acquire_authority(&authority(1)).unwrap();
        assert_eq!(store.authority_term_high_water("cluster-a").unwrap(), 7);
        store.replace_authority_for_boot(&authority(8)).unwrap();
        let before = store.differential_snapshot().unwrap();

        // A real uniqueness failure happens AFTER the old authority is marked
        // released. The database transaction must restore that ownership.
        let mut duplicate_digest = authority(9);
        duplicate_digest.digest = authority(7).digest;
        assert!(matches!(
            store.replace_authority_for_boot(&duplicate_digest),
            Err(StoreError::Backend(_))
        ));
        assert_eq!(store.active_authority().unwrap(), Some(authority(8)));
        assert_eq!(store.differential_snapshot().unwrap(), before);

        let mut out_of_range = authority(9);
        out_of_range.term = i64::MAX as u64 + 1;
        assert!(matches!(
            store.replace_authority_for_boot(&out_of_range),
            Err(StoreError::Corruption(_))
        ));
        assert_eq!(store.differential_snapshot().unwrap(), before);
        out_of_range.term = 9;
        out_of_range.acquired_seq = i64::MAX as u64 + 1;
        assert!(matches!(
            store.replace_authority_for_boot(&out_of_range),
            Err(StoreError::Corruption(_))
        ));
        assert_eq!(store.differential_snapshot().unwrap(), before);
        drop(store);

        let mut store = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
        store.intern_domain("rabs.authority.sha256.v1");
        assert_eq!(store.active_authority().unwrap(), Some(authority(8)));
        assert_eq!(store.authority_term_high_water("cluster-a").unwrap(), 8);
        store.replace_authority_for_boot(&authority(9)).unwrap();
        assert_eq!(store.active_authority().unwrap(), Some(authority(9)));

        // Previously released history cannot silently change cluster even
        // when an older acquisition path left a different active cluster.
        store.release_authority(&authority(9).digest).unwrap();
        foreign.term = 10;
        store.acquire_authority(&foreign).unwrap();
        let before = store.differential_snapshot().unwrap();
        let mut requested = authority(11);
        requested.cluster_id = "cluster-b".into();
        assert!(matches!(
            store.replace_authority_for_boot(&requested),
            Err(StoreError::Corruption(_))
        ));
        assert_eq!(store.active_authority().unwrap(), Some(foreign));
        assert_eq!(store.differential_snapshot().unwrap(), before);
    }

    #[test]
    fn boot_authority_recovery_reference() {
        boot_authority_recovery(RusqliteEngine::open, "boot-authority-reference");
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn boot_authority_recovery_frankensqlite() {
        boot_authority_recovery(FsqliteEngine::open, "boot-authority-frankensqlite");
    }

    fn boot_authority_corrupt_history<E: SqlEngine>(
        open: fn(&std::path::Path) -> Result<E, StoreError>,
        tag: &str,
    ) {
        for malformed in [
            SqlValue::Int(-1),
            SqlValue::Int(0),
            SqlValue::Text("bad".into()),
        ] {
            let mut store = SqlMetadataStore::open(open(&fresh_path(tag)).unwrap()).unwrap();
            let old = authority(1);
            store.acquire_authority(&old).unwrap();
            store.release_authority(&old.digest).unwrap();
            store.acquire_authority(&authority(2)).unwrap();
            store
                .engine_mut()
                .execute(
                    "UPDATE coordinator_authorities SET term = ?1 WHERE key = ?2",
                    &[malformed, SqlValue::Text(digest_key(&old.digest))],
                )
                .unwrap();
            let before = store.differential_snapshot().unwrap();
            assert!(matches!(
                store.replace_authority_for_boot(&authority(3)),
                Err(StoreError::Corruption(_))
            ));
            assert_eq!(store.active_authority().unwrap(), Some(authority(2)));
            assert_eq!(store.differential_snapshot().unwrap(), before);
        }

        let mut store = SqlMetadataStore::open(open(&fresh_path(tag)).unwrap()).unwrap();
        for tag in 1..=3 {
            if tag > 1 {
                store.release_authority(&authority(tag - 1).digest).unwrap();
            }
            store.acquire_authority(&authority(tag)).unwrap();
        }
        // Real SQLite accepts this fractional value in the INTEGER-affinity
        // column. Both aggregate extrema remain valid integers (1 and 3).
        store
            .engine_mut()
            .execute(
                "UPDATE coordinator_authorities SET term = 1.5 WHERE key = ?1",
                &[SqlValue::Text(digest_key(&authority(2).digest))],
            )
            .unwrap();
        let history = "SELECT key, typeof(term), CAST(term AS TEXT), released \
                       FROM coordinator_authorities ORDER BY key";
        let before = store.query(history, &[]).unwrap();
        assert!(matches!(
            store.authority_term_high_water("cluster-a"),
            Err(StoreError::Corruption(_))
        ));
        assert!(matches!(
            store.replace_authority_for_boot(&authority(4)),
            Err(StoreError::Corruption(_))
        ));
        assert_eq!(store.active_authority().unwrap(), Some(authority(3)));
        assert_eq!(store.query(history, &[]).unwrap(), before);
    }

    #[test]
    fn boot_authority_corrupt_history_reference() {
        boot_authority_corrupt_history(RusqliteEngine::open, "boot-authority-corrupt-reference");
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn boot_authority_corrupt_history_frankensqlite() {
        boot_authority_corrupt_history(FsqliteEngine::open, "boot-authority-corrupt-frankensqlite");
    }

    fn allocation_behavior<E: SqlEngine>(store: &mut SqlMetadataStore<E>) {
        let active = authority(1);
        let action = digest("rabs.action-key.sha256.v1", 7);
        let other = digest("rabs.action-key.sha256.v1", 8);
        store.acquire_authority(&active).unwrap();
        store
            .create_generation(&active.digest, 899, &action)
            .unwrap();
        let old = ActionGeneration {
            generation_id: ActionGenerationId(900),
            per_key_ordinal: 255,
            created_under_authority_digest: active.digest.clone(),
        };
        store
            .create_bound_generation(&active.digest, &old, &action)
            .unwrap();
        store.tombstone_generation(900).unwrap();
        let next = store
            .allocate_bound_generation(&active.digest, &action)
            .unwrap();
        assert_eq!(next.generation_id, ActionGenerationId(901));
        assert_eq!(
            next.per_key_ordinal, 256,
            "BE blob ordering crosses byte boundary"
        );
        assert_eq!(next.created_under_authority_digest, active.digest);
        let independent = store
            .allocate_bound_generation(&active.digest, &other)
            .unwrap();
        assert_eq!(independent.generation_id, ActionGenerationId(902));
        assert_eq!(independent.per_key_ordinal, 1);
        assert_eq!(
            store.allocate_bound_generation(&authority(2).digest, &action),
            Err(StoreError::NotActiveAuthority)
        );
        assert_eq!(store.generation_count().unwrap(), 4);

        // Bad older ordinals must refuse even with a valid larger row present.
        for corrupt in [
            SqlValue::Blob(vec![0; 7]),
            SqlValue::Text("00000000".into()),
        ] {
            store
                .engine
                .execute(
                    "UPDATE action_generations SET per_key_ordinal = ?1 WHERE id_hex = ?2",
                    &[corrupt, SqlValue::Text(u128_hex(900))],
                )
                .unwrap();
            assert!(matches!(
                store.allocate_bound_generation(&active.digest, &action),
                Err(StoreError::Corruption(_))
            ));
            assert_eq!(store.generation_count().unwrap(), 4);
            assert_eq!(
                SqlMetadataStore::<E>::generation_high_water(&mut store.engine).unwrap(),
                902
            );
        }
        store
            .engine
            .execute(
                "UPDATE action_generations SET per_key_ordinal = ?1 WHERE id_hex = ?2",
                &[SqlValue::Blob(u64_blob(255)), SqlValue::Text(u128_hex(900))],
            )
            .unwrap();
        let next = store
            .allocate_bound_generation(&active.digest, &action)
            .unwrap();
        assert_eq!(next.generation_id, ActionGenerationId(903));
        assert_eq!(next.per_key_ordinal, 257, "256 must sort above 255");
        let exhausted = ActionGeneration {
            generation_id: ActionGenerationId(904),
            per_key_ordinal: u64::MAX,
            created_under_authority_digest: active.digest.clone(),
        };
        store
            .create_bound_generation(&active.digest, &exhausted, &action)
            .unwrap();
        assert_eq!(
            store.allocate_bound_generation(&active.digest, &action),
            Err(StoreError::GenerationOrdinalExhausted)
        );
        assert_eq!(store.generation_count().unwrap(), 6);
        assert_eq!(
            SqlMetadataStore::<E>::generation_high_water(&mut store.engine).unwrap(),
            904
        );
        store
            .create_generation(&active.digest, u128::MAX, &other)
            .unwrap();
        assert_eq!(
            store.allocate_bound_generation(&active.digest, &other),
            Err(StoreError::GenerationIdentityExhausted)
        );
        assert_eq!(store.generation_count().unwrap(), 7);
    }

    #[test]
    fn allocated_generations_enforce_fences_and_bounds_on_both_sql_engines() {
        let reference = RusqliteEngine::open_in_memory().unwrap();
        allocation_behavior(&mut SqlMetadataStore::open(reference).unwrap());
        #[cfg(feature = "fsqlite")]
        {
            let candidate = FsqliteEngine::open(&fresh_path("allocation-fsq")).unwrap();
            allocation_behavior(&mut SqlMetadataStore::open(candidate).unwrap());
        }
    }

    #[test]
    fn allocated_generation_identity_and_ordinal_survive_reopen_and_new_authority() {
        let path = fresh_path("allocation-reopen");
        let action = digest("rabs.action-key.sha256.v1", 7);
        let old_id = 1_u128 << 100;
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            let active = authority(1);
            store.acquire_authority(&active).unwrap();
            let old = ActionGeneration {
                generation_id: ActionGenerationId(old_id),
                per_key_ordinal: 17,
                created_under_authority_digest: active.digest.clone(),
            };
            store
                .create_bound_generation(&active.digest, &old, &action)
                .unwrap();
            let next = store
                .allocate_bound_generation(&active.digest, &action)
                .unwrap();
            assert_eq!(next.generation_id, ActionGenerationId(old_id + 1));
            assert_eq!(next.per_key_ordinal, 18);
            store.tombstone_generation(next.generation_id.0).unwrap();
            store.release_authority(&active.digest).unwrap();
        }
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        let active = authority(2);
        store.acquire_authority(&active).unwrap();
        store
            .close_generations_for_other_authorities(&active.digest)
            .unwrap();
        let next = store
            .allocate_bound_generation(&active.digest, &action)
            .unwrap();
        assert_eq!(next.generation_id, ActionGenerationId(old_id + 2));
        assert_eq!(next.per_key_ordinal, 19);
        assert_eq!(next.created_under_authority_digest, active.digest);
        assert_eq!(store.generation_count().unwrap(), 3);
    }

    #[test]
    fn h009_domain_restore_is_fail_closed() {
        // A domain never written by this process cannot be silently
        // re-typed on read (R121): a fresh store instance over the same
        // file refuses to restore rows whose domains it has not interned.
        let path = fresh_path("domains");
        {
            let engine = RusqliteEngine::open(&path).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            store.acquire_authority(&authority(1)).unwrap();
        }
        let engine = RusqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_eq!(
            store.active_authority(),
            Err(StoreError::DomainNotInterned(
                "rabs.authority.sha256.v1".to_owned()
            ))
        );
    }

    fn h038_fence_seed(store: &mut dyn RabsMetadataStore) {
        store.acquire_authority(&authority(1)).unwrap();
        let active = digest("rabs.authority.sha256.v1", 1);
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 7, 70), 700),
            Ok(WorkerAdmission::AdmitNewGeneration)
        );
        store.advance_edge_fence(&active, "edge-1", 9).unwrap();
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 100)
            .unwrap();
    }
    fn h038_fence_check_after_reopen(store: &mut dyn RabsMetadataStore) {
        // Fence rows written by the seed survive the reopen: values set
        // before the reopen stay refused after it.
        store.acquire_authority(&authority(1)).unwrap();
        let active = digest("rabs.authority.sha256.v1", 1);
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 5, 12, 101),
            Err(StoreError::StalePeerAuthority),
            "reopening must not let a clone reuse an accepted term"
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 102)
            .unwrap();
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((2, 5, 100))
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 1, 999, 11, 103),
            Err(StoreError::StalePeerAuthority),
            "credential rollback remains fenced after reopening"
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 3, 1, 12, 104)
            .unwrap();
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 999, 11, 105),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((3, 1, 104))
        );
        assert_eq!(
            store
                .worker_incarnation_fence(&PeerId("worker-a".into()))
                .unwrap()
                .unwrap()
                .highest_boot_generation,
            WorkerBootGeneration(7)
        );
        assert_eq!(store.edge_fence("edge-1").unwrap(), Some(9));
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 6, 60), 701),
            Ok(WorkerAdmission::RejectStaleBootGeneration)
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 7, 71), 702),
            Ok(WorkerAdmission::RejectCloneAmbiguity)
        );
        assert_eq!(
            store.advance_edge_fence(&active, "edge-1", 8),
            Err(StoreError::StaleEdgeIncarnation)
        );
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("worker-a", 8, 80), 703),
            Ok(WorkerAdmission::RejectCloneAmbiguity),
            "a self-reported boot increment cannot select the legitimate clone"
        );
        let mut resolved = worker_offer("worker-a", 8, 80);
        resolved.reenrollment_proof = Some(1);
        assert_eq!(
            store.admit_worker_session(&active, &resolved, 704),
            Ok(WorkerAdmission::AdmitViaReenrollment)
        );
    }

    fn seed_v19_worker_fence<E: SqlEngine>(engine: &mut E) {
        for migration in MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 19)
        {
            engine.execute("BEGIN", &[]).unwrap();
            for statement in migration.statements {
                engine.execute(statement, &[]).unwrap();
            }
            engine
                .execute(
                    "INSERT INTO schema_epochs (version, applied_seq) VALUES (?1, 0)",
                    &[SqlValue::Int(i64::from(migration.version))],
                )
                .unwrap();
            engine.execute("COMMIT", &[]).unwrap();
        }
        engine
            .execute(
                "INSERT INTO worker_incarnation_fences (worker, incarnation) VALUES (?1, ?2)",
                &[
                    SqlValue::Text("legacy-worker".to_owned()),
                    SqlValue::Blob(u128_blob(0xCAFE)),
                ],
            )
            .unwrap();
    }

    fn assert_v19_worker_fence_migrated(store: &mut dyn RabsMetadataStore) {
        assert_eq!(store.schema_version(), Ok(SCHEMA_VERSION));
        assert_eq!(
            store.worker_incarnation_fence(&PeerId("legacy-worker".to_owned())),
            Ok(Some(WorkerIncarnationFenceRecord {
                worker_peer_id: PeerId("legacy-worker".to_owned()),
                highest_boot_generation: WorkerBootGeneration(0),
                active_incarnation: Some(WorkerIncarnationId(0xCAFE)),
                clone_ambiguous: true,
                operator_reenrollment_generation: 0,
            })),
            "a pre-S022 row migrates as an ambiguous active generation-zero fence"
        );
    }

    fn seed_v20_attempt_lease<E: SqlEngine>(engine: &mut E) {
        for migration in MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 20)
        {
            engine.execute("BEGIN", &[]).unwrap();
            for statement in migration.statements {
                engine.execute(statement, &[]).unwrap();
            }
            engine
                .execute(
                    "INSERT INTO schema_epochs (version, applied_seq) VALUES (?1, 0)",
                    &[SqlValue::Int(i64::from(migration.version))],
                )
                .unwrap();
            engine.execute("COMMIT", &[]).unwrap();
        }

        let authority = bound_authority_row().digest;
        let action = digest("rabs.action-key.sha256.v1", 7);
        engine
            .execute(
                "INSERT INTO action_generations \
                 (id_hex, id, action_key, authority_key, tombstoned) \
                 VALUES (?1, ?2, ?3, ?4, 0)",
                &[
                    SqlValue::Text(u128_hex(11)),
                    SqlValue::Blob(u128_blob(11)),
                    SqlValue::Text(digest_key(&action)),
                    SqlValue::Text(digest_key(&authority)),
                ],
            )
            .unwrap();
        engine
            .execute(
                "INSERT INTO generation_high_water (kind, value) \
                 VALUES ('action-generation', ?1)",
                &[SqlValue::Blob(u128_blob(11))],
            )
            .unwrap();
        engine
            .execute(
                "INSERT INTO action_attempts (id_hex, id, generation_hex, worker, seq) \
                 VALUES (?1, ?2, ?3, 'lease-worker', 5)",
                &[
                    SqlValue::Text(u128_hex(22)),
                    SqlValue::Blob(u128_blob(22)),
                    SqlValue::Text(u128_hex(11)),
                ],
            )
            .unwrap();
        engine
            .execute(
                "INSERT INTO execution_leases \
                 (id_hex, id, attempt_hex, renewal_seq, expires_at_seq, released) \
                 VALUES (?1, ?2, ?3, 1, 100, 0)",
                &[
                    SqlValue::Text(u128_hex(30)),
                    SqlValue::Blob(u128_blob(30)),
                    SqlValue::Text(u128_hex(22)),
                ],
            )
            .unwrap();
        engine
            .execute(
                "INSERT INTO worker_incarnation_fences \
                 (worker, incarnation, highest_boot_generation, active, \
                  operator_reenrollment_generation) \
                 VALUES ('lease-worker', ?1, ?2, 1, ?3)",
                &[
                    SqlValue::Blob(u128_blob(99)),
                    SqlValue::Blob(u64_blob(3)),
                    SqlValue::Blob(u64_blob(0)),
                ],
            )
            .unwrap();
    }

    fn assert_v20_attempt_lease_fails_closed(store: &mut dyn RabsMetadataStore) {
        assert_eq!(store.schema_version(), Ok(SCHEMA_VERSION));
        store.acquire_authority(&bound_authority_row()).unwrap();
        assert_eq!(
            store.worker_incarnation_fence(&PeerId("lease-worker".to_owned())),
            Ok(Some(WorkerIncarnationFenceRecord {
                worker_peer_id: PeerId("lease-worker".to_owned()),
                highest_boot_generation: WorkerBootGeneration(3),
                active_incarnation: Some(WorkerIncarnationId(99)),
                clone_ambiguous: true,
                operator_reenrollment_generation: 0,
            }))
        );
        let legacy = bound_attempt_authority();
        assert_eq!(
            store.validate_attempt_lease(&legacy, 10),
            Err(StoreError::LegacyUnboundAuthority)
        );
        assert_eq!(
            store.renew_attempt_lease(
                &legacy,
                LeaseRenewal {
                    lease: legacy.execution_lease_id,
                    seq: LeaseRenewalSeq(2),
                },
                200,
                &|| 10,
            ),
            Err(StoreError::LegacyUnboundAuthority)
        );
        let mut legacy_row = publication(7, 1, 40);
        legacy_row.winner_generation = 11;
        legacy_row.winner_attempt = 22;
        assert_eq!(
            store.commit_publication(
                &bound_authority_row().digest,
                Some((&legacy, &|| 10)),
                &legacy_row,
            ),
            Err(StoreError::LegacyUnboundAuthority)
        );
        assert!(!store.has_publication(&legacy.action_key).unwrap());

        let mut selected = worker_offer("lease-worker", 3, 100);
        selected.reenrollment_proof = Some(1);
        assert_eq!(
            store.admit_worker_session(&bound_authority_row().digest, &selected, 200),
            Ok(WorkerAdmission::AdmitViaReenrollment)
        );
        let mut replacement = legacy;
        replacement.action_generation.generation_id = ActionGenerationId(12);
        replacement.action_generation.per_key_ordinal = 2;
        replacement.attempt_id = AttemptId(23);
        replacement.execution_lease_id = ExecutionLeaseId(31);
        replacement.worker_incarnation_id = WorkerIncarnationId(100);
        store
            .upsert_action_entry(&ActionEntryRow {
                action_key: replacement.action_key.clone(),
                key_epoch: 1,
                projection_epoch: 1,
            })
            .unwrap();
        store
            .create_bound_generation(
                &bound_authority_row().digest,
                &replacement.action_generation,
                &replacement.action_key,
            )
            .unwrap();
        store.admit_attempt_lease(&replacement, 201, 300).unwrap();
        assert_eq!(
            store.validate_attempt_lease(&replacement, 10),
            Ok(LeaseState {
                released: false,
                renewal_seq: 1,
                expires_at_own_monotonic_ms: 300,
            })
        );
    }

    #[test]
    fn s022_migrates_populated_v19_worker_fence_reference() {
        let path = fresh_path("s022-v19-ref");
        {
            let mut engine = RusqliteEngine::open(&path).unwrap();
            seed_v19_worker_fence(&mut engine);
        }
        let engine = RusqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_v19_worker_fence_migrated(&mut store);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn s022_migrates_populated_v19_worker_fence_frankensqlite() {
        let path = fresh_path("s022-v19-fsq");
        {
            let mut engine = FsqliteEngine::open(&path).unwrap();
            seed_v19_worker_fence(&mut engine);
        }
        let engine = FsqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_v19_worker_fence_migrated(&mut store);
    }

    #[test]
    fn t038_migrates_populated_v20_attempt_lease_fail_closed_reference() {
        let path = fresh_path("t038-v20-ref");
        {
            let mut engine = RusqliteEngine::open(&path).unwrap();
            seed_v20_attempt_lease(&mut engine);
        }
        let engine = RusqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_v20_attempt_lease_fails_closed(&mut store);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn t038_migrates_populated_v20_attempt_lease_fail_closed_frankensqlite() {
        let path = fresh_path("t038-v20-fsq");
        {
            let mut engine = FsqliteEngine::open(&path).unwrap();
            seed_v20_attempt_lease(&mut engine);
        }
        let engine = FsqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_v20_attempt_lease_fails_closed(&mut store);
    }

    #[test]
    fn s022_and_h038_fences_survive_reopen_reference() {
        let path = fresh_path("h038-fence-ref");
        {
            let engine = RusqliteEngine::open(&path).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            h038_fence_seed(&mut store);
        }
        let engine = RusqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        h038_fence_check_after_reopen(&mut store);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn s022_and_h038_fences_survive_reopen_frankensqlite() {
        let path = fresh_path("h038-fence-fsq");
        {
            let engine = FsqliteEngine::open(&path).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            h038_fence_seed(&mut store);
        }
        let engine = FsqliteEngine::open(&path).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        h038_fence_check_after_reopen(&mut store);
    }

    fn s020_operator_reset_consumption<E: SqlEngine>(
        open: fn(&std::path::Path) -> Result<E, StoreError>,
        tag: &str,
    ) {
        let path = fresh_path(tag);
        let mut store = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
        store.acquire_authority(&authority(1)).unwrap();
        let active = digest("rabs.authority.sha256.v1", 1);
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 100)
            .unwrap();
        // A signature-verified reset (caller-verified; this API consumes
        // it) fencing the old authority must lift the incarnation and
        // generation fences in one atomic step.
        store
            .apply_operator_reset_to_peer(&active, "peer-1", 1, 2, 5, 99)
            .unwrap();
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((2, 5, 1))
        );
        store
            .record_peer_authority_high_water(&active, "peer-1", 2, 5, 99, 201)
            .unwrap();
        assert_eq!(
            store.record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 202),
            Err(StoreError::StalePeerAuthority),
            "the fenced pre-reset incarnation must stay refused"
        );
        // Replayed reset generations are refused by ledger monotonicity.
        assert_eq!(
            store.apply_operator_reset_to_peer(&active, "peer-1", 1, 2, 6, 99),
            Err(StoreError::StaleOperatorReset)
        );
        store
            .apply_operator_reset_to_peer(&active, "peer-1", 2, 3, 7, 100)
            .unwrap();
        assert_eq!(store.highest_operator_reset().unwrap(), Some(2));
        assert_eq!(
            store.peer_authority_high_water("peer-1").unwrap(),
            Some((3, 7, 2))
        );
    }
    #[test]
    fn s020_operator_reset_reopens_fenced_peer_reference() {
        s020_operator_reset_consumption(RusqliteEngine::open, "s020-reset-ref");
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn s020_operator_reset_reopens_fenced_peer_frankensqlite() {
        s020_operator_reset_consumption(FsqliteEngine::open, "s020-reset-fsq");
    }

    fn table_names<E: SqlEngine>(store: &mut SqlMetadataStore<E>) -> Vec<String> {
        store
            .engine_mut()
            .query(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
                &[],
            )
            .unwrap()
            .into_iter()
            .map(|row| match row.into_iter().next() {
                Some(SqlValue::Text(t)) => t,
                other => panic!("table name shape: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn h038_full_authoritative_table_set_no_failure_table() {
        // The COMPLETE Epic-H table surface, pinned exactly: a table
        // appearing or disappearing without this list changing is a
        // schema regression. Deterministic failures are ResultKind
        // publications — the absence of any failure table is asserted
        // below, not just assumed.
        let expected: Vec<String> = [
            "action_attempts",
            "action_entries",
            "action_evidence_index",
            "action_generations",
            "action_key_headers",
            "action_publications",
            "action_serving_states",
            "action_trust_evaluations",
            "adoption_edges",
            "coordinator_authorities",
            "decision_receipts",
            "determinism_audits",
            "divergence_incidents",
            "edge_handoffs",
            "edge_incarnation_fences",
            "edge_subscribers",
            "eviction_tombstones",
            "execution_leases",
            "gc_receipts",
            "gc_runs",
            "gc_tombstones",
            "generation_high_water",
            "key_breakdowns",
            "manifests",
            "materialization_records",
            "native_child_bindings",
            "object_edges",
            "object_locations",
            "objects",
            "observed_input_recipes",
            "operations",
            "operator_resets",
            "peer_authority_high_water",
            "pins",
            "provenance_edges",
            "provisional_ancestry",
            "provisional_install_journal",
            "provisional_obligations",
            "provisional_pin_grants",
            "provisional_pin_lineage",
            "provisional_pins",
            "quarantines",
            "release_verdicts",
            "schema_epochs",
            "serving_blocking_quarantines",
            "trust_states",
            "verification_samples",
            "worker_capabilities",
            "worker_health_samples",
            "worker_incarnation_fences",
            "worker_sessions",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert!(
            expected.iter().all(|name| !name.contains("failure")),
            "deterministic failures are ResultKind publications; no failure table may exist"
        );
        let engine = RusqliteEngine::open_in_memory().unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        assert_eq!(table_names(&mut store), expected);
        #[cfg(feature = "fsqlite")]
        {
            let engine = FsqliteEngine::open(&fresh_path("h038-tables")).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            assert_eq!(table_names(&mut store), expected);
        }
    }

    #[test]
    fn t011_a_release_verdict_round_trips_and_a_rerun_supersedes_it() {
        use rabs_protocol::release_authorization::{
            ReleaseAuthorization, ReleaseAuthorizationMode, authorization,
        };

        let mut verdict = ReleaseVerdict {
            build: "rabs-build-1".to_owned(),
            corpus: "corpus-abc".to_owned(),
            replayed: 1_200,
            explained: 3,
            validity: ServingValidity {
                evaluated_at_unix_micros: 5_000,
                maximum_age_micros: Some(100_000),
                clock_uncertainty_micros: 25,
                coordinator_clock_epoch: 4,
            },
        };

        let stores: Vec<Box<dyn RabsMetadataStore>> = vec![
            Box::new(SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap()),
            // Both engines, because the A002 differential lanes must
            // agree on this table exactly as they do on every other.
            #[cfg(feature = "fsqlite")]
            Box::new(
                SqlMetadataStore::open(
                    FsqliteEngine::open(&fresh_path("t011-release-verdicts")).unwrap(),
                )
                .unwrap(),
            ),
        ];
        for mut store in stores {
            // An unrecorded build reads back as nothing at all, which is
            // the `Absent` standing rather than a silently empty pass.
            assert_eq!(store.release_verdict("rabs-build-1").unwrap(), None);

            store.record_release_verdict(&verdict).unwrap();
            assert_eq!(
                store.release_verdict("rabs-build-1").unwrap().as_ref(),
                Some(&verdict),
                "every field must survive the round trip, including the validity window"
            );

            // A verdict is keyed by BUILD: recording one says nothing
            // about any other build, which is what stops a proof from
            // outliving the binary it examined.
            assert_eq!(store.release_verdict("rabs-build-2").unwrap(), None);

            // A fresh corpus run over the same build SUPERSEDES rather
            // than accumulating: two live verdicts for one build would
            // need a precedence rule, and the only correct answer is
            // "the newest", which is what replacement already is.
            let mut rerun = verdict.clone();
            rerun.corpus = "corpus-def".to_owned();
            rerun.replayed = 1_500;
            rerun.validity.evaluated_at_unix_micros = 9_000;
            store.record_release_verdict(&rerun).unwrap();
            assert_eq!(
                store.release_verdict("rabs-build-1").unwrap(),
                Some(rerun.clone()),
                "the rerun must replace the earlier verdict, not sit beside it"
            );

            // And the durable row drives the real decision: live here,
            // expired once the window elapses, under either mode.
            let stored = store.release_verdict("rabs-build-1").unwrap();
            assert_eq!(
                authorization(stored.as_ref(), "rabs-build-1", 9_500, 4),
                ReleaseAuthorization::Authorized { replayed: 1_500 }
            );
            let expired = authorization(stored.as_ref(), "rabs-build-1", 500_000, 4);
            assert_eq!(expired, ReleaseAuthorization::Expired);
            assert!(!expired.permits_serving(ReleaseAuthorizationMode::Required));
        }

        // A verdict with no expiry stores its NULL max-age as absence of
        // a bound, not as a zero-length window that expires instantly.
        verdict.validity.maximum_age_micros = None;
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        store.record_release_verdict(&verdict).unwrap();
        let stored = store.release_verdict("rabs-build-1").unwrap();
        assert_eq!(
            stored.as_ref().unwrap().validity.maximum_age_micros,
            None,
            "NULL max-age must read back as no bound"
        );
        assert_eq!(
            authorization(stored.as_ref(), "rabs-build-1", i64::MAX, 4),
            ReleaseAuthorization::Authorized { replayed: 1_200 }
        );
    }

    #[test]
    fn h038_deterministic_failure_publishes_as_result_kind() {
        // One publication path for success AND deterministic failure
        // (I16): the failure lands in action_publications carrying its
        // result kind — there is no separate failure table to receive
        // it (asserted structurally in the table-set test above).
        let engine = RusqliteEngine::open_in_memory().unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        store.acquire_authority(&authority(1)).unwrap();
        let active = digest("rabs.authority.sha256.v1", 1);
        let mut row = publication(9, 3, 90);
        row.result_kind = ResultKindTag::DeterministicFailure;
        assert_eq!(
            store.commit_publication(&active, None, &row).unwrap(),
            CommitOutcome::Committed
        );
        let dump = store.differential_snapshot().unwrap();
        assert!(
            dump.iter().any(|line| {
                line.starts_with("action_publications|") && line.contains("|deterministic-failure|")
            }),
            "failure publication must appear in action_publications with its result kind"
        );
    }

    fn t042_authority_digest_mismatch_high_water_rollback_and_edge_handoff_overlap<E: SqlEngine>(
        open: fn(&std::path::Path) -> Result<E, StoreError>,
        tag: &str,
    ) {
        let path = fresh_path(tag);
        let mut store = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
        let active_row = bound_authority_row();
        store.acquire_authority(&active_row).unwrap();
        let active = active_row.digest.clone();

        // 1. R117: Action-generation authority-digest mismatch:
        //    - Creating a bound generation whose `created_under_authority_digest` disagrees with
        //      the active coordinator authority is rejected with `AttemptAuthorityMismatch`.
        //    - Admitting an attempt lease whose `coordinator` authority disagrees with
        //      `action_generation.created_under_authority_digest` is rejected with
        //      `AttemptAuthorityMismatch`.
        let action_key = digest("rabs.action-key.sha256.v1", 7);
        store
            .upsert_action_entry(&ActionEntryRow {
                action_key: action_key.clone(),
                key_epoch: 1,
                projection_epoch: 1,
            })
            .unwrap();
        assert_eq!(
            store.admit_worker_session(&active, &worker_offer("lease-worker", 3, 99), 10),
            Ok(WorkerAdmission::AdmitNewGeneration)
        );

        let mismatched_gen = ActionGeneration {
            generation_id: ActionGenerationId(10),
            per_key_ordinal: 1,
            created_under_authority_digest: digest("rabs.coordinator-authority.v1", 0xEE),
        };
        assert_eq!(
            store.create_bound_generation(&active, &mismatched_gen, &action_key),
            Err(StoreError::AttemptAuthorityMismatch)
        );

        let valid_attempt = bound_attempt_authority();
        store
            .create_bound_generation(&active, &valid_attempt.action_generation, &action_key)
            .unwrap();
        let mut disagreed_coord_attempt = valid_attempt.clone();
        disagreed_coord_attempt.coordinator.term = 2;
        assert_eq!(
            store.admit_attempt_lease(&disagreed_coord_attempt, 11, 500),
            Err(StoreError::NotActiveAuthority)
        );
        let mut disagreed_gen_digest_attempt = valid_attempt.clone();
        disagreed_gen_digest_attempt
            .action_generation
            .created_under_authority_digest = digest("rabs.coordinator-authority.v1", 0xEE);
        assert_eq!(
            store.admit_attempt_lease(&disagreed_gen_digest_attempt, 11, 500),
            Err(StoreError::AttemptAuthorityMismatch)
        );
        store.admit_attempt_lease(&valid_attempt, 12, 500).unwrap();

        // 2. R88 / S020 / S024: Lexicographic peer high-water rollback & operator reset proof:
        //    - Record (credential_generation=2, term=10, incarnation=500).
        //    - Lower credential_generation (1, term=999) is rejected (`StalePeerAuthority`).
        //    - Same credential_generation, lower term (2, term=9) is rejected (`StalePeerAuthority`).
        //    - Same (2, 10) with different incarnation (501) is rejected (`StalePeerAuthority`).
        //    - Higher credential_generation (3, term=1) opens a new term namespace and succeeds.
        //    - Rolling back to (2, 50) or (3, 1, incarnation=777) without reset fails, and
        //      recovering via `apply_operator_reset_to_peer` with a cluster-root-signed proof
        //      succeeds once and rejects replayed reset generations.
        store
            .record_peer_authority_high_water(&active, "edge-peer-1", 2, 10, 500, 100)
            .unwrap();
        assert_eq!(
            store.record_peer_authority_high_water(&active, "edge-peer-1", 1, 999, 500, 101),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "edge-peer-1", 2, 9, 500, 102),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "edge-peer-1", 2, 10, 501, 103),
            Err(StoreError::StalePeerAuthority)
        );
        store
            .record_peer_authority_high_water(&active, "edge-peer-1", 3, 1, 600, 104)
            .unwrap();
        assert_eq!(
            store.peer_authority_high_water("edge-peer-1").unwrap(),
            Some((3, 1, 104))
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "edge-peer-1", 2, 999, 600, 105),
            Err(StoreError::StalePeerAuthority)
        );
        assert_eq!(
            store.record_peer_authority_high_water(&active, "edge-peer-1", 3, 1, 777, 106),
            Err(StoreError::StalePeerAuthority)
        );

        let root_key = digest("rabs.cluster-root-key.sha256.v1", 0x77);
        let fenced_coord = CoordinatorAuthority {
            cluster_id: ClusterId("cluster-a".to_owned()),
            credential_generation: 3,
            term: 1,
            incarnation_id: CoordinatorIncarnationId(600),
        };
        let reset_coord = CoordinatorAuthority {
            cluster_id: ClusterId("cluster-a".to_owned()),
            credential_generation: 3,
            term: 1,
            incarnation_id: CoordinatorIncarnationId(777),
        };
        let signed_reset = rabs_key::authority_binding::ClusterRootSignedOperatorResetProof::sign(
            &root_key,
            rabs_protocol::authority::OperatorResetGeneration(1),
            &fenced_coord,
            reset_coord.clone(),
        );
        let hw = rabs_protocol::authority::PeerAuthorityHighWaterMark {
            cluster_id: ClusterId("cluster-a".to_owned()),
            credential_generation: 3,
            highest_term_within_generation: 1,
            last_incarnation_id: CoordinatorIncarnationId(600),
            operator_reset_generation: rabs_protocol::authority::OperatorResetGeneration(0),
        };
        let verified_reset_gen = signed_reset
            .verify(&root_key, &hw, &reset_coord)
            .expect("cluster-root operator reset proof verifies");
        store
            .apply_operator_reset_to_peer(
                &active,
                "edge-peer-1",
                verified_reset_gen.0,
                reset_coord.credential_generation,
                reset_coord.term,
                reset_coord.incarnation_id.0,
            )
            .unwrap();
        assert_eq!(
            store.apply_operator_reset_to_peer(&active, "edge-peer-1", 1, 3, 2, 888),
            Err(StoreError::StaleOperatorReset)
        );

        // 3. R118 / S024: Bounded predecessor-naming edge-handoff overlap:
        //    - Fence edge at incarnation 50.
        //    - Handoff naming wrong predecessor (49 != 50) -> `EdgeHandoffPredecessorMismatch`.
        //    - Handoff with non-advancing incarnation (50 -> 50) -> `StaleEdgeIncarnation`.
        //    - Begin handoff (active=51, predecessor=50) succeeds and is idempotent for (51, 50).
        //    - Overlapping handoff beyond the admitted pair (active=52, predecessor=50 or 51)
        //      is rejected with `EdgeHandoffActive`.
        //    - Resolving handoff atomically advances `edge_incarnation_fences` to 51.
        store.advance_edge_fence(&active, "edge-1", 50).unwrap();
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 51, 49, 200),
            Err(StoreError::EdgeHandoffPredecessorMismatch)
        );
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 50, 50, 200),
            Err(StoreError::StaleEdgeIncarnation)
        );
        store
            .begin_edge_handoff(&active, "edge-1", 51, 50, 200)
            .unwrap();
        store
            .begin_edge_handoff(&active, "edge-1", 51, 50, 200)
            .unwrap();
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 52, 50, 201),
            Err(StoreError::EdgeHandoffActive)
        );
        assert_eq!(
            store.begin_edge_handoff(&active, "edge-1", 52, 51, 201),
            Err(StoreError::EdgeHandoffActive)
        );
        assert_eq!(
            store.resolve_edge_handoff(&active, "edge-1", 52),
            Err(StoreError::UnknownEdgeHandoff)
        );
        store.resolve_edge_handoff(&active, "edge-1", 51).unwrap();
        assert_eq!(store.active_edge_handoff("edge-1").unwrap(), None);
        assert_eq!(store.edge_fence("edge-1").unwrap(), Some(51));
    }

    #[test]
    fn t042_authority_digest_mismatch_lexicographic_high_water_rollback_and_edge_handoff_overlap_reference()
     {
        t042_authority_digest_mismatch_high_water_rollback_and_edge_handoff_overlap(
            RusqliteEngine::open,
            "t042-ref",
        );
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn t042_authority_digest_mismatch_lexicographic_high_water_rollback_and_edge_handoff_overlap_frankensqlite()
     {
        t042_authority_digest_mismatch_high_water_rollback_and_edge_handoff_overlap(
            FsqliteEngine::open,
            "t042-fsq",
        );
    }
}

#[cfg(test)]
mod object_location_tests {
    use super::*;
    use crate::blob_store::{
        BlobStoreLayout, DurabilityPolicy, PutError, PutLimits, PutOutcome, put_if_absent,
    };
    use crate::digest_set::{DigestRequest, digest_set};
    use std::time::Duration;

    struct CountedEngine<E> {
        inner: E,
        begins: usize,
        commits: usize,
    }

    impl<E> CountedEngine<E> {
        fn new(inner: E) -> Self {
            Self {
                inner,
                begins: 0,
                commits: 0,
            }
        }

        fn reset_counts(&mut self) {
            self.begins = 0;
            self.commits = 0;
        }
    }

    impl<E: SqlEngine> SqlEngine for CountedEngine<E> {
        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
            match sql {
                "BEGIN" => self.begins += 1,
                "COMMIT" => self.commits += 1,
                _ => {}
            }
            self.inner.execute(sql, params)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<Vec<Vec<SqlValue>>, StoreError> {
            self.inner.query(sql, params)
        }
    }

    fn object() -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
            bytes: [42; 32],
        }
    }

    fn snapshot(store: &mut dyn RabsMetadataStore) -> [Vec<Vec<SqlValue>>; 2] {
        [
            store
                .query(
                    "SELECT key, algo, domain, bytes, logical_size FROM objects ORDER BY key",
                    &[],
                )
                .unwrap(),
            store
                .query(
                    "SELECT object_key, store_path, verified_seq, encoding, quarantined, durable \
                     FROM object_locations ORDER BY object_key, store_path",
                    &[],
                )
                .unwrap(),
        ]
    }

    fn fixture() -> (
        tempfile::TempDir,
        SqlMetadataStore<CountedEngine<RusqliteEngine>>,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let engine = RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap();
        let mut store = SqlMetadataStore::open(CountedEngine::new(engine)).unwrap();
        store.engine.reset_counts();
        (directory, store)
    }

    fn atomic_record_reopen<E: SqlEngine>(open: fn(&std::path::Path) -> Result<E, StoreError>) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("meta.sqlite");
        let mut store = SqlMetadataStore::open(CountedEngine::new(open(&path).unwrap())).unwrap();
        let id = object();
        store.engine.reset_counts();
        store.record_object(&id, 64).unwrap();
        store
            .add_location(&id, "/cas/object", Some(7), "raw-v1", true)
            .unwrap();
        assert_eq!((store.engine.begins, store.engine.commits), (2, 2));
        let split = snapshot(&mut store);

        store.engine.reset_counts();
        store
            .record_object_location(&id, 64, "/cas/object", Some(7), "raw-v1", true)
            .unwrap();
        assert_eq!((store.engine.begins, store.engine.commits), (1, 1));
        assert_eq!(snapshot(&mut store), split);
        assert!(store.object_durably_located(&id).unwrap());

        // A verified duplicate still cannot clear an incident quarantine,
        // and a caller's weaker durability claim must not be promoted.
        store
            .set_location_quarantined(&id, "/cas/object", true)
            .unwrap();
        store
            .record_object_location(&id, 64, "/cas/object", None, "raw-v1", false)
            .unwrap();
        assert!(!store.object_located(&id).unwrap());
        let quarantined = snapshot(&mut store);
        drop(store);
        let mut reopened = SqlMetadataStore::open(open(&path).unwrap()).unwrap();
        assert_eq!(snapshot(&mut reopened), quarantined);
        assert_eq!(
            reopened.set_location_quarantined(&id, "/cas/object", false),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert!(reopened.object_locations(&id).unwrap().is_empty());
        assert!(!reopened.object_durably_located(&id).unwrap());
        reopened
            .record_object_location(&id, 64, "/cas/replica", Some(8), "raw-v1", true)
            .unwrap();
        assert!(reopened.object_durably_located(&id).unwrap());
    }

    #[test]
    fn atomic_record_matches_split_metadata_with_one_commit_reference() {
        atomic_record_reopen(RusqliteEngine::open);
    }

    #[test]
    fn manifest_edges_commit_once_and_survive_reopen() {
        let (_directory, mut store) = fixture();
        let parent = object();
        let mut children = Vec::new();
        for byte in 0..32 {
            children.push(TypedDigest {
                bytes: [byte; 32],
                ..object()
            });
        }
        let edges = "SELECT parent_key, child_key, kind FROM object_edges ORDER BY child_key, kind";
        store.add_object_edges(&parent, &[], "output").unwrap();
        assert_eq!((store.engine.begins, store.engine.commits), (0, 0));
        for child in &children {
            store.add_object_edge(&parent, child, "output").unwrap();
        }
        assert_eq!((store.engine.begins, store.engine.commits), (32, 32));
        let expected = store.query(edges, &[]).unwrap();
        assert_eq!(expected.len(), 32);

        let (batch_dir, mut batch) = fixture();
        children.push(children[0].clone());
        batch
            .add_object_edges(&parent, &children, "output")
            .unwrap();
        assert_eq!((batch.engine.begins, batch.engine.commits), (1, 1));
        drop(batch);
        let mut reopened = SqlMetadataStore::open(
            RusqliteEngine::open(&batch_dir.path().join("meta.sqlite")).unwrap(),
        )
        .unwrap();
        assert_eq!(reopened.query(edges, &[]).unwrap(), expected);
    }

    #[test]
    fn failed_manifest_edge_rolls_back_the_batch_and_preserves_prior_edges() {
        let (_directory, mut store) = fixture();
        let parent = object();
        let first = TypedDigest {
            bytes: [1; 32],
            ..object()
        };
        let second = TypedDigest {
            bytes: [2; 32],
            ..object()
        };
        store.add_object_edge(&parent, &first, "prior").unwrap();
        store
            .engine
            .execute(
                "CREATE TRIGGER refuse_second BEFORE INSERT ON object_edges \
                 WHEN NEW.kind = 'batch' AND EXISTS (SELECT 1 FROM object_edges WHERE kind = 'batch') \
                 BEGIN SELECT RAISE(ABORT, 'edge fault'); END",
                &[],
            )
            .unwrap();
        store.engine.reset_counts();
        assert!(
            store
                .add_object_edges(&parent, &[first, second], "batch")
                .is_err()
        );
        assert_eq!((store.engine.begins, store.engine.commits), (1, 0));
        assert_eq!(
            store.query("SELECT kind FROM object_edges", &[]).unwrap(),
            vec![vec![SqlValue::Text("prior".into())]]
        );
    }

    #[test]
    fn pack_members_commit_together_and_a_late_failure_leaves_no_partial_locations() {
        let (_directory, mut store) = fixture();
        let members: Vec<_> = (0..32_u8)
            .map(|byte| {
                let bytes = vec![byte; 32];
                let id = digest_set(&bytes, DigestRequest::default(), None)
                    .unwrap()
                    .atp_content_id;
                (id, bytes)
            })
            .collect();
        let inputs: Vec<_> = members
            .iter()
            .map(|(id, bytes)| (id.clone(), bytes.as_slice()))
            .collect();
        let pack = crate::pack::build_pack(&inputs).unwrap();
        let index = crate::pack::PackIndex::parse(&pack).unwrap();
        let ids: Vec<_> = members.into_iter().map(|(id, _)| id).collect();
        let register = |store: &mut dyn RabsMetadataStore, path| {
            crate::pack::record_pack_member_locations(store, path, &index, &ids, true)
        };
        store
            .engine
            .execute(
                "CREATE TRIGGER refuse_late BEFORE INSERT ON object_locations \
                 WHEN NEW.store_path LIKE '/bad#%' AND (SELECT COUNT(*) FROM object_locations) = 31 \
                 BEGIN SELECT RAISE(ABORT, 'pack fault'); END",
                &[],
            )
            .unwrap();
        assert!(register(&mut store, "/bad").is_err());
        assert_eq!((store.engine.begins, store.engine.commits), (1, 0));
        assert_eq!(snapshot(&mut store).map(|rows| rows.len()), [0, 0]);
        store.engine.reset_counts();
        register(&mut store, "/good").unwrap();
        assert_eq!((store.engine.begins, store.engine.commits), (1, 1));
        assert_eq!(snapshot(&mut store).map(|rows| rows.len()), [32, 32]);
        for id in ids {
            assert!(store.object_durably_located(&id).unwrap());
        }
    }

    #[test]
    fn serving_copy_quarantine_is_inspectable_repairable_and_fenced_on_recurrence() {
        use crate::materialization::{inspect_quarantine, list_quarantines};
        let (directory, mut store) = fixture();
        let bytes = b"a verified replacement for a damaged serving copy";
        let id = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let path = directory.path().join("replica.raw");
        let subject = path.to_str().unwrap();
        std::fs::write(&path, b"damaged copy").unwrap();
        store
            .record_object_location(&id, bytes.len() as u64, subject, Some(7), "raw-v1", true)
            .unwrap();
        store.set_location_quarantined(&id, subject, true).unwrap();
        let holds = list_quarantines(&mut store, None).unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].scope, QuarantineScope::Location);
        assert_eq!(holds[0].subject, subject);
        assert_eq!(holds[0].reason, LOCATION_INTEGRITY_QUARANTINE_REASON);
        assert_eq!(
            store.verify_quarantine_repair(QuarantineScope::Location, subject),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &digest_key(&id))
                .unwrap()
                .is_none()
        );
        std::fs::write(&path, bytes).unwrap();
        let first = store
            .verify_quarantine_repair(QuarantineScope::Location, subject)
            .unwrap();
        assert!(!store.object_located(&id).unwrap());
        drop(store);
        let mut store = SqlMetadataStore::open(
            RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap(),
        )
        .unwrap();
        assert!(
            store
                .release_quarantine_with_receipt(QuarantineScope::Location, subject, &first, 9)
                .unwrap()
        );
        assert!(store.object_located(&id).unwrap());
        assert!(list_quarantines(&mut store, None).unwrap().is_empty());

        // A second failure needs its own proof even when the physical bytes
        // are restored identically. No old proof or direct flag clear works.
        std::fs::write(&path, b"second damage").unwrap();
        store.set_location_quarantined(&id, subject, true).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let second = store
            .verify_quarantine_repair(QuarantineScope::Location, subject)
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(
            store.release_quarantine_with_receipt(QuarantineScope::Location, subject, &first, 10),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert_eq!(
            store.set_location_quarantined(&id, subject, false),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert!(
            store
                .release_quarantine_with_receipt(QuarantineScope::Location, subject, &second, 10)
                .unwrap()
        );

        // A semantic/device hold is not downgraded by the serving flag API.
        store
            .add_quarantine(
                QuarantineScope::Location,
                subject,
                "operator-device-investigation",
            )
            .unwrap();
        store.set_location_quarantined(&id, subject, true).unwrap();
        assert_eq!(
            store.verify_quarantine_repair(QuarantineScope::Location, subject),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert_eq!(
            inspect_quarantine(&mut store, QuarantineScope::Location, subject)
                .unwrap()
                .unwrap()
                .reason,
            "operator-device-investigation"
        );
    }

    #[test]
    fn legacy_copy_flags_are_read_only_visible_and_survive_restart_before_repair() {
        use crate::materialization::{inspect_quarantine, list_quarantines};
        use crate::startup_reconciliation::{Drift, SetFilesystem, reconcile_startup};
        let (directory, mut store) = fixture();
        let bytes = b"legacy replacement bytes";
        let id = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let path = directory.path().join("legacy.raw");
        let subject = path.to_str().unwrap();
        store
            .record_object_location(&id, bytes.len() as u64, subject, None, "raw-v1", false)
            .unwrap();
        // Exactly the old durable state: one flag, no scoped incident or
        // repair evidence. The missing copy must remain identifiable.
        store
            .engine_mut()
            .execute("UPDATE object_locations SET quarantined = 1", &[])
            .unwrap();
        let key = digest_key(&id);
        store
            .add_quarantine(
                QuarantineScope::LogicalObject,
                &key,
                "scrub-all-replicas-corrupt",
            )
            .unwrap();
        store
            .add_quarantine(QuarantineScope::ActionEntry, "held-action", "trust-revoked")
            .unwrap();
        let before = store.differential_snapshot().unwrap();
        drop(store);
        let db_path = directory.path().join("meta.sqlite");
        {
            let mut reader = SqlMetadataStore::open_inspection(&db_path).unwrap();
            let all = list_quarantines(&mut reader, None).unwrap();
            assert_eq!(all.len(), 3);
            let locations = list_quarantines(&mut reader, Some(QuarantineScope::Location)).unwrap();
            assert_eq!(locations.len(), 1);
            assert_eq!(locations[0].subject, subject);
            assert_eq!(
                inspect_quarantine(&mut reader, QuarantineScope::Location, subject).unwrap(),
                Some(locations[0].clone())
            );
            assert_eq!(reader.differential_snapshot().unwrap(), before);
        }
        let mut store = SqlMetadataStore::open(RusqliteEngine::open(&db_path).unwrap()).unwrap();
        let startup = reconcile_startup(&mut store, &SetFilesystem::default()).unwrap();
        assert!(startup.repaired.is_empty());
        assert!(matches!(
            startup.reported.as_slice(),
            [Drift::MissingQuarantinedLocation { object_key, store_path }]
                if object_key == &key && store_path == subject
        ));
        assert_eq!(
            store.verify_quarantine_repair(QuarantineScope::Location, subject),
            Err(StoreError::QuarantineRequiresRepair)
        );
        assert_eq!(store.differential_snapshot().unwrap(), before);
        std::fs::write(&path, bytes).unwrap();
        let repair = store
            .verify_quarantine_repair(QuarantineScope::Location, subject)
            .unwrap();
        assert_eq!(
            store
                .verify_quarantine_repair(QuarantineScope::Location, subject)
                .unwrap(),
            repair
        );
        assert!(
            store
                .release_quarantine_with_receipt(QuarantineScope::Location, subject, &repair, 1)
                .unwrap()
        );
        let holds = list_quarantines(&mut store, None).unwrap();
        assert_eq!(
            holds.len(),
            2,
            "location repair preserves logical and action holds"
        );
        let logical = store
            .verify_quarantine_repair(QuarantineScope::LogicalObject, &key)
            .unwrap();
        assert!(
            store
                .release_quarantine_with_receipt(QuarantineScope::LogicalObject, &key, &logical, 2)
                .unwrap()
        );
        assert_eq!(list_quarantines(&mut store, None).unwrap().len(), 1);
        assert!(store.object_located(&id).unwrap());
        assert!(!store.object_durably_located(&id).unwrap());
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn atomic_record_matches_split_metadata_with_one_commit_frankensqlite() {
        atomic_record_reopen(FsqliteEngine::open);
    }

    #[test]
    fn location_failure_rolls_back_new_and_existing_objects_and_reopens_cleanly() {
        for existing in [false, true] {
            let (directory, mut store) = fixture();
            let id = object();
            if existing {
                store
                    .record_object_location(&id, 64, "/cas/object", Some(7), "raw-v1", false)
                    .unwrap();
                store
                    .set_location_quarantined(&id, "/cas/object", true)
                    .unwrap();
            }
            let before = snapshot(&mut store);
            store
                .engine
                .execute(
                    "CREATE TRIGGER refuse_location BEFORE INSERT ON object_locations \
                 BEGIN SELECT RAISE(ABORT, 'location fault'); END",
                    &[],
                )
                .unwrap();
            store.engine.reset_counts();
            let error = store
                .record_object_location(&id, 128, "/cas/object", Some(8), "raw-v1", true)
                .unwrap_err();
            assert!(
                matches!(error, StoreError::Backend(ref detail) if detail.contains("location fault"))
            );
            assert_eq!((store.engine.begins, store.engine.commits), (1, 0));
            assert!(store.engine.inner.conn.is_autocommit());
            assert_eq!(snapshot(&mut store), before);
            drop(store);

            let mut reopened = SqlMetadataStore::open(
                RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap(),
            )
            .unwrap();
            assert_eq!(snapshot(&mut reopened), before);
            reopened
                .engine
                .execute("DROP TRIGGER refuse_location", &[])
                .unwrap();
            reopened
                .record_object_location(&id, 64, "/cas/object", Some(9), "raw-v1", true)
                .unwrap();
            assert_eq!(reopened.object_durably_located(&id).unwrap(), !existing);
        }
    }

    #[test]
    fn busy_atomic_commit_rolls_back_both_rows_and_same_connection_can_retry() {
        let (directory, mut store) = fixture();
        // Force a real failed COMMIT using SQLite's supported rollback
        // journal. This is a test-only fault; production remains WAL/FULL.
        store
            .engine
            .inner
            .conn
            .pragma_update(None, "journal_mode", "DELETE")
            .unwrap();
        store
            .engine
            .inner
            .conn
            .busy_timeout(Duration::ZERO)
            .unwrap();
        let reader = rusqlite::Connection::open_with_flags(
            directory.path().join("meta.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM objects", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        let before = snapshot(&mut store);
        let error = store
            .record_object_location(&object(), 64, "/cas/object", None, "raw-v1", true)
            .unwrap_err();
        assert!(
            matches!(error, StoreError::Backend(ref detail) if detail.contains("locked") || detail.contains("busy"))
        );
        assert_eq!((store.engine.begins, store.engine.commits), (1, 1));
        assert!(store.engine.inner.conn.is_autocommit());
        assert_eq!(snapshot(&mut store), before);
        reader.execute_batch("ROLLBACK").unwrap();

        store.engine.reset_counts();
        store
            .record_object_location(&object(), 64, "/cas/object", None, "raw-v1", true)
            .unwrap();
        assert_eq!((store.engine.begins, store.engine.commits), (1, 1));
        assert!(store.engine.inner.conn.is_autocommit());
        assert!(store.object_durably_located(&object()).unwrap());
    }

    #[test]
    fn invalid_object_or_location_ranges_do_not_begin_a_transaction() {
        let (_directory, mut store) = fixture();
        for (size, verified) in [(u64::MAX, None), (64, Some(u64::MAX))] {
            assert!(matches!(
                store.record_object_location(
                    &object(),
                    size,
                    "/cas/object",
                    verified,
                    "raw-v1",
                    true
                ),
                Err(StoreError::Corruption(_))
            ));
            assert_eq!((store.engine.begins, store.engine.commits), (0, 0));
            assert_eq!(
                snapshot(&mut store),
                [Vec::<Vec<SqlValue>>::new(), Vec::new()]
            );
        }
    }

    #[test]
    fn full_blob_put_and_verified_duplicate_each_commit_metadata_once() {
        let (directory, mut store) = fixture();
        let layout = BlobStoreLayout::open(&directory.path().join("cas")).unwrap();
        let bytes = b"complete durable bytes before atomic metadata";
        let id = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        for duplicate in [false, true] {
            store.engine.reset_counts();
            let outcome = put_if_absent(
                &layout,
                &mut store,
                &id,
                &mut bytes.as_slice(),
                PutLimits::default(),
                DurabilityPolicy::FULL,
            )
            .unwrap();
            let path = match outcome {
                PutOutcome::Stored { path } => {
                    assert!(!duplicate);
                    path
                }
                PutOutcome::IdempotentDuplicate { path } => {
                    assert!(duplicate);
                    path
                }
            };
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!((store.engine.begins, store.engine.commits), (1, 1));
            assert!(store.object_durably_located(&id).unwrap());
            assert_eq!(
                store.object_locations(&id).unwrap(),
                vec![(path, "raw-v1".into(), true)]
            );
        }
        assert_eq!(
            store.query("PRAGMA journal_mode", &[]).unwrap(),
            vec![vec![SqlValue::Text("wal".into())]]
        );
        assert_eq!(
            store.query("PRAGMA synchronous", &[]).unwrap(),
            vec![vec![SqlValue::Int(2)]]
        );
        let before = snapshot(&mut store);
        drop(store);
        let mut reopened = SqlMetadataStore::open(
            RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap(),
        )
        .unwrap();
        assert_eq!(snapshot(&mut reopened), before);
        assert!(reopened.object_durably_located(&id).unwrap());
    }

    #[test]
    fn blob_location_failure_keeps_complete_bytes_and_duplicate_repairs_metadata() {
        let (directory, mut store) = fixture();
        let layout = BlobStoreLayout::open(&directory.path().join("cas")).unwrap();
        let bytes = b"durable publication survives a failed metadata transaction";
        let id = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let path = layout.published_path(&id, "raw-v1", &id);
        store
            .engine
            .execute(
                "CREATE TRIGGER refuse_location BEFORE INSERT ON object_locations \
             BEGIN SELECT RAISE(ABORT, 'location fault'); END",
                &[],
            )
            .unwrap();
        assert!(matches!(
            put_if_absent(
                &layout,
                &mut store,
                &id,
                &mut bytes.as_slice(),
                PutLimits::default(),
                DurabilityPolicy::FULL,
            ),
            Err(PutError::Store(StoreError::Backend(ref detail))) if detail.contains("location fault")
        ));
        assert!(store.engine.inner.conn.is_autocommit());
        assert_eq!(
            snapshot(&mut store),
            [Vec::<Vec<SqlValue>>::new(), Vec::new()]
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        drop(store);

        let engine = RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap();
        let mut reopened = SqlMetadataStore::open(CountedEngine::new(engine)).unwrap();
        assert_eq!(
            snapshot(&mut reopened),
            [Vec::<Vec<SqlValue>>::new(), Vec::new()]
        );
        reopened
            .engine
            .execute("DROP TRIGGER refuse_location", &[])
            .unwrap();
        reopened.engine.reset_counts();
        assert_eq!(
            put_if_absent(
                &layout,
                &mut reopened,
                &id,
                &mut bytes.as_slice(),
                PutLimits::default(),
                DurabilityPolicy::FULL,
            )
            .unwrap(),
            PutOutcome::IdempotentDuplicate {
                path: path.to_string_lossy().into_owned()
            }
        );
        assert_eq!((reopened.engine.begins, reopened.engine.commits), (1, 1));
        assert!(reopened.object_durably_located(&id).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[cfg(test)]
mod action_key_provenance_tests {
    use super::*;
    use crate::action_inspection::inspect_action;
    use rabs_key::action_key::compute_action_key;
    use rabs_protocol::descriptor::ActionClass;
    use std::time::Duration;

    const CLASS_KIND: &str = "rabs-live-action-class-v1";
    const CLASS_REASON: &str = "semantic class bound to the submitted action descriptor";
    const RUNTIME_CLASS: &str = "rustc-dependency-compile";

    struct CountedEngine {
        inner: RusqliteEngine,
        begins: usize,
        commits: usize,
        provenance_inserts: usize,
    }

    impl CountedEngine {
        fn reset_counts(&mut self) {
            self.begins = 0;
            self.commits = 0;
            self.provenance_inserts = 0;
        }
    }

    impl SqlEngine for CountedEngine {
        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
            match sql {
                "BEGIN" => self.begins += 1,
                "COMMIT" => self.commits += 1,
                _ => {}
            }
            if sql.starts_with("INSERT INTO key_breakdowns")
                || sql.starts_with("INSERT INTO decision_receipts")
                || sql.starts_with("INSERT INTO action_key_headers")
            {
                self.provenance_inserts += 1;
            }
            self.inner.execute(sql, params)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<Vec<Vec<SqlValue>>, StoreError> {
            self.inner.query(sql, params)
        }
    }

    fn digest(domain: &'static str, tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain,
            bytes: [tag; 32],
        }
    }

    fn descriptor() -> ActionDescriptor {
        ActionDescriptor {
            key_epoch: 3,
            projection_epoch: 4,
            action_class: ActionClass::RustcDependencyCompile,
            normalized_invocation: digest("rabs.invocation.v1", 1),
            virtual_working_directory: digest("rabs.virtual-cwd.v1", 2),
            action_inputs: digest("rabs.inputs.v1", 3),
            negative_dependencies: digest("rabs.negdeps.v1", 4),
            dependency_inputs: digest("rabs.dependencies.v1", 5),
            toolchain: digest("rabs.toolchain-contract.v1", 6),
            output_platform: digest("rabs.output-platform.v1", 7),
            environment: digest("rabs.environment.v1", 8),
            sandbox_semantic_policy: digest("rabs.sandbox-policy.v1", 9),
            build_path_semantic_policy: digest("rabs.build-path-policy.v1", 10),
            execution_semantics: digest("rabs.execution-semantics.v1", 11),
            output_declarations: digest("rabs.outputs.v1", 12),
        }
    }

    fn fixture() -> (
        tempfile::TempDir,
        SqlMetadataStore<CountedEngine>,
        AuthorityRow,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let engine = CountedEngine {
            inner: RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap(),
            begins: 0,
            commits: 0,
            provenance_inserts: 0,
        };
        let mut store = SqlMetadataStore::open(engine).unwrap();
        let authority = AuthorityRow {
            digest: digest("rabs.authority.sha256.v1", 90),
            cluster_id: "provenance-test".into(),
            incarnation: 1,
            term: 1,
            acquired_seq: 1,
        };
        store.acquire_authority(&authority).unwrap();
        store.engine.reset_counts();
        (directory, store, authority)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        headers: Vec<Vec<SqlValue>>,
        components: Vec<Vec<SqlValue>>,
        receipts: Vec<Vec<SqlValue>>,
    }

    fn snapshot(store: &mut SqlMetadataStore<CountedEngine>) -> Snapshot {
        let mut snapshot = legacy_snapshot(store);
        snapshot.headers = store
            .query(
                "SELECT action_key, key_epoch, projection_epoch, action_class_tag \
                 FROM action_key_headers ORDER BY action_key",
                &[],
            )
            .unwrap();
        snapshot
    }

    fn legacy_snapshot(store: &mut SqlMetadataStore<CountedEngine>) -> Snapshot {
        Snapshot {
            headers: Vec::new(),
            components: store
                .query(
                    "SELECT action_key, component, algo, domain, bytes FROM key_breakdowns \
                     ORDER BY action_key, component",
                    &[],
                )
                .unwrap(),
            receipts: store
                .query(
                    "SELECT kind, subject, seq, decision, reason FROM decision_receipts \
                     ORDER BY kind, subject, seq",
                    &[],
                )
                .unwrap(),
        }
    }

    fn assert_visible_components(directory: &tempfile::TempDir, descriptor: &ActionDescriptor) {
        let expected = compute_action_key(descriptor);
        let report = inspect_action(
            &directory.path().join("meta.sqlite"),
            &digest_key(&expected.final_key),
        )
        .unwrap();
        assert_eq!(report.action_key, digest_key(&expected.final_key));
        assert!(report.observed);
        assert_eq!(report.runtime_class.as_deref(), Some(RUNTIME_CLASS));
        let header = report.breakdown_header.as_ref().unwrap();
        assert_eq!(header.key_epoch, expected.key_epoch);
        assert_eq!(header.projection_epoch, expected.projection_epoch);
        assert_eq!(header.action_class_tag, expected.action_class_tag);
        assert_eq!(report.breakdown.items.len(), 12);
        assert!(!report.breakdown.truncated);
        for expected in expected.components {
            let recorded = report
                .breakdown
                .items
                .iter()
                .find(|recorded| recorded.component == expected.name)
                .unwrap();
            assert_eq!(recorded.algorithm, algo_tag(expected.digest.algorithm));
            assert_eq!(recorded.domain, expected.digest.domain);
            assert_eq!(recorded.digest_hex, hex(&expected.digest.bytes));
        }
    }

    #[test]
    fn complete_provenance_is_durable_idempotent_and_commits_once() {
        let (directory, mut store, authority) = fixture();
        let descriptor = descriptor();
        store
            .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
            .unwrap();
        assert_eq!(store.engine.begins, 1);
        assert_eq!(store.engine.commits, 1);
        assert_eq!(store.engine.provenance_inserts, 14);
        assert_visible_components(&directory, &descriptor);
        let breakdown = compute_action_key(&descriptor);
        assert!(store.differential_snapshot().unwrap().contains(&format!(
            "action_key_headers|{}|{}|{}|{}",
            digest_key(&breakdown.final_key),
            breakdown.key_epoch,
            breakdown.projection_epoch,
            breakdown.action_class_tag,
        )));
        let before_retry = snapshot(&mut store);
        store.engine.reset_counts();
        store
            .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
            .unwrap();
        assert_eq!(store.engine.begins, 1);
        assert_eq!(store.engine.commits, 1);
        assert_eq!(store.engine.provenance_inserts, 0);
        assert_eq!(snapshot(&mut store), before_retry);
        drop(store);
        assert_visible_components(&directory, &descriptor);
    }

    #[test]
    fn matching_receipt_only_and_partial_historical_rows_are_completed() {
        for (component_count, has_class, has_header) in [
            (0, true, false),
            (3, false, false),
            (3, true, false),
            (0, false, true),
            (3, true, true),
            (12, true, false),
        ] {
            let (directory, mut store, authority) = fixture();
            let descriptor = descriptor();
            let breakdown = compute_action_key(&descriptor);
            if has_header {
                store
                    .engine
                    .execute(
                        "INSERT INTO action_key_headers VALUES (?1, ?2, ?3, ?4)",
                        &[
                            SqlValue::Text(digest_key(&breakdown.final_key)),
                            SqlValue::Int(i64::from(breakdown.key_epoch)),
                            SqlValue::Int(i64::from(breakdown.projection_epoch)),
                            SqlValue::Int(i64::from(breakdown.action_class_tag)),
                        ],
                    )
                    .unwrap();
            }
            for component in breakdown.components.iter().take(component_count) {
                store
                    .put_key_breakdown(&breakdown.final_key, component.name, &component.digest)
                    .unwrap();
            }
            if has_class {
                store
                    .record_decision_receipt(
                        CLASS_KIND,
                        &digest_key(&breakdown.final_key),
                        0,
                        RUNTIME_CLASS,
                        CLASS_REASON,
                    )
                    .unwrap();
            }
            store.engine.reset_counts();
            store
                .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
                .unwrap();
            assert_eq!(store.engine.begins, 1);
            assert_eq!(store.engine.commits, 1);
            assert_eq!(
                store.engine.provenance_inserts,
                12 - component_count + usize::from(!has_class) + usize::from(!has_header)
            );
            assert_visible_components(&directory, &descriptor);
        }
    }

    fn legacy_fixture() -> (
        tempfile::TempDir,
        SqlMetadataStore<CountedEngine>,
        ActionDescriptor,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let mut engine = CountedEngine {
            inner: RusqliteEngine::open(&directory.path().join("meta.sqlite")).unwrap(),
            begins: 0,
            commits: 0,
            provenance_inserts: 0,
        };
        engine.execute("BEGIN", &[]).unwrap();
        for migration in MIGRATIONS
            .iter()
            .take_while(|migration| migration.version <= 25)
        {
            for statement in migration.statements {
                engine.execute(statement, &[]).unwrap();
            }
            engine
                .execute(
                    "INSERT INTO schema_epochs VALUES (?1, 0)",
                    &[SqlValue::Int(i64::from(migration.version))],
                )
                .unwrap();
        }
        engine.execute("COMMIT", &[]).unwrap();
        // Deliberately skip open's upgrade to exercise an actual v25 store.
        let mut store = SqlMetadataStore {
            engine,
            domains: HashMap::new(),
            access: StoreAccess::Normal,
        };
        let descriptor = descriptor();
        let breakdown = compute_action_key(&descriptor);
        for component in &breakdown.components {
            store
                .put_key_breakdown(&breakdown.final_key, component.name, &component.digest)
                .unwrap();
        }
        store
            .record_decision_receipt(
                CLASS_KIND,
                &digest_key(&breakdown.final_key),
                0,
                RUNTIME_CLASS,
                CLASS_REASON,
            )
            .unwrap();
        store.engine.reset_counts();
        (directory, store, descriptor)
    }

    #[test]
    fn v25_upgrade_preserves_provenance_without_inventing_headers() {
        let (directory, mut store, descriptor) = legacy_fixture();
        let action_key = digest_key(&compute_action_key(&descriptor).final_key);
        let before = legacy_snapshot(&mut store);
        let legacy = inspect_action(&directory.path().join("meta.sqlite"), &action_key).unwrap();
        assert_eq!(legacy.schema_version, 25);
        assert_eq!(legacy.breakdown.items.len(), 12);
        assert!(legacy.breakdown_header.is_none());

        store.apply_migrations().unwrap();
        assert_eq!(store.schema_version(), Ok(SCHEMA_VERSION));
        assert_eq!(store.engine.begins, 1);
        assert_eq!(store.engine.commits, 1);
        assert_eq!(snapshot(&mut store), before);
        let upgraded = inspect_action(&directory.path().join("meta.sqlite"), &action_key).unwrap();
        assert_eq!(upgraded.schema_version, SCHEMA_VERSION);
        assert!(upgraded.breakdown_header.is_none());
        assert_eq!(upgraded.breakdown, legacy.breakdown);
        assert_eq!(upgraded.runtime_class, legacy.runtime_class);
    }

    #[test]
    fn failed_v26_upgrade_rolls_back_header_table_and_retries_on_same_connection() {
        let (_directory, mut store, _descriptor) = legacy_fixture();
        let before = legacy_snapshot(&mut store);
        store
            .engine
            .execute(
                "CREATE TRIGGER refuse_header_epoch BEFORE INSERT ON schema_epochs \
                 WHEN NEW.version = 26 BEGIN SELECT RAISE(ABORT, 'header epoch fault'); END",
                &[],
            )
            .unwrap();
        assert!(matches!(
            store.apply_migrations(),
            Err(StoreError::Backend(_))
        ));
        assert!(store.engine.inner.conn.is_autocommit());
        assert_eq!(store.schema_version(), Ok(25));
        assert!(
            store
                .query(
                    "SELECT name FROM sqlite_schema WHERE name = 'action_key_headers'",
                    &[]
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(legacy_snapshot(&mut store), before);

        store
            .engine
            .execute("DROP TRIGGER refuse_header_epoch", &[])
            .unwrap();
        store.engine.reset_counts();
        store.apply_migrations().unwrap();
        assert_eq!(store.schema_version(), Ok(SCHEMA_VERSION));
        assert!(store.engine.inner.conn.is_autocommit());
        assert_eq!(store.engine.begins, 1);
        assert_eq!(store.engine.commits, 1);
        assert_eq!(snapshot(&mut store), before);
    }

    #[test]
    fn conflicting_components_extras_and_class_receipts_are_never_replaced() {
        for conflict in [
            "bytes",
            "domain",
            "algorithm",
            "name",
            "excess",
            "header-key-epoch",
            "header-projection-epoch",
            "header-action-class",
            "class",
            "reason",
        ] {
            let (_directory, mut store, authority) = fixture();
            let descriptor = descriptor();
            let breakdown = compute_action_key(&descriptor);
            let first = &breakdown.components[0];
            let table = match conflict {
                "header-key-epoch" | "header-projection-epoch" | "header-action-class" => {
                    let mut header = [
                        breakdown.key_epoch,
                        breakdown.projection_epoch,
                        breakdown.action_class_tag,
                    ];
                    let index = match conflict {
                        "header-key-epoch" => 0,
                        "header-projection-epoch" => 1,
                        _ => 2,
                    };
                    header[index] += 1;
                    store
                        .engine
                        .execute(
                            "INSERT INTO action_key_headers VALUES (?1, ?2, ?3, ?4)",
                            &[
                                SqlValue::Text(digest_key(&breakdown.final_key)),
                                SqlValue::Int(i64::from(header[0])),
                                SqlValue::Int(i64::from(header[1])),
                                SqlValue::Int(i64::from(header[2])),
                            ],
                        )
                        .unwrap();
                    "action_key_headers"
                }
                "class" | "reason" => {
                    store
                        .record_decision_receipt(
                            CLASS_KIND,
                            &digest_key(&breakdown.final_key),
                            0,
                            if conflict == "class" {
                                "different-class"
                            } else {
                                RUNTIME_CLASS
                            },
                            if conflict == "reason" {
                                "different-reason"
                            } else {
                                CLASS_REASON
                            },
                        )
                        .unwrap();
                    "decision_receipts"
                }
                "excess" => {
                    for component in &breakdown.components {
                        store
                            .put_key_breakdown(
                                &breakdown.final_key,
                                component.name,
                                &component.digest,
                            )
                            .unwrap();
                    }
                    store
                        .put_key_breakdown(&breakdown.final_key, "unexpected", &first.digest)
                        .unwrap();
                    "key_breakdowns"
                }
                _ => {
                    let mut retained = first.digest.clone();
                    if conflict == "bytes" {
                        retained.bytes[0] ^= 1;
                    }
                    if conflict == "domain" {
                        retained.domain = "rabs.other-component.v1";
                    }
                    store
                        .put_key_breakdown(
                            &breakdown.final_key,
                            if conflict == "name" {
                                "unexpected"
                            } else {
                                first.name
                            },
                            &retained,
                        )
                        .unwrap();
                    if conflict == "algorithm" {
                        store
                            .engine
                            .execute("UPDATE key_breakdowns SET algo = 'unsupported'", &[])
                            .unwrap();
                    }
                    "key_breakdowns"
                }
            };
            let before = snapshot(&mut store);
            assert_eq!(
                store.record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS),
                Err(StoreError::AppendConflict(table.into())),
                "conflict: {conflict}"
            );
            assert_eq!(snapshot(&mut store), before, "conflict: {conflict}");
            assert!(store.engine.inner.conn.is_autocommit());
        }
    }

    #[test]
    fn inactive_authority_cannot_record_components_or_class() {
        let (_directory, mut store, authority) = fixture();
        let descriptor = descriptor();
        let before = snapshot(&mut store);
        assert_eq!(
            store.record_action_key_provenance(
                &digest("rabs.authority.sha256.v1", 99),
                &descriptor,
                RUNTIME_CLASS,
            ),
            Err(StoreError::NotActiveAuthority)
        );
        store.release_authority(&authority.digest).unwrap();
        assert_eq!(
            store.record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS),
            Err(StoreError::NotActiveAuthority)
        );
        assert_eq!(snapshot(&mut store), before);
        assert!(store.engine.inner.conn.is_autocommit());
    }

    #[test]
    fn late_sql_failures_roll_back_components_and_receipt_together() {
        for (table, condition) in [
            ("key_breakdowns", "NEW.component = 'output_declarations'"),
            (
                "decision_receipts",
                "NEW.kind = 'rabs-live-action-class-v1'",
            ),
            ("action_key_headers", "1"),
        ] {
            let (directory, mut store, authority) = fixture();
            let descriptor = descriptor();
            store
                .engine
                .execute(
                    &format!(
                        "CREATE TRIGGER refuse_provenance BEFORE INSERT ON {table} \
                         WHEN {condition} BEGIN SELECT RAISE(ABORT, 'provenance fault'); END"
                    ),
                    &[],
                )
                .unwrap();
            let before = snapshot(&mut store);
            assert!(matches!(
                store.record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS),
                Err(StoreError::Backend(_))
            ));
            assert_eq!(snapshot(&mut store), before);
            assert!(store.engine.inner.conn.is_autocommit());
            store
                .engine
                .execute("DROP TRIGGER refuse_provenance", &[])
                .unwrap();
            store
                .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
                .unwrap();
            assert_visible_components(&directory, &descriptor);
        }
    }

    #[test]
    fn file_stores_use_a_durable_write_ahead_log_readable_by_read_only_inspectors() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("meta.sqlite");
        let read_only = || {
            let reader = rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            reader
                .query_row("SELECT v FROM wal_probe", [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        {
            let mut store = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
            assert_eq!(
                store.query("PRAGMA journal_mode", &[]).unwrap(),
                vec![vec![SqlValue::Text("wal".into())]]
            );
            // FULL: every commit is fsynced before it returns, as before.
            assert_eq!(
                store.query("PRAGMA synchronous", &[]).unwrap(),
                vec![vec![SqlValue::Int(2)]]
            );
            store
                .engine
                .execute("CREATE TABLE wal_probe (v INTEGER)", &[])
                .unwrap();
            store
                .engine
                .execute("INSERT INTO wal_probe VALUES (7)", &[])
                .unwrap();
            // Inspectors (`rch why`) read committed state while it is open...
            assert_eq!(read_only(), 7);
        }
        // ...after it closed cleanly, and a reopen keeps the journal mode.
        assert_eq!(read_only(), 7);
        let mut reopened = SqlMetadataStore::open(RusqliteEngine::open(&path).unwrap()).unwrap();
        assert_eq!(
            reopened.query("PRAGMA journal_mode", &[]).unwrap(),
            vec![vec![SqlValue::Text("wal".into())]]
        );
    }

    #[test]
    fn busy_commit_rolls_back_and_same_connection_can_retry() {
        let (directory, mut store, authority) = fixture();
        store
            .engine
            .inner
            .conn
            .pragma_update(None, "journal_mode", "DELETE")
            .unwrap();
        store
            .engine
            .inner
            .conn
            .busy_timeout(Duration::ZERO)
            .unwrap();
        let reader = rusqlite::Connection::open_with_flags(
            directory.path().join("meta.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let count: i64 = reader
            .query_row("SELECT count(*) FROM key_breakdowns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);

        let descriptor = descriptor();
        let before = snapshot(&mut store);
        let error = store
            .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
            .unwrap_err();
        assert!(
            matches!(error, StoreError::Backend(ref detail) if detail.contains("locked") || detail.contains("busy"))
        );
        // SQLite retains a failed COMMIT's transaction unless our actual
        // in_txn cleanup rolls it back. Check the SAME connection explicitly.
        assert!(store.engine.inner.conn.is_autocommit());
        assert_eq!(store.engine.provenance_inserts, 14);
        assert_eq!(store.engine.commits, 1);
        assert_eq!(snapshot(&mut store), before);
        reader.execute_batch("ROLLBACK").unwrap();

        store.engine.reset_counts();
        store
            .record_action_key_provenance(&authority.digest, &descriptor, RUNTIME_CLASS)
            .unwrap();
        assert_eq!(store.engine.commits, 1);
        assert!(store.engine.inner.conn.is_autocommit());
        assert_visible_components(&directory, &descriptor);
    }
}
