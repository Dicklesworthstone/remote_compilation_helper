//! Live admission adapter for the shared physical CAS collector.
//!
//! The mount and metadata mutex exclude participating writers throughout each
//! pass. Busy stores, refused startup reconciliation and missing live authority
//! defer collection. Representation handling, durable unlink intents, monotonic
//! grace, incident holds, pin closure and recovery belong to `rabs-cas` so the
//! daemon and the offline operator execute the same physical engine.

use super::store::LiveCas;
use rabs_cas::gc::{GcMode, GcWorld};
use rabs_cas::metadata_store::{RabsMetadataStore, RusqliteEngine, SqlMetadataStore};
pub use rabs_cas::physical_gc::ReclaimReport;
use rabs_cas::physical_gc::{ReclaimContext, ReclaimOptions, Reclaimer as CasReclaimer};
use std::sync::TryLockError;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

/// One janitor-owned collector; the shared engine retains bounded observations.
#[derive(Debug, Default)]
pub struct Reclaimer {
    inner: CasReclaimer,
}

impl Reclaimer {
    /// Reclaim at most `limit` canonical blob locations, after `grace`. A busy
    /// store is deferred rather than queued behind foreground compilation.
    pub fn sweep(
        &mut self,
        cas: &LiveCas,
        grace: Duration,
        limit: usize,
    ) -> Result<ReclaimReport, String> {
        self.with_owner(cas, grace, limit, |collector, store, context, options| {
            collector.sweep(store, context, options)
        })
    }

    #[cfg(test)]
    fn sweep_clock(
        &mut self,
        cas: &LiveCas,
        grace: Duration,
        limit: usize,
        clock: &impl Fn() -> Instant,
    ) -> Result<ReclaimReport, String> {
        self.with_owner(cas, grace, limit, |collector, store, context, options| {
            collector.sweep_clock(store, context, options, clock)
        })
    }

    fn with_owner(
        &mut self,
        cas: &LiveCas,
        grace: Duration,
        limit: usize,
        run: impl FnOnce(
            &mut CasReclaimer,
            &mut SqlMetadataStore<RusqliteEngine>,
            ReclaimContext<'_>,
            ReclaimOptions<'_>,
        ) -> Result<ReclaimReport, String>,
    ) -> Result<ReclaimReport, String> {
        if grace.is_zero() || !(1..=1024).contains(&limit) {
            return Err("physical GC requires positive grace and 1..=1024 locations".into());
        }
        if cas.serving_refused {
            return Ok(ReclaimReport::deferred("reconciliation-refused"));
        }
        let mut store = match cas.store().try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Ok(ReclaimReport::deferred("store-busy")),
            Err(TryLockError::Poisoned(_)) => return Err("metadata lock poisoned".into()),
        };
        if store
            .active_authority()
            .map_err(|error| format!("{error:?}"))?
            .is_none()
        {
            return Ok(ReclaimReport::deferred("no-authority"));
        }
        let world = GcWorld {
            reclaim_budget: limit,
            ..GcWorld::default()
        };
        run(
            &mut self.inner,
            &mut store,
            ReclaimContext {
                cas_root: cas.cas_root(),
                layout: cas.layout(),
                verify_owner: &|_| cas.verify_mount_path(),
            },
            ReclaimOptions {
                grace,
                limit,
                world: &world,
                mode: GcMode::Normal,
            },
        )
    }
}

#[cfg(test)]
mod tests;
