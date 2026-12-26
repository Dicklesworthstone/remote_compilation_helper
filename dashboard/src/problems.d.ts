/** Types for `./problems.js` — see that file for the semantics. */

import type { ActiveBuild, Alert, BuildTiming, BuildTuple, BuildWindow, CommandCounts, CompilerSurvey, DiskMount, Dispatcher, GrowthCap, HistoryPoint, Issue, PlacementHold, RecentBuild, RemediationHint, SelectionBlocker, Snapshot, Worker, WorkerPressure } from "./types";

export function queueBlockers(value: unknown): SelectionBlocker[];
export function packBuildTiming(timing: unknown): [1, ...(number | null)[]] | null;
export function buildTimingFields(slot: unknown): { timing_ms?: BuildTiming };
export function packBuildCompletion(record: unknown): NonNullable<BuildTuple[8]> | null;
export function buildCompletionFields(slot: unknown): Pick<RecentBuild, "id" | "cancellation">;

export function placementHold(status: unknown): PlacementHold | null;
export function workerTags(tags: unknown): string[];
export function validGrowthCap(value: unknown): value is number;
export function growthCap(d: Dispatcher, worker: string, endpoint?: Pick<Worker, "host" | "user">): GrowthCap | null;
export function poolPolicy(d: Dispatcher): {
  worker_conflicts: Worker[];
  worker_holds: { worker: string; hold: PlacementHold }[] | null;
  growth_caps: (GrowthCap & { worker: string })[];
  workers_pinned_only: number | null;
  reservationReason: string | null;
};
export function holdsByWorker(dispatchers: readonly Dispatcher[]): Map<string, Map<string, PlacementHold>>;
export function pinReason(status: string, holds?: ReadonlyMap<string, PlacementHold>): string | null;
export function mountLabel(mount?: DiskMount): string | null;
export function diskUsagePct(sample: Pick<WorkerPressure, "disk_free_gb" | "disk_total_gb">): number | null;
export function historyDiskFree(point: HistoryPoint, snap: Snapshot): number | null;
export function pressureReason(pressure: WorkerPressure, diskUsedPct: number | null, fallback: string): string;
export function recordLocation(value: unknown): "remote" | "local" | "unknown";
export function recentWorkerBuilds(builds: readonly RecentBuild[], workerId: string): RecentBuild[];
export function buildWindow(d: Dispatcher): BuildWindow;
export function retainedCoverage(devs: readonly Dispatcher[]): {
  reporting: number;
  complete: number;
  remote: number;
  local: number;
  unknown: number;
};

export function commandShare(c?: CommandCounts | null): { owed: number; pct: number | null };
export function commandSummary(c?: CommandCounts | null): { share: string; others: string | null };
export function commandCoverage(devs: readonly Dispatcher[]): {
  reporting: number;
  /** Every machine reports, over windows of the same length. */
  complete: boolean;
  owed: number;
  answered: number;
  ran_here: number;
  refused: number;
  no_result: number;
  client_lost: number;
  pct: number | null;
};

export function compilerSurvey(d: Dispatcher, now?: number): CompilerSurvey;
export function compilerTotals(devs: readonly Dispatcher[], now?: number): {
  local_builds_running: number | null;
  compiler_surveys_known: number;
  compiler_surveys_total: number;
};

export type ProblemSeverity = "critical" | "warn" | "info";

export interface Problem {
  severity: ProblemSeverity;
  kind: string;
  target: string;
  detail: string;
  /** ISO time the daemon first raised it, or "". */
  since: string;
  /** Command to run, or "". */
  action: string;
  /** Where to run it: a dev machine id, "collector", or "". */
  on: string;
}

export interface NextAction {
  severity: ProblemSeverity;
  on: string;
  run: string;
  /** `|`-joined targets this command addresses. */
  fixes: string;
}

export interface FleetVersion {
  version: string | null;
  machines: number;
  off_version: string[];
}

export interface ProblemKindInfo {
  severity: ProblemSeverity;
  meaning: string;
  fix: string;
}

export const SEVERITY_RANK: Record<ProblemSeverity, number>;
export const PROBLEM_KINDS: Record<string, ProblemKindInfo>;
export function exactBuildId(value: unknown, exactText?: boolean): string | null;
export function canonicalWrapper(value: unknown): string | null;
export function orphanStatus(tuple: unknown, exactIds: boolean): ActiveBuild["orphan_status"];
export function orphanNotice(row: ActiveBuild): string | null;
export function jobInspection(row: { local_wrapper_id?: string | null; orphan_status?: ActiveBuild["orphan_status"] }): string | null;
export function jobRecoveryHint(b: ActiveBuild): string | null;

export type ProblemWorker = Worker & { health: string; reason?: string; healthReason?: string };
export type ProblemDev = Dispatcher & {
  level: string;
  reason?: string;
  levelReason?: string;
  remediation_hints?: RemediationHint[];
  alert_records?: Alert[];
  issue_records?: Issue[];
  active_records?: ActiveBuild[];
};

export function fleetVersion(
  devs: readonly Pick<Dispatcher, "id" | "reachable" | "daemon">[],
): FleetVersion;

/** The stall rules, shared by the card, the drawer, the diagnose view and the problem list. */
export function isHookDead(b: Pick<ActiveBuild, "hook_alive"> | null | undefined): boolean;
export function isStalledBuild(
  b:
    | Pick<
        ActiveBuild,
        "hook_alive" | "heartbeat_stale" | "progress_stale" | "build_age_secs" | "confidence"
      >
    | null
    | undefined,
): boolean;

export function activeCounts(d: ProblemDev, worker?: string): {
  observed: number;
  hook_dead: number;
  stalled: number;
  complete: boolean;
  unattributed: number;
  hidden_dead: number;
  hidden_stalled: number;
};

export function buildProblems(input: {
  now?: number;
  workers: readonly ProblemWorker[];
  devs: readonly ProblemDev[];
  snapshotValid?: boolean;
  ageSeconds?: number;
  staleAfter?: number;
  target?: { type: "worker" | "dev_machine" | "both"; id: string; worker_id?: string } | null;
}): {
  problems: Problem[];
  next_actions: NextAction[];
  fleet_version: FleetVersion;
  problems_total: number;
  problems_critical: number;
  problems_omitted: number;
};
