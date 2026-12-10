// The UI talks to the core through this interface. The desktop app
// implements it with Tauri commands (varlink on the Rust side); tests and
// design work use the fixture implementation.
import type {
  AppDestination,
  TrafficPoint,
  RestorePoint,
  RestorePointPlanEntry,
  SystemSnapshotStatus,
  FirewallState,
  AppEntry,
  ComplianceReport,
  DnsStatus,
  Finding,
  HistoryEntry,
  ImportSummary,
  Info,
  MonitorStatus,
  Plan,
  PluginInfo,
  Posture,
  Prompt,
  Proposal,
  Transaction,
} from '../gen/contracts';

/** A compliance profile the machine can be evaluated against. */
export interface ComplianceProfileSummary {
  framework: string;
  version: string;
  controls: number;
}

/** A named varlink error, e.g. `com.ibexwall.Core.PermissionDenied`. */
export class TransportError extends Error {
  constructor(
    readonly code: string,
    readonly parameters: Record<string, unknown> = {},
  ) {
    super(code);
    this.name = 'TransportError';
  }

  get kind(): 'denied' | 'auth-required' | 'no-agent' | 'locked' | 'unreachable' | 'other' {
    if (this.code.endsWith('.PermissionDenied')) return 'denied';
    // ADR-0045: a password is needed. When the call already allowed the
    // dialog and still got this, no agent could show one.
    if (this.code.endsWith('.AuthenticationRequired')) {
      return this.parameters['interactive_possible'] === false ? 'no-agent' : 'auth-required';
    }
    if (this.code.endsWith('.Locked')) return 'locked';
    if (this.code === 'unreachable') return 'unreachable';
    return 'other';
  }
}

/** The message key that explains why a change did not happen. */
export function changeErrorKey(error: unknown): string {
  if (!(error instanceof TransportError)) return 'change-failed-other';
  switch (error.kind) {
    case 'denied':
      return 'auth-refused';
    case 'auth-required':
      return 'auth-required';
    case 'no-agent':
      return 'auth-no-agent';
    case 'locked':
      return 'change-locked';
    case 'unreachable':
      return 'change-unreachable';
    default:
      return 'change-failed-other';
  }
}

/** What the desktop entries say about an app; the screen falls back to its own. */
export interface AppDisplay {
  key: string;
  name?: string | null;
  /** A `data:image/...` URL. */
  icon?: string | null;
}

export type PromptScope = 'once' | 'destination' | 'always';

export interface AppsListing {
  monitor: MonitorStatus;
  apps: AppEntry[];
}

/** A new access token: shown once, with the plan patch that holds only its hash. */
export interface NewToken {
  token: string;
  patch: Record<string, unknown>;
}

export interface NewTokenRequest {
  name: string;
  preset: string;
  client?: string;
  expires?: string;
  /** The person's own secret; empty to have one generated. */
  secret?: string;
}

/** An applied change, and what went wrong after it was already in place. */
export type Applied = Transaction & { warning?: string };

export interface Transport {
  getInfo(): Promise<Info>;
  getPosture(): Promise<Posture>;
  getDnsStatus(): Promise<DnsStatus>;
  getFirewall(): Promise<FirewallState>;
  listApps(): Promise<AppsListing>;
  /** Names and icons from this session's desktop entries (what is found). */
  getAppInfo(
    apps: { key: string; kind: string; id: string; exe_path?: string | null }[],
  ): Promise<AppDisplay[]>;
  getAppDestinations(app: string): Promise<AppDestination[]>;
  /** What an app sent and received, in steps of 15 minutes up to 48 hours (an hour beyond). */
  getAppTraffic(app: string, hours: number): Promise<TrafficPoint[]>;
  setAppMode(app: string, mode: string): Promise<void>;
  setDefaultMode(mode: string): Promise<void>;
  /** Connections held in Ask mode, oldest first. */
  listPrompts(): Promise<Prompt[]>;
  answerPrompt(id: string, decision: 'allow' | 'block', scope: PromptScope): Promise<void>;
  listPlugins(): Promise<PluginInfo[]>;
  listFindings(plugin?: string): Promise<Finding[]>;
  runChecks(plugin?: string): Promise<{ findings: Finding[]; failed: string[] }>;
  setPluginEnabled(id: string, enabled: boolean): Promise<void>;
  /** A plugin's configuration as applied now (all layers merged). */
  getConfig(plugin: string): Promise<{ effective: Record<string, unknown>; locks: string[] }>;
  /** Turns the connection monitor unit on or off (needs a password). */
  setMonitorEnabled(enabled: boolean): Promise<void>;
  getManifest(id: string): Promise<Record<string, unknown>>;
  planChange(plugin: string, patch: Record<string, unknown>): Promise<Plan>;
  apply(planId: string, confirmTimeoutSeconds?: number): Promise<Applied>;
  /** System snapshots before risky changes (ADR-0050). */
  getSystemSnapshots(): Promise<SystemSnapshotStatus>;
  setSystemSnapshots(enabled: boolean): Promise<void>;
  confirm(transactionId: string): Promise<void>;
  rollback(target: string): Promise<Transaction>;
  history(limit?: number): Promise<HistoryEntry[]>;
  /** Restore points (ADR-0048): what is queued, applied, kept and undone. */
  listRestorePoints(): Promise<RestorePoint[]>;
  createRestorePoint(name: string): Promise<void>;
  /** The plan is the list of transactions going back would undo. */
  restorePointPlan(name: string): Promise<RestorePointPlanEntry[]>;
  restorePointApply(name: string): Promise<{ undone: string[] }>;
  /** Saves the settings file (ADR-0049) and returns where it went. */
  exportState(): Promise<string>;
  /** What importing this file would change; writes nothing. */
  previewImport(file: string): Promise<ImportSummary>;
  /** Writes the file's settings; the machine itself does not change. */
  applyImport(file: string): Promise<void>;
  /** Changes an AI assistant proposed, newest first. */
  listProposals(status?: Proposal['status']): Promise<Proposal[]>;
  /** Approving applies the reviewed plan; the core refuses it if the plan changed. */
  decideProposal(id: string, decision: 'approve' | 'reject'): Promise<void>;
  /** Makes an access token on this machine; the secret never goes through the core. */
  makeAssistantToken(request: NewTokenRequest): Promise<NewToken>;
  /** Compliance profiles the machine can be evaluated against. */
  listCompliance(): Promise<ComplianceProfileSummary[]>;
  /** One profile's controls and their states. */
  getCompliance(profile: string): Promise<ComplianceReport>;
  /** A person's answer for a control no check can measure. Needs authentication. */
  setAttestation(answer: {
    control_id: string;
    owner: string;
    statement: string;
    expires_at: number | null;
  }): Promise<void>;
  /** A reasoned, expiring exception for a control that is not met. Needs authentication. */
  setException(answer: {
    control_id: string;
    owner: string;
    justification: string;
    expires_at: number;
  }): Promise<void>;
  /** Managed-mode: the effective config, locks and their sources. */
  getEffective(): Promise<{
    config: Record<string, unknown>;
    locks: string[];
    sources: Record<string, string>;
    /** An organisation's signed policy is applied (F11b). */
    managed: boolean;
  }>;
}
