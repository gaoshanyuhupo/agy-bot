import type {
  BotConfigPatchPayload,
  BotConfigResponse,
  ModelOption,
  ModelsResponse,
  ProjectOption,
} from "./types";
import type { TimerScheduler } from "./botEventScheduler";

export type ProjectsLoadStatus = "idle" | "loading" | "loaded" | "error";

export interface WorkspaceMetaViewState {
  bot: string;
  isFederationMode: boolean;
  meta: ModelsResponse | null;
  projectsStatus: ProjectsLoadStatus;
  metaError: string | null;
  botConfigCanEdit: boolean;
  savingBotConfig: boolean;
  modelsLoading: boolean;
  configLoading: boolean;
}

export interface WorkspaceModelEchoEvent {
  bot: string;
  effectiveModel: string;
  defaultEffort: string;
  modelMode?: string;
  models: ModelOption[];
  defaultProject: string;
  projects: ProjectOption[];
}

export interface WorkspaceConfigRollback {
  model: string;
  effort: string;
  provider: string;
}

export interface WorkspaceMetaCoordinatorDeps {
  fetchModels: (bot?: string) => Promise<ModelsResponse>;
  fetchBotConfig: (handle: string) => Promise<BotConfigResponse>;
  updateBotConfig: (
    handle: string,
    patch: BotConfigPatchPayload,
  ) => Promise<BotConfigResponse>;
  onAuthError: (err: unknown) => boolean;
  onStateChange: (state: WorkspaceMetaViewState) => void;
  onModelEcho: (echo: WorkspaceModelEchoEvent) => void;
  onPatchSuccess?: (res: BotConfigResponse, targetBot: string) => void;
  onPatchError?: (
    err: unknown,
    rollback: WorkspaceConfigRollback,
    targetBot: string,
  ) => void;
  coalesceDelayMs?: number;
  timers?: TimerScheduler;
}

const DEFAULT_EFFORTS = ["low", "medium", "high", "xhigh", "max"];

const DEFAULT_TIMERS: TimerScheduler = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
};

interface PerBotMetaBucket {
  meta: ModelsResponse | null;
  modelsRes: ModelsResponse | null;
  configRes: BotConfigResponse | null;
  modelsResOrder: number;
  configResOrder: number;
  projectsStatus: ProjectsLoadStatus;
  metaError: string | null;
  botConfigCanEdit: boolean;
  modelsStatus: ProjectsLoadStatus;
  configStatus: ProjectsLoadStatus;
  projectsOrder: number;
  projectsAuthoritativeFromModels: boolean;
  modelEchoOrder: number;
  minConfigSyncOrder: number;
  inFlightPatchCount: number;
}

function createEmptyBucket(): PerBotMetaBucket {
  return {
    meta: null,
    modelsRes: null,
    configRes: null,
    modelsResOrder: 0,
    configResOrder: 0,
    projectsStatus: "idle",
    metaError: null,
    botConfigCanEdit: false,
    modelsStatus: "idle",
    configStatus: "idle",
    projectsOrder: 0,
    projectsAuthoritativeFromModels: false,
    modelEchoOrder: 0,
    minConfigSyncOrder: 0,
    inFlightPatchCount: 0,
  };
}

function pickRawServerModel(
  cfgRes: BotConfigResponse | null,
  modelsRes: ModelsResponse | null,
  preferModels: boolean,
): string {
  const fromCfg =
    cfgRes?.effective_model && cfgRes.effective_model !== "default"
      ? cfgRes.effective_model
      : "";
  const fromModels =
    (modelsRes?.effective_model && modelsRes.effective_model !== "default"
      ? modelsRes.effective_model
      : "") ||
    (modelsRes?.active_model && modelsRes.active_model !== "default"
      ? modelsRes.active_model
      : "");
  if (preferModels) {
    return fromModels || fromCfg;
  }
  return fromCfg || fromModels;
}

function buildBucketMeta(
  bot: string,
  bucket: PerBotMetaBucket,
  projects: ProjectOption[],
  preferModelsForEcho: boolean,
): ModelsResponse {
  const modelsRes = bucket.modelsRes;
  const cfgRes = bucket.configRes;
  const mergedModels =
    cfgRes && cfgRes.models.length > 0
      ? cfgRes.models
      : modelsRes?.models || bucket.meta?.models || [];
  const mergedEfforts =
    cfgRes && cfgRes.efforts.length > 0
      ? cfgRes.efforts
      : modelsRes?.efforts || bucket.meta?.efforts || DEFAULT_EFFORTS;
  const rawServerModel = pickRawServerModel(cfgRes, modelsRes, preferModelsForEcho);
  const serverEffort = (
    (preferModelsForEcho
      ? modelsRes?.default_effort ?? cfgRes?.default_effort
      : cfgRes?.default_effort ?? modelsRes?.default_effort) ?? ""
  )
    .trim()
    .toLowerCase();
  const serverDefaultProject =
    (bucket.configResOrder > bucket.modelsResOrder
      ? cfgRes?.default_project || modelsRes?.default_project
      : modelsRes?.default_project || cfgRes?.default_project) ||
    bucket.meta?.default_project ||
    "";
  const ipcOnline = Boolean(cfgRes ? cfgRes.ipc_online : modelsRes?.ipc_online);

  return {
    ok: true,
    bot: cfgRes?.handle || modelsRes?.bot || bot,
    active_model: rawServerModel,
    effective_model: rawServerModel,
    model_mode:
      (preferModelsForEcho ? modelsRes?.model_mode : cfgRes?.model_mode) ||
      cfgRes?.model_mode ||
      modelsRes?.model_mode,
    default_effort: serverEffort,
    default_project: serverDefaultProject,
    efforts: mergedEfforts,
    models: mergedModels,
    projects,
    ipc_online: ipcOnline,
  };
}

/**
 * Decoupled, single-flight, generation-fenced workspace meta/config coordinator.
 *
 * Guarantees:
 * - `fetchModels` and `fetchBotConfig` execute and commit independently.
 * - Continuous SSE heartbeats coalesce via at most 1 in-flight + 1 pending flag
 *   per resource and a bounded post-settle timer (`<= 1000 ms`, default `150 ms`),
 *   never aborting/invalidating healthy in-flight requests.
 * - Bot switches (including rapid A->B->A) increment `botGen` and isolate per-bot
 *   state buckets; stale responses are strictly discarded.
 * - Older GET responses cannot roll back newer PATCHes or overwrite newer
 *   `models.projects`.
 * - `can_edit` is NEVER inferred from `models.ipc_online` while `config` is pending.
 */
export class WorkspaceMetaRefreshCoordinator {
  private readonly deps: WorkspaceMetaCoordinatorDeps;
  private readonly coalesceDelayMs: number;
  private readonly timers: TimerScheduler;
  private readonly buckets = new Map<string, PerBotMetaBucket>();

  private mounted = true;
  private currentBot = "";
  private isFederationMode = false;
  private isReadonly = false;
  private initialized = false;
  private botGen = 0;
  private reqOrder = 0;
  private patchSeq = 0;
  private savingBotConfig = false;

  private modelsInFlight = false;
  private modelsPending = false;
  private modelsTimer: unknown = null;

  private configInFlight = false;
  private configPending = false;
  private configTimer: unknown = null;

  constructor(deps: WorkspaceMetaCoordinatorDeps) {
    this.deps = deps;
    const rawDelay = deps.coalesceDelayMs ?? 150;
    this.coalesceDelayMs = Math.max(0, Math.min(1000, rawDelay));
    this.timers = deps.timers ?? DEFAULT_TIMERS;
  }

  private getBucket(bot: string): PerBotMetaBucket {
    let b = this.buckets.get(bot);
    if (!b) {
      b = createEmptyBucket();
      this.buckets.set(bot, b);
    }
    return b;
  }

  private clearTimers(): void {
    if (this.modelsTimer !== null) {
      this.timers.clearTimeout(this.modelsTimer);
      this.modelsTimer = null;
    }
    if (this.configTimer !== null) {
      this.timers.clearTimeout(this.configTimer);
      this.configTimer = null;
    }
  }

  private emitState(): void {
    if (!this.mounted) return;
    if (this.isFederationMode) {
      this.deps.onStateChange({
        bot: "",
        isFederationMode: true,
        meta: null,
        projectsStatus: "idle",
        metaError: null,
        botConfigCanEdit: false,
        savingBotConfig: false,
        modelsLoading: false,
        configLoading: false,
      });
      return;
    }
    const bucket = this.getBucket(this.currentBot);
    this.deps.onStateChange({
      bot: this.currentBot,
      isFederationMode: false,
      meta: bucket.meta,
      projectsStatus: bucket.projectsStatus,
      metaError: bucket.metaError,
      botConfigCanEdit: !this.isReadonly && Boolean(this.currentBot) && bucket.botConfigCanEdit,
      savingBotConfig: this.savingBotConfig,
      modelsLoading: this.modelsInFlight,
      configLoading: this.configInFlight,
    });
  }

  setContext(ctx: {
    bot: string;
    isFederationMode: boolean;
    isReadonly: boolean;
  }): void {
    if (!this.mounted) return;
    const nextBot = ctx.isFederationMode ? "" : ctx.bot || "";
    const contextChanged =
      !this.initialized ||
      nextBot !== this.currentBot ||
      ctx.isFederationMode !== this.isFederationMode;
    const readonlyChanged = ctx.isReadonly !== this.isReadonly;

    if (!contextChanged && !readonlyChanged) {
      return;
    }

    if (contextChanged) {
      this.initialized = true;
      this.botGen += 1;
      this.clearTimers();
      this.modelsInFlight = false;
      this.modelsPending = false;
      this.configInFlight = false;
      this.configPending = false;
      this.savingBotConfig = false;
      this.currentBot = nextBot;
      this.isFederationMode = ctx.isFederationMode;
      this.isReadonly = ctx.isReadonly;
      if (ctx.isFederationMode) {
        this.patchSeq += 1;
        this.emitState();
        return;
      }
      this.emitState();
      this.startModelsFetch();
      if (nextBot) {
        this.startConfigFetch();
      }
      return;
    }

    this.isReadonly = ctx.isReadonly;
    this.emitState();
  }

  notifyEvent(): void {
    if (!this.mounted || this.isFederationMode || !this.initialized) return;
    if (this.modelsInFlight) {
      this.modelsPending = true;
    } else if (this.modelsTimer === null) {
      this.startModelsFetch();
    }

    if (this.currentBot) {
      if (this.configInFlight) {
        this.configPending = true;
      } else if (this.configTimer === null) {
        this.startConfigFetch();
      }
    }
  }

  retry(): void {
    if (!this.mounted || this.isFederationMode || !this.initialized) return;
    const bucket = this.getBucket(this.currentBot);
    bucket.metaError = null;
    if (bucket.projectsStatus === "error") {
      bucket.projectsStatus = "loading";
    }
    this.emitState();
    this.notifyEvent();
  }

  private scheduleModelsCoalesced(): void {
    if (!this.mounted || this.isFederationMode || this.modelsTimer !== null) return;
    const expectedBot = this.currentBot;
    const expectedGen = this.botGen;
    this.modelsTimer = this.timers.setTimeout(() => {
      this.modelsTimer = null;
      if (
        !this.mounted ||
        this.isFederationMode ||
        this.currentBot !== expectedBot ||
        this.botGen !== expectedGen ||
        this.modelsInFlight
      ) {
        return;
      }
      this.startModelsFetch();
    }, this.coalesceDelayMs);
  }

  private scheduleConfigCoalesced(): void {
    if (
      !this.mounted ||
      this.isFederationMode ||
      !this.currentBot ||
      this.configTimer !== null
    ) {
      return;
    }
    const expectedBot = this.currentBot;
    const expectedGen = this.botGen;
    this.configTimer = this.timers.setTimeout(() => {
      this.configTimer = null;
      if (
        !this.mounted ||
        this.isFederationMode ||
        this.currentBot !== expectedBot ||
        this.botGen !== expectedGen ||
        this.configInFlight
      ) {
        return;
      }
      this.startConfigFetch();
    }, this.coalesceDelayMs);
  }

  private startModelsFetch(): void {
    if (!this.mounted || this.isFederationMode || this.modelsInFlight) return;
    const targetBot = this.currentBot;
    const capturedGen = this.botGen;
    const order = ++this.reqOrder;
    const bucket = this.getBucket(targetBot);
    this.modelsInFlight = true;
    this.modelsPending = false;
    if (bucket.projectsStatus === "idle") {
      bucket.projectsStatus = "loading";
    }
    this.emitState();

    let p: Promise<ModelsResponse>;
    try {
      p = Promise.resolve(this.deps.fetchModels(targetBot || undefined));
    } catch (err) {
      p = Promise.reject(err);
    }

    void p
      .then((res) => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.modelsInFlight = false;
        const canAcceptModelsSnapshot = order >= bucket.modelsResOrder;
        if (canAcceptModelsSnapshot) {
          bucket.modelsRes = res;
          bucket.modelsResOrder = order;
        }
        bucket.modelsStatus = "loaded";
        bucket.metaError = null;
        if (order >= bucket.projectsOrder) {
          bucket.projectsStatus = "loaded";
          bucket.projectsAuthoritativeFromModels = true;
          bucket.projectsOrder = order;
        }

        const nextProjects =
          order >= bucket.projectsOrder
            ? Array.isArray(res.projects)
              ? res.projects
              : []
            : bucket.meta?.projects || (Array.isArray(res.projects) ? res.projects : []);
        const canEchoModel =
          order >= bucket.minConfigSyncOrder && bucket.inFlightPatchCount === 0;
        const preferModelsForEcho =
          canEchoModel && order >= bucket.modelEchoOrder && !bucket.configRes;

        const nextMeta = buildBucketMeta(
          targetBot,
          bucket,
          nextProjects,
          preferModelsForEcho,
        );
        if (!canEchoModel && bucket.meta) {
          nextMeta.active_model = bucket.meta.active_model;
          nextMeta.effective_model = bucket.meta.effective_model;
          nextMeta.model_mode = bucket.meta.model_mode;
          nextMeta.default_effort = bucket.meta.default_effort;
          nextMeta.default_project = bucket.meta.default_project;
          nextMeta.models = bucket.meta.models;
          nextMeta.efforts = bucket.meta.efforts;
          nextMeta.ipc_online = bucket.meta.ipc_online;
        }
        bucket.meta = nextMeta;

        if (canEchoModel && order >= bucket.modelEchoOrder) {
          bucket.modelEchoOrder = order;
          this.deps.onModelEcho({
            bot: targetBot,
            effectiveModel: nextMeta.effective_model || "",
            defaultEffort: nextMeta.default_effort || "",
            modelMode: nextMeta.model_mode,
            models: nextMeta.models,
            defaultProject: nextMeta.default_project || "",
            projects: nextProjects,
          });
        } else if (bucket.configRes) {
          this.deps.onModelEcho({
            bot: targetBot,
            effectiveModel: bucket.meta.effective_model || "",
            defaultEffort: bucket.meta.default_effort || "",
            modelMode: bucket.meta.model_mode,
            models: nextMeta.models,
            defaultProject: nextMeta.default_project || "",
            projects: nextProjects,
          });
        }

        this.emitState();
      })
      .catch((err) => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.modelsInFlight = false;
        if (this.deps.onAuthError(err)) {
          return;
        }
        bucket.modelsStatus = "error";
        if (bucket.projectsStatus !== "loaded") {
          const peerPending = Boolean(targetBot) && (this.configInFlight || bucket.configStatus === "idle");
          bucket.projectsStatus = peerPending ? "loading" : "error";
        }
        bucket.metaError =
          err instanceof Error ? err.message : "加载项目与模型列表失败";
        this.emitState();
      })
      .finally(() => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.modelsInFlight = false;
        this.emitState();
        if (this.modelsPending) {
          this.modelsPending = false;
          this.scheduleModelsCoalesced();
        }
      });
  }

  private startConfigFetch(): void {
    if (
      !this.mounted ||
      this.isFederationMode ||
      !this.currentBot ||
      this.configInFlight
    ) {
      return;
    }
    const targetBot = this.currentBot;
    const capturedGen = this.botGen;
    const order = ++this.reqOrder;
    const bucket = this.getBucket(targetBot);
    this.configInFlight = true;
    this.configPending = false;
    this.emitState();

    let p: Promise<BotConfigResponse>;
    try {
      p = Promise.resolve(this.deps.fetchBotConfig(targetBot));
    } catch (err) {
      p = Promise.reject(err);
    }

    void p
      .then((cfgRes) => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.configInFlight = false;
        const canSyncConfigFields =
          order >= bucket.minConfigSyncOrder &&
          order >= bucket.configResOrder &&
          bucket.inFlightPatchCount === 0;
        if (canSyncConfigFields) {
          bucket.configRes = cfgRes;
          bucket.configResOrder = order;
          bucket.configStatus = "loaded";
          bucket.botConfigCanEdit = !this.isReadonly && Boolean(cfgRes.can_edit);
        }

        const cfgProjects = Array.isArray(cfgRes.projects) ? cfgRes.projects : [];
        let resolvedProjects = bucket.meta?.projects || [];
        let projectsUpdated = false;
        if (
          !bucket.projectsAuthoritativeFromModels &&
          order >= bucket.projectsOrder
        ) {
          resolvedProjects = cfgProjects;
          bucket.projectsStatus = "loaded";
          bucket.projectsOrder = order;
          bucket.metaError = null;
          projectsUpdated = true;
        }

        if (!canSyncConfigFields) {
          if (projectsUpdated) {
            if (bucket.meta) {
              bucket.meta = { ...bucket.meta, projects: resolvedProjects };
            } else {
              bucket.meta = buildBucketMeta(
                targetBot,
                bucket,
                resolvedProjects,
                false,
              );
            }
          }
          this.emitState();
          return;
        }

        const canEchoModel = order >= bucket.modelEchoOrder;
        const nextMeta = buildBucketMeta(
          targetBot,
          bucket,
          resolvedProjects,
          false,
        );
        if (!canEchoModel && bucket.meta) {
          nextMeta.active_model = bucket.meta.active_model;
          nextMeta.effective_model = bucket.meta.effective_model;
          nextMeta.model_mode = bucket.meta.model_mode;
          nextMeta.default_effort = bucket.meta.default_effort;
        }
        bucket.meta = nextMeta;

        if (canEchoModel) {
          bucket.modelEchoOrder = order;
          this.deps.onModelEcho({
            bot: targetBot,
            effectiveModel: nextMeta.effective_model || "",
            defaultEffort: nextMeta.default_effort || "",
            modelMode: nextMeta.model_mode,
            models: nextMeta.models,
            defaultProject: nextMeta.default_project || "",
            projects: resolvedProjects,
          });
        }

        this.emitState();
      })
      .catch((err) => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.configInFlight = false;
        if (this.deps.onAuthError(err)) {
          return;
        }
        bucket.configStatus = "error";
        bucket.botConfigCanEdit = false;
        if (bucket.projectsStatus !== "loaded") {
          const peerPending = this.modelsInFlight || bucket.modelsStatus === "idle";
          bucket.projectsStatus = peerPending ? "loading" : "error";
        }
        if (!bucket.metaError) {
          bucket.metaError =
            err instanceof Error ? err.message : "加载 Bot 配置失败";
        }
        this.emitState();
      })
      .finally(() => {
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen
        ) {
          return;
        }
        this.configInFlight = false;
        this.emitState();
        if (this.configPending) {
          this.configPending = false;
          this.scheduleConfigCoalesced();
        }
      });
  }

  patchBotConfig(
    targetBot: string,
    patch: BotConfigPatchPayload,
    rollback: WorkspaceConfigRollback,
  ): number | null {
    if (
      !this.mounted ||
      this.isReadonly ||
      !targetBot ||
      this.isFederationMode ||
      this.currentBot !== targetBot
    ) {
      return null;
    }
    const capturedGen = this.botGen;
    const myPatchSeq = ++this.patchSeq;
    const patchOrder = ++this.reqOrder;
    const bucket = this.getBucket(targetBot);
    bucket.minConfigSyncOrder = Math.max(bucket.minConfigSyncOrder, patchOrder);
    bucket.modelEchoOrder = Math.max(bucket.modelEchoOrder, patchOrder);
    bucket.inFlightPatchCount += 1;
    this.savingBotConfig = true;
    this.emitState();

    let p: Promise<BotConfigResponse>;
    try {
      p = Promise.resolve(this.deps.updateBotConfig(targetBot, patch));
    } catch (err) {
      p = Promise.reject(err);
    }

    void p
      .then((res) => {
        bucket.inFlightPatchCount = Math.max(0, bucket.inFlightPatchCount - 1);
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen ||
          this.patchSeq !== myPatchSeq
        ) {
          return;
        }
        bucket.configRes = res;
        bucket.configResOrder = Math.max(bucket.configResOrder, patchOrder);
        bucket.configStatus = "loaded";
        bucket.botConfigCanEdit = !this.isReadonly && Boolean(res.can_edit);
        const canonicalModel =
          res.effective_model && res.effective_model !== "default"
            ? res.effective_model
            : "";
        const canonicalEffort = (res.default_effort || "").trim().toLowerCase();
        const existingProjects = bucket.meta?.projects || [];
        const nextMeta: ModelsResponse = {
          ok: true,
          bot: res.handle || bucket.meta?.bot || targetBot,
          active_model: canonicalModel,
          effective_model: canonicalModel,
          model_mode: res.model_mode,
          default_effort: canonicalEffort,
          default_project:
            bucket.meta?.default_project || res.default_project || "",
          efforts:
            res.efforts.length > 0
              ? res.efforts
              : bucket.meta?.efforts || DEFAULT_EFFORTS,
          models:
            res.models.length > 0
              ? res.models
              : bucket.meta?.models || [],
          projects: existingProjects,
          ipc_online: res.ipc_online,
        };
        bucket.meta = nextMeta;
        this.deps.onPatchSuccess?.(res, targetBot);
        this.emitState();
      })
      .catch((err) => {
        bucket.inFlightPatchCount = Math.max(0, bucket.inFlightPatchCount - 1);
        if (
          !this.mounted ||
          this.isFederationMode ||
          this.currentBot !== targetBot ||
          this.botGen !== capturedGen ||
          this.patchSeq !== myPatchSeq
        ) {
          return;
        }
        this.deps.onPatchError?.(err, rollback, targetBot);
        this.emitState();
      })
      .finally(() => {
        if (this.mounted && this.patchSeq === myPatchSeq) {
          this.savingBotConfig = false;
          this.emitState();
        }
      });

    return myPatchSeq;
  }

  invalidatePendingPatch(): void {
    this.patchSeq += 1;
    this.savingBotConfig = false;
    this.emitState();
  }

  dispose(): void {
    this.mounted = false;
    this.clearTimers();
    this.modelsInFlight = false;
    this.modelsPending = false;
    this.configInFlight = false;
    this.configPending = false;
    this.savingBotConfig = false;
  }

  getDebugState(): {
    currentBot: string;
    botGen: number;
    modelsInFlight: boolean;
    modelsPending: boolean;
    configInFlight: boolean;
    configPending: boolean;
    mounted: boolean;
  } {
    return {
      currentBot: this.currentBot,
      botGen: this.botGen,
      modelsInFlight: this.modelsInFlight,
      modelsPending: this.modelsPending,
      configInFlight: this.configInFlight,
      configPending: this.configPending,
      mounted: this.mounted,
    };
  }
}
