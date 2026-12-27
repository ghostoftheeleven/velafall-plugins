import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { gzipSync, gunzipSync } from 'node:zlib';
import { Worker } from 'node:worker_threads';
import {
  CLOSED_ALERT_STATUSES, DEFAULT_MODULES, INITIAL_MODULES, VALID_CATEGORIES, VALID_SEVERITIES,
  clampInt, normalizeModules, nowIso, parseJsonSafe, sanitizeSingleLine,
} from './shared.mjs';
import { createPanelAccess } from './access.mjs';
import { createNodeAudit, registerAuditRoutes } from './audit.mjs';
import { createAutomation } from './automation.mjs';
import { createBlockService } from './blocks.mjs';
import { registerCaseRoutes } from './cases.mjs';
import { createCollector } from './collector.mjs';
import { registerEventRoutes } from './events.mjs';
import { createExclusionReader, registerExclusionRoutes } from './exclusions.mjs';
import { createFail2banSync, registerFail2banRoutes } from './fail2ban-sync.mjs';
import { shouldNotifyTg, formatTelegram, registerHooks } from './hooks.mjs';
import { registerIncidentRoutes, createIncidentQueries } from './incidents.mjs';
import { createIngestion } from './ingestion.mjs';
import { registerWindowsRoutes, registerNodeRoutes } from './nodes.mjs';
import { startPolling } from './polling.mjs';
import { createKnownPortReader, registerPortRoutes } from './ports.mjs';
import { registerResponseRoutes, registerPivotRoutes } from './response.mjs';
import { registerRuleRoutes } from './rules.mjs';
import { createSettings, registerSettingsRoutes } from './settings.mjs';

// Keep one scope per installation. Only the build entrypoint supplies the
// offline engine and the immutable scripts sent to a node.
export function mountSirenaServer(ctx, core, deployment) {
  const {
    initializeSirenaSchema, createSirenaEvents, createSirenaPackage, createSirenaDetection, createSirenaHunt,
    createSirenaStore, createSirenaJobs, createSirenaBehavior, createSirenaRetention, sirenaExclusionMatches,
    createSirenaFail2ban, createSirenaAlerts, createSirenaSources, registerSirenaApi, createSirenaFleet,
    registerSirenaSecurityReports, createSirenaEventFilters, sirenaNormalizeIpOrCidr,
  } = core;
  const { db, transaction, HttpError, parseId, migration, telegram } = ctx;
  let stopped = false;
  const isStopped = () => stopped;
  initializeSirenaSchema({ db, transaction });
  const { getSettings, saveSettings } = createSettings({ ctx });
  const http = { ctx, getSettings, ...createPanelAccess(ctx) };
  const {
    requireAdmin, requireOperator, operatorActor, recordAuditAction, incidentAuditDetail,
    loadLocalServer, logEvent, notifyLive,
  } = http;
  const exclusionMatches = sirenaExclusionMatches;
  const { loadEnabledExclusions, findMatchingExclusion } = createExclusionReader(db, exclusionMatches);

  const codec = createSirenaEvents({ isIP });
  const packages = createSirenaPackage({ createHash, gzipSync, gunzipSync });
  const detection = createSirenaDetection({ db, imports: true });
  const hunt = createSirenaHunt({ codec, detection });
  const store = createSirenaStore({ db, transaction, codec });
  const jobs = createSirenaJobs({ db, Worker, HttpError });
  const behavior = createSirenaBehavior({ db, store });
  const retention = createSirenaRetention({ db, store, transaction, gzipSync });
  const fail2ban = createSirenaFail2ban({ db, store, now: nowIso });
  const isIpBannedByFail2ban = (id, ip, snapshot = null) => fail2ban.ban(id, ip, snapshot) === 'banned';
  const alertEngine = createSirenaAlerts({
    db, store, detection, transaction, HttpError, recordAuditAction, jobs, createHash, notifyLive,
    loadEnabledExclusions, now: nowIso, findMatchingExclusion, shouldNotifyTg, telegram, formatTelegram,
    settings: getSettings, paused: () => migration.isBackgroundPaused(), cleanText: packages.clean, fail2ban,
  });
  const { getPanelKnownPorts } = createKnownPortReader({ ctx });
  const sources = createSirenaSources({
    db, store, codec, alerts: alertEngine, behavior, transaction, now: nowIso, getSettings,
    exclusions: loadEnabledExclusions, findMatchingExclusion, getPanelKnownPorts, isIpBannedByFail2ban,
    publicText: packages.clean,
  });
  const studio = registerSirenaApi({
    ctx, requireAdmin, requireOperator, operatorActor, recordAuditAction, parseJsonSafe, notifyLive,
    getSettings, codec, packages, store, jobs, alerts: alertEngine, sources, detection, hunt, now: nowIso,
  });

  const {
    runNodeScript, installNodeAgent, ensureCollector, readAgentReply, detectPanelClientIp, agentConfig,
  } = createCollector({
    ctx, getSettings, logEvent, notifyLive, ...deployment,
  });
  const { monitorFleet, windowsFleet, getNodesList, fleetDetails } = createSirenaFleet({
    db, transaction, agent: ctx.agent, sources, getSettings, logEvent, sanitizeSingleLine, normalizeModules,
    parseJsonSafe, defaults: DEFAULT_MODULES, initial: INITIAL_MODULES,
  });
  registerWindowsRoutes({ ...http, windowsFleet, runNodeScript });
  const { scanNodeHygiene } = createNodeAudit({ ctx, runNodeScript, recordAuditAction });
  const { sendScheduledReports, runScheduledAudit } = registerSirenaSecurityReports({
    ctx, getSettings, getNodesList, requireAdmin, operatorActor, recordAuditAction,
    loadLocalServer, scanNodeHygiene, logEvent, nowIso, parseJsonSafe, clampInt,
    sanitizeSingleLine, closedStatuses: CLOSED_ALERT_STATUSES,
  });

  const { refreshNodeCounters, selectedIds, linkedLogin, eligibleAlert, reviewReason } = createIncidentQueries({ ctx });
  const {
    autoCloseFail2ban, settleFail2banPending, settleOfflineFail2ban, refreshStaleFail2ban, fail2banFleet,
    parseFail2banReply, saveFail2banSnapshot,
  } = createFail2banSync({
    ...http, fail2ban, linkedLogin, incidentAuditDetail, refreshNodeCounters, alertEngine,
    loadEnabledExclusions, runNodeScript, isStopped, store,
  });
  const blocks = createBlockService({ ...http, runNodeScript, detectPanelClientIp });
  const { blockTargets, currentBlock, releaseBlock } = blocks;
  const automation = createAutomation({
    ...http, loadEnabledExclusions, exclusionMatches, isIpBannedByFail2ban, linkedLogin, blockTargets,
  });
  const { runAutomation } = automation;
  const { pullNodeEvents, forgetNode } = createIngestion({
    ...http, readAgentReply, runNodeScript, isStopped, store, sources, loadEnabledExclusions, fail2ban, codec,
    findMatchingExclusion, exclusionMatches, autoCloseFail2ban, settleFail2banPending, runAutomation,
    alertEngine,
  });
  registerHooks({ ctx, runNodeScript, store, forgetNode, retention });
  const poll = startPolling({
    ...http, retention, behavior, refreshNodeCounters, releaseBlock, store, isStopped, sources,
    pullNodeEvents, settleOfflineFail2ban, refreshStaleFail2ban, monitorFleet, alertEngine, runScheduledAudit,
    sendScheduledReports, ensureCollector,
  });
  const { ingestionPaused } = poll;

  const buildEventFilters = createSirenaEventFilters({
    db, parseId, HttpError, categories: VALID_CATEGORIES, severities: VALID_SEVERITIES,
  });
  registerNodeRoutes({
    ...http, jobs, getNodesList, studio, windowsFleet, fleetDetails, installNodeAgent, ingestionPaused,
    sources, pullNodeEvents, runNodeScript,
  });
  registerEventRoutes({ ...http, jobs, studio, buildEventFilters });
  registerIncidentRoutes({
    ...http, fail2ban, fail2banFleet, studio, incidentAuditDetail, refreshNodeCounters, selectedIds,
  });
  blocks.registerRoutes();
  automation.registerRoutes();
  registerResponseRoutes({
    ...http, selectedIds, eligibleAlert, reviewReason, currentBlock, refreshNodeCounters, blockTargets,
    releaseBlock, runNodeScript,
  });
  registerSettingsRoutes({
    ...http, saveSettings, agentConfig, runNodeScript, readAgentReply,
  });
  registerExclusionRoutes({
    ...http, exclusionMatches, incidentAuditDetail, refreshNodeCounters, sirenaNormalizeIpOrCidr,
  });
  registerPortRoutes({ ...http, runNodeScript, getPanelKnownPorts });
  registerFail2banRoutes({
    ...http, fail2banFleet, runNodeScript, parseFail2banReply, saveFail2banSnapshot, detectPanelClientIp,
  });
  registerAuditRoutes({ ...http, scanNodeHygiene });
  registerCaseRoutes({ ...http, alertEngine, refreshNodeCounters, studio, runNodeScript });
  registerPivotRoutes({ ...http, blockTargets });
  registerRuleRoutes({ ...http, alertEngine });

  return () => {
    stopped = true;
    poll.stop();
    jobs.dispose();
    alertEngine.dispose();
  };
}
