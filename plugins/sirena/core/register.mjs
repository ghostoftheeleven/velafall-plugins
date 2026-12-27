// The public loader knows only register(ctx). Keep offline code out of the
// SDK adapter and give each plugin instance its own set of services.
export function register(ctx) {
  return mountSirenaServer(ctx, {
    initializeSirenaSchema, createSirenaEvents, createSirenaPackage, createSirenaDetection, createSirenaHunt,
    createSirenaStore, createSirenaJobs, createSirenaBehavior, createSirenaRetention, sirenaExclusionMatches,
    createSirenaFail2ban, createSirenaAlerts, createSirenaSources, registerSirenaApi, createSirenaFleet,
    registerSirenaSecurityReports, createSirenaEventFilters, sirenaNormalizeIpOrCidr,
  }, { AGENT_VERSION, AGENT_SCRIPT, DEPLOY_SCRIPT, PULL_SCRIPT });
}
