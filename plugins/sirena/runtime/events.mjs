import { clampInt, csvEscape } from './shared.mjs';

export function registerEventRoutes({ ctx, requireOperator, jobs, studio, requireAdmin, buildEventFilters }) {
  const { HttpError, router, asyncHandler } = ctx;
  function parseEventAlertIds(incidentTags) {
    const raw = String(incidentTags || '');
    if (!raw) return [];
    const out = [];
    for (const part of raw.split(',')) {
      const m = part.trim().match(/^inc:(\d+)$/);
      if (m) out.push(Number(m[1]));
    }
    return out;
  }

  router.get('/events', asyncHandler(async (req, res) => {
    requireOperator(req);
    const restricted=req.user.role!=='admin';
    if(restricted && !String(req.query.alert_id??'').trim() && !String(req.query.case_id??'').trim()) {
      throw new HttpError(403,'Для поиска вне инцидента откройте «Поиск → Запрос»');
    }
    const limit=clampInt(req.query.limit,1,restricted?200:2000,50);
    const offset=clampInt(req.query.offset,0,1000000,0);
    const {sql,params,alert}=buildEventFilters(req.query,restricted);
    const data=await jobs.run('legacy',{sql,params,limit,offset});
    const rows=studio.decorate(data.events).map(e=>({...e,alert_ids:parseEventAlertIds(e.incident_tags)}));
    res.json(studio.scoped(req,{events:rows,total:data.total,...(alert?{alert}:{})}));
  }));

  router.get('/events/export', asyncHandler(async (req, res) => {
    requireAdmin(req);
    const format = String(req.query.format || 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
    const { sql, params } = buildEventFilters(req.query);
    const data=await jobs.run('legacy',{sql,params,limit:5000,offset:0,onlyRows:true});
    const rows=studio.decorate(data.events);

    if (format === 'csv') {
      const headers = ['id', 'ts', 'server_name', 'severity', 'category', 'event_type', 'title', 'summary', 'src_ip', 'username', 'pid', 'process_name', 'cmdline', 'file_path', 'mitre_technique', 'count'];
      const lines = [headers.join(',')];
      for (const r of rows) {
        lines.push(headers.map((h) => csvEscape(r[h])).join(','));
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.csv"');
      res.send(lines.join('\n'));
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sirena-events.json"');
    res.send(JSON.stringify(rows, null, 2));
  }));
}
