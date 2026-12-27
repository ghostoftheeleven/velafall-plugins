// Built-in signals are mutually exclusive by event type. Custom rules and
// correlations across several events run separately in the alert engine.
export function builtinSignal(server, ev) {
  const hit = matchSignal(server, ev);
  if (hit) hit.sample_event_id = ev.id;
  return hit;
}

function matchSignal(server, ev) {
  switch (ev.event_type) {
    case 'docker_access_changed':
      if (ev.category !== 'docker' || ev.severity !== 'high') return null;
      return {
        rule_id:'docker_access_changed',fingerprint:'docker_access:'+server.id+':'+(ev.entity_id||ev.id),
        severity:'high',title:ev.title,description:ev.summary,count:1,
      };
    case 'ssh_overflow':
      if (ev.category !== 'ssh') return null;
      return {
        rule_id:'ssh_overflow',fingerprint:'ssh_overflow:'+server.id,severity:'high',
        title:'Неполная детализация ошибок SSH',description:'Всплеск ошибок входа. Часть адресов и пользователей неизвестна.',
        count:ev.count,evidence_truncated:true,
      };
    case 'suspicious_exec': {
      const cmdBin = String(ev.cmdline || '').trim().split(/\s+/)[0] || '';
      const fpBin = (ev.process_name || cmdBin || 'exec').slice(0, 64);
      return {
        rule_id: 'suspicious_exec',
        fingerprint: `susp_exec:${server.id}:${fpBin}:${(ev.username || '').slice(0, 32)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительное выполнение команды',
        description: ev.process_name || ev.title || '',
        username: ev.username,
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: ev.mitre_tactic || 'Execution',
        mitre_technique: ev.mitre_technique || 'T1059',
        count: 1,
      };
    }
    case 'fim_modified':
    case 'fim_created':
    case 'fim_deleted': {
      const isCrit = ev.severity === 'critical';
      const fimKey = String(ev.file_path || ev.title || '').slice(0, 120);
      return {
        rule_id: 'fim_critical',
        fingerprint: `fim:${server.id}:${fimKey}`,
        severity: isCrit ? 'critical' : 'high',
        title: ev.title,
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
      };
    }
    case 'listen_added':
      if (ev.severity !== 'high') return null;
      return {
        rule_id: 'new_listen_port',
        fingerprint: `listen:${server.id}:${ev.dst_port || ''}:${ev.process_name || ''}`,
        severity: 'high',
        title: ev.title,
        description: ev.summary || '',
        pid: ev.pid,
        process_name: ev.process_name,
        mitre_tactic: 'Command and Control',
        mitre_technique: 'T1571',
        count: 1,
      };
    case 'port_scan':
      if (!ev.src_ip) return null;
      return {
        rule_id: 'port_scan',
        fingerprint: `pscan:${server.id}:${ev.src_ip}`,
        severity: 'medium',
        title: ev.title || `Сканирование портов с ${ev.src_ip}`,
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Discovery',
        mitre_technique: 'T1046',
        count: ev.count || 1,
      };
    case 'user_change':
      return {
        rule_id: 'user_privilege_change',
        fingerprint: `uchg:${server.id}:${(ev.summary || '').slice(0, 80)}`,
        severity: 'high',
        title: ev.title || 'Изменение учётных записей',
        description: ev.summary || '',
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1136',
        count: 1,
      };
    case 'docker_restart_burst':
      return {
        rule_id:'docker_restart_burst', fingerprint:'docker_restarts:'+server.id+':'+ev.entity_id,
        severity:'high', title:ev.title, description:ev.summary, count:ev.count,
      };
    case 'docker_exec':
    case 'docker_event':
      if (ev.event_type === 'docker_event' && !(ev.summary || '').includes('exec')) return null;
      return {
        rule_id: 'docker_exec_alert',
        fingerprint: `dexec:${server.id}:${(ev.title || '').slice(0, 80)}`,
        severity: 'medium',
        title: ev.title || 'Выполнение команды в Docker-контейнере',
        description: ev.summary || '',
        process_name: 'dockerd',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1609',
        count: 1,
      };
    case 'wp_login_bruteforce':
    case 'wp_xmlrpc_abuse':
      return {
        rule_id: 'wp_bruteforce',
        fingerprint: `wp_bf:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: 'high',
        title: ev.title || 'Атака на WordPress',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'web',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
      };
    case 'wp_php_in_uploads':
      return {
        rule_id: 'wp_webshell_upload',
        fingerprint: `wp_sh:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'Подозрительный PHP-файл в wp-content/uploads',
        description: ev.summary || '',
        mitre_tactic: 'Persistence',
        mitre_technique: 'T1505.003',
        count: 1,
      };
    case 'web_rce':
    case 'web_sqli':
    case 'web_traversal':
    case 'web_sensitive_probe':
    case 'web_scanner':
    case 'web_auth_failed':
    case 'web_rate_limited':
    case 'midnight_auth_failed':
      return {
        rule_id: ev.event_type === 'midnight_auth_failed' ? 'midnight_bruteforce' : 'web_attack',
        fingerprint: `web:${server.id}:${ev.event_type}:${ev.src_ip || ''}`,
        severity: ev.severity === 'critical' ? 'critical' : (ev.severity === 'high' ? 'high' : 'medium'),
        title: ev.title || 'Веб-атака',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'web',
        mitre_tactic: ev.mitre_tactic || 'Initial Access',
        mitre_technique: ev.mitre_technique || 'T1190',
        count: ev.count || 1,
      };
    case 'waf_blocked':
      return {
        rule_id: 'waf_attack',
        fingerprint: `waf:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: 'high',
        title: ev.title || 'Срабатывание ModSecurity WAF',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'modsecurity',
        mitre_tactic: 'Initial Access',
        mitre_technique: 'T1190',
        count: ev.count || 1,
      };
    case 'xray_reality_probe':
    case 'xray_auth_failed':
    case 'vpn_handshake_invalid':
    case 'rustdesk_auth_failed':
      return {
        rule_id: 'vpn_probe_or_bruteforce',
        fingerprint: `vpn:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Подозрительная активность на VPN/прокси',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: ev.process_name || 'vpn',
        mitre_tactic: ev.mitre_tactic || 'Reconnaissance',
        mitre_technique: ev.mitre_technique || 'T1595',
        count: ev.count || 1,
      };
    case 'ftp_auth_failed':
      return {
        rule_id: 'ftp_bruteforce',
        fingerprint: `ftp_bf:${server.id}:${ev.process_name || 'ftp'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор FTP-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'ftp',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
      };
    case 'dns_admin_auth_failed':
    case 'dns_blocked_burst':
      return {
        rule_id: 'dns_security',
        fingerprint: `dns:${server.id}:${ev.event_type}:${ev.src_ip || 'local'}`,
        severity: ev.event_type === 'dns_admin_auth_failed' ? 'high' : 'medium',
        title: ev.title || 'Инцидент безопасности DNS (AdGuard Home)',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        process_name: 'adguard',
        mitre_tactic: ev.mitre_tactic || 'Credential Access',
        mitre_technique: ev.mitre_technique || 'T1110',
        count: ev.count || 1,
      };
    case 'pam_auth_failed':
      return {
        rule_id: 'pam_bruteforce',
        fingerprint: `pam:${server.id}:${ev.src_ip || ev.username || 'local'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Ошибка PAM-аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name || 'pam',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: 1,
      };
    case 'cron_suspicious':
      return {
        rule_id: 'cron_suspicious_exec',
        fingerprint: `cron:${server.id}:${ev.username || 'root'}:${String(ev.cmdline || '').slice(0, 80)}`,
        severity: ev.severity === 'critical' ? 'critical' : 'high',
        title: ev.title || 'Подозрительная задача cron',
        description: ev.summary || '',
        username: ev.username,
        process_name: 'cron',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1053.003',
        count: 1,
      };
    case 'kernel_oom_kill':
    case 'kernel_module_load':
      return {
        rule_id: 'kernel_critical',
        fingerprint: `kernel:${server.id}:${ev.event_type}:${ev.process_name || 'kernel'}`,
        severity: 'high',
        title: ev.title || 'Критическое событие ядра Linux',
        description: ev.summary || '',
        process_name: ev.process_name || 'kernel',
        mitre_tactic: ev.mitre_tactic || 'Impact',
        mitre_technique: ev.mitre_technique || 'T1499',
        count: 1,
      };
    case 'clamav_malware_found':
      return {
        rule_id: 'malware_detected',
        fingerprint: `clamav:${server.id}:${ev.file_path || ev.title}`,
        severity: 'critical',
        title: ev.title || 'ClamAV обнаружил вредоносный файл',
        description: ev.summary || '',
        process_name: 'clamav',
        mitre_tactic: 'Execution',
        mitre_technique: 'T1204',
        count: 1,
      };
    case 'firewall_drop_burst':
      return {
        rule_id: 'firewall_flood',
        fingerprint: `fw_burst:${server.id}:${ev.src_ip || 'unknown'}`,
        severity: ev.severity === 'high' ? 'high' : 'medium',
        title: ev.title || 'Всплеск блокировок Firewall',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        mitre_tactic: 'Impact',
        mitre_technique: 'T1498',
        count: ev.count || 1,
      };
    case 'db_auth_failed':
      return {
        rule_id: 'db_bruteforce',
        fingerprint: `db_bf:${server.id}:${ev.process_name || 'db'}:${ev.src_ip || 'local'}`,
        severity: 'high',
        title: ev.title || 'Перебор доступа к БД',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
      };
    case 'mail_auth_failed':
      return {
        rule_id: 'mail_bruteforce',
        fingerprint: `mail_bf:${server.id}:${ev.src_ip || 'local'}`,
        severity: 'medium',
        title: ev.title || 'Перебор почтовой аутентификации',
        description: ev.summary || '',
        src_ip: ev.src_ip,
        username: ev.username,
        process_name: ev.process_name,
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110',
        count: ev.count || 1,
      };
    case 'drift_ssh_key':
    case 'drift_user_account':
    case 'drift_systemd_unit':
    case 'drift_cron_job':
      return {
        rule_id: `drift_${ev.event_type.replace('drift_', '')}`,
        fingerprint: `drift:${server.id}:${ev.event_type}`,
        severity: ev.severity === 'low' ? 'low' : (ev.event_type === 'drift_ssh_key' || ev.event_type === 'drift_user_account' ? 'high' : 'medium'),
        title: ev.title || 'Обнаружен дрейф конфигурации ноды',
        description: ev.summary || '',
        mitre_tactic: ev.mitre_tactic || 'Persistence',
        mitre_technique: ev.mitre_technique || 'T1098',
        count: 1,
      };
    default:
      return null;
  }
}
