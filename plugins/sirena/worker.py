# Only validated data enters the local Sirena deployment script.
import hashlib
import ipaddress
import tempfile


def number(value, low, high):
    require(type(value) is int and low <= value <= high)


def address(value):
    require(type(value) is str and '%' not in value and len(value) <= 45)
    return ipaddress.ip_address(value)


def addresses(values):
    require(type(values) is list and len(values) <= 2048)
    for value in values:
        address(value)


def validate_config(c):
    require(set(c) == {'modules', 'allowlist_ips', 'ssh_bruteforce_threshold', 'port_scan_threshold', 'ignore_panel_ssh'})
    modules = c['modules']
    require(set(modules) == {'ssh', 'auditd', 'network', 'fim', 'docker', 'systemd', 'web', 'services', 'vpn', 'docker_logs'})
    require(all(type(flag) is bool for flag in modules.values()) and type(c['ignore_panel_ssh']) is bool)
    number(c['ssh_bruteforce_threshold'], 3, 200)
    number(c['port_scan_threshold'], 5, 500)
    addresses(c['allowlist_ips'])


def validate_fail2ban(c):
    flags = {'bantime_increment', 'sshd_enabled', 'recidive_enabled', 'nginx_enabled'}
    require(set(c) == flags | {'bantime', 'findtime', 'maxretry', 'sshd_port', 'ignoreip', 'banaction'})
    require(all(type(c[k]) is bool for k in flags))
    require(c['banaction'] in ('', 'nftables-multiport', 'iptables-multiport', 'ufw'))
    number(c['bantime'], 60, 2592000)
    number(c['findtime'], 60, 86400)
    number(c['maxretry'], 2, 50)
    number(c['sshd_port'], 1, 65535)
    addresses(c['ignoreip'])


def execute(operation, p):
    mode = p['mode']
    require(mode in {
        'install': ('install',), 'update': ('install',), 'remove': ('remove',),
        'inspect': ('pull', 'status', 'ports', 'logs', 'hygiene', 'inventory', 'triage', 'fail2ban-status'),
        'apply': ('protect', 'configure', 'block', 'unblock', 'kill-pid', 'kill-ssh', 'fail2ban-install',
                  'fail2ban-remove', 'fail2ban-unban'),
    }[operation])
    fields = {
        'install': {'config', 'version'}, 'configure': {'config'}, 'pull': {'cursor', 'limit', 'lookup'},
        'logs': {'lines'}, 'triage': {'pid', 'ip', 'user'}, 'block': {'ip', 'automatic'},
        'unblock': {'ip', 'backend'}, 'kill-pid': {'pid'}, 'kill-ssh': {'ip', 'user'},
        'fail2ban-install': {'fail2ban'}, 'fail2ban-remove': {'stop'}, 'fail2ban-unban': {'jail', 'ip'},
    }.get(mode, set())
    require(set(p) <= fields | {'mode'} and fields - {'automatic'} <= set(p))
    env = {'SIRENA_MODE': mode, 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LANG': 'C.UTF-8'}
    content = None
    if mode in ('install', 'configure'):
        validate_config(p['config'])
        content = {'config': p['config']}
        if mode == 'install':
            require(p['version'] in (VERSION, '1.4.4'))
            collector, digest = (COLLECTOR, COLLECTOR_SHA256) if p['version'] == VERSION else (
                LEGACY_COLLECTOR, LEGACY_COLLECTOR_SHA256)
            require(hashlib.sha256(collector.encode()).hexdigest() == digest)
            content['agent'] = collector
            env['SIRENA_INSTALL_VERSION'] = p['version']
            env['SIRENA_MOD_AUDITD'] = str(int(p['config']['modules']['auditd']))
    elif mode == 'fail2ban-install':
        validate_fail2ban(p['fail2ban'])
        content = p['fail2ban']
    elif mode == 'pull':
        require(re.fullmatch(r'[0-9]{1,18}', p['cursor']) and p['limit'] == '500')
        require(len(p['lookup']) <= 8192)
        addresses(p['lookup'].split(' ') if p['lookup'] else [])
        env.update(SIRENA_WSS='1', SIRENA_CURSOR=p['cursor'], SIRENA_LIMIT='500', SIRENA_LOOKUP=p['lookup'])
    elif mode == 'logs':
        require(re.fullmatch(r'[0-9]{1,4}', p['lines']) and 10 <= int(p['lines']) <= 1000)
        env['SIRENA_LOG_LINES'] = p['lines']
    elif mode == 'block':
        ips = p['ip'].split(' ')
        require(1 <= len(ips) <= 512 and all(address(ip).is_global and not address(ip).is_multicast for ip in ips))
        require(p.get('automatic', '0') in ('0', '1'))
        env.update(SIRENA_TARGET_IP=p['ip'], SIRENA_AUTOMATIC=p.get('automatic', '0'))
    elif mode in ('unblock', 'fail2ban-unban'):
        address(p['ip'])
        env['SIRENA_TARGET_IP'] = p['ip']
        if mode == 'unblock':
            require(p['backend'] in ('nftables', 'iptables', 'ip6tables'))
            env['SIRENA_BACKEND'] = p['backend']
        else:
            require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_-]{0,39}', p['jail']))
            env['SIRENA_F2B_JAIL'] = p['jail']
    elif mode == 'fail2ban-remove':
        require(p['stop'] in ('0', '1'))
        env['SIRENA_F2B_STOP'] = p['stop']
    elif mode in ('kill-pid', 'kill-ssh', 'triage'):
        pid, ip, user = p.get('pid', ''), p.get('ip', ''), p.get('user', '')
        if pid:
            require(re.fullmatch(r'[1-9][0-9]{0,7}', pid))
        if ip:
            address(ip)
        require(re.fullmatch(r'[a-zA-Z0-9._-]{0,64}', user) and not user.startswith('-'))
        if mode == 'kill-pid':
            number(int(pid), 2, 4194304)
        if mode == 'kill-ssh':
            require(ip or user)
        env.update(SIRENA_TARGET_IP=ip, SIRENA_TARGET_PID=pid, SIRENA_TARGET_USER=user)

    with tempfile.TemporaryDirectory(prefix='.sirena-run.', dir='/tmp') as tmp:
        if content is not None:
            filename = os.path.join(tmp, 'data')
            with open(filename, 'xb') as data:
                data.write(base64.b64encode(json.dumps(content).encode()))
            env['SIRENA_PAYLOAD_FILE'] = filename
        subprocess.run(['/bin/bash', '-s'], input=DEPLOY.encode(), check=True, env=env, stderr=subprocess.DEVNULL)
