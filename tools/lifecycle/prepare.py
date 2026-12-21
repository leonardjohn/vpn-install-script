#!/usr/bin/env python3
"""CD4.7B3 fleet preparation: verify live readiness without applying changes.

Package simulation and configuration testing only. No package installation,
systemd start/stop/reload, ruleset application, backup writes or quota arming.
Nginx -T performs its native config test (it can open configured log files).
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

SCHEMA='cd4.7b3-prepare-v1'
POLICY_SCHEMA='cd4.7b3-fleet-policy-v1'
ROOT=Path(__file__).resolve().parents[2]
MODULES={'cd47audit':'tools/audit/deployment.py',
         'cd47plan':'tools/lifecycle/plan.py',
         'cd47billing':'tools/lifecycle/billing_cycle.py',
         'cd47usage':'tools/traffic/usage.py',
         'cd47meter':'tools/traffic/port_meter.py',
         'cd49bmanaged':'tools/audit/managed_debian13.py',
         'cd49coracle':'tools/lifecycle/oracle9.py',
         'cd49dipv4':'tools/lifecycle/ipv4_fresh.py'}

def module(name):
    if name in sys.modules:
        return sys.modules[name]
    spec=importlib.util.spec_from_file_location(name,ROOT/MODULES[name])
    m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m
    spec.loader.exec_module(m)
    return m

def require(v):
    if not v: raise ValueError('invalid or unsupported preparation input')

def load_policy(raw):
    a,b=module('cd47audit'),module('cd47billing')
    data=a.json_object(raw)
    require(set(data)=={'schema','targets'} and data['schema']==POLICY_SCHEMA)
    require(isinstance(data['targets'],list) and 1<=len(data['targets'])<=16)
    result=[]
    for r in data['targets']:
        require(isinstance(r,dict) and set(r)=={'alias','ssh_mode','billing'})
        require(isinstance(r['alias'],str) and a.ALIAS.fullmatch(r['alias']) and r['ssh_mode'] in ('root','sudo'))
        result.append({'alias':r['alias'],'ssh_mode':r['ssh_mode'],'billing':b.validate_policy(r['billing'])})
    require(len({r['alias'] for r in result})==len(result))
    return result

def safe_policy_file(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=65536)
        raw=f.read(65537)
    require(len(raw)<=65536)
    return load_policy(raw)

def native_probe():
    a=module('cd47audit')
    class Native(a.Probe):
        def run(self,*cmd):
            timeout=45 if cmd[0] in ('nginx','apt-get') else 12
            result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                 stdin=subprocess.DEVNULL,timeout=timeout,
                 env={'PATH':a.PATH,'LC_ALL':'C','TZ':'UTC'})
            if len(result.stdout)>4*1024*1024:raise ValueError('oversized output')
            return result.returncode,result.stdout
        def check_nft(self,plan):
            result=subprocess.run(['nft','-c','-f','-'],input=plan,stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,timeout=30,
                env={'PATH':a.PATH,'LC_ALL':'C','TZ':'UTC'})
            return result.returncode==0
    return Native()

def package_simulation(p):
    a=module('cd47audit')
    status={'nft_executable':p.which('nft'),
            'nftables_config_kind':p.kind('/etc/nftables.conf'),
            'policy_rc_d_kind':p.kind('/usr/sbin/policy-rc.d'),
            'firewall_units':{},'iptables_backend':{},'apt_simulation':None}
    for name in ('nftables.service','netfilter-persistent.service','ufw.service','firewalld.service'):
        try:status['firewall_units'][name]=a.unit(p,name)
        except (OSError,ValueError,subprocess.SubprocessError):status['firewall_units'][name]={'load':'unknown'}
    for name in ('iptables','ip6tables'):
        if not p.which(name):
            status['iptables_backend'][name]='absent'
            continue
        try:
            raw=a.checked(p,name,'--version').decode()
            status['iptables_backend'][name]='nf_tables' if '(nf_tables)' in raw else 'legacy' if '(legacy)' in raw else 'unknown'
        except (OSError,ValueError,subprocess.SubprocessError):status['iptables_backend'][name]='unknown'
    if status['nft_executable']:
        return status
    if not p.which('apt-get'):
        status['apt_simulation']={'status':'apt-get-unavailable'}
        return status
    # No install, update, downloads, package hooks or lock writes.
    rc,data=p.run('apt-get','--simulate','--no-install-recommends','-o','Debug::NoLocking=1','install','nftables')
    if rc:
        status['apt_simulation']={'status':'failed'}
        return status
    inst,new,upgrade,remove=[],[],[],[]
    summary=None
    for line in data.decode().splitlines():
        m=re.fullmatch(r'(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.',line.strip())
        if m:summary=tuple(map(int,m.groups()))
        if line.startswith(('Inst ','Remv ','Purg ')):
            fields=line.split()
            require(len(fields)>=2 and re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,100}(?::[a-z0-9-]+)?',fields[1]))
            n=fields[1]
            if fields[0]=='Inst':
                require(len(fields)>=3 and fields[2].startswith(('(','[')))
                inst.append(n)
                (upgrade if fields[2].startswith('[') else new).append(n)
            else:remove.append(n)
    consistent=summary is not None and tuple(summary[:3])==(len(upgrade),len(new),len(remove))
    status['apt_simulation']={'status':'parsed-review-required' if consistent else 'unverified-output',
        'new_packages':sorted(set(new)),'upgrades':sorted(set(upgrade)),
        'removals':sorted(set(remove)),
        'no_upgrade_or_removal':bool(consistent and not upgrade and not remove),
        'nftables_in_plan':any(n.split(':')[0]=='nftables' for n in inst)}
    return status

ENGINE_LAYOUTS={
'managed-pre6-canonical-layout-candidate':('/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json'),
'managed-cd48-fresh-canonical-layout-candidate':('/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json'),
'managed-cd49b-fresh-canonical-layout-candidate':('/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json'),
'managed-cd49c-oracle9-fresh-canonical-layout-candidate':('/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json'),
'legacy-debian13-path-adapter-candidate':('/usr/local/etc/xray/config.json','/etc/sing-box/config.json')}
for platform_name in ('debian12','debian13','oracle9'):
    ENGINE_LAYOUTS['managed-cd49d-'+platform_name+'-ipv4-fresh-canonical-layout-candidate']=ENGINE_LAYOUTS['managed-cd48-fresh-canonical-layout-candidate']
XRAY_TYPES={'REALITY':'vless','XHTTP':'vless','TROJAN':'trojan','VMESS':'vmess'}
SING_TYPES={'ANYTLS':'anytls','SS':'shadowsocks','HY2':'hysteria2','TUIC':'tuic'}

def engine_inbounds(p,path,expected,ports,kind):
    a=module('cd47audit')
    data=a.json_object(p.read(path,2*1024*1024))
    inbounds=data.get('inbounds')
    require(isinstance(inbounds,list) and 0<len(inbounds)<=128)
    actual=[]
    for item in inbounds:
        require(isinstance(item,dict))
        port=item.get('port' if kind=='xray' else 'listen_port')
        if isinstance(port,str) and re.fullmatch(r'[0-9]{1,5}',port):port=int(port)
        protocol=item.get('protocol' if kind=='xray' else 'type')
        require(type(port) is int and 1<=port<=65535 and isinstance(protocol,str))
        actual.append((port,protocol))
    want=[(ports[k],v) for k,v in expected.items()]
    return {'exact_inbound_match':sorted(actual)==sorted(want),'configured_inbound_count':len(actual)}

def effective_exec(p,service,config):
    a=module('cd47audit')
    raw=a.checked(p,'systemctl','show','--no-pager',service,'--property=ExecStart','--value').decode()
    # No command content emitted. Match only a standalone known config path.
    return bool(re.search(r'(?<!\S)'+re.escape(config)+r'(?=\s|;|$)',raw))

def socket_exclusions(p,ports):
    a=module('cd47audit')
    raw=a.checked(p,'ss','-H','-lntup').decode()
    ssh,local_nginx=set(),set()
    for line in raw.splitlines():
        cols=line.split(None,6)
        require(len(cols)>=6 and cols[0] in ('tcp','udp'))
        addr,sep,port=cols[4].rpartition(':')
        require(sep and re.fullmatch(r'[0-9]{1,5}',port))
        port=int(port)
        owner=cols[6] if len(cols)>6 else ''
        if cols[0]=='tcp' and ('"sshd"' in owner or '"sshd-session"' in owner):
            ssh.add(port)
        if cols[0]=='tcp' and '"nginx"' in owner and addr in ('127.0.0.1','[::1]','::1'):
            if port!=ports['SUBSCRIPTION']:local_nginx.add(port)
    counted={v for k,v in ports.items() if k!='SUBSCRIPTION'}
    return {'ssh_ports':sorted(ssh),'loopback_nginx_ports':sorted(local_nginx),
            'ssh_exclusion_verified':bool(ssh) and not (ssh&counted),
            'fallback_candidate':next(iter(local_nginx)) if len(local_nginx)==1 and not (local_nginx&counted) else None}

def nginx_check(p,adapter):
    a=module('cd47audit')
    raw=a.checked(p,'nginx','-T')
    dump=raw.decode()
    # Do not output raw directives, aliases, location tokens or credentials.
    conflicting=bool(re.search(r'\b(?:add_header(?:_inherit)?|more_set_headers|more_clear_headers|subscription-userinfo)\b',dump,re.I))
    profiles=('mihomo.yaml','shadowrocket.txt','v2rayng.txt')
    pattern=r'(?m)^\s*location\s*=\s*/([A-Za-z0-9_-]{16,128})/('+'|'.join(re.escape(f) for f in profiles)+r')\s*\{'
    candidates=re.findall(pattern,dump)
    result={'config_test_pass':True,'existing_header_directives':conflicting,
            'exact_profile_location_candidates':len(candidates),
            'one_token_three_profiles':len(candidates)==3 and len({t for t,_ in candidates})==1 and {f for _,f in candidates}==set(profiles),
            'canonical_roundtrip':None}
    if adapter.startswith('managed'):
        usage=module('cd47usage')
        path='/etc/nginx/conf.d/vpn-deploy.conf'
        config=p.read(path).decode()
        # Existing credential bytes read privately; require root-only DAC and no symlink.
        cred='/etc/vpn-deploy/secrets/credentials.json'
        meta=p.path(cred).lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==p.owner and not meta.st_mode&0o077)
        token=a.json_object(p.read(cred))['subscription_token']
        rendered=usage.render(config,token,'upload=0; download=0; total=1')
        marker='# configuration file '+path+':'
        exact_loaded=dump.count(marker)==1 and dump.split(marker+'\n',1)[1].split('\n# configuration file ',1)[0].rstrip('\n')==config.rstrip('\n')
        result['canonical_roundtrip']=exact_loaded and rendered!=config and usage.render(rendered,token,None)==config and not conflicting
    return result

def preparation(p,target):
    a,planner,billing=(module(n) for n in ('cd47audit','cd47plan','cd47billing'))
    fresh13=target.get('cd49b_fresh') is True
    oracle=target.get('cd49c_fresh') is True
    ipv4=target.get('cd49d_ipv4') is True
    require(not (fresh13 and oracle) and (not (fresh13 or oracle or ipv4) or target.get('cd48_fresh') is True))
    audit=module('cd49bmanaged').verified_report(a,p,**({'allow_ipv4':True} if ipv4 else {})) if fresh13 else a.audit(p)
    candidate=planner.target_plan({'target':target['alias'],'mode':target['ssh_mode'],'report':audit},
                                  allow_fresh_managed=target.get('cd48_fresh') is True,
                                  allow_debian13_fresh=fresh13, allow_oracle9_fresh=oracle,allow_ipv4_fresh=ipv4)
    adapter=candidate['adapter']
    meter=candidate.get('meter_candidate')
    failures=[]
    def probe(name,fn):
        try:return fn()
        except (OSError,ValueError,KeyError,TypeError,IndexError,subprocess.SubprocessError):
            failures.append(name)
            return None
    report={'schema':SCHEMA,'write_authorized':False,'apply_ready':False,'audit_complete':audit['complete'],
            'adapter':adapter,'billing':probe('billing',lambda:billing.overview(target['billing'],int(time.time()))),
            'dependency':None,'engine_config':None,'socket_exclusions':None,'nginx':None,'meter_dry_run':None}
    if not audit['complete'] or not meter or adapter not in ENGINE_LAYOUTS:
        report.update(complete=False,blockers=['live-audit-or-adapter-not-verified'],probe_errors=failures)
        return report
    ports=meter['protocol_ports']
    report['dependency']=probe('dependency',lambda:module('cd49coracle').native(p,a) if oracle else package_simulation(p))
    x,s=ENGINE_LAYOUTS[adapter]
    report['engine_config']=probe('engine_config',lambda:{
       'xray':dict(engine_inbounds(p,x,XRAY_TYPES,ports,'xray'),service_command_matches=effective_exec(p,'xray.service',x)),
       'sing_box':dict(engine_inbounds(p,s,SING_TYPES,ports,'sing-box'),service_command_matches=effective_exec(p,'sing-box.service',s))})
    sockets=report['socket_exclusions']=probe('socket_exclusions',lambda:module('cd49dipv4').socket_exclusions(p,a,ports,oracle) if ipv4 else socket_exclusions(p,ports))
    if ipv4:report['ipv4_identity']=probe('ipv4_identity',lambda:module('cd49dipv4').identity(p,oracle))
    report['nginx']=probe('nginx_config_test',lambda:nginx_check(p,adapter))
    blockers={'backup-rollback-and-write-transaction-not-authorized','quota-enforcement-not-authorized'}
    dependency=report['dependency']
    if not audit['tools']['nft']:
        blockers.add('nft-userspace-not-installed')
        sim=dependency.get('apt_simulation') if dependency else None
        if not sim or not sim.get('no_upgrade_or_removal') or not sim.get('nftables_in_plan'):
            blockers.add('package-simulation-not-clean-or-unverified')
        blockers.add('nftables-service-activation-must-be-prevented-by-reviewed-install-transaction')
    if not dependency or (not oracle and any(u.get('load')=='unknown' for u in dependency['firewall_units'].values())):
        blockers.add('existing-firewall-service-state-unverified')
    if audit['traffic']['presence']!='absent':blockers.add('traffic-table-absence-unverified')
    eng=report['engine_config']
    if not eng or not all(x['exact_inbound_match'] and x['service_command_matches'] for x in eng.values()):
        blockers.add('effective-engine-config-needs-review')
    if not sockets or not sockets['ssh_exclusion_verified'] or sockets['fallback_candidate'] is None:
        blockers.add('ssh-fallback-exclusion-needs-review')
    nginx=report['nginx']
    if not nginx or not nginx['canonical_roundtrip']:
        blockers.add('nginx-subscription-adapter-needs-review')
    if adapter.startswith('legacy'):blockers.update(('debian13-native-acceptance-pending','legacy-renewal-coordination-pending'))
    if sockets and sockets['ssh_exclusion_verified'] and sockets['fallback_candidate'] is not None and eng             and all(x['exact_inbound_match'] and x['service_command_matches'] for x in eng.values()):
        def dryrun():
            cfg=''.join(k+'_PORT='+str(v)+'\n' for k,v in ports.items())+'FALLBACK_PORT='+str(sockets['fallback_candidate'])+'\n'
            plan=module('cd47meter').plan_text(cfg,meter['interface']['name']).encode()
            native=None
            if audit['tools']['nft'] and audit['traffic']['presence']=='absent':
                native=p.check_nft(plan)
            return {'candidate_plan_sha256':hashlib.sha256(plan).hexdigest(),'native_check':native,
                    'native_rules_applied':False}
        report['meter_dry_run']=probe('candidate_meter_dry_run',dryrun)
    if not report['meter_dry_run'] or report['meter_dry_run']['native_check'] is not True:
        blockers.add('native-counter-only-dry-run-not-passed')
    report.update(complete=not failures,blockers=sorted(blockers),probe_errors=failures)
    return report

def remote_payload(target):
    # Bundle verified source, never source the operator-supplied JSON as code.
    sources={name:(ROOT/path).read_text() for name,path in MODULES.items()}
    sources['cd47prepare']=Path(__file__).read_text()
    payload='import json,sys,types\n'
    for name,source in sources.items():
        payload+=f"m=types.ModuleType({name!r}); m.__file__='/verified/root/modules/{name}.py'; sys.modules[{name!r}]=m; exec(compile({source!r},m.__file__,'exec'),m.__dict__)\n"
    payload+=f"sys.exit(sys.modules['cd47prepare'].remote_main(json.loads({json.dumps(target)!r})))\n"
    return payload.encode()

def remote_main(target):
    if sys.platform!='linux' or os.geteuid()!=0:return 2
    result=preparation(native_probe(),target)
    print(json.dumps(result,sort_keys=True))
    return 0 if result['complete'] else 1

def remote(target):
    a=module('cd47audit')
    alias,mode=target['alias'],target['ssh_mode']
    argv=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',
          '-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no','-o','ControlMaster=no','--',alias]
    argv+=(['/usr/bin/sudo','-n'] if mode=='sudo' else [])+['/usr/bin/python3','-I','-B','-']
    try:
        result=subprocess.run(argv,input=remote_payload(target),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=240)
        require(result.returncode in (0,1) and len(result.stdout)<=262144)
        data=a.json_object(result.stdout)
        require(data.get('schema')==SCHEMA and type(data.get('complete')) is bool and data.get('write_authorized') is False
                and data.get('apply_ready') is False and data['complete']==(result.returncode==0))
        return {'target':alias,'report':data}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'target':alias,'report':None,'error':'SSH/preparation failed; raw diagnostics suppressed'}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fleet-policy',required=True,type=Path)
    args=parser.parse_args(argv)
    try:targets=safe_policy_file(args.fleet_policy)
    except (OSError,ValueError,KeyError,TypeError):
        print('STOP: invalid fleet policy; no SSH or changes.',file=sys.stderr)
        return 2
    reports=[]
    for t in targets:
        print('Preparing '+t['alias']+' ('+t['ssh_mode']+')...',file=sys.stderr,flush=True)
        reports.append(remote(t))
    complete=all(r['report'] is not None and r['report']['complete'] for r in reports)
    print(json.dumps({'schema':SCHEMA,'complete':complete,'write_authorized':False,'apply_ready':False,'targets':reports},indent=2,sort_keys=True))
    return 0 if complete else 1
if __name__=='__main__':sys.exit(main())
