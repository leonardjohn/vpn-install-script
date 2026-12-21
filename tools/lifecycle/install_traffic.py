#!/usr/bin/env python3
"""CD4.7C fleet counter installation/status/manual reset (explicit authorization)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid

HERE=Path(__file__).resolve().parents[2]
SCHEMA='cd4.7c-install-v1'
EXPECTED_PKGS={'libjansson4','libnftables1','nftables'}
SERVICE='vpn-traffic-sample.service'
TIMER='vpn-traffic-sample.timer'
UNITDIR=Path('/etc/systemd/system')
BACKUP=Path('/var/backups')
MODULES={'deployment':'tools/audit/deployment.py','billing_cycle':'tools/lifecycle/billing_cycle.py',
         'port_meter':'tools/traffic/port_meter.py','usage':'tools/traffic/usage.py',
         'traffic_runtime':'tools/lifecycle/traffic_runtime.py',
         'cd47audit':'tools/audit/deployment.py','cd47plan':'tools/lifecycle/plan.py',
         'cd47billing':'tools/lifecycle/billing_cycle.py','cd47usage':'tools/traffic/usage.py',
         'cd47meter':'tools/traffic/port_meter.py','cd47prepare':'tools/lifecycle/prepare.py'}
UNIT_CONTENT={
SERVICE: b'''[Unit]
Description=VPN toolkit isolated VPN traffic sampler
After=network-online.target xray.service sing-box.service

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -I -B /opt/vpn-toolkit-traffic/traffic_runtime.py sample
TimeoutStartSec=90s
''',
TIMER: b'''[Unit]
Description=Sample VPN toolkit traffic every minute

[Timer]
OnCalendar=*-*-* *:*:00 UTC
OnBootSec=20s
AccuracySec=1s
Persistent=true
Unit=vpn-traffic-sample.service

[Install]
WantedBy=timers.target
'''
}
class GateError(ValueError):
    pass

def require(ok,msg):
    if not ok:raise GateError(msg)

def checked_parent(path):
    for d in [path,*path.parents]:
        s=d.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'unsafe system directory')

def exclusive(path,data,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def preflight(t):
    import cd47prepare as prep, deployment as audit, cd47plan as planner, traffic_runtime as rt
    p=prep.native_probe()
    fresh13=t.get('cd49b_fresh') is True
    oracle=t.get('cd49c_fresh') is True
    ipv4=t.get('cd49d_ipv4') is True
    require(not (fresh13 and oracle) and (not (fresh13 or oracle or ipv4) or t.get('cd48_fresh') is True),'invalid fresh authorization')
    raw=sys.modules['cd49bmanaged'].verified_report(audit,p,**({'allow_ipv4':True} if ipv4 else {})) if fresh13 else audit.audit(p)
    plan=planner.target_plan({'target':t['alias'],'mode':t['ssh_mode'],'report':raw},
                             allow_fresh_managed=t.get('cd48_fresh') is True,
                             allow_debian13_fresh=fresh13,allow_oracle9_fresh=oracle,allow_ipv4_fresh=ipv4)
    r=prep.preparation(p,t)
    require(raw['complete'] and r['complete'] and not raw['pending_upgrade'],'live audit incomplete')
    require(raw['traffic']['presence'] in ('absent','unknown') and raw['traffic']['owned_table_present'] is not True,'existing traffic state')
    require(not any(raw['paths'][k]!='absent' for k in raw['paths'] if k.startswith(('/opt/vpn-toolkit-traffic','/var/lib/vpn-deploy-traffic'))),'existing traffic paths')
    require(all(raw['units'][u]['load']=='not-found' for u in audit.TRAFFIC_UNITS),'existing traffic unit')
    require(plan['adapter']==r['adapter'] and plan['meter_candidate'],'adapter or ports unverified')
    # Revalidate every engine's expected listeners/configured inbound tuple.
    # Legacy service argv mismatch is not permission to alter the engine;
    # for counter-only operation we require live socket ownership instead.
    for u in ('xray.service','sing-box.service','nginx.service'):
        require(raw['units'][u]['active']=='active' and raw['units'][u]['enabled']=='enabled','core unit not active/enabled')
    eng=r['engine_config']
    require(eng and all(x['exact_inbound_match'] for x in eng.values()) and eng['xray']['service_command_matches'],'engine inbound mismatch')
    require(plan['adapter'].startswith('legacy') or eng['sing_box']['service_command_matches'],'managed engine command mismatch')
    sockets=r['socket_exclusions']
    require(sockets and sockets['ssh_exclusion_verified'] and sockets['fallback_candidate'] is not None,'socket exclusion failed')
    require(r['nginx'] and r['nginx']['config_test_pass'],'nginx config test failed')
    if t.get('cd48_fresh') is True:
        want=('managed-cd49c-oracle9-fresh-canonical-layout-candidate' if oracle else
              'managed-cd49b-fresh-canonical-layout-candidate' if fresh13
              else 'managed-cd48-fresh-canonical-layout-candidate')
        if ipv4:
            want=sys.modules['cd49dipv4'].ADAPTERS['oracle9' if oracle else 'debian13' if fresh13 else 'debian12']
            require(sockets.get('fallback_unused_verified') is True and r.get('ipv4_identity')==sys.modules['cd49dipv4'].identity(p,oracle),
                    'IPv4 identity or reserved port not verified')
        require(plan['adapter']==want,'fresh managed adapter required')
        require(r['nginx']['canonical_roundtrip'],'fresh subscription roundtrip failed')
    deps=r['dependency']
    if oracle:
        require(deps and deps['path']=='/usr/sbin/nft' and sockets['fallback_candidate']==9000
                and r['meter_dry_run'] and r['meter_dry_run']['native_check'] is True,
                'Oracle native dependency or dry run failed')
    else:
        require(deps and all(v['load']=='not-found' for v in deps['firewall_units'].values()),'unexpected firewall service state')
        require(deps['iptables_backend']=={'iptables':'nf_tables','ip6tables':'nf_tables'},'iptables backend changed')
        # No global package installation or service mask. Private extraction only.
        require(not deps['nft_executable'] and deps['nftables_config_kind']=='absent','dependency baseline changed')
        sim=deps['apt_simulation']
        require(sim and sim['status']=='parsed-review-required' and sim['no_upgrade_or_removal'] and set(sim['new_packages'])==EXPECTED_PKGS and sim['nftables_in_plan'],'dependency simulation changed')
    m=plan['meter_candidate']
    c={'schema':rt.SCHEMA,'interface':m['interface']['name'],'ports':m['protocol_ports'],'fallback':sockets['fallback_candidate'],
       'policy':t['billing'],'nft':deps['path'] if oracle else '','adapter':plan['adapter']}
    if ipv4:c['ipv4_identity']=r['ipv4_identity']
    rt.live_bindings(c)
    return c

def fetch_private(c,backup):
    import traffic_runtime as rt
    downloads=rt.ROOT/'downloads';downloads.mkdir(mode=0o700)
    deps=rt.ROOT/'deps';deps.mkdir(mode=0o700)
    versions={}
    for name in sorted(EXPECTED_PKGS):
        raw=rt.command(['/usr/bin/apt-cache','policy',name]).decode()
        found=re.findall(r'^\s*Candidate:\s+(\S+)\s*$',raw,re.M)
        require(len(found)==1 and re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]*',found[0]),'no verified candidate version')
        versions[name]=found[0]
    # apt authenticates the indexes/archives; never run maintainer scripts.
    argv=['/usr/bin/apt-get','-o','APT::Get::AllowUnauthenticated=false','-o',
          'Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false','download']
    rt.command(argv+[n+'='+versions[n] for n in sorted(versions)],timeout=180,cwd=downloads)
    files=list(downloads.iterdir())
    require(len(files)==3 and all(f.is_file() and not f.is_symlink() and f.suffix=='.deb' for f in files),'unexpected download files')
    seen={}
    for f in sorted(files):
        line=rt.command(['/usr/bin/dpkg-deb','--show','--showformat=${Package}\t${Version}\t${Architecture}\n',str(f)]).decode().strip()
        n,v,arch=line.split('\t')
        require(n in versions and n not in seen and v==versions[n] and arch=='amd64','archive metadata mismatch')
        seen[n]={'version':v,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()}
        rt.command(['/usr/bin/dpkg-deb','--extract',str(f),str(deps)],timeout=60)
    require(set(seen)==EXPECTED_PKGS,'missing dependency archive')
    # Retain private manifest; payload tree stays root-only via its parent.
    exclusive(backup/'dependency-manifest.json',rt.encode(seen))
    paths=[deps/'usr/sbin/nft',deps/'sbin/nft']
    paths=[x for x in paths if x.is_file() and x.resolve().is_relative_to(deps)]
    require(bool(paths),'private nft executable missing')
    c['nft']=str(paths[0])
    rt.nft_command(c,'--version')
    shutil.rmtree(downloads)
    return seen

def other_rules(c):
    import traffic_runtime as rt, port_meter
    data=json.loads(rt.nft_command(c,'-s','-j','list','ruleset'))
    require(isinstance(data.get('nftables'),list),'invalid ruleset')
    result=[]
    for x in data['nftables']:
        if 'metainfo' in x:continue
        require(isinstance(x,dict) and len(x)==1,'unexpected ruleset object')
        kind,value=next(iter(x.items()))
        require(isinstance(value,dict),'invalid ruleset object')
        table=value.get('name') if kind=='table' else value.get('table')
        if value.get('family')=='inet' and table==port_meter.TABLE:continue
        result.append(x)
    return result

def installed_report(t):
    import traffic_runtime as rt
    c=rt.config()
    require(c['policy']==t['billing'],'existing installation policy differs, refusing overwrite')
    require(rt.command(['systemctl','is-active',TIMER]).strip()==b'active','sample timer inactive')
    return rt.run_action('status')

def install(t,sources):
    import traffic_runtime as rt, port_meter, usage, billing_cycle as billing
    # Existing installations are never silently adopted; our own complete
    # installation may be re-run only if its marker and source hashes match.
    if os.path.lexists(rt.ROOT) or os.path.lexists(rt.DATA):
        rt.secure_dir(rt.ROOT);rt.secure_dir(rt.DATA)
        record=rt.load(rt.DATA/'installed.json')
        require(record=={'schema':SCHEMA,'source_hashes':{n:hashlib.sha256(s.encode()).hexdigest() for n,s in sources.items()}},'existing install identity differs')
        for n,s in sources.items():
            require(usage.regular(rt.ROOT/(n+'.py'),True)[0]==s.encode(),'installed source differs')
        require(all((UNITDIR/n).read_bytes()==v for n,v in UNIT_CONTENT.items()),'installed unit differs')
        return dict(installed_report(t),action='already-installed',global_packages_changed=False,timer_active=True)
    c=preflight(t)
    oracle=t.get('cd49c_fresh') is True
    backup_root=rt.DATA.parent if oracle else BACKUP
    for p in (rt.ROOT.parent,rt.DATA.parent,UNITDIR,backup_root):checked_parent(p)
    for p in (rt.ROOT,rt.DATA,UNITDIR/SERVICE,UNITDIR/TIMER):
        require(not os.path.lexists(p),'existing path conflict')
    backup=backup_root/('vpn-cd47c-'+str(uuid.uuid4()))
    backup.mkdir(mode=0o700)
    exclusive(backup/'preflight.json',rt.encode(c))
    owned_dirs=[];owned_units=[];native_attempted=False;phase='backup'
    result={'schema':SCHEMA,'complete':False,'action':'install','backup_directory':str(backup),
            'global_packages_changed':False,'subscription_header_published':False,'quota_enforcement_authorized':False}
    def journal(phase_name):
        rt.persist(backup/'transaction.json',{'schema':SCHEMA,'phase':phase_name,'target':t['alias'],
                   'state':'in-progress','global_packages_changed':False})
    try:
        journal(phase)
        if oracle:
            import cd49coracle as ol, cd47prepare as prep, deployment as audit
            native=ol.native(prep.native_probe(),audit)
            exclusive(backup/'rpm-before.txt',ol.snapshot(rt))
            exclusive(backup/'native-nft.json',rt.encode(native))
            save_names=tuple(n+'-save' for n,v in native['iptables'].items() if v=='nf_tables')
        else:
            save_names=('iptables-save','ip6tables-save')
            exclusive(backup/'dpkg-before.txt',rt.command(['/usr/bin/dpkg-query','-W']))
        for n in save_names:
            exclusive(backup/(n+'.txt'),rt.command([n]))
        phase='stage-runtime'
        journal(phase)
        for p in (rt.ROOT,rt.DATA):
            p.mkdir(mode=0o700);owned_dirs.append(p)
        (rt.DATA/'manual-resets').mkdir(mode=0o700)
        for n,s in sources.items():exclusive(rt.ROOT/(n+'.py'),s.encode())
        phase='private-dependencies'
        journal(phase)
        deps={} if oracle else fetch_private(c,backup)
        rt.persist(rt.DATA/'config.json',c)
        rt.attach(c)
        phase='native-dry-run'
        journal(phase)
        require(not port_meter.exists(),'pre-existing nft traffic table, refusing adoption')
        before=other_rules(c)
        exclusive(backup/'nft-stateless-before.json',rt.encode(before))
        rules=port_meter.plan_text(rt.make_plan(c),c['interface']).encode()
        rt.nft_command(c,'-c','-f','-',data=rules)
        rt.live_bindings(c)
        phase='native-counter-activation'
        journal(phase)
        with rt.locked():
            native_attempted=True
            reading=rt.sample_read(c,initialize=True)
            ledger=billing.new_ledger(c['interface'],c['policy'],reading,int(time.time()))
            rt.persist(rt.DATA/'usage.json',ledger)
        require(before==other_rules(c),'unrelated ruleset changed during activation')
        if oracle:
            require((backup/'rpm-before.txt').read_bytes()==ol.snapshot(rt),'global RPM state changed')
        else:
            require((backup/'dpkg-before.txt').read_bytes()==rt.command(['/usr/bin/dpkg-query','-W']),'global package state changed')
        phase='schedule'
        journal(phase)
        for n,data in UNIT_CONTENT.items():
            p=UNITDIR/n
            exclusive(p,data,0o644);owned_units.append(p)
        rt.command(['systemctl','daemon-reload'])
        rt.command(['systemctl','enable','--now',TIMER])
        require(rt.command(['systemctl','is-active',TIMER]).strip()==b'active','sample timer not active')
        rt.live_bindings(c)
        for n in ('xray.service','sing-box.service','nginx.service'):
            require(rt.command(['systemctl','is-active',n]).strip()==b'active','core service not active')
        require(before==other_rules(c),'unrelated ruleset changed during final verification')
        if oracle:
            require((backup/'rpm-before.txt').read_bytes()==ol.snapshot(rt),'global RPM state changed')
            require(ol.native(prep.native_probe(),audit,table_present=True)==native,'native nft or firewall baseline changed')
        rt.persist(rt.DATA/'installed.json',{'schema':SCHEMA,'source_hashes':{n:hashlib.sha256(s.encode()).hexdigest() for n,s in sources.items()}})
        result.update(rt.run_action('status'),schema=SCHEMA,action='install',complete=True,
                      adapter=c['adapter'],subscription_publication_gate='separate-review-required',
                      private_dependencies=deps,native_dry_run_passed=True,timer_active=True,
                      unrelated_rules_unchanged=True,global_packages_changed=False)
        if oracle:result['native_dependency']=native
        rt.persist(backup/'transaction.json',{'schema':SCHEMA,'phase':'committed','target':t['alias'],'state':'complete'})
        return result
    except (Exception,KeyboardInterrupt) as e:
        result.update(complete=False,meter_active=None,timer_active=None)
        result['failed_phase']=phase
        # Do not return raw command output or private configuration.
        result['error']='installation stopped; review locally if rollback incomplete'
        if isinstance(e,GateError):result['gate']=str(e)
        rollback=True
        try:
            if owned_units:
                require(all(p.read_bytes()==UNIT_CONTENT[p.name] for p in owned_units),'unit changed during installation')
                if UNITDIR/TIMER in owned_units:rt.command(['systemctl','disable','--now',TIMER])
                if UNITDIR/SERVICE in owned_units:rt.command(['systemctl','stop',SERVICE])
                for p in reversed(owned_units):p.unlink()
                rt.command(['systemctl','daemon-reload'])
            if native_attempted and c['nft']:
                rt.attach(c)
                if port_meter.exists():
                    # No deletion of a table unless our freshly written
                    # ownership record and native stateless signature match.
                    require((rt.DATA/'port-meter.json').is_file(),'unowned table; review needed')
                    port_meter.remove(rt.DATA,usage.regular)
                    require(not port_meter.exists(),'meter removal not verified')
            for p in reversed(owned_dirs):
                if p.exists():shutil.rmtree(p)
        except (Exception,KeyboardInterrupt):
            rollback=False
        result['rollback_complete']=rollback
        try:rt.persist(backup/'transaction.json',{'schema':SCHEMA,'phase':phase,'target':t['alias'],'state':'rolled-back' if rollback else 'review-required'})
        except (Exception,KeyboardInterrupt):result['recovery_journal_update_failed']=True
        return result

def remote_main(target,action,sources):
    if sys.platform!='linux' or os.geteuid()!=0:return 2
    try:
        result=install(target,sources)
    except (Exception,KeyboardInterrupt) as e:
        result={'schema':SCHEMA,'complete':False,'action':action,'error':'preflight or existing-state review failed; no activation authorized'}
        if isinstance(e,GateError):result['gate']=str(e)
    print(json.dumps(result,sort_keys=True))
    return 0 if result['complete'] else 1

def payload(target):
    src={n:(HERE/p).read_text() for n,p in MODULES.items()}
    if target.get('cd49b_fresh') is True:
        src['cd49bmanaged']=(HERE/'tools/audit/managed_debian13.py').read_text()
    if target.get('cd49c_fresh') is True:
        src['cd49coracle']=(HERE/'tools/lifecycle/oracle9.py').read_text()
    if target.get('cd49d_ipv4') is True:
        require(target.get('cd48_fresh') is True,'invalid IPv4 fresh authorization')
        import importlib.util
        spec=importlib.util.spec_from_file_location('cd49dvariants',HERE/'tools/lifecycle/ipv4_variants.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        src['traffic_runtime']=m.runtime(src['traffic_runtime'])
        src['cd49dipv4']=(HERE/'tools/lifecycle/ipv4_fresh.py').read_text()
    src['cd47install']=Path(__file__).read_text()
    code='import sys,types,json\n'
    for n,s in src.items():
        code+=f"m=types.ModuleType({n!r}); m.__file__='/verified/runtime/{n}.py'; sys.modules[{n!r}]=m; exec(compile({s!r},m.__file__,'exec'),m.__dict__)\n"
    installed={n:src[n] for n in ('deployment','billing_cycle','port_meter','usage','traffic_runtime')}
    code+=f"sys.exit(sys.modules['cd47install'].remote_main({target!r},'install',{installed!r}))\n"
    return code.encode()

def dispatch(t,action):
    argv=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',
          '-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no','-o','ControlMaster=no','--',t['alias']]
    if t['ssh_mode']=='sudo':argv+=['/usr/bin/sudo','-n']
    argv+=['/usr/bin/python3','-I','-B']
    data=None
    if action=='install':argv+=['-'];data=payload(t)
    else:
        argv+=['/opt/vpn-toolkit-traffic/traffic_runtime.py',action]
        if action=='reset':argv+=['--confirm-reset']
    try:
        # Do not impose a short SSH kill deadline on a write transaction.
        r=subprocess.run(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=900)
        require(r.returncode in (0,1) and len(r.stdout)<262144,'SSH result unavailable')
        report=json.loads(r.stdout)
        require(report.get('schema') in (SCHEMA,'cd4.7c-runtime-v1') and type(report.get('complete')) is bool and report['complete']==(r.returncode==0),'invalid result')
        return {'target':t['alias'],'report':report}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'target':t['alias'],'report':None,'error':'SSH result unknown; inspect before retrying'}
def main(action):
    # Load the same strict fleet policy parser without writing any files.
    import importlib.util
    spec=importlib.util.spec_from_file_location('cd47prepare',HERE/'tools/lifecycle/prepare.py')
    p=importlib.util.module_from_spec(spec);sys.modules['cd47prepare']=p;spec.loader.exec_module(p)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fleet-policy',type=Path,required=True)
    parser.add_argument('--target')
    parser.add_argument('--confirm-install',action='store_true')
    parser.add_argument('--confirm-reset',action='store_true')
    a=parser.parse_args()
    try:
        require(a.confirm_install==(action=='install') and a.confirm_reset==(action=='reset'),'explicit confirmation required')
        require(action!='reset' or a.target,'manual reset requires a single named target')
        targets=[t for t in p.safe_policy_file(a.fleet_policy) if a.target is None or t['alias']==a.target]
        require(targets,'unknown target')
    except (OSError,ValueError,KeyError,TypeError):
        print('STOP: invalid policy, target or confirmation; no SSH',file=sys.stderr);return 2
    results=[]
    for t in targets:
        print(action+' '+t['alias']+'...',file=sys.stderr,flush=True)
        results.append(dispatch(t,action))
    complete=all(x['report'] and x['report']['complete'] for x in results)
    print(json.dumps({'schema':SCHEMA,'complete':complete,'action':action,'targets':results},indent=2,sort_keys=True))
    return 0 if complete else 1

if __name__=='__main__':
    if len(sys.argv)<2 or sys.argv[1] not in ('install','status','reset'):sys.exit(2)
    action=sys.argv.pop(1)
    sys.exit(main(action))
