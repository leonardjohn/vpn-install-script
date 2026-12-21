#!/usr/bin/env python3
"""CD4.8B unified root-only traffic control; existing runtime files unchanged."""
import argparse
import contextlib
import io
import datetime as dt
import hashlib
import importlib
import json
import os
import platform
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path('/opt/vpn-toolkit-traffic')
DATA = Path('/var/lib/vpn-deploy-traffic')
SCHEMA = 'cd4.8b-control-v1'
PATH = '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
HASHES = {'deployment': '38e2cebcb88f87babb20ec6bce7b9131b9801b1805e8c4d0bed58d60a76a16cf', 'billing_cycle': 'd8f549a11e1df6f4fce0fdccd63fae07fd2602ff57738f5fa750686af8b44213', 'port_meter': '0d405d6fdee1dea8cb4d9bbade1dd58d5b8f0a07ed31581c770e504c006a4d5a', 'usage': '48c28b89e08fba176cf91564fb1e625c95d7ebb56232f05d77169b3d84ee6b58', 'traffic_runtime': '944c6aae41ae3ca4709573dc118ba82bdd5ee153963869179bbf5efa269894a2', 'quota': '5dadba0677c474f1912701690e941a1717754ffc1fbf3ebd40b05ae0b4163b75', 'subscription_layout': '1395ae32781157ffb89057eeaecf3564a1717e93cf945a0f36d7679fb941c6d8', 'subscription_publisher': '568c127c343b76dca9d502d0fb6134aa579cd8e81cb54d5f2b8e9f2f8d508847'}
ORACLE_PUB_HASHES = {'subscription_layout': '7099b1886e8fc346ad4d3534ab0ac0e6d6c77fb54705aa837e4763386b7a9e3c', 'subscription_publisher': 'd444436c1933a12f76c8a2f3b2f3c4f6c5c7ea548dff30b82dafeb420e363184'}
IPV4_RUNTIME_HASH = '6f373222c2d42ae98b955f3f585119beb6129b2206f7f001232f24b00bbd7b2d'
IPV4_DEBIAN_PUB_HASHES = {'subscription_layout': '1f43ceef66bcf412bf70a963e708c8ec6c0e1d0538b57e52cdee6350dccd42e8', 'subscription_publisher': '92a06e23a95da0f7f3ded0b8eed8adb4899565b83ca624c164ab31862f83424e'}
IPV4_ORACLE_PUB_HASHES = {'subscription_layout': '4f83b7100fea3152ceb210cd1a61a2fb7d142208b67911005a2f3b8a4f346557', 'subscription_publisher': '3760a1ced056a4031722905aeda50c2178883bd1d3c616cd8391d1d895c8e732'}
OLD = ('usage','port_meter','quota')
NEW = ('deployment','billing_cycle','port_meter','usage','traffic_runtime')
PUB = ('subscription_layout','subscription_publisher')
GATES = ('quota-policy.json','quota.blocked','quota-journal.json')
GATE_DROPS = tuple(Path('/etc/systemd/system')/(n+'.d')/'90-vpn-toolkit-traffic-quota.conf'
                   for n in ('xray.service','sing-box.service'))
ACTIONS = ('status','publication-status','publish','reset-check','reset','release')

class Gate(ValueError):
    pass

def require(ok,msg):
    if not ok:
        raise Gate(msg)

def private_dir(path):
    for p in (path,*path.parents):
        s=p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and
                not s.st_mode&(0o077 if p==path else 0o022),'unsafe runtime directory')

def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
                not s.st_mode&0o077 and s.st_size<=2*1024*1024,'unsafe runtime file')
        data=f.read(2*1024*1024+1)
        require(len(data)<=2*1024*1024,'oversized runtime file')
        return data

def verify_modules(names):
    for n in names:
        require(hashlib.sha256(read(ROOT/(n+'.py'))).hexdigest()==HASHES[n],
                'unrecognized installed module; review release identity')

def ipv4_adapter():
    c=json.loads(read(DATA/'config.json'))
    release={}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k,v=line.split('=',1);release[k]=v.strip('"').strip("'")
    system,version,arch=release.get('ID'),release.get('VERSION_ID',''),platform.machine()
    oracle=system=='ol' and bool(re.fullmatch(r'9(?:\.[0-9]+)+',version)) and arch=='aarch64'
    debian=system=='debian' and version in ('12','13') and arch=='x86_64'
    require(oracle or debian,'IPv4 runtime platform mismatch')
    want='managed-cd49d-'+('oracle9' if oracle else 'debian'+version)+'-ipv4-fresh-canonical-layout-candidate'
    require(c.get('adapter')==want and c.get('fallback')==(9000 if oracle else 9443)
            and isinstance(c.get('ipv4_identity'),dict) and set(c['ipv4_identity'])=={'server_address','ca_sha256'},
            'IPv4 runtime adapter mismatch')
    nft=c.get('nft')
    require(nft=='/usr/sbin/nft' if oracle else nft in (str(ROOT/'deps/usr/sbin/nft'),str(ROOT/'deps/sbin/nft')),'IPv4 nft identity mismatch')
    return oracle

def verify_publisher(ipv4_runtime=False):
    actual={n:hashlib.sha256(read(ROOT/(n+'.py'))).hexdigest() for n in PUB}
    if ipv4_runtime:
        want=IPV4_ORACLE_PUB_HASHES if ipv4_adapter() else IPV4_DEBIAN_PUB_HASHES
        require(actual==want,'unrecognized or mixed IPv4 publisher source')
        return
    if actual=={n:HASHES[n] for n in PUB}:return
    require(actual==ORACLE_PUB_HASHES,'unrecognized or mixed publisher source')
    c=json.loads(read(DATA/'config.json'))
    require(c.get('adapter')=='managed-cd49c-oracle9-fresh-canonical-layout-candidate'
            and c.get('nft')=='/usr/sbin/nft' and c.get('fallback')==9000,
            'Oracle publisher requires matching fresh adapter')
    # Verify actual target platform, not solely metadata controlled by a caller.
    release={}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k,v=line.split('=',1);release[k]=v.strip('"').strip("'")
    require(release.get('ID')=='ol' and bool(re.fullmatch(r'9(?:\.[0-9]+)+',release.get('VERSION_ID','')))
            and platform.machine()=='aarch64','Oracle publisher platform mismatch')

def identify():
    private_dir(ROOT);private_dir(DATA)
    marker=DATA/'installed.json'
    ledger=json.loads(read(DATA/'usage.json'))
    if os.path.lexists(marker):
        digest=hashlib.sha256(read(ROOT/'traffic_runtime.py')).hexdigest()
        ipv4_runtime=digest==IPV4_RUNTIME_HASH
        if ipv4_runtime:
            ipv4_adapter()
            verify_modules(tuple(n for n in NEW if n!='traffic_runtime'))
        else:verify_modules(NEW)
        expected={'schema':'cd4.7c-install-v1','source_hashes':{n:(IPV4_RUNTIME_HASH if n=='traffic_runtime' and ipv4_runtime else HASHES[n]) for n in NEW}}
        require(json.loads(read(marker))==expected,'unrecognized CD4.7 identity')
        require(ledger.get('schema')==3,'unrecognized CD4.7 ledger schema')
        require(not any(os.path.lexists(DATA/n) for n in GATES),'unexpected quota state on CD4.7')
        require(not os.path.lexists(ROOT/'quota.py'),'mixed CD4.5/CD4.7 runtime')
        pub=[os.path.lexists(ROOT/(n+'.py')) for n in PUB]
        if any(pub):
            require(all(pub),'partial CD4.7 publisher')
            verify_publisher(ipv4_runtime)
        return 'cd4.7',all(pub)
    verify_modules(OLD)
    require(ledger.get('schema')==2,'unrecognized CD4.5 ledger schema')
    require(not any(os.path.lexists(ROOT/(n+'.py')) for n in ('traffic_runtime','billing_cycle',*PUB)),
            'mixed CD4.5/CD4.7 runtime')
    return 'cd4.5',True

def system_active(unit):
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',unit],
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode==0

def run_script(script,*args):
    cmd=['/usr/bin/python3','-I','-B',str(ROOT/(script+'.py')),*args]
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=600,
                     env={'PATH':PATH,'LC_ALL':'C','TZ':'UTC'})
    require(r.returncode==0 and len(r.stdout)<=262144,'native traffic command failed; inspect locally')
    return r.stdout

def use_old():
    # Use the verified installed CD4.5 modules. No user-controlled module paths.
    # CD4.5 usage.py was written for ordinary Python script import semantics.
    sys.path.insert(0,str(ROOT))
    return importlib.import_module('usage')

def old_state(u):
    with u.locked():
        s=u.read_state()
        enabled=os.path.lexists(DATA/'quota-policy.json')
        blocked=os.path.lexists(DATA/'quota.blocked')
        pending=os.path.lexists(DATA/'quota-journal.json')
        end=(dt.datetime.fromtimestamp(u.next_month(s['last_sample']),dt.timezone.utc).isoformat()
             if s['period']=='monthly' else None)
        return {'upload_bytes':s['upload'],'download_bytes':s['download'],
                'total_bytes':s['upload']+s['download'],'quota_bytes':s['quota'],
                'remaining_bytes':max(0,s['quota']-s['upload']-s['download']),
                'next_reset_local':end,'next_reset_utc':end,'last_sample_epoch':s['last_sample'],
                'discontinuities':s['discontinuities'],'quota_policy_present':enabled,
                'quota_block_marker_present':blocked,'quota_transaction_pending':pending,
                'source':s['source'],'period':s['period'],'fresh_sample_taken':False}

def use_quota():
    # identify() has already checked the exact installed quota.py hash.
    return importlib.import_module('quota')

def gate_files():
    # Called only under the CD4.5 usage lock. Reads the original files;
    # nothing in reset is allowed to rewrite quota policy, journal or gate.
    return {n:read(DATA/n) if os.path.lexists(DATA/n) else None for n in GATES}

def trusted_dropin(path):
    for parent in path.parents:
        st=parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                'unsafe quota drop-in parent')

def verify_loaded_gates(q):
    # In addition to the original exact byte check, refuse stale systemd
    # unit metadata or an unrecognized path before a quota-aware operation.
    require(tuple(q.DROP_ROOT/(n+'.d')/q.DROP_NAME for n in q.UNITS)==GATE_DROPS,
            'unexpected quota drop-in inventory')
    for path in GATE_DROPS:
        trusted_dropin(path)
    q.owned_gates()
    for unit,path in zip(q.UNITS,GATE_DROPS):
        raw=q.call('systemctl','show','-p','DropInPaths','--value',unit)
        require(str(path) in raw.split(),'quota drop-in not loaded')
        require(q.call('systemctl','show','-p','NeedDaemonReload','--value',unit)=='no',
                'quota service configuration needs daemon reload')
    require(system_active('vpn-traffic-meter.service'),'CD4.5 meter service inactive')

def validate_gate(u,s,now):
    """Return exact quota state, reject orphan/partial/stale/unknown state.
    Caller holds the same exclusive lock as sampler, publisher and quota.
    """
    require(not os.path.lexists(DATA/'meter.retired'),'retired meter')
    require(s['source']=='vpn-ports' and s['period']=='monthly','only monthly VPN-port ledger supported')
    require(s['quota']>0,'invalid configured quota')
    require(now>=s['last_sample'],'system clock moved backwards')
    require(u.month(now)==s['month'],'billing boundary pending; wait for scheduled reconciliation')
    files=gate_files()
    policy,marker,journal=(files[n] for n in GATES)
    if policy is None:
        require(marker is None and journal is None and not any(os.path.lexists(n) for n in GATE_DROPS),
                'orphan quota journal, gate or drop-in; reset refused')
        return 'display-only',files,None
    q=use_quota()
    require(json.loads(policy)==q.POLICY,'unknown quota policy')
    verify_loaded_gates(q)
    if marker is None and journal is None:
        require(not q.should_block(s),'quota already exhausted; wait for scheduled enforcement')
        return 'armed-unblocked',files,q
    require(marker==b'blocked\n' and journal is not None,'partial or unrecognized quota block')
    j=json.loads(journal)
    require(isinstance(j,dict) and set(j)=={'month','phase','resume'}
            and j['phase']=='blocked' and j['month']==s['month']
            and isinstance(j['resume'],dict) and set(j['resume'])<=set(q.UNITS)
            and all(v=='enabled' for v in j['resume'].values()),
            'quota transaction unsettled or billing boundary pending; review')
    require(all(q.active(n)=='inactive' for n in q.UNITS),
            'quota block exists but engines not confirmed inactive')
    return 'armed-blocked',files,q

def gate_report(mode):
    return {'quota_state':mode,'quota_policy_present':mode!='display-only',
            'quota_block_marker_present':mode=='armed-blocked',
            'requires_explicit_release_this_period':mode=='armed-blocked',
            'automatic_next_utc_month_resume_preserved':mode!='display-only'}

def check_old(u):
    # No sampling, ledger write, service change, publication or firewall write.
    with u.locked():
        old=u.read_state()
        mode,_,_=validate_gate(u,old,int(time.time()))
        return dict(gate_report(mode),ready_for_reset=True,
                    fresh_counter_sample_taken=False,quota_bytes=old['quota'],
                    saved_total_bytes=old['upload']+old['download'],
                    next_reset_utc=dt.datetime.fromtimestamp(u.next_month(old['last_sample']),dt.timezone.utc).isoformat(),
                    note='native counter and quota gates revalidated during confirmed reset')

def reset_old(u):
    with u.locked():
        old=u.read_state()
        mode,files,q=validate_gate(u,old,int(time.time()))
        reading=u.counters(old['interface'],old['source'])
        now=int(time.time())
        # A blocked, inactive engine is intentionally not billed for
        # incoming port scans, matching the native CD4.5 sampler.
        before=u.advance(old,reading,now,paused=mode=='armed-blocked')
        require(old['month']==before['month'],'billing boundary crossed; wait for scheduled reconciliation')
        if mode=='armed-unblocked':
            require(not q.should_block(before),'fresh sample reached quota; wait for scheduled enforcement')
        after=u.new_state(before['interface'],before['quota'],before['period'],
                          before['expiry'],reading,now,before['source'])
        require(before['month']==after['month'],'billing period mismatch')
        # All legitimate quota state changes are serialized by the same lock.
        # Refuse any drift nonetheless; do not undo unknown outside actions.
        require(gate_files()==files,'quota state changed during sampling')
        if mode=='armed-blocked':
            require(all(q.active(n)=='inactive' for n in q.UNITS),'blocked engine state changed')
        history=DATA/'manual-resets'
        history.mkdir(mode=0o700,exist_ok=True)
        private_dir(history)
        name=str(now)+'-'+str(uuid.uuid4())+'.json'
        path=history/name
        require(not os.path.lexists(path),'reset archive name conflict')
        snapshot={n:hashlib.sha256(raw).hexdigest() if raw is not None else None for n,raw in files.items()}
        u.atomic(path,(json.dumps({'schema':SCHEMA,'reset_at':now,'original':old,
                     'previous':before,'replacement':after,'quota_context':gate_report(mode),
                     'quota_file_sha256':snapshot},sort_keys=True,indent=2)+'\n').encode())
        # Preserve the native gate and journal byte-for-byte. No quota
        # reconcile(), release(), policy edit, stop or start in this action.
        require(gate_files()==files,'quota state changed before ledger commit; archive may be uncommitted')
        if q is not None:verify_loaded_gates(q)
        if mode=='armed-blocked':
            require(all(q.active(n)=='inactive' for n in q.UNITS),'blocked engine state changed before ledger commit')
        require(u.month(int(time.time()))==old['month'],'billing boundary crossed before ledger commit; inspect archive')
        u.store(after)
        return dict(gate_report(mode),manual_reset_archive=name,reset_at=now,
                    reset_upload_bytes=0,reset_download_bytes=0,reset_committed=True,
                    previous_total_bytes=before['upload']+before['download'],
                    quota_bytes=after['quota'],billing_period_unchanged=True,
                    counters_paused_for_block=mode=='armed-blocked',
                    quota_files_unchanged=True,engine_service_actions_requested=False)

def release_old(u):
    # Explicit release only: require a coherent, active block, current
    # billing period, and still-below-quota fresh paused sample. The already
    # reviewed native reconciler owns service recovery and certificate lock.
    with u.locked():
        old=u.read_state()
        mode,files,q=validate_gate(u,old,int(time.time()))
        require(mode=='armed-blocked','no coherent CD4.5 quota block to release')
        require(not q.should_block(old),'usage at/above quota; explicit reset or allowance review required')
        reading=u.counters(old['interface'],old['source'])
        now=int(time.time())
        s=u.advance(old,reading,now,paused=True)
        require(old['month']==s['month'],'billing boundary crossed; wait for scheduled reconciliation')
        require(not q.should_block(s) and gate_files()==files,'quota release no longer eligible')
        verify_loaded_gates(q)
        require(all(q.active(n)=='inactive' for n in q.UNITS),'blocked engine state changed before release')
        require(u.month(int(time.time()))==old['month'],'billing boundary crossed before release')
        u.store(s)
        # Native quota.py prints an operational message; keep JSON stdout
        # clean. Its journal handles partial service resume on native failure.
        with contextlib.redirect_stdout(io.StringIO()):
            q.reconcile(s,force_release=True)
        current=gate_files()
        require(current[GATES[0]]==files[GATES[0]] and all(current[n] is None for n in GATES[1:]),
                'native release outcome not confirmed; inspect quota state before retry')
        return {'quota_release_committed':True,'quota_policy_preserved':True,
                'quota_block_marker_present':False,'quota_transaction_pending':False,
                'engine_service_actions_authorized':True,'quota_bytes':s['quota'],
                'total_bytes':s['upload']+s['download']}

def operation(action):
    backend,publisher=identify()
    report={'schema':SCHEMA,'backend':backend,'action':action,'complete':True,
            'provider_usage_imported':False}
    if backend=='cd4.7':
        require(action not in ('reset-check','release'),'CD4.5 quota workflow only; CD4.7 has no quota gate')
        if action in ('status','reset'):
            args=['--confirm-reset'] if action=='reset' else []
            native=json.loads(run_script('traffic_runtime',action,*args))
            require(native.get('schema')=='cd4.7c-runtime-v1' and native.get('complete') is True,'invalid runtime result')
            report['traffic']=native
        else:
            require(publisher,'CD4.7 publisher not installed')
            native=json.loads(run_script('subscription_publisher','refresh' if action=='publish' else 'status'))
            require(native.get('schema')=='cd4.7d-subscription-v1' and native.get('complete') is True,'invalid publisher result')
            report['publication']=native
    else:
        u=use_old()
        u.platform_gate()
        if action in ('reset-check','reset','release'):
            require(system_active('vpn-traffic-sample.timer'),'CD4.5 sampler inactive')
            if action=='reset-check':report['preflight']=check_old(u)
            elif action=='reset':report['reset']=reset_old(u)
            else:report['release']=release_old(u)
        if action=='publish':
            # Original CD4.5 publisher samples and retains quota configuration;
            # it does not run quota reconciliation or lift a gate.
            # -I requires an explicit import path for this older script.
            r=subprocess.run(['/usr/bin/python3','-I','-B','-c',
                  "import sys;sys.path.insert(0,'/opt/vpn-toolkit-traffic');import usage;sys.argv=['usage.py','publish','--apply'];sys.exit(usage.main())"],
                  stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=600,
                  env={'PATH':PATH,'LC_ALL':'C','TZ':'UTC'})
            require(r.returncode==0,'CD4.5 publisher failed; inspect locally')
        if action in ('publication-status','publish'):
            # CD4.5 verify-header is an on-disk check, not a live TLS probe.
            with u.locked():
                s=u.read_state()
                raw,_=u.regular(u.NGINX)
                token=json.loads(u.regular(u.STATE/'secrets/credentials.json',True)[0])['subscription_token']
                report['publication']={'on_disk_header_matches':u.render(raw.decode(),token,u.header(s)).encode()==raw,
                    'live_tls_verified':False}
        report['traffic']=old_state(u)
        if action in ('reset','release'):
            report['traffic']['fresh_sample_taken']=True
    report['sampler_timer_active']=system_active('vpn-traffic-sample.timer')
    report['publisher_timer_active']=system_active('vpn-traffic-publish.timer')
    return report

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=ACTIONS)
    p.add_argument('--confirm-reset',action='store_true')
    p.add_argument('--confirm-publish',action='store_true')
    p.add_argument('--confirm-release',action='store_true')
    a=p.parse_args(argv)
    if os.geteuid()!=0 or sys.platform!='linux' or a.confirm_reset!=(a.action=='reset') or a.confirm_publish!=(a.action=='publish') or a.confirm_release!=(a.action=='release'):
        p.error('Linux root and exact action confirmation required')
    os.umask(0o077)
    os.environ['PATH']=PATH
    try:
        result=operation(a.action)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError,ImportError) as e:
        result={'schema':SCHEMA,'complete':False,'action':a.action,'error':
                str(e) if isinstance(e,Gate) else 'traffic operation incomplete; inspect private state and archives before retrying'}
    print(json.dumps(result,sort_keys=True))
    return 0 if result['complete'] else 1

if __name__=='__main__':
    sys.exit(main())
