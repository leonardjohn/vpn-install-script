#!/usr/bin/env python3
"""Native quota lifecycle test with disposable systemd units, never VPN units.

The operator must explicitly authorize temporary /etc/systemd/system entries
and a host daemon-reload. All lifecycle operations are restricted to random
lab names. Quota implementation comes from the independently pinned ZIP;
data paths, time, and test unit identities are redirected. No real meter,
Nginx publication, system clock change, production quota policy or service
operation is performed.
"""
import argparse
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tempfile
import types
import uuid
import zipfile

ROOT=Path('/etc/systemd/system')
PATH='/usr/sbin:/usr/bin:/sbin:/bin'
PRODUCTION=('nginx.service','xray.service','sing-box.service','vpn-cert-renew.timer')
MODULES=('usage.py','quota.py','port_meter.py')

class Stop(RuntimeError):pass

def require(ok,message):
    if not ok:raise Stop(message)

def run(*args,timeout=30):
    return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=timeout,check=True).stdout.decode().strip()

def load_state(name):
    result=subprocess.run(['systemctl','show','-p','LoadState','--value',name],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    value=result.stdout.decode().strip()
    # Some systemd versions return a nonzero code for a nonexistent unit.
    if value=='not-found' and result.returncode in (0,1,4):return value
    result.check_returncode()
    return value

def snapshot():
    # Only read properties, static rules and files; never display secrets.
    units=list(PRODUCTION)
    for name in ('ssh.service','sshd.service'):
        if load_state(name)=='loaded':
            units.append(name)
    props=run('systemctl','show',*units,'-p','Id','-p','ActiveState','-p','SubState',
              '-p','MainPID','-p','NRestarts','-p','UnitFileState','-p','FragmentPath','-p','DropInPaths')
    rules=run('nft','-s','list','ruleset')
    links=sorted((x['ifname'],x['ifindex']) for x in json.loads(run('ip','-j','link','show')))
    paths=tuple(os.path.lexists(p) for p in ('/var/lib/vpn-deploy-traffic','/opt/vpn-toolkit-traffic'))
    conf=Path('/etc/nginx/conf.d/vpn-deploy.conf')
    configs={str(conf):hashlib.sha256(conf.read_bytes()).hexdigest() if conf.is_file() else None}
    # Only hash the relevant management files; do not inspect/print contents.
    for unit in ('xray.service','sing-box.service'):
        gate=ROOT/(unit+'.d')/'90-vpn-toolkit-traffic-quota.conf'
        configs[str(gate)]=hashlib.sha256(gate.read_bytes()).hexdigest() if gate.is_file() else None
    return dict(services=props,firewall=hashlib.sha256(rules.encode()).hexdigest(),
                interfaces=links,addon_paths=paths,protected_configs=configs)

def modules(archive,digest,directory):
    require(re.fullmatch('[a-f0-9]{64}',digest),'invalid pinned digest')
    fd=os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size<32*1024*1024,'invalid archive file')
        raw=f.read(32*1024*1024)
    require(hashlib.sha256(raw).hexdigest()==digest,'archive digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        roots=set();entries={}
        for item in z.infolist():
            p=PurePosixPath(item.filename)
            require(not p.is_absolute() and '..' not in p.parts and len(p.parts)>=2
                    and str(p)==item.filename and not item.is_dir()
                    and item.filename not in entries
                    and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG),'unsafe ZIP entry')
            roots.add(p.parts[0]);entries[item.filename]=item
        require(len(roots)==1,'expected one archive root')
        prefix=roots.pop()+'/'
        ledger={}
        for line in z.read(prefix+'SOURCE-MANIFEST.sha256').decode().splitlines():
            m=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?(.+)',line)
            require(m and m[2] not in ledger,'invalid source manifest')
            ledger[m[2]]=m[1]
        require(set(ledger)=={n[len(prefix):] for n in entries}-{'SOURCE-MANIFEST.sha256'},'manifest coverage mismatch')
        for name in MODULES:
            rel='tools/traffic/'+name
            data=z.read(prefix+rel)
            require(hashlib.sha256(data).hexdigest()==ledger[rel],'module checksum mismatch')
            with (directory/name).open('xb') as f:f.write(data)
    print('PASS: verified CD4.5 archive and exact three quota/usage modules',flush=True)

def unit_name(prefix,kind):
    require(re.fullmatch(r'vpn-cd45-lab-[a-f0-9]{12}',prefix),'invalid lab prefix')
    require(kind in ('engine-a.service','engine-b.service','sentinel.service','meter.service',
                     'sample.timer','publish.timer','noop.service','target'),'invalid lab role')
    return prefix+'.target' if kind=='target' else prefix+'-'+kind

def write_exclusive(path,text,mode=0o644):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(text.encode() if isinstance(text,str) else text);f.flush();os.fsync(f.fileno())

class Lab:
    def __init__(self,work,prefix=None):
        self.work=work
        self.prefix=prefix or 'vpn-cd45-lab-'+uuid.uuid4().hex[:12]
        self.a,self.b=(unit_name(self.prefix,'engine-'+r+'.service') for r in ('a','b'))
        self.sentinel=unit_name(self.prefix,'sentinel.service')
        self.meter=unit_name(self.prefix,'meter.service')
        self.sample=unit_name(self.prefix,'sample.timer')
        self.publish=unit_name(self.prefix,'publish.timer')
        self.noop=unit_name(self.prefix,'noop.service')
        self.target=unit_name(self.prefix,'target')
        self.units=(self.a,self.b,self.sentinel,self.meter,self.sample,self.publish,self.noop,self.target)
        self.data=work/'data';self.state=work/'state'
        self.data.mkdir(mode=0o700);self.state.mkdir(mode=0o700)
        write_exclusive(self.state/'certificate.lock','',0o600)
        self.gate=self.data/'quota.blocked'
        self.journal=self.data/'quota-journal.json'
        self.policy=self.data/'quota-policy.json'
        self.created=[]
        self.enable_attempted=set()
        self.failed_once=None
        self.enabled_links=ROOT/(self.target+'.wants')
        self.drop_name='90-vpn-toolkit-traffic-quota.conf'
        self.owned_drop=None
        self.manager_changed=False
        # Only these exact test names may be passed to systemctl. Production
        # names cannot pass this validator even if the quota module is modified.
        self.aliases={'vpn-traffic-meter.service':self.meter,
                      'vpn-traffic-sample.timer':self.sample,
                      'vpn-traffic-publish.timer':self.publish}
        self.allowed=set(self.units)

    def ctl(self,*args):
        require(bool(args),'empty systemctl call')
        verb=args[0];rest=list(args[1:])
        if verb=='daemon-reload':
            require(not rest,'unexpected daemon-reload argument')
            self.manager_changed=True
            return run('systemctl',verb)
        if verb=='show':
            require(len(rest)==4 and rest[0]=='-p' and rest[1] in
                    ('ActiveState','UnitFileState','MainPID','ConditionResult','LoadState')
                    and rest[2]=='--value' and rest[3] in self.allowed,'unsafe show request')
        elif verb=='is-active':
            require(len(rest)==2 and rest[0]=='--quiet' and rest[1] in self.allowed,'unsafe is-active request')
        elif verb in ('start','stop','reset-failed'):
            require(len(rest)==1 and rest[0] in self.allowed,'unsafe lifecycle request')
        elif verb in ('enable','disable'):
            require(len(rest)==2 and rest[0]=='--no-reload' and rest[1] in (self.a,self.b),
                    'unsafe enablement request')
        else:raise Stop('unexpected systemctl verb: '+verb)
        if verb=='show' and rest[1]=='LoadState':return load_state(rest[-1])
        if self.failed_once==(verb,rest[-1]):
            self.failed_once=None
            raise subprocess.CalledProcessError(1,['systemctl',verb,rest[-1]])
        return run('systemctl',verb,*rest)

    def call_adapter(self,*args):
        # The released enable() names the meter/timers literally. Map ONLY
        # the documented fixture prerequisites, never an engine or arbitrary
        # path. Other commands must already use the exact lab names.
        if args and args[0]=='systemctl':
            cmd=list(args[1:])
            if len(cmd)==3 and cmd[:2]==['is-active','--quiet'] and cmd[-1] in self.aliases:
                cmd[-1]=self.aliases[cmd[-1]]
            elif len(cmd)==2 and cmd[0]=='start' and cmd[1]=='vpn-traffic-meter.service':
                cmd[1]=self.meter
            return self.ctl(*cmd)
        if len(args)==2 and args[0]=='restorecon':
            require(args[1] in [str(ROOT/(u+'.d')/self.drop_name) for u in (self.a,self.b)],
                    'unsafe restorecon path')
            return run(*args)
        raise Stop('quota module requested disallowed command')

    def active(self,u):return self.ctl('show','-p','ActiveState','--value',u)
    def enabled(self,u):return self.ctl('show','-p','UnitFileState','--value',u)
    def pid(self,u):return self.ctl('show','-p','MainPID','--value',u)
    def check(self,u,state):require(self.active(u)==state,'unexpected lab state: '+u)

    def create(self):
        st=ROOT.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                'unsafe systemd unit directory')
        for u in self.units:
            require(not os.path.lexists(ROOT/u) and not os.path.lexists(ROOT/(u+'.d')),
                    'lab name collision: '+u)
            require(self.ctl('show','-p','LoadState','--value',u)=='not-found','lab unit already loaded')
        require(not os.path.lexists(self.enabled_links),'lab wants path already exists')
        base='[Unit]\nDescription=Disposable VPN quota acceptance lab\n[Service]\n'
        sleep=base+'Type=exec\nExecStart=/usr/bin/sleep infinity\nTimeoutStopSec=5s\nRestart=no\nNoNewPrivileges=yes\nPrivateNetwork=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nUser=nobody\n'
        install='[Install]\nWantedBy='+self.target+'\n'
        timer='[Unit]\nDescription=Disposable long-delay quota lab timer\n[Timer]\nOnActiveSec=1d\nUnit='+self.noop+'\nAccuracySec=1s\n'
        texts={self.a:sleep+install,self.b:sleep+install,self.sentinel:sleep,
               self.meter:base+'Type=oneshot\nExecStart=/usr/bin/true\nRemainAfterExit=yes\n',
               self.noop:base+'Type=oneshot\nExecStart=/usr/bin/true\n',
               self.sample:timer,self.publish:timer,
               self.target:'[Unit]\nDescription=Disposable quota lab target; not linked to boot targets\n'}
        print('Temporary systemd lab prefix: '+self.prefix,flush=True)
        for u,text in texts.items():
            path=ROOT/u
            write_exclusive(path,text);self.created.append(path)
            if Path('/sys/fs/selinux/enforce').exists():run('restorecon',str(path))
        self.ctl('daemon-reload')
        for u in (self.a,self.b):
            self.enable_attempted.add(u)
            self.ctl('enable','--no-reload',u)
        self.ctl('daemon-reload')
        # The unique target is never started or attached to a boot target.
        require(self.enabled(self.a)==self.enabled(self.b)=='enabled','expected actual enabled state')
        for u in (self.a,self.b,self.sentinel,self.meter,self.sample,self.publish):
            self.ctl('start',u);self.check(u,'active')
        print('PASS: disposable services, meter/timers and true systemd enabled state; no boot target integration',flush=True)

    def cleanup(self):
        # Exclusively named units created above; no reset/stop/reload of
        # production services, no broad directory removal.
        if not self.created:return
        failures=[]
        self.failed_once=None
        live=set()
        for u in (self.sample,self.publish,self.a,self.b,self.sentinel,self.noop,self.meter,self.target):
            if ROOT/u not in self.created:continue
            try:
                if self.ctl('show','-p','LoadState','--value',u)=='not-found':continue
            except (subprocess.SubprocessError,Stop):live.add(u);failures.append(u+' load state unverified');continue
            for verb in ('stop','reset-failed'):
                try:self.ctl(verb,u)
                except (subprocess.SubprocessError,Stop) as e:
                    if verb=='stop':failures.append(u+' stop')
            try:
                if self.active(u) not in ('inactive','failed'):live.add(u);failures.append(u+' still active')
            except (subprocess.SubprocessError,Stop):live.add(u);failures.append(u+' state unverified')
        for u in (self.a,self.b):
            if u in self.enable_attempted:
                try:self.ctl('disable','--no-reload',u)
                except (subprocess.SubprocessError,Stop):failures.append(u+' disable')
        for u in (self.a,self.b):
            if ROOT/u not in self.created:continue
            d=ROOT/(u+'.d')
            try:
                if u in live:continue
                path=d/self.drop_name
                if os.path.lexists(d) and (d.is_symlink() or not d.is_dir()):
                    failures.append(str(d)+' unexpected directory');continue
                if os.path.lexists(path):
                    if path.is_symlink() or not path.is_file() or self.owned_drop is None or path.read_bytes()!=self.owned_drop:
                        failures.append(str(path)+' unexpected content');continue
                    path.unlink()
                if d.exists():d.rmdir()
            except OSError:failures.append(str(d))
        if ROOT/self.target in self.created and self.enabled_links.is_dir() and not self.enabled_links.is_symlink():
            # Only the exact symlinks created by enable().
            for u in (self.a,self.b):
                p=self.enabled_links/u
                if p.is_symlink() and os.readlink(p)==str(ROOT/u):p.unlink()
            try:self.enabled_links.rmdir()
            except OSError:failures.append(str(self.enabled_links))
        for p in reversed(self.created):
            if p.name in live:continue
            try:p.unlink(missing_ok=True)
            except OSError:failures.append(str(p))
        if self.created:
            if os.path.lexists(self.enabled_links):failures.append(str(self.enabled_links)+' remains')
            for u in (self.a,self.b):
                if os.path.lexists(ROOT/(u+'.d')):failures.append(u+' drop-in directory remains')
            try:self.ctl('daemon-reload')
            except (subprocess.SubprocessError,Stop):failures.append('daemon-reload')
            for u in self.units:
                try:
                    if os.path.lexists(ROOT/u) or self.ctl('show','-p','LoadState','--value',u)!='not-found':
                        failures.append(u+' still present')
                except (OSError,subprocess.SubprocessError,Stop):failures.append(u+' verification')
        require(not failures,'disposable lab cleanup requires manual review: '+', '.join(failures)+'; prefix '+self.prefix)
        print('PASS: all disposable units, enablement links and drop-ins removed',flush=True)

def exercise(lab,usage,quota):
    # Redirect paths and actual unit identities BEFORE any quota calls.
    usage.DATA=quota.DATA=lab.data
    usage.STATE=lab.state
    quota.UNITS=(lab.a,lab.b)
    quota.DROP_ROOT=ROOT
    require(quota.DROP_NAME==lab.drop_name,'unexpected release drop-in name')
    original_drop=quota.DROP
    quota.DROP=original_drop.replace(b'vpn-traffic-meter.service',lab.meter.encode()).replace(
        b'/var/lib/vpn-deploy-traffic/quota.blocked',str(lab.gate).encode())
    require(quota.DROP.count(lab.meter.encode())==2 and str(lab.gate).encode() in quota.DROP
            and b'/var/lib/vpn-deploy-traffic/' not in quota.DROP,'unexpected released drop-in structure')
    lab.owned_drop=quota.DROP
    quota.call=lab.call_adapter
    # Explicitly disallow any actual nft reads or publication from this test.
    def prohibited(*_a,**_kw):raise Stop('live accounting or publication prohibited in quota lab')
    usage.counters=usage.publish=usage.quota_paused=prohibited
    quota.time=types.SimpleNamespace(time=lambda: clock[0])
    clock=[int(dt.datetime(2026,12,31,23,40,tzinfo=dt.timezone.utc).timestamp())]
    reading=('11111111-1111-1111-1111-111111111111',1,0,0)
    state=usage.new_state('vpnlab0',1000,'monthly',0,reading,clock[0],'vpn-ports')
    def persist(s):usage.store(s);return s
    def invoke(action,expect):
        argv=sys.argv[:]
        try:
            sys.argv=['quota.py',action,'--apply']
            rc=quota.main()
        finally:sys.argv=argv
        require(rc==expect,'unexpected lab quota CLI status: '+action)
    def rec(s,force=False):
        persist(s)
        with usage.locked():quota.reconcile(s,force)
    def at_limit(s):
        clock[0]+=5
        return usage.advance(s,(s['boot'],s['ifindex'],s['rx']+s['quota'],s['tx']),clock[0])
    def reset(s):
        clock[0]=usage.next_month(s['last_sample'])
        return usage.advance(s,(s['boot'],s['ifindex'],s['rx'],s['tx']),clock[0],paused=True)
    def gate_check(blocked):
        require(lab.gate.exists()==blocked and lab.journal.exists()==blocked,'gate/journal mismatch')
    def states(a,b):
        lab.check(lab.a,a);lab.check(lab.b,b)
        lab.check(lab.sentinel,'active')
        require(lab.pid(lab.sentinel)==sentinel_pid,'sentinel restarted')
    def eligible(*units):
        j=quota.get(lab.journal)
        require(j['resume']=={u:'enabled' for u in units},'wrong eligible set')
    sentinel_pid=lab.pid(lab.sentinel)
    persist(state)
    invoke('enable',0)
    require(lab.policy.is_file(),'policy not created')
    for u in (lab.a,lab.b):
        require((ROOT/(u+'.d')/lab.drop_name).read_bytes()==quota.DROP,'drop-in differs from reviewed lab bytes')
    rec(state);states('active','active');gate_check(False)
    print('PASS: real quota enable and below-limit no-op with disposable units',flush=True)

    # Real flock contention before touching either dummy service.
    state=at_limit(state)
    with (lab.state/'certificate.lock').open('rb+') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        refused=False
        try:rec(state)
        except ValueError:refused=True
        require(refused,'certificate lock did not reject quota action')
    states('active','active');gate_check(False)
    # Ensure stale sample cannot stop any dummy service.
    clock[0]+=361
    refused=False
    try:rec(state)
    except ValueError:refused=True
    require(refused,'stale sample not refused')
    states('active','active');gate_check(False)
    state=usage.advance(state,(state['boot'],state['ifindex'],state['rx'],state['tx']),clock[0])
    print('PASS: actual lock contention and stale sample prevented service actions',flush=True)

    # Failed second stop leaves durable marker and resume journal.
    lab.failed_once=('stop',lab.b)
    interrupted=False
    try:rec(state)
    except subprocess.CalledProcessError:interrupted=True
    require(interrupted,'injected stop interruption not surfaced')
    states('inactive','active');gate_check(True);eligible(lab.a,lab.b)
    rec(state);states('inactive','inactive');eligible(lab.a,lab.b)
    for u in (lab.a,lab.b):
        # systemd condition skip can return success; inspect active state.
        try:lab.ctl('start',u)
        except subprocess.CalledProcessError:pass
        lab.check(u,'inactive')
        require(lab.ctl('show','-p','ConditionResult','--value',u) in ('no','false'),
                'condition did not prevent direct fixture start')
    invoke('disable',1)
    require(lab.policy.exists(),'blocked disable removed policy')
    print('PASS: threshold stopped both; real systemd start blocked; retry recovered interrupted stop; blocked disable refused',flush=True)

    # Actual start recovery after interrupted resume at UTC rollover.
    state=reset(state)
    lab.failed_once=('start',lab.b)
    interrupted=False
    try:rec(state)
    except subprocess.CalledProcessError:interrupted=True
    require(interrupted,'injected resume interruption not surfaced')
    require(not lab.gate.exists() and quota.get(lab.journal)['phase']=='resuming','unexpected resume transaction')
    eligible(lab.b);states('active','inactive')
    rec(state);states('active','active');gate_check(False)
    pids=(lab.pid(lab.a),lab.pid(lab.b));rec(state)
    require((lab.pid(lab.a),lab.pid(lab.b))==pids,'no-op restarted test service')
    print('PASS: synthetic UTC rollover resumed both originally enabled/active engines; interrupted resume retried; no-op PIDs preserved',flush=True)

    # A unit inactive before block must stay inactive after rollover.
    lab.ctl('stop',lab.b)
    state=at_limit(state);rec(state);eligible(lab.a);states('inactive','inactive')
    state=reset(state);rec(state);states('active','inactive');gate_check(False)
    print('PASS: previously inactive but enabled engine was not resumed',flush=True)
    lab.ctl('start',lab.b)

    # Explicitly disabled while blocked is not restarted on next month.
    state=at_limit(state);rec(state);eligible(lab.a,lab.b);states('inactive','inactive')
    lab.ctl('disable','--no-reload',lab.b);lab.ctl('daemon-reload')
    require(lab.enabled(lab.b)=='disabled','fixture was not disabled')
    state=reset(state);rec(state);states('active','inactive');gate_check(False)
    print('PASS: disabled-during-block engine was not resumed',flush=True)
    lab.ctl('enable','--no-reload',lab.b);lab.ctl('daemon-reload');lab.ctl('start',lab.b)

    # Same-month explicit raised-quota release, no accidental auto resume.
    state=at_limit(state);rec(state);states('inactive','inactive')
    raised=usage.change_quota(state,state['upload']+state['download']+1000)
    rec(raised);states('inactive','inactive');gate_check(True)
    rec(raised,force=True);states('active','active');gate_check(False)
    print('PASS: manual raised-allowance release required explicit force in same month',flush=True)

    # The Requires/After pair must establish meter service before engine start.
    # Stopping the lab meter can stop its required dummy engines, not real VPNs.
    lab.ctl('stop',lab.meter);states('inactive','inactive')
    lab.ctl('start',lab.a);states('active','inactive');lab.check(lab.meter,'active')
    lab.ctl('start',lab.b);states('active','active')
    print('PASS: real systemd Requires/After dependency re-established disposable meter',flush=True)

    # Disable through actual CLI; path and systemctl adapter still lab-only.
    pids=(lab.pid(lab.a),lab.pid(lab.b))
    invoke('disable',0)
    require(not lab.policy.exists(),'policy retained after disable')
    for u in (lab.a,lab.b):require(not (ROOT/(u+'.d')/lab.drop_name).exists(),'owned drop-in retained')
    states('active','active')
    require((lab.pid(lab.a),lab.pid(lab.b))==pids,'disable restarted fixture')
    print('PASS: quota disable removed only lab drop-ins and policy, disposable PIDs unchanged',flush=True)

def main():
    os.umask(0o077);os.environ['PATH']=PATH
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',required=True,type=Path);p.add_argument('--sha256',required=True)
    p.add_argument('--apply-disposable-units',action='store_true')
    args=p.parse_args()
    def interrupted(signum,_frame):raise Stop('interrupted by signal '+str(signum))
    try:
        require(args.apply_disposable_units and os.geteuid()==0 and sys.platform=='linux',
                'requires Linux root and --apply-disposable-units')
        require(not any(os.path.lexists(p) for p in ('/var/lib/vpn-deploy-traffic','/opt/vpn-toolkit-traffic')),
                'production traffic add-on already exists; refusing lab')
        for unit in PRODUCTION:require(run('systemctl','is-active',unit)=='active','inactive production unit: '+unit)
        before=snapshot()
        print('PASS: captured production services including SSH, stateless firewall, interfaces and protected configuration fingerprints',flush=True)
        signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGHUP,interrupted)
        try:
            with tempfile.TemporaryDirectory(prefix='vpn-cd45-quota-lab-',dir='/var/tmp') as name:
                work=Path(name)
                modules(args.archive,args.sha256,work)
                sys.path.insert(0,str(work))
                import usage,quota
                lab=Lab(work)
                try:
                    lab.create()
                    exercise(lab,usage,quota)
                finally:
                    old={sig:signal.signal(sig,signal.SIG_IGN) for sig in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT)}
                    try:lab.cleanup()
                    finally:
                        for sig,handler in old.items():signal.signal(sig,handler)
        finally:
            after=snapshot()
            changed=[name for name in before if before[name]!=after[name]]
            require(not changed,'production baseline changed: '+', '.join(changed))
            print('PASS: production service state/PIDs (including SSH), firewall, interfaces, protected configs and add-on paths unchanged',flush=True)
        print('CD4.5.4A NATIVE DISPOSABLE QUOTA LIFECYCLE: PASS',flush=True)
        return 0
    except (Stop,OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
        print('STOP: quota lab incomplete: '+str(exc),file=sys.stderr,flush=True);return 1
    except KeyboardInterrupt:
        print('STOP: interrupted; review cleanup messages',file=sys.stderr,flush=True);return 1

if __name__=='__main__':sys.exit(main())
