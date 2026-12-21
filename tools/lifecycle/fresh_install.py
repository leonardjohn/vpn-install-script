#!/usr/bin/env python3
"""Opt-in fresh core + CD4.7 traffic candidate; Debian 13 via CD4.9B frontend."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
SCHEMA='cd4.8a-fresh-v1'
PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m)
    return m

class Gate(ValueError):
    pass

def require(ok,msg):
    if not ok:raise Gate(msg)

def os_release():
    if hasattr(platform,'freedesktop_os_release'):
        return platform.freedesktop_os_release()
    # Oracle's Python 3.9 lacks this API. Reuse the historical trusted metadata reader.
    a=load_module('cd49c_os_audit','tools/audit/deployment.py')
    system,version=a.Probe().os_release()
    return {'ID':system,'VERSION_ID':version}

def oracle_platform(release,arch):
    return release.get('ID')=='ol' and bool(re.fullmatch(r'9(?:\.[0-9]+)+',release.get('VERSION_ID',''))) and arch=='aarch64'

def precheck(config,policy,*,allow_debian13=False,allow_oracle9=False,allow_ipv4=False):
    require(sys.platform=='linux' and os.geteuid()==0,'run on the fresh target Linux VPS as root')
    release=os_release()
    expected='13' if allow_debian13 else '12'
    require(not (allow_debian13 and allow_oracle9) and
            (oracle_platform(release,platform.machine()) if allow_oracle9 else
             (release.get('ID'),release.get('VERSION_ID'),platform.machine())==('debian',expected,'x86_64')),
            'combined traffic candidate requires explicitly selected Debian 12/13 amd64 or Oracle 9 ARM64')
    st=config.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077 and st.st_nlink==1,
            'config must be a private root-owned regular file')
    for p in ('/etc/vpn-deploy','/var/lib/vpn-deploy-traffic','/opt/vpn-toolkit-traffic'):
        require(not os.path.lexists(p),'existing deployment or traffic paths: do not run fresh install')
    sys.path.insert(0,str(ROOT/'scripts'))
    from config_reader import parse_env
    require(subprocess.run(['/usr/bin/python3','-B',str(ROOT/'scripts/validate-server-config.py'),str(config)],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0,
            'core config validation failed')
    values=parse_env(config)
    fallback='9000' if allow_oracle9 else '9443'
    if allow_ipv4:
        v=load_module('cd49dipv4','tools/lifecycle/ipv4_fresh.py')
        v.validate(values,allow_oracle9)
        require(subprocess.run(['bash',str(ROOT/'scripts/check-reality-target.sh'),values['REALITY_TARGET'],values['REALITY_SNI']],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0,
                'external REALITY target failed TLS 1.3 hostname/chain/HTTP2 preflight')
    else:
        require(values.get('ADDRESS_MODE')=='domain' and values.get('REALITY_TARGET')=='127.0.0.1:'+fallback and values.get('FALLBACK_PORT')==fallback,
                'combined candidate requires domain mode and local Nginx REALITY fallback')
    audit=load_module('cd48audit','tools/audit/deployment.py')
    require(all(values.get(k+'_PORT')==str(v[0]) for k,v in audit.PORTS.items()),
            'combined candidate requires standard protocol ports')
    bill=load_module('cd48billing','tools/lifecycle/billing_cycle.py')
    bill.validate_policy(policy)
    bill.overview(policy,int(__import__('time').time()))
    # Require the same package/firewall absence as the CD4.7 native transaction,
    # before the core installer runs. Apt simulation is repeated after core.
    prep=load_module('cd47prepare','tools/lifecycle/prepare.py')
    p=prep.native_probe()
    result=audit.audit(p)
    require(result['complete'] and not result['pending_upgrade'] and
            result['classification'] in ('fresh-install-review','incomplete-or-conflicting-state') and
            not set(result['findings'])-{'nft_missing'} and
            result['traffic']['presence'] in ('absent','unknown'),
            'fresh host audit failed')
    # Explicitly exclude conflicting engines, services, subscriptions and
    # toolkits, even when nft absence makes classification inconclusive.
    require(all(result['units'][u]['load']=='not-found' for u in audit.CORE[:5]+audit.TRAFFIC_UNITS),'existing VPN/traffic services')
    require(not any(result['tools'].get(n) for n in ('xray','sing-box','vpnctl','vpn-sub','vpn-dns','nginx')+(() if allow_oracle9 else ('nft',))),'existing VPN or nft userspace')
    require(result['paths']['/etc/nginx/nginx.conf']=='absent' and result['paths']['/etc/ssl/vpn']=='absent','existing web/certificate state')
    require(result['occupied_review_ports']==[],'occupied or unverified standard ports')
    if allow_oracle9:
        require(result['classification']=='fresh-install-review' and result['traffic']['presence']=='absent'
                and result['tools']['nft'] and not result['findings'],'Oracle fresh nft audit failed')
        oracle=load_module('cd49coracle','tools/lifecycle/oracle9.py')
        try:oracle.native(p,audit)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            raise Gate('Oracle native nft baseline unsupported; no firewall or package changes made') from e
        return
    dep=prep.package_simulation(p)
    require(dep['iptables_backend']=={'iptables':'nf_tables','ip6tables':'nf_tables'} and
            all(x['load']=='not-found' for x in dep['firewall_units'].values()) and
            not dep['nft_executable'] and dep['nftables_config_kind']=='absent','unsupported firewall baseline')
    sim=dep['apt_simulation']
    require(sim and sim['status']=='parsed-review-required' and sim['nftables_in_plan'] and sim['no_upgrade_or_removal'] and set(sim['new_packages'])=={'nftables','libnftables1','libjansson4'},'unsupported apt simulation')

def payload_run(code):
    r=subprocess.run(['/usr/bin/python3','-I','-B','-'],input=code,stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL,timeout=900,env={'PATH':PATH,'LC_ALL':'C','TZ':'UTC'})
    require(r.returncode in (0,1) and len(r.stdout)<262144,'transaction outcome unknown; inspect local state')
    out=json.loads(r.stdout)
    require(type(out.get('complete')) is bool and out['complete']==(r.returncode==0),'invalid transaction report')
    print(json.dumps(out,sort_keys=True),flush=True)
    return out['complete']

def run(config,policy,check_only=False,*,allow_debian13=False,allow_oracle9=False,allow_ipv4=False):
    opts={'allow_debian13':True} if allow_debian13 else {}
    if allow_oracle9:opts['allow_oracle9']=True
    if allow_ipv4:opts['allow_ipv4']=True
    precheck(config,policy,**opts)
    if check_only:
        print(json.dumps({'schema':SCHEMA,'complete':True,'action':'check','write_authorized':False,
                          'note':'initial gates only; core installer and native checks still required'}))
        return 0
    t={'alias':'fresh-local','ssh_mode':'root','billing':policy,'cd48_fresh':True}
    if allow_ipv4:t['cd49d_ipv4']=True
    print('PHASE 1: existing core installer (no rollback of a successful core on later add-on failure)',flush=True)
    if allow_oracle9:
        t['cd49c_fresh']=True
    if allow_debian13:
        t['cd49b_fresh']=True
        r=subprocess.run(['bash',str(ROOT/'install.sh'),'--config',str(config)],cwd=ROOT,
                         env=dict(os.environ,VPN_CD49B_FRESH='1'))
    else:
        r=subprocess.run(['bash',str(ROOT/'install.sh'),'--config',str(config)],cwd=ROOT)
    if r.returncode:
        print('STOP: core installer failed; no traffic action attempted',file=sys.stderr)
        return 1
    print('PHASE 2: counter-only install with native verification',flush=True)
    meter=load_module('cd48install','tools/lifecycle/install_traffic.py')
    if not payload_run(meter.payload(t)):
        print('STOP: core remains installed; inspect meter rollback/journal; do not re-run fresh install',file=sys.stderr)
        return 1
    print('PHASE 3: verified subscription header publication',flush=True)
    pub=load_module('cd48subscription','tools/lifecycle/install_subscription.py')
    if not payload_run(pub.payload(t)):
        print('STOP: core and meter retained; inspect publisher journal before retry',file=sys.stderr)
        return 1
    print(json.dumps({'schema':SCHEMA,'complete':True,'core_installed':True,'meter_installed':True,
                      'publisher_installed':True,'quota_enforcement_authorized':False,
                      'live_client_acceptance_required':True}))
    return 0

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config',required=True,type=Path)
    p.add_argument('--quota-bytes',required=True,type=int)
    p.add_argument('--reset-day',required=True,type=int)
    p.add_argument('--timezone',required=True)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--check',action='store_true');g.add_argument('--confirm-install',action='store_true')
    a=p.parse_args(argv)
    os.umask(0o077);os.environ['PATH']=PATH
    try:return run(a.config.absolute(),{'quota_bytes':a.quota_bytes,'reset_day':a.reset_day,'timezone':a.timezone},a.check)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as e:
        print('STOP: '+(str(e) if isinstance(e,Gate) else 'precheck or transaction failed; inspect private local state'),file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
