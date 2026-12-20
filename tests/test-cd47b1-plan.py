#!/usr/bin/env python3
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('plan',ROOT/'tools/lifecycle/plan.py')
p=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(p)
STANDARD={'REALITY':443,'XHTTP':8443,'ANYTLS':2053,'SS':8388,'HY2':8444,
          'TUIC':8445,'TROJAN':8446,'VMESS':8447,'SUBSCRIPTION':8448}


def target(legacy=False):
    port=STANDARD.copy()
    if not legacy:
        port.update(REALITY=9444,XHTTP=9445,SUBSCRIPTION=9446)
    paths=({'/etc/vpn-deploy':'absent','/usr/local/etc/xray/config.json':'file','/etc/sing-box/config.json':'file'}
           if legacy else {n:'file' for n in ('/etc/vpn-deploy/server.env','/etc/vpn-deploy/state.json',
               '/etc/vpn-deploy/engine/xray/config.json','/etc/vpn-deploy/engine/sing-box/config.json',
               '/etc/vpn-deploy/secrets/credentials.json','/etc/nginx/conf.d/vpn-deploy.conf')})
    report={'schema':p.SOURCE_SCHEMA,'write_authorized':False,'complete':True,
        'classification':'legacy-adoption-review' if legacy else 'toolkit-compatibility-review',
        'metadata':{'deployment_version':None if legacy else '0.1.0-pre6',
                    'address_mode':None if legacy else 'domain','management_identity':'absent'},
        'platform':{'id':'debian','version':'13' if legacy else '12','machine':'x86_64'},
        'paths':paths,'tools':{'nft':False},'units':{n:{'active':'active','enabled':'enabled'} for n in
            ('xray.service','sing-box.service','nginx.service')},
        'traffic':{'presence':'unknown','owned_table_present':None,'quota_policy_file_present':False,
                    'quota_block_marker_present':False},
        'pending_upgrade':False,'default_interface':{'name':'eth0' if legacy else 'ens4','ifindex':2},
        'findings':['nft_missing'],'probe_errors':[],
        'expected_listeners':{k:{t:{'port':port[k],'listening':True,'expected_owner':True,
                                   'wildcard_expected_owner':True} for t in ts} for k,ts in p.PORTS.items()}}
    return {'target':'legacy' if legacy else 'managed','mode':'root' if legacy else 'sudo','report':report}


def fleet(*targets):
    return {'schema':p.SOURCE_SCHEMA,'complete':True,'write_authorized':False,'targets':list(targets)}


class Tests(unittest.TestCase):
    def one(self,t=None):
        return p.plan(fleet(t or target()))['target_plans'][0]

    def test_gcp_custom_ports(self):
        r=self.one()
        m=r['meter_candidate']
        self.assertEqual(r['adapter'],'managed-pre6-canonical-layout-candidate')
        self.assertEqual(m['count_tcp_ports'],[2053,8388,8446,8447,9444,9445])
        self.assertEqual(m['count_udp_ports'],[8388,8444,8445])
        self.assertEqual(m['exclude_subscription_port'],9446)
        self.assertNotIn(9446,m['count_tcp_ports'])

    def test_legacy_ports_and_no_assumption_of_config(self):
        r=self.one(target(True))
        self.assertEqual(r['adapter'],'legacy-debian13-path-adapter-candidate')
        self.assertEqual(r['meter_candidate']['source'],'standard-port-listener-candidates-only')
        self.assertEqual(r['meter_candidate']['exclude_subscription_port'],8448)
        self.assertFalse(r['meter_candidate']['fallback_port_verified'])

    def test_two_targets_one_plan(self):
        r=p.plan(fleet(target(),target(True)))
        self.assertFalse(r['apply_ready'])
        self.assertFalse(r['write_authorized'])
        self.assertEqual(len(r['target_plans']),2)

    def test_missing_nft_and_unproven_absence(self):
        r=self.one()
        self.assertIn('nft-userspace-missing-package-and-firewall-review-required',r['blockers'])
        self.assertIn('traffic-ownership-not-proven-absent',r['blockers'])

    def test_no_implicit_quota(self):
        self.assertIsNone(self.one()['requested_quota_bytes'])
        self.assertEqual(self.one()['quota_enforcement'],'not-authorized')

    def test_incomplete(self):
        t=target();t['report']['complete']=False
        self.assertEqual(self.one(t)['status'],'blocked')

    def test_failed_target(self):
        t=target();t['report']=None
        self.assertEqual(self.one(t)['status'],'blocked')

    def test_conflict_ports(self):
        t=target();t['report']['expected_listeners']['REALITY']['tcp']['port']=9446
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_invalid_port_bool(self):
        t=target();t['report']['expected_listeners']['REALITY']['tcp']['port']=True
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_ssh_port_never_counted(self):
        t=target();t['report']['expected_listeners']['REALITY']['tcp']['port']=22
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_ss_tcp_udp_mismatch(self):
        t=target();t['report']['expected_listeners']['SS']['udp']['port']=8080
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_wrong_owner(self):
        t=target();t['report']['expected_listeners']['REALITY']['tcp']['expected_owner']=False
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_loopback_rejected(self):
        t=target();t['report']['default_interface']['name']='lo'
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_unknown_platform(self):
        t=target();t['report']['platform']['version']='14'
        self.assertEqual(self.one(t)['adapter'],'unclassified')
        self.assertIsNone(self.one(t)['meter_candidate'])

    def test_missing_required_layout(self):
        t=target();t['report']['paths']['/etc/nginx/conf.d/vpn-deploy.conf']='absent'
        self.assertEqual(self.one(t)['adapter'],'unclassified')

    def test_prior_traffic_and_pending_transaction(self):
        t=target();t['report']['traffic'].update(presence='present-or-partial',owned_table_present=True)
        t['report']['pending_upgrade']=True
        r=self.one(t)
        self.assertIn('existing-traffic-state-do-not-initialize',r['blockers'])
        self.assertIn('pending-upgrade-transaction',r['blockers'])
        self.assertFalse(r['apply_ready'])

    def test_authorization_flag_rejected(self):
        d=fleet(target());d['write_authorized']=True
        with self.assertRaises(ValueError):p.plan(d)

    def test_duplicate_target_rejected(self):
        with self.assertRaises(ValueError):p.plan(fleet(target(),target()))

    def test_target_alias_rejected(self):
        t=target();t['target']='-oProxyCommand=bad'
        with self.assertRaises(ValueError):self.one(t)

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'bad.json';f.write_text('{"schema":"one","schema":"two"}')
            with self.assertRaises(ValueError):p.load(f)

    def test_cli_does_not_mutate_input(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'audit.json';f.write_text(json.dumps(fleet(target(),target(True))))
            before=f.read_bytes()
            result=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--plan','--audit-file',str(f)],
                                  capture_output=True,timeout=5,check=True)
            self.assertEqual(f.read_bytes(),before)
            self.assertFalse(json.loads(result.stdout)['write_authorized'])

    def test_apply_action_refused(self):
        r=subprocess.run(['bash',str(ROOT/'vpn-toolkit.sh'),'--enable-traffic'],capture_output=True,timeout=5)
        self.assertEqual(r.returncode,2)

if __name__=='__main__':unittest.main(verbosity=2)
