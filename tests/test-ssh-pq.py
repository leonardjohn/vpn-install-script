#!/usr/bin/env python3
"""Isolated fixture tests; no production host or service is accessed."""
import os
import getpass
import socket
import time
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tools/lifecycle")]
import ssh_pq as pq
import ssh_fleet as fleet
import install_ssh_cli as cli

AUTH = ("permitrootlogin without-password\npubkeyauthentication yes\n"
        "passwordauthentication no\nkbdinteractiveauthentication no\nauthenticationmethods any\n")
BASE = "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n"
MLKEM, SNTRUP, OLD_SNTRUP = pq.PQ


class FakeSSH:
    def __init__(self, drop):
        self.drop = drop
        self.base = BASE
        self.auth = AUTH
        self.offer = list(pq.PQ)
        self.running = True
        self.ignore_drop = False
        self.auth_change = False
        self.bad_config = False
        self.fail_reloads = 0
        self.reloads = 0
        self.calls = []

    def __call__(self, args, check=True):
        self.calls.append(args)
        output, rc = "", 0
        if args[0].endswith("sshd"):
            if args[1] == "-t":
                if self.bad_config and self.drop.exists():
                    rc = 1
            elif args[1] == "-T":
                kex = self.base
                if self.drop.exists() and not self.ignore_drop:
                    kex = self.drop.read_text().splitlines()[1].replace("KexAlgorithms", "kexalgorithms", 1) + "\n"
                auth = self.auth
                if self.drop.exists() and self.auth_change:
                    auth = auth.replace("passwordauthentication no", "passwordauthentication yes")
                output = auth + kex
        elif args[0].endswith("/ssh"):
            output = "\n".join(self.offer) + "\n"
        elif args[0].endswith("systemctl"):
            if args[1] == "is-active":
                rc = 0 if self.running else 1
            elif args[1] == "reload":
                self.reloads += 1
                if self.fail_reloads:
                    self.fail_reloads -= 1
                    rc = 1
        if rc and check:
            raise pq.Error("simulated command failure")
        return SimpleNamespace(stdout=output, stderr="", returncode=rc)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.drop = self.root / "ssh" / "sshd_config.d"
        self.drop.mkdir(parents=True)
        self.state = self.root / "state"
        self.release = self.root / "os-release"
        self.release.write_text('ID=debian\nVERSION_ID="12"\n')
        self.fips = self.root / "fips"
        self.fips.write_text("0\n")
        self.fake = FakeSSH(self.drop / pq.NAME)
        self.manager = pq.Manager(self.drop, self.state, self.release, self.fips, self.fake)

    def test_platform_debian13_oracle9(self):
        for content, expected in [('ID=debian\nVERSION_ID="13"\n',("debian-13","ssh.service")),
                                  ('ID=ol\nVERSION_ID="9.8"\n',("oracle-linux-9","sshd.service"))]:
            self.release.write_text(content)
            self.assertEqual(pq.platform(self.release), expected)

    def test_unsupported_platform_refused(self):
        self.release.write_text('ID=debian\nVERSION_ID="11"\n')
        with self.assertRaises(pq.Error):
            pq.platform(self.release)

    def test_status_read_only(self):
        r = self.manager.status()
        self.assertFalse(r["configured_pq"])
        self.assertFalse(r["live_negotiation_verified"])
        self.assertEqual(r["authentication"]["passwordauthentication"], "no")
        self.assertFalse(self.state.exists())
        self.assertEqual(self.fake.reloads, 0)

    def test_compliant_no_change_mlk(self):
        self.fake.base = "kexalgorithms " + MLKEM + ",curve25519-sha256\n"
        self.assertIn("already", self.manager.enable())
        self.assertFalse(self.state.exists())
        self.assertEqual(self.fake.reloads, 0)

    def test_compliant_no_change_sntrup(self):
        self.fake.base = "kexalgorithms " + SNTRUP + "\n"
        self.assertIn("already", self.manager.enable())
        self.assertFalse(self.state.exists())

    def test_manual_oracle_override_never_adopted(self):
        foreign = self.drop / "49-pq-kex.conf"
        foreign.write_text("KexAlgorithms " + MLKEM + "\n")
        self.fake.base = "kexalgorithms " + MLKEM + "\n"
        self.manager.enable()
        self.manager.restore()
        self.assertEqual(foreign.read_text(), "KexAlgorithms " + MLKEM + "\n")
        self.assertFalse(self.state.exists())

    def test_enable_and_restore(self):
        self.assertIn("PQ configured", self.manager.enable())
        r = self.manager.status()
        self.assertEqual(r["configured_pq"], list(pq.PQ))
        self.assertEqual(r["effective_kex"][-2:], ["curve25519-sha256","ecdh-sha2-nistp256"])
        self.assertEqual(r["ownership"], "managed-configured")
        self.assertEqual(self.manager.record.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertIn("already", self.manager.enable())
        self.assertEqual(self.fake.reloads, 1)
        self.assertIn("restored", self.manager.restore())
        self.assertFalse(self.manager.conf.exists())
        self.assertFalse(self.manager.record.exists())
        self.assertEqual(len(list(self.state.glob("*-restored.json"))), 1)
        self.assertEqual(self.fake.reloads, 2)

    def test_only_supported_candidates_added(self):
        self.fake.offer = [OLD_SNTRUP]
        self.manager.enable()
        self.assertEqual(self.manager.status()["configured_pq"], [OLD_SNTRUP])

    def test_no_supported_candidates(self):
        self.fake.offer = []
        with self.assertRaisesRegex(pq.Error, "no supported"):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())
        self.assertEqual(self.fake.reloads, 0)

    def test_fips_guard(self):
        self.fips.write_text("1\n")
        with self.assertRaisesRegex(pq.Error, "FIPS"):
            self.manager.enable()
        self.assertFalse(self.state.exists())

    def test_inactive_unit_refused(self):
        self.fake.running = False
        with self.assertRaisesRegex(pq.Error, "inactive"):
            self.manager.enable()
        self.assertFalse(self.state.exists())

    def test_foreign_file_not_overwritten(self):
        self.manager.conf.write_text("operator config")
        self.fake.ignore_drop = True
        with self.assertRaisesRegex(pq.Error, "existing"):
            self.manager.enable()
        self.assertEqual(self.manager.conf.read_text(), "operator config")
        self.manager.restore()
        self.assertTrue(self.manager.conf.exists())

    def test_symlink_collision_refused(self):
        target = self.root / "target"
        target.write_text("keep")
        self.manager.conf.symlink_to(target)
        self.fake.ignore_drop = True
        with self.assertRaises(pq.Error):
            self.manager.enable()
        self.assertEqual(target.read_text(), "keep")

    def test_invalid_config_rolls_back_without_reload(self):
        self.fake.bad_config = True
        with self.assertRaises(pq.Error):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())
        self.assertEqual(self.fake.reloads, 0)
        self.assertEqual(len(list(self.state.glob("*-rolled-back.json"))), 1)

    def test_include_priority_failure_rolls_back(self):
        self.fake.ignore_drop = True
        with self.assertRaisesRegex(pq.Error, "differ"):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())
        self.assertEqual(self.fake.reloads, 0)

    def test_auth_change_rolls_back(self):
        self.fake.auth_change = True
        with self.assertRaisesRegex(pq.Error, "differ"):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())

    def test_reload_failure_restores_and_reloads(self):
        self.fake.fail_reloads = 1
        with self.assertRaises(pq.Error):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())
        self.assertEqual(self.fake.reloads, 2)
        self.assertFalse(self.manager.record.exists())

    def test_failed_recovery_retains_record(self):
        self.fake.fail_reloads = 2
        with self.assertRaises(pq.Error):
            self.manager.enable()
        self.assertFalse(self.manager.conf.exists())
        self.assertTrue(self.manager.record.exists())
        self.assertIn("restored", self.manager.restore())

    def test_restore_modified_file_refused(self):
        self.manager.enable()
        self.manager.conf.write_text("operator changed it")
        with self.assertRaisesRegex(pq.Error, "modified"):
            self.manager.restore()
        self.assertEqual(self.manager.conf.read_text(), "operator changed it")

    def test_restore_other_config_drift_refused(self):
        self.manager.enable()
        self.fake.auth = self.fake.auth.replace("authenticationmethods any", "authenticationmethods publickey")
        with self.assertRaisesRegex(pq.Error, "drift"):
            self.manager.restore()
        self.assertTrue(self.manager.conf.exists())

    def test_restore_policy_drift_rolls_back(self):
        self.manager.enable()
        self.fake.base = "kexalgorithms curve25519-sha256\n"
        with self.assertRaisesRegex(pq.Error, "baseline differs"):
            self.manager.restore()
        self.assertTrue(self.manager.conf.exists())
        self.assertTrue(self.manager.record.exists())

    def test_restore_reload_failure_reinstates_owned_file(self):
        self.manager.enable()
        self.fake.fail_reloads = 1
        with self.assertRaises(pq.Error):
            self.manager.restore()
        self.assertTrue(self.manager.conf.exists())
        self.assertTrue(self.manager.record.exists())
        self.assertEqual(self.fake.reloads, 3)

    def test_interrupted_config_missing_recovery(self):
        self.manager.enable()
        self.manager.conf.unlink()
        self.assertEqual(self.manager.status()["ownership"], "interrupted-or-drifted")
        self.assertIn("restored", self.manager.restore())
        self.assertFalse(self.manager.record.exists())

    def test_unsafe_state_directory_refused(self):
        self.state.mkdir(mode=0o755)
        with self.assertRaisesRegex(pq.Error, "unsafe directory"):
            self.manager.enable()

    def test_lock_contention_refused(self):
        fd = self.manager.lock()
        try:
            with self.assertRaisesRegex(pq.Error, "another"):
                self.manager.enable()
        finally:
            os.close(fd)


class FleetTests(unittest.TestCase):
    def fixture(self, kex=MLKEM, rc=0, auth=True, warning=False, stdout=""):
        log = ("debug1: Remote protocol version 2.0, remote software version OpenSSH_9.9\n"
               f"debug1: kex: algorithm: {kex}\n")
        if auth:
            log += 'Authenticated to 192.0.2.1 ([192.0.2.1]:22) using "publickey".\n'
        if warning:
            log += "** WARNING: connection is not using a post-quantum key exchange algorithm.\n"
        return mock.Mock(return_value=SimpleNamespace(stderr=log, stdout=stdout, returncode=rc))

    def test_all_hybrid_algorithms_pass(self):
        for alg in pq.PQ:
            r = fleet.probe("oracle-example", self.fixture(alg))
            self.assertTrue(r["pass"])
            self.assertEqual(r["algorithms"], [alg])

    def test_classical_fails(self):
        self.assertFalse(fleet.probe("debian-example", self.fixture("curve25519-sha256"))["pass"])

    def test_failed_auth_or_exit_fails(self):
        for runner in (self.fixture(auth=False), self.fixture(rc=255), self.fixture(warning=True)):
            self.assertFalse(fleet.probe("debian13-example", runner)["pass"])

    def test_remote_stdout_not_evidence(self):
        fake = self.fixture(auth=False, stdout='Authenticated to x using "publickey".')
        self.assertFalse(fleet.probe("x", fake)["pass"])

    def test_host_argument_and_strict_options(self):
        runner = self.fixture()
        fleet.probe("debian-example", runner)
        args = runner.call_args.args[0]
        self.assertEqual(args[-3:], ["--", "debian-example", "true"])
        for opt in ("StrictHostKeyChecking=yes", "BatchMode=yes","ControlMaster=no","UpdateHostKeys=no"):
            self.assertIn(opt, args)
        self.assertNotIn("WarnWeakCrypto=no", args)

    def test_invalid_alias_refused(self):
        runner = self.fixture()
        self.assertFalse(fleet.probe("-oProxyCommand=bad", runner)["pass"])
        runner.assert_not_called()

    def test_timeout_fails(self):
        runner = mock.Mock(side_effect=subprocess.TimeoutExpired("ssh", 30))
        self.assertFalse(fleet.probe("x", runner)["pass"])


class CLITests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "vpn-deploy"
        (self.state / "scripts").mkdir(parents=True)
        self.wrapper = self.state / "scripts/vpnctl"
        self.wrapper.write_bytes((ROOT / "tests/fixtures/ssh-pq/vpnctl.cd48b").read_bytes())
        self.wrapper.chmod(0o700)
        self.command = self.root / "vpnctl"
        self.command.symlink_to(self.wrapper)
        self.helper = self.state / "scripts/ssh_pq.py"
        # Do not apply actual SELinux labels in fixture environments.
        patcher = mock.patch.object(Path, "is_file", autospec=True, side_effect=lambda p: False if str(p)=="/usr/sbin/restorecon" else os.path.isfile(p))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_install_exact_baseline_and_idempotency(self):
        self.assertIn("installed CLI only", cli.install(self.state, self.command, self.root))
        self.assertEqual(self.wrapper.read_bytes(), (ROOT / "scripts/vpnctl").read_bytes())
        self.assertEqual(self.helper.read_bytes(), (ROOT / "scripts/ssh_pq.py").read_bytes())
        self.assertEqual(self.helper.stat().st_mode & 0o777, 0o600)
        self.assertIn("already installed", cli.install(self.state, self.command, self.root))
        backups = list(self.root.glob("ssh-pq-cli-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(cli.sha((backups[0]/"vpnctl").read_bytes()), cli.BASE_SHA)

    def use_legacy(self):
        self.wrapper.write_bytes((ROOT / "tests/fixtures/ssh-pq/vpnctl.cd338").read_bytes())

    def test_cd338_wrapper_exact_and_preserves_legacy_features(self):
        self.use_legacy()
        old = self.wrapper.read_bytes()
        self.assertEqual(cli.sha(old), cli.LEGACY_BASE_SHA)
        plan = cli.preflight(self.state, self.command)
        self.assertEqual(plan["baseline"], "CD3.3.8")
        self.assertEqual(plan["status"], "ready")
        self.assertEqual(plan["candidate_wrapper_sha256"], cli.LEGACY_WRAPPER_SHA)
        self.assertIn("CD3.3.8", cli.install(self.state, self.command, self.root))
        self.assertEqual(self.wrapper.read_bytes(), (ROOT/"scripts/vpnctl.cd338-ssh-pq").read_bytes())
        self.assertEqual(cli.sha(self.wrapper.read_bytes()), cli.LEGACY_WRAPPER_SHA)
        self.assertNotIn(b"  traffic)", self.wrapper.read_bytes())
        usage = subprocess.check_output(["bash", str(self.wrapper), "--help"], text=True)
        self.assertIn("ssh <action>", usage)
        self.assertNotIn("traffic <action>", usage)
        self.assertEqual(cli.preflight(self.state, self.command)["status"], "already-installed")
        self.assertIn("already installed", cli.install(self.state, self.command, self.root))
        backups = list(self.root.glob("ssh-pq-cli-backup-*"))
        self.assertEqual((backups[0]/"vpnctl").read_bytes(), old)

    def test_cd338_preflight_is_read_only(self):
        self.use_legacy()
        before = self.wrapper.read_bytes()
        self.assertEqual(cli.preflight(self.state, self.command)["status"], "ready")
        self.assertEqual(self.wrapper.read_bytes(), before)
        self.assertFalse(self.helper.exists())
        self.assertFalse((self.state/"scripts/.ssh-cli-install.lock").exists())
        self.assertFalse(list(self.root.glob("ssh-pq-cli-backup-*")))

    def test_cd338_restore_cli_and_idempotency(self):
        self.use_legacy()
        baseline = self.wrapper.read_bytes()
        cli.install(self.state, self.command, self.root)
        backup = next(self.root.glob("ssh-pq-cli-backup-*"))
        report = cli.restore_cli(self.state, self.command, self.root, backup)
        self.assertIn("original CD3.3.8 wrapper restored", report)
        self.assertEqual(self.wrapper.read_bytes(), baseline)
        self.assertEqual(cli.sha(self.helper.read_bytes()), cli.MODULE_SHA)
        self.assertIn("already present", cli.restore_cli(self.state, self.command, self.root, backup))

    def test_safe_group_readable_backup_parent_private_backup(self):
        self.use_legacy()
        self.root.chmod(0o750)
        cli.install(self.state, self.command, self.root)
        backup = next(self.root.glob("ssh-pq-cli-backup-*"))
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup/"vpnctl").stat().st_mode & 0o777, 0o700)

    def test_restore_wrong_baseline_refused(self):
        self.use_legacy()
        cli.install(self.state, self.command, self.root)
        backup = next(self.root.glob("ssh-pq-cli-backup-*"))
        (backup/"vpnctl").write_bytes((ROOT/"tests/fixtures/ssh-pq/vpnctl.cd48b").read_bytes())
        with self.assertRaisesRegex(ValueError, "not the recognized"):
            cli.restore_cli(self.state, self.command, self.root, backup)
        self.assertEqual(cli.sha(self.wrapper.read_bytes()), cli.LEGACY_WRAPPER_SHA)

    def test_restore_foreign_wrapper_refused(self):
        self.use_legacy()
        cli.install(self.state, self.command, self.root)
        backup = next(self.root.glob("ssh-pq-cli-backup-*"))
        self.wrapper.write_text("foreign wrapper")
        with self.assertRaisesRegex(ValueError, "unknown"):
            cli.restore_cli(self.state, self.command, self.root, backup)
        self.assertEqual(self.wrapper.read_text(), "foreign wrapper")

    def test_label_failure_restores_original_wrapper_and_retains_helper(self):
        self.use_legacy()
        baseline = self.wrapper.read_bytes()
        with mock.patch.object(cli, "label_files", side_effect=[ValueError("label failure"), None]):
            with self.assertRaisesRegex(ValueError, "original wrapper retained/restored"):
                cli.install(self.state, self.command, self.root)
        self.assertEqual(self.wrapper.read_bytes(), baseline)
        self.assertEqual(cli.sha(self.helper.read_bytes()), cli.MODULE_SHA)
        self.assertEqual(cli.preflight(self.state, self.command)["status"], "ready")
        self.assertIn("installed CLI only", cli.install(self.state, self.command, self.root))

    def test_restore_label_failure_restores_candidate_wrapper(self):
        self.use_legacy()
        cli.install(self.state, self.command, self.root)
        backup = next(self.root.glob("ssh-pq-cli-backup-*"))
        with mock.patch.object(cli, "label_files", side_effect=[ValueError("label failure"), None]):
            with self.assertRaisesRegex(ValueError, "candidate wrapper retained/restored"):
                cli.restore_cli(self.state, self.command, self.root, backup)
        self.assertEqual(cli.sha(self.wrapper.read_bytes()), cli.LEGACY_WRAPPER_SHA)

    def test_absent_toolkit_no_install(self):
        self.command.unlink()
        self.wrapper.unlink()
        with self.assertRaises(ValueError):
            cli.install(self.state, self.command, self.root)
        self.assertFalse(self.wrapper.exists())
        self.assertFalse(self.helper.exists())
        self.assertFalse(list(self.root.glob("ssh-pq-cli-backup-*")))

    def test_tampered_legacy_payload_refused(self):
        self.use_legacy()
        src = self.root / "payload"
        src.mkdir()
        (src/"vpnctl.cd338-ssh-pq").write_text("foreign")
        (src/"ssh_pq.py").write_bytes((ROOT/"scripts/ssh_pq.py").read_bytes())
        with self.assertRaisesRegex(ValueError, "payload checksum mismatch"):
            cli.install(self.state, self.command, self.root, src)
        self.assertEqual(cli.sha(self.wrapper.read_bytes()), cli.LEGACY_BASE_SHA)
        self.assertFalse(self.helper.exists())

    def test_legacy_candidate_only_adds_ssh(self):
        current = (ROOT/"scripts/vpnctl").read_text()
        legacy = (ROOT/"scripts/vpnctl.cd338-ssh-pq").read_text()
        traffic_help = "  traffic <action>       Unified traffic status, publication status, publish, reset-check, reset, release\n"
        traffic_block = current[current.index("  traffic)\n"):current.index("  ssh)\n")]
        self.assertEqual(legacy, current.replace(traffic_help, "", 1).replace(traffic_block, "", 1))

    def test_unknown_wrapper_no_write(self):
        self.wrapper.write_text("foreign")
        with self.assertRaisesRegex(ValueError, "unknown"):
            cli.install(self.state, self.command, self.root)
        self.assertFalse(self.helper.exists())
        self.assertEqual(self.wrapper.read_text(), "foreign")

    def test_foreign_helper_refused(self):
        self.helper.write_text("foreign")
        self.helper.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "foreign"):
            cli.install(self.state, self.command, self.root)
        self.assertEqual(self.helper.read_text(), "foreign")

    def test_symlink_mismatch_refused(self):
        self.command.unlink()
        self.command.symlink_to(self.root / "other")
        with self.assertRaisesRegex(ValueError, "symlink"):
            cli.install(self.state, self.command, self.root)

    def test_payload_checksum_pinned(self):
        self.assertEqual(cli.sha((ROOT / "scripts/vpnctl").read_bytes()), cli.WRAPPER_SHA)
        self.assertEqual(cli.sha((ROOT / "scripts/ssh_pq.py").read_bytes()), cli.MODULE_SHA)

    def test_health_advisory_wiring(self):
        src = (ROOT / "scripts/vpnctl").read_text()
        self.assertIn('ssh_pq.py" check ||', src)
        self.assertIn("Advisory only", src)
        self.assertIn("ssh_pq.py", (ROOT / "install.sh").read_text())


class NativeParser(unittest.TestCase):
    @unittest.skipUnless(shutil.which("sshd") and shutil.which("ssh-keygen"), "OpenSSH server not installed")
    def test_native_dropin_changes_only_kex(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root/"hostkey")], check=True)
            drop = root / "drop"
            drop.mkdir()
            (drop/"50-policy.conf").write_text("KexAlgorithms curve25519-sha256\nPasswordAuthentication no\n")
            config = root/"sshd_config"
            config.write_text(f"Include {drop}/*.conf\nHostKey {root}/hostkey\nPubkeyAuthentication yes\n")
            def effective():
                subprocess.run(["sshd","-t","-f",str(config)],check=True,capture_output=True)
                return subprocess.check_output(["sshd","-T","-f",str(config)],text=True)
            before = effective()
            available = subprocess.check_output(["ssh", "-Q", "kex"], text=True).splitlines()
            hybrid = next((x for x in pq.PQ if x in available), None)
            if not hybrid:
                self.skipTest("native SSH binary has no supported hybrid algorithm")
            (drop/pq.NAME).write_text("KexAlgorithms "+hybrid+",curve25519-sha256\n")
            after = effective()
            self.assertIn("kexalgorithms "+hybrid+",curve25519-sha256",after)
            self.assertEqual(pq.without_kex(before),pq.without_kex(after))


class NativeLoopback(unittest.TestCase):
    def handshake(self, algorithm):
        if not all(shutil.which(x) for x in ("sshd", "ssh", "ssh-keygen")):
            self.skipTest("OpenSSH client/server/keygen unavailable")
        available = subprocess.check_output(["ssh", "-Q", "kex"], text=True).splitlines()
        if algorithm not in available:
            self.skipTest("algorithm unavailable on native SSH binary")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            for name in ("host", "client"):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(p/name)], check=True)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            (p/"known_hosts").write_text(f"[127.0.0.1]:{port} "+(p/"host.pub").read_text())
            (p/"server.conf").write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {p}/host\n"
                f"PidFile {p}/pid\nAuthorizedKeysFile {p}/client.pub\n"
                "PubkeyAuthentication yes\nPasswordAuthentication no\n"
                f"KbdInteractiveAuthentication no\nUsePAM no\nKexAlgorithms {algorithm}\n")
            (p/"client.conf").write_text(
                f"Host fixture-ssh\n HostName 127.0.0.1\n Port {port}\n User {getpass.getuser()}\n"
                f" IdentityFile {p}/client\n IdentitiesOnly yes\n UserKnownHostsFile {p}/known_hosts\n"
                " GlobalKnownHostsFile /dev/null\n")
            with (p/"daemon.log").open("w+") as log:
                process = subprocess.Popen([shutil.which("sshd"), "-D", "-e", "-f", str(p/"server.conf")],
                                           stderr=log, stdout=subprocess.DEVNULL)
                try:
                    for _ in range(20):
                        if process.poll() is not None:
                            log.seek(0)
                            self.fail("isolated SSH daemon failed: "+log.read())
                        log.seek(0)
                        if "Server listening on" in log.read():
                            break
                        time.sleep(0.1)
                    def runner(cmd, **kwargs):
                        return subprocess.run(cmd[:1]+["-F", str(p/"client.conf")]+cmd[1:], **kwargs)
                    report = fleet.probe("fixture-ssh", runner)
                    self.assertEqual(report["algorithms"], [algorithm])
                    self.assertTrue(report["publickey_authenticated"])
                    self.assertEqual(report["exit_status"], 0)
                    self.assertEqual(report["pass"], algorithm in pq.PQ)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

    def test_real_mlk(self):
        self.handshake(MLKEM)

    def test_real_sntrup(self):
        self.handshake(OLD_SNTRUP)

    def test_real_classical_rejected(self):
        self.handshake("curve25519-sha256")


if __name__ == "__main__":
    unittest.main(verbosity=2)
