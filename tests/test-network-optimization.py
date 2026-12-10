import pathlib, subprocess, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
class NetworkTests(unittest.TestCase):
 def test_modes(self):
  for template in (ROOT/'config').glob('*.example'):
   base=template.read_text().replace('TCP_CONGESTION_CONTROL=default','')
   with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/'server.env'
    for mode in (None,'default','auto','bbr','cubic','bad',''):
     p.write_text(base+('' if mode is None else '\nTCP_CONGESTION_CONTROL='+mode+'\n'))
     r=subprocess.run(['python3',str(ROOT/'scripts/validate-server-config.py'),str(p)],capture_output=True)
     self.assertEqual(r.returncode==0,mode in (None,'default','auto','bbr','cubic'),r.stderr)
 def test_auto_no_changes(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'backup'
   for action in ('check','apply','rollback'):
    subprocess.run(['bash',str(ROOT/'scripts/network-optimization.sh'),action,'auto',str(p)],check=True)
    self.assertFalse(p.exists())
 def test_invalid(self):
  r=subprocess.run(['bash',str(ROOT/'scripts/network-optimization.sh'),'apply','invalid','/unused'],capture_output=True)
  self.assertNotEqual(r.returncode,0)
 def test_mocked_apply_rollback(self):
  for mode in ('bbr','cubic'):
   with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d); (root/'etc/sysctl.d').mkdir(parents=True); (root/'etc/modules-load.d').mkdir(); (root/'bin').mkdir()
    script=root/'network.sh'
    source=(ROOT/'scripts/network-optimization.sh').read_text().replace('export PATH=/usr/sbin:/usr/bin:/sbin:/bin',f'export PATH={root}/bin:/usr/bin:/bin')
    for prefix in ('/etc/','/run/','/usr/local/lib/','/usr/lib/','/lib/'):
     # replace only original absolute path tokens, not nested replacements
     pass
    import re
    source=re.sub(r'(?<![\w/])/(?:etc|run|usr/local/lib|usr/lib|lib)(?=/)',lambda m:str(root)+m.group(),source)
    script.write_text(source)
    current=root/'current'; current.write_text('reno')
    cmd=root/'bin/sysctl'; cmd.write_text(f"""#!/bin/bash
case "$*" in
 '-n net.ipv4.tcp_congestion_control') cat {current};;
 '-n net.ipv4.tcp_available_congestion_control') echo 'reno cubic bbr';;
 '-n net.core.default_qdisc') echo fq_codel;;
 '-p '*) sed -n 's/.* = //p' "$2" > {current};;
 '-w '*) echo "${{2#*=}}" > {current};;
 *) exit 1;;
esac
"""); cmd.chmod(0o755)
    backup=root/'backup'
    def run(action): return subprocess.run(['bash',str(script),action,mode,str(backup)],capture_output=True)
    self.assertEqual(run('apply').returncode,0)
    self.assertEqual(current.read_text().strip(),mode)
    self.assertNotEqual(run('check').returncode,0)
    self.assertEqual(run('rollback').returncode,0)
    self.assertEqual(current.read_text().strip(),'reno')
    self.assertFalse((root/'etc/sysctl.d/99-vpn-network.conf').exists())
    self.assertFalse((root/'etc/modules-load.d/vpn-network.conf').exists())
if __name__=='__main__': unittest.main()
