"""Native Windows AMD64 XenoLink detached math CLI fixture test."""
import hashlib,json,os,shutil,sys,ctypes,platform,struct
from pathlib import Path
from stage030 import stage,sha,need,run
ROOT=Path(__file__).resolve().parents[2]
PINS={"blood/rosetta_core/lib.blood":"469d109926bfcfb7344f62a8c6698d583b5febeaf95a9cc0113152d2c0f73ada","blood/rosetta_core/main.blood":"580892fe1b14d056dd5f5b2a0d12090f25b1fed6355299cdcfb7355b33522980","blood/rosetta_core/package.blood":"e636680d7f2fb1961945bd134226bacc26d1f7680a311e7b6d509513d6b1cdf4","tools/blood/components/windows_component_gate.py":"30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9","tools/blood/components/windows_component_hooks.py":"f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad","tools/blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953","tools/blood/windows/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc"}
def check():
 for n,h in PINS.items():need(sha(ROOT/n)==h,"source pin: "+n)
def main():
 need(os.name=="nt" and platform.machine().lower() in ("amd64","x86_64") and struct.calcsize("P")==8,"native x64 runner")
 a,b=ctypes.c_ushort(),ctypes.c_ushort();k=ctypes.WinDLL("kernel32",use_last_error=True);k.GetCurrentProcess.restype=ctypes.c_void_p;k.IsWow64Process2.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ushort),ctypes.POINTER(ctypes.c_ushort)]
 need(k.IsWow64Process2(k.GetCurrentProcess(),ctypes.byref(a),ctypes.byref(b)) and a.value==0 and b.value==0x8664,"not native AMD64")
 check();sys.path[:0]=[str(ROOT/"tools/blood/components"),str(ROOT/"tools/blood/windows")]
 import windows_component_gate as gate,win_observe as obs,pe_probe as pe
 archive,tc,scratch=map(Path,sys.argv[1:4]);profile=json.loads(Path(__file__).with_name("full-census.json").read_text());stage(archive,tc,profile)
 for name in profile["profile"]["exe"]:
  script=scratch/"verify-signature.ps1";script.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8")
  run(["pwsh","-NoProfile","-File",script,tc/name],os.environ.copy(),scratch)
 allowed={"PATH","SYSTEMROOT","WINDIR","COMSPEC","PATHEXT","INCLUDE","LIB","LIBPATH","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432","SYSTEMDRIVE","VSINSTALLDIR","VCINSTALLDIR","VCTOOLSINSTALLDIR","WINDOWSSDKDIR","WINDOWSSDKVERSION","UNIVERSALCRTSDKDIR","UCRTVERSION"}
 env={n.upper():v for n,v in os.environ.items() if n.upper() in allowed}
 work=scratch/"source";work.mkdir()
 for n in ("main.blood","lib.blood","package.blood"):shutil.copyfile(ROOT/"blood/rosetta_core"/n,work/n)
 for n in ("home","tmp","cache","cases"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"home"),APPDATA=str(scratch/"home"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0")
 compiler=tc/"bin/blood.exe";need(run([compiler,"--version"],env,work).strip()==profile["expected_upstream_banner"],"compiler banner")
 run([compiler,"check","--offline"],env,work);run([compiler,"--frozen","check","--offline"],env,work)
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",eng,mode,"--offline"],env,work);need("picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0" in t,"suite census")
 exe=work/"rosetta.exe";run([compiler,"--frozen","build","rosetta_compiler.main","--target","x86_64-pc-windows-msvc","--release","--offline","-o",exe],env,work);digest=sha(exe);need(pe.inspect(exe)["machine"]==0x8664,"PE architecture")
 good,bad=gate.xeno_fixtures();need((len(good),len(bad))==(23,19),"fixture census")
 ledger=hashlib.sha256()
 def invoke(args):
  proof,out,err=obs.run_observed(exe,list(args),scratch/"cases",env,0x8664,0x8664,timeout=10);rc=gate.check_observed(proof,digest,0x8664)
  ledger.update(json.dumps([rc,hashlib.sha256(out).hexdigest(),hashlib.sha256(err).hexdigest()],separators=(",",":")).encode()+b"\n");return rc,out,err
 for args,want in good:
  rc,out,err=invoke(args);need(rc==0 and not err and out in ((want+"\n").encode(),(want+"\r\n").encode()),"independent positive output differs")
 for args in bad:
  rc,out,err=invoke(args);need(rc==2 and out==b"" and bool(err) and b"PRIVATE_SENTINEL_NOT_DATA" not in err,"negative fixture failed")
 check();need(sha(exe)==digest and not any((scratch/"cases").iterdir()),"CLI/filesystem drift")
 print(json.dumps({"scope":"native Windows x64 XenoLink detached math CLI only; no app/radio hardware","compiler":profile["expected_upstream_banner"],"archive":profile["profile"]["archive_sha256"],"store":profile["store"],"host_machine":hex(b.value),"suite_each":10,"suite_runs":3,"positive_exact":23,"negative_rc2":19,"observed_calls":42,"output_ledger_sha256":ledger.hexdigest(),"exe_sha256":digest,"release":False},sort_keys=True))
if __name__=="__main__":main()
