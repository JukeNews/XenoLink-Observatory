"""Isolated macOS ARM64 source-only native component qualification."""
import ast,hashlib,importlib.util,json,os,platform,shutil,subprocess,sys,struct
from pathlib import Path
from census_arm import census,native_header
ROOT=Path(__file__).resolve().parents[2]
PINS={
"blood/rosetta_core/lib.blood":"469d109926bfcfb7344f62a8c6698d583b5febeaf95a9cc0113152d2c0f73ada",
"blood/rosetta_core/main.blood":"580892fe1b14d056dd5f5b2a0d12090f25b1fed6355299cdcfb7355b33522980",
"blood/rosetta_core/package.blood":"e636680d7f2fb1961945bd134226bacc26d1f7680a311e7b6d509513d6b1cdf4",
"tools/blood/components/windows_component_gate.py":"30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
"LICENSE":"78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4"}
ORACLE="432b1390e7680f49f589ff9a3cf40d85e47b768f85c3c6653a5d7588c9a1a8a7"
def fixtures():
 p=ROOT/"tools/blood/components/windows_component_gate.py";raw=p.read_bytes();need(hashlib.sha256(raw).hexdigest()==PINS["tools/blood/components/windows_component_gate.py"],"fixture source pin")
 selected=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name in ("skew","xeno_fixtures")]
 need([n.name for n in selected]==["skew","xeno_fixtures"],"fixture definitions")
 ns={};exec(compile(ast.Module(body=selected,type_ignores=[]),"<sealed synthetic xeno fixtures>","exec"),ns)
 g,b=ns["xeno_fixtures"]();canon=json.dumps([g,b],ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
 need((len(g),len(b))==(23,19) and len(canon)==9710 and hashlib.sha256(canon).hexdigest()==ORACLE,"fixture identity")
 return g,b
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf-8","replace");print(t,end="",flush=True);need(r.returncode==0,"command failed");return t
def arm(p,kind):
 p=Path(p)
 with p.open("rb") as f:b=f.read(32)
 need(len(b)==32 and b[:4]==bytes.fromhex("cffaedfe") and struct.unpack_from("<I",b,4)[0]==0x0100000c and struct.unpack_from("<I",b,12)[0]==kind,"not expected thin ARM64 Mach-O")
 need(run(["/usr/bin/lipo","-archs",p],os.environ.copy(),p.parent).strip()=="arm64","not thin ARM64")
def main():
 need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","need native macOS ARM64 runner")
 trans=subprocess.run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],capture_output=True,text=True);need(trans.returncode==0 and trans.stdout.strip() in ("","0"),"Rosetta or unknown translation state")
 arch,work=map(Path,sys.argv[1:3])
 profile=json.loads(Path(__file__).with_name("mac-profile.json").read_text())
 tc=work/"toolchain";census(arch,"macos-arm64",tc,profile)
 for n in ("blood","blood-dev"):
  p=tc/n;arm(p,2);run(["/usr/bin/codesign","--verify","--strict",p],os.environ.copy(),work)

 source=work/"source";source.mkdir()
 for path,h in PINS.items():
  p=ROOT/path;need(sha(p)==h,"source hash differs: "+path)
  if path.startswith("blood/"):shutil.copyfile(p,source/p.name)
 for n in ("home","tmp","cache","cases"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]); need(cc.is_absolute(),"absolute clang path required");sdk=os.environ["SDKROOT"];need(Path(sdk).is_dir(),"SDK unavailable")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin:/usr/sbin","SDKROOT":sdk,"DEVELOPER_DIR":os.environ["DEVELOPER_DIR"],"BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 compiler=tc/"blood";arm(compiler,2);need(run([compiler,"--version"],env,source).strip()==profile["banner"],"compiler banner")
 run([compiler,"check","--offline"],env,source);run([compiler,"--frozen","check","--offline"],env,source)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",engine,mode,"--offline"],env,source);need("picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0" in t,"unexpected test census")
 exe=source/"rosetta";run([compiler,"--frozen","build","rosetta_compiler.main","--release","--offline","-o",exe],env,source);arm(exe,2);digest=sha(exe);run(["/usr/bin/otool","-L",exe],env,source)
 good,bad=fixtures();ledger=hashlib.sha256();count=0
 def invoke(args):
  nonlocal count
  need(sha(exe)==digest,"exe drift before process")
  r=subprocess.run([str(exe),*args],cwd=work/"cases",env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
  count+=1;ledger.update(json.dumps([r.returncode,hashlib.sha256(r.stdout).hexdigest(),hashlib.sha256(r.stderr).hexdigest()],separators=(",",":")).encode()+b"\n");return r.returncode,r.stdout,r.stderr
 for args,want in good:
  rc,out,err=invoke(args);need(rc==0 and not err and out==(want+"\n").encode(),"exact positive oracle differs")
 for args in bad:
  rc,out,err=invoke(args);need(rc==2 and not out and bool(err) and b"PRIVATE_SENTINEL_NOT_DATA" not in err,"negative CLI contract differs")
 need(count==42 and sha(exe)==digest and not any((work/"cases").iterdir()),"CLI/filesystem drift")
 for path,h in PINS.items():
  need(sha(ROOT/path)==h,"source drift")
  if path.startswith("blood/"):need(sha(source/Path(path).name)==h,"staged source drift")
 print(json.dumps(dict(scope="native macOS ARM64 optional XenoLink synthetic CLI only; no app/radio hardware",positive_exact=23,negative_rc2=19,actual_process_calls=42,fixture_sha256=ORACLE,output_ledger_sha256=ledger.hexdigest(),exe_sha256=digest,compiler=profile["banner"],store=profile["store_sha256"],archive=profile["archive_sha256"],host="arm64",translated=False,suite_each=10,suite_runs=3,license_sha256=PINS["LICENSE"],release=False),sort_keys=True))
if __name__=="__main__":main()
