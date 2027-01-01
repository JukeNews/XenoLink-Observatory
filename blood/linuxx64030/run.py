"""Isolated native Linux x64 pure numeric/abstract-stage CLI qualification."""
import ast,hashlib,importlib.util,json,os,platform,shutil,subprocess,sys,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
SHARED=ROOT/"blood/macos030"
STAGE_PINS={SHARED/"census_arm.py":"60fb933453a9d5e0dddef6c6349734ef1daa0e4cd1d1b2b02d1ecc499ffe72b6",HERE/"stage_x64.py":"e3f640d153ddce5a99eb53eb17f81b1d85b5138a639db271d890c9353a551d36"}
for path,expected in STAGE_PINS.items():
 if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise RuntimeError("official archive stage pin differs")
from stage_x64 import stage,native_header
PINS={
"blood/rosetta_core/lib.blood":"469d109926bfcfb7344f62a8c6698d583b5febeaf95a9cc0113152d2c0f73ada",
"blood/rosetta_core/main.blood":"580892fe1b14d056dd5f5b2a0d12090f25b1fed6355299cdcfb7355b33522980",
"blood/rosetta_core/package.blood":"e636680d7f2fb1961945bd134226bacc26d1f7680a311e7b6d509513d6b1cdf4",
"tools/blood/components/windows_component_gate.py":"30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
"LICENSE":"78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4"}
ORACLE="432b1390e7680f49f589ff9a3cf40d85e47b768f85c3c6653a5d7588c9a1a8a7"
MAC_OUTPUT_LEDGER="e9f574cc78d4cb3912adec9c2cc25bbb942c6a72099f37412b13527896febf29"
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
def native_exe(path):
 p=Path(path).resolve(strict=True)
 with p.open("rb") as f:native_header(f.read(64))
def expected_error(args):
 if len(args)!=2 or args[0] not in ("prime","factor","stage","ski","pack"):msg="usage: rosetta_core prime|factor|stage|ski|pack <arg>"
 elif args[0] in ("prime","factor"):msg="invalid "+args[0]+" operand: expected bounded ASCII decimal"
 elif args[0]=="stage":msg="invalid stage operand: expected ASCII decimal 0..6"
 elif args[0]=="pack":msg="invalid pack operand: expected bounded ASCII bits"
 else:msg="invalid ski operand: incomplete, trailing or excessive-depth term"
 return (msg+"\n").encode("utf-8")
def main():
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64" and struct.calcsize("P")==8,"need native Linux x64 runner and caller")
 caller=Path(sys.executable).resolve(strict=True);need(os.path.samefile(caller,"/proc/self/exe"),"caller image differs");native_exe(caller)
 arch,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:3])
 tc=work/"toolchain";profile=stage(arch,tc)
 for n in ("blood","blood-dev"):
  p=tc/n;native_exe(p)

 source=work/"source";source.mkdir()
 for path,h in PINS.items():
  p=ROOT/path;need(sha(p)==h,"source hash differs: "+path)
  if path.startswith("blood/"):shutil.copyfile(p,source/p.name)
 for n in ("home","tmp","cache","cases"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"absolute native clang path required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 compiler=tc/"blood";native_exe(compiler);need(run([compiler,"--version"],env,source).strip()==profile["banner"],"compiler banner")
 run([compiler,"check","--offline"],env,source);run([compiler,"--frozen","check","--offline"],env,source)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",engine,mode,"--offline"],env,source);need("picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0" in t,"unexpected test census")
 exe=source/"rosetta";run([compiler,"--frozen","build","rosetta_compiler.main","--release","--offline","-o",exe],env,source);native_exe(exe);digest=sha(exe);run(["/usr/bin/readelf","-d",exe],env,source)
 good,bad=fixtures();ledger=hashlib.sha256();count=0
 def invoke(args):
  nonlocal count
  need(sha(exe)==digest,"exe drift before process")
  r=subprocess.run([str(exe),*args],cwd=work/"cases",env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
  count+=1;ledger.update(json.dumps([r.returncode,hashlib.sha256(r.stdout).hexdigest(),hashlib.sha256(r.stderr).hexdigest()],separators=(",",":")).encode()+b"\n");return r.returncode,r.stdout,r.stderr
 for args,want in good:
  rc,out,err=invoke(args);need(rc==0 and not err and out==(want+"\n").encode(),"exact positive oracle differs")
 for args in bad:
  rc,out,err=invoke(args);need(rc==2 and not out and err==expected_error(args) and b"PRIVATE_SENTINEL_NOT_DATA" not in err,"exact negative CLI diagnostic differs")
 need(count==42 and sha(exe)==digest and ledger.hexdigest()==MAC_OUTPUT_LEDGER and not any((work/"cases").iterdir()),"actual CLI output ledger or filesystem drift")
 for path,h in PINS.items():
  need(sha(ROOT/path)==h,"source drift")
  if path.startswith("blood/"):need(sha(source/Path(path).name)==h,"staged source drift")
 for path,expected in STAGE_PINS.items():need(sha(path)==expected,"stage or profile drift")
 for name,size,hv,ticks in profile["store_rows"]:
  p=tc/"std-store"/name;need(p.stat().st_size==size and sha(p)==hv and p.stat().st_mtime_ns==int(ticks),"standard-store drift")
 need(sha(compiler)==profile["members"]["blood"]["sha256"],"compiler drift")
 print(json.dumps(dict(scope="native Linux x64 optional XenoLink pure numeric/abstract-stage synthetic CLI only; no app/radio/network/hardware",positive_exact=23,negative_rc2=19,negative_exact=19,actual_process_calls=42,fixture_sha256=ORACLE,output_ledger_sha256=ledger.hexdigest(),matches_mac_output_ledger=True,exe_sha256=digest,compiler=profile["banner"],compiler_sha256=sha(compiler),store=profile["store_sha256"],archive=profile["archive_sha256"],observed_archive_profile_sha256=profile["profile_sha256"],archive_members=profile["member_count"],archive_files=profile["file_count"],archive_expanded_bytes=profile["expanded_bytes"],store_files=profile["store_files"],store_bytes=profile["store_bytes"],host="x86_64",caller_sha256=sha(caller),translated=False,suite_each=10,suite_runs=3,license_sha256=PINS["LICENSE"],release=False),sort_keys=True))
if __name__=="__main__":main()
