"""Native macOS ARM64 Rust CLI package dry-run only: synthetic offline commands."""
import hashlib,io,json,os,platform,re,subprocess,sys,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
VERSION="0.6.5"
BASE="1d1ddefefa1655c2419a799130ef6d3e205b30d8"
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(argv,env,cwd,timeout=60):
 return subprocess.run([str(i) for i in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
def arm(exe):
 r=run(["/usr/bin/lipo","-archs",exe],os.environ.copy(),exe.parent)
 need(r.returncode==0 and r.stdout.strip()==b"arm64","not thin native ARM64 Mach-O")
def main():
 need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","requires native ARM64")
 tr=run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],os.environ.copy(),ROOT)
 need(tr.returncode==0 and tr.stdout.strip() in (b"",b"0"),"unexpected translation")
 exe=Path(sys.argv[1]).resolve(strict=True);work=Path(sys.argv[2]).resolve(strict=True);arm(exe)
 need(re.search(r'^version = "0\.6\.5"$',(ROOT/"Cargo.toml").read_text(),re.M),"unexpected product version")
 inputs={"xenolink":exe.read_bytes(),"README.md":(ROOT/"README.md").read_bytes(),"LICENSE":(ROOT/"LICENSE").read_bytes(),"update_check.py":(ROOT/"update_check.py").read_bytes(),"MAC-CLI-SCOPE.txt":b"Private test-only native macOS ARM64 Rust CLI dry-run. No desktop bundle, live hardware/network flows, or Aegis OS-confinement qualification. Do not execute untrusted payloads. No release."}
 manifest={"scope":"experimental Rust CLI only; no release","source":BASE,"platform":"macos-arm64","version":VERSION,"members":{n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(inputs.items())}}
 files={**inputs,"MANIFEST.json":(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()}
 archive=work/"xenolink-cli-macos-arm64-test.tar.gz"
 with archive.open("xb") as dst:
  with tarfile.open(fileobj=dst,mode="w:gz") as tf:
   for n,b in sorted(files.items()):
    info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o755 if n=="xenolink" else 0o644;info.mtime=0;tf.addfile(info,io.BytesIO(b))
 extracted=work/"extracted test Ñ 車";extracted.mkdir()
 with tarfile.open(archive,"r:gz") as tf:
  rows=tf.getmembers();need(len(rows)==len(files) and {r.name for r in rows}==set(files) and all(r.isfile() for r in rows),"package inventory mismatch")
  for row in rows:
   stream=tf.extractfile(row);need(stream is not None,"missing member");data=stream.read()
   need(data==files[row.name] and row.size==len(data),"package byte mismatch")
   p=extracted/row.name
   with p.open("xb") as f:f.write(data)
   os.chmod(p,row.mode)
 product=extracted/"xenolink";arm(product);need(os.access(product,os.X_OK),"lost execute permission")
 for n,b in inputs.items():need(sha((extracted/n).read_bytes())==manifest["members"][n]["sha256"],"extract checksum")
 for n in ("home","tmp","observatory"):(work/n).mkdir()
 env={"PATH":"/usr/bin:/bin:/usr/sbin","HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"XENOLINK_DATA_DIR":str(work/"observatory")}
 cases=[
 (["--help"],0,b"XenoLink v0.6.5 CLI",b""),
 (["seti-scan","--simulate","--inject-test"],0,b"[SETI-SCAN SIMULATION]",b""),
 (["field-watch","--simulate"],0,b"[FIELD-WATCH SIMULATION]",b""),
 (["entropy-epoch","--mode","sim","--trials","10","--epochs","1"],0,b"[ENTROPY-EPOCH SIMULATION]",b""),
 (["null-manifold","--simulate"],0,b"[CONJECTURE 1 SIMULATION:",b""),
 (["entangled-litmus","--simulate"],0,b"[CONJECTURE 2 SIMULATION:",b""),
 (["unitary-veto","--simulate"],0,b"[CONJECTURE 3 SIMULATION:",b""),
 (["neuro-loop","--simulate"],0,b"[CONJECTURE 5 SIMULATION:",b""),
 (["seti-scan"],1,b"",b"No live input supplied."),
 (["field-watch"],1,b"",b"No live input supplied."),
 (["null-manifold"],1,b"",b"No CSV supplied."),
 (["unknown-test-command"],1,b"Usage:",b"Unknown subcommand"),
 ]
 evidence=[]
 for args,rc,out,err in cases:
  r=run([product,*args],env,extracted)
  need(r.returncode==rc and (not out or out in r.stdout) and (not err or err in r.stderr),"CLI test failed: "+repr(args))
  if rc==0:need(not r.stderr,"unexpected success stderr")
  if rc==1 and not out:need(not r.stdout,"missing-input command emitted output")
  evidence.append({"args":args,"rc":rc,"stdout_sha256":sha(r.stdout),"stderr_sha256":sha(r.stderr)})
 need(not any((work/"observatory").iterdir()),"unexpected observation output")
 need(sha(product.read_bytes())==sha(inputs["xenolink"]),"extracted binary changed")
 print(json.dumps({"scope":"native macOS ARM64 Rust CLI synthetic only; no Aegis/GUI/live/network qualification","source":BASE,"version":VERSION,"binary_sha256":sha(inputs["xenolink"]),"archive_sha256":sha(archive.read_bytes()),"archive_bytes":archive.stat().st_size,"package_members":len(files),"cases":evidence,"release":False},sort_keys=True))
 print("RUST_CLI_PACKAGE 12/12 synthetic/negative extraction cases passed")
if __name__=="__main__":main()
