"""One branch-scoped, offline-after-seed Windows ARM64 Rosetta component proof."""
from __future__ import annotations
import hashlib,json,os,re,shutil,struct,subprocess,sys,tempfile,urllib.request,zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
PARENT="1ebffab3440514a17e83fcb120490f788ecc072c"
BASE="7283ac64064fc10dc6f73346b878d621d64ccbe3"
CANDIDATE="093804673a191609ccbaee33b9bb8773ba85f49f"
BRANCH="verify/xeno-native-arm64-028-r3"
WORKFLOW=".github/workflows/blood-native-arm64-proof.yml"
SCRIPT="tools/blood/components/native_arm64_proof.py"
TARGET="aarch64-pc-windows-msvc"
ARM=0xAA64
X64=0x8664
ARCHIVE_SHA="096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"
ARCHIVE_SIZE=129425723
COMPILER_SHA="e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911"
COMPILER_BANNER="blood 0.0.28 (#905363dd, store vintage #b6a0044a)"
URL="https://github.com/anomalyco/blood/releases/download/v0.0.28/blood-0.0.28-windows-x86_64.zip"
OUTPUT_AGGREGATE="8ef9aaa5600367ff5724018d9044c76dfebcebaf410390e944e809ac6a96e209"
SRC={
"package.blood":"e636680d7f2fb1961945bd134226bacc26d1f7680a311e7b6d509513d6b1cdf4",
"lib.blood":"469d109926bfcfb7344f62a8c6698d583b5febeaf95a9cc0113152d2c0f73ada",
"main.blood":"580892fe1b14d056dd5f5b2a0d12090f25b1fed6355299cdcfb7355b33522980"}
HELPERS={
"tools/blood/components/windows_component_gate.py":"30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9",
"tools/blood/components/windows_component_hooks.py":"f77fd8a60ffec95d46b12069e6adf142b1f194fdff3ffc9bf5b91ee842475bad",
"tools/blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
"tools/blood/windows/stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533",
"tools/blood/windows/pins-windows.json":"41c6a2003d03a1163a5f2e6205da4b59e06e11c8707cb06fa7eb224730b951bb",
"tools/blood/windows/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc"}
NOTICES={
"LICENSE":"b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
"THIRD-PARTY-NOTICES.md":"64e61d840d0c7d7ed629eccf392f2845a9e1ab32f03d3ea94bc3eb0575fc179d",
"UNICODE-LICENSE.txt":"e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96"}
PURE={"load-config-absent","load-config-older-than-CHPE-field","no-CHPE-pointer-in-declared-load-config"}
RUNTIME={"kernel32.dll","ntdll.dll","vcruntime140.dll","vcruntime140_1.dll","ucrtbase.dll",
"api-ms-win-core-synch-l1-2-0.dll","api-ms-win-crt-environment-l1-1-0.dll","api-ms-win-crt-heap-l1-1-0.dll",
"api-ms-win-crt-locale-l1-1-0.dll","api-ms-win-crt-math-l1-1-0.dll","api-ms-win-crt-runtime-l1-1-0.dll",
"api-ms-win-crt-stdio-l1-1-0.dll","api-ms-win-crt-string-l1-1-0.dll","api-ms-win-crt-convert-l1-1-0.dll"}
ALLOWED={"PATH","PATHEXT","SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","INCLUDE","LIB","LIBPATH","VSINSTALLDIR","VCINSTALLDIR","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion","UniversalCRTSdkDir","UCRTVersion","VSCMD_ARG_TGT_ARCH","VSCMD_ARG_HOST_ARCH"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def aggregate(rows):return sha(json.dumps([[x["rc"],x["stdout_sha256"],x["stderr_sha256"]] for x in rows],separators=(",",":")).encode("ascii"))
def native_int(v,n):return type(v) is int and v==n
def pure(im,digest):
    need(native_int(im["machine"],ARM) and im["format"]=="PE32+" and im["dll"] is False,"not an ARM64 EXE")
    need(im["hybrid_evidence"] in PURE and im["dynamic_reloc_table_present"] is False,"hybrid or dynamic relocation evidence")
    need(im["sha256"]==digest,"PE digest mismatch")
def observed_record(res,digest,out,err):
    im=res["image"];a=res["architecture"];pure(im,digest)
    need(res["actual_image_matches"] is True and res["process_executed"] is True,"actual child not executed/pinned")
    need(native_int(a["artifact_machine"],ARM) and native_int(a["host_machine"],ARM) and native_int(a["reported_process_machine"],0),"actual child/host not native ARM64")
    need(a["route"]=="windows-arm64-abi-observation-held" and a["native_arm64_qualified"] is False and a["execution_verified"] is False,"unexpected base observer scope")
    rc=res["rc"];need(type(rc) is int and 0<=rc<=0xffffffff,"invalid child status")
    return {"rc":rc,"stdout_sha256":sha(out),"stderr_sha256":sha(err),"image_sha256":digest,
            "artifact_machine":im["machine"],"host_machine":a["host_machine"],"process_machine":a["reported_process_machine"],"actual_image_matches":True,"process_executed":True}
def direct_imports(path):
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated PE field");return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);need(b[pe:pe+4]==b"PE\0\0","invalid PE")
    n=u(pe+6,2);sz=u(pe+20,2);o=pe+24
    need(u(o,2)==0x20b and sz>=112,"not PE32+")
    dirs=u(o+108,4);need(dirs*8<=sz-112,"PE directories out of range")
    t=o+sz;sec=[(u(t+40*i+12,4),u(t+40*i+20,4),u(t+40*i+16,4)) for i in range(n)]
    def at(rva,size):
        matches=[raw+rva-va for va,raw,count in sec if va<=rva and rva-va+size<=count]
        need(len(matches)==1,"unmapped/ambiguous PE RVA");x=matches[0];u(x,size) if size<=8 else need(x+size<=len(b),"truncated PE extent")
        return x
    def directory(i):return (u(o+112+8*i,4),u(o+116+8*i,4)) if i<dirs else (0,0)
    need(directory(13)==(0,0),"delay imports unsupported")
    rva,size=directory(1);need(rva>0 and size>=20 and size<=65536,"unexpected import directory")
    pos=at(rva,size);names=[];ended=False
    for off in range(pos,pos+size-19,20):
        if b[off:off+20]==b"\0"*20:ended=True;break
        name_rva=u(off+12,4);name_pos=at(name_rva,1);end=b.find(b"\0",name_pos,name_pos+256)
        need(end>name_pos,"bad PE import DLL name")
        name=b[name_pos:end].decode("ascii").lower();need(re.fullmatch(r"[a-z0-9_.-]+\.dll",name) is not None,"invalid DLL name")
        need(at(name_rva,end-name_pos+1)==name_pos,"unbacked import name")
        names.append(name)
    need(ended and names and len(set(names))==len(names),"unterminated or duplicate import entries")
    unexpected=[n for n in names if n not in RUNTIME and re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+\.dll",n) is None]
    need(not unexpected and "kernel32.dll" in names,"unexpected direct DLL imports: "+repr(unexpected))
    return sorted(names)

def llvm_printed_tokens(line):
    """LLVM22 Command::Print / sys::printArg: quoted args escape backslash, quote and dollar."""
    tokens=[];i=0
    while i<len(line):
        if line[i].isspace():i+=1;continue
        if line[i]=='"':
            i+=1;buf=[]
            while i<len(line) and line[i]!='"':
                if line[i]=='\\':
                    i+=1;need(i<len(line) and line[i] in ('"','\\','$'),"unexpected LLVM quoted escape")
                buf.append(line[i]);i+=1
            need(i<len(line) and line[i]=='"',"unterminated LLVM argument");i+=1
            need(i==len(line) or line[i].isspace(),"ambiguous LLVM token boundary")
            tokens.append("".join(buf));continue
        j=i
        while i<len(line) and not line[i].isspace(): i+=1
        tokens.append(line[j:i])
    return tokens
def dry_plan(raw,clang,lld):
    """Check actual executable and target switches, not incidental arm64 path spellings."""
    import ntpath
    need(len(raw)<=64*1024,"unexpectedly large Clang dry plan")
    def path(s):return ntpath.normcase(ntpath.normpath(str(s)))
    commands=[llvm_printed_tokens(line.strip()) for line in raw.decode("utf-8","strict").splitlines() if line.lstrip().startswith('"')]
    need(len(commands)==2 and all(commands),"expected exactly one cc1 and one link command")
    cc,link=commands
    need(ntpath.isabs(cc[0]) and path(cc[0])==path(clang) and cc.count("-cc1")==1,"wrong Clang cc1 executable")
    need(cc.count("-triple")==1 and cc.index("-triple")+1<len(cc),"missing/duplicate cc1 target")
    triple=cc[cc.index("-triple")+1]
    need(re.fullmatch(r"aarch64-pc-windows-msvc(?:[0-9]+(?:\.[0-9]+)*)?",triple,re.I) is not None,"cc1 target is not plain Windows AArch64 MSVC")
    # LLVM22 on Windows actually prints the absolute sibling without ".exe".
    # Admit exactly that spelling, never a PATH lookup or another executable.
    shown=link[0];want=str(lld)
    need(ntpath.isabs(shown) and ntpath.isabs(want) and ntpath.basename(want).lower()=="lld-link.exe","wrong lld-link absolute path")
    suffix=ntpath.splitext(shown)[1].lower()
    need(suffix in ("",".exe"),"wrong lld-link executable suffix")
    candidate=shown+".exe" if not suffix else shown
    need(path(candidate)==path(want),"wrong lld-link executable")
    if sys.platform=="win32":
        # The extensionless spelling is only accepted if it cannot denote a
        # different existing file. Check the actual known sibling on disk.
        need(bool(suffix) or not Path(shown).exists(),"ambiguous extensionless linker file")
        expected=Path(want).resolve(strict=True);resolved=Path(candidate).resolve(strict=True)
        need(expected.is_file() and resolved.is_file() and resolved.samefile(expected),"wrong resolved pinned linker file")
    machines=[s.lower() for s in link[1:] if re.match(r"^[-/]machine:",s,re.I)]
    need(len(machines)==1 and machines[0] in ("/machine:arm64","-machine:arm64"),"missing/ambiguous/non-native linker machine switch")
    return {"cc1_triple":triple,"linker_machine":"ARM64","linker_printed_token":shown,"resolved_lld_candidate":candidate,"actual_dry_plan_sha256":sha(raw),"commands":len(commands)}

def selftest():
    from copy import deepcopy
    im={"machine":ARM,"format":"PE32+","dll":False,"hybrid_evidence":"load-config-absent","dynamic_reloc_table_present":False,"sha256":"a"*64}
    x={"image":im,"architecture":{"artifact_machine":ARM,"host_machine":ARM,"reported_process_machine":0,"route":"windows-arm64-abi-observation-held","native_arm64_qualified":False,"execution_verified":False},"actual_image_matches":True,"process_executed":True,"rc":0}
    need(native_int(observed_record(x,"a"*64,b"",b"")["rc"],0),"valid modeled tuple rejected")
    mutations=[("image","machine",X64),("image","machine",0xA641),("image","machine",0xA64E),("image","hybrid_evidence","CHPE-metadata-present"),("image","dynamic_reloc_table_present",True),("image","sha256","b"*64),("image","dll",True),("architecture","host_machine",X64),("architecture","reported_process_machine",X64),("architecture","reported_process_machine",False),("architecture","native_arm64_qualified",True),("architecture","execution_verified",True),("architecture","artifact_machine",X64),(None,"process_executed",False),(None,"actual_image_matches",False),(None,"rc",False)]
    for key,field,value in mutations:
        y=deepcopy(x);(y if key is None else y[key])[field]=value
        try:observed_record(y,"a"*64,b"",b"")
        except RuntimeError:continue
        raise RuntimeError("invalid modeled receipt accepted: "+field)
    print("PASS modeled tuple admission only: 1 valid, "+str(len(mutations))+" rejected; no Windows execution",flush=True)

def run(args,cwd,env,timeout=180):
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,timeout=timeout)
def checked(args,cwd,env,label,timeout=180):
    r=run(args,cwd,env,timeout)
    if r.returncode!=0:
        print("FAIL",label,"exit",r.returncode,(r.stdout+r.stderr)[-12000:].decode("utf-8","replace"),flush=True)
        raise RuntimeError(label+" exit "+str(r.returncode))
    return r
def git(*args):
    r=subprocess.run(["git","-C",str(ROOT),*args],capture_output=True,check=True)
    return r.stdout.decode("ascii").strip()
def raw_pins():
    for n,h in HELPERS.items():need(hashfile(ROOT/n)==h,"proof helper pin mismatch "+n)
    for n,h in SRC.items():need(hashfile(ROOT/"blood/rosetta_core"/n)==h,"exact source pin mismatch "+n)
    raw=(ROOT/"LICENSE").read_bytes()
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="48b44a14480aab38316f4bf98671e0b6c18b400d","project license blob changed")
    need(git("rev-parse","HEAD:src/rosetta_compiler.rs")=="23ccec4dfb5872607d032f3675217490ee27fd4b","current Rust reference changed")
def fresh_env(tmp):
    allowed={s.upper() for s in ALLOWED}
    env={k:v for k,v in os.environ.items() if k.upper() in allowed}
    home=tmp/"home";cache=tmp/"cache";scratch=tmp/"tmp"
    for p in (home,home/"local",home/"roaming",cache,scratch):p.mkdir()
    env.update(HOME=str(home),USERPROFILE=str(home),LOCALAPPDATA=str(home/"local"),APPDATA=str(home/"roaming"),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),BLOOD_CACHE_DIR=str(cache),BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",BLOOD_CPU="generic",BLOOD_JOBS="2")
    return env
def env_value(env,name,default=""):
    matches=[v for k,v in env.items() if k.upper()==name.upper()]
    need(len(matches)<=1,"duplicate case-insensitive environment key")
    return matches[0] if matches else default
def product_env(env):
    allowed={s.upper() for s in ("SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","PATHEXT","TEMP","TMP")}
    e={k:v for k,v in env.items() if k.upper() in allowed}
    root=env_value(env,"SystemRoot");need(bool(root),"SystemRoot unavailable")
    e["PATH"]=str(Path(root)/"System32")+os.pathsep+root
    return e
def obtain_seed(path):
    class HTTPSOnly(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            need(newurl.startswith("https://"),"non-HTTPS seed redirect")
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    req=urllib.request.Request(URL,headers={"User-Agent":"Xeno-isolated-Blood-native-target-proof"})
    h=hashlib.sha256();count=0
    with urllib.request.build_opener(HTTPSOnly).open(req,timeout=90) as r,path.open("xb") as f:
        while True:
            b=r.read(1024*1024)
            if not b:break
            count+=len(b);need(count<=ARCHIVE_SIZE,"archive exceeds pinned byte count");h.update(b);f.write(b)
    need(count==ARCHIVE_SIZE and h.hexdigest()==ARCHIVE_SHA,"official archive identity differs")
def fixture_run(product,observer,inspect,fixtures,env,cwd):
    psha=hashfile(product);pure(inspect(product),psha);rows=[]
    valid,invalid=fixtures();need(len(valid)==23 and len(invalid)==19,"fixture count differs")
    for args,value in valid:
        r,out,err=observer(product,list(args),cwd,env,ARM,ARM,timeout=10)
        row=observed_record(r,psha,out,err)
        need(row["rc"]==0 and not err and out in ((value+"\n").encode(),(value+"\r\n").encode()),"valid native ARM64 oracle mismatch")
        rows.append(row)
    for args in invalid:
        r,out,err=observer(product,list(args),cwd,env,ARM,ARM,timeout=10)
        row=observed_record(r,psha,out,err)
        need(row["rc"]==2 and not out and bool(err) and b"PRIVATE_SENTINEL_NOT_DATA" not in err,"invalid native ARM64 contract mismatch")
        rows.append(row)
    need(len(rows)==42 and hashfile(product)==psha,"actual output count or image changed")
    agg=aggregate(rows)
    print("NATIVE_ARM64_ACTUAL",len(valid),len(invalid),psha,agg,flush=True)
    need(agg==OUTPUT_AGGREGATE,"native ARM64 raw stdout/stderr byte aggregate differs from both x64 hosts")
    return rows
def build_packet(packet,folder):
    entries={p.name:p.read_bytes() for p in folder.iterdir() if p.is_file()}
    need(len(entries)==7 and set(entries)=={"rosetta_core-windows-arm64.exe","LICENSE","BLOOD-LICENSE.txt","BLOOD-THIRD-PARTY-NOTICES.md","BLOOD-UNICODE-LICENSE.txt","README.txt","build-receipt.json"},"package membership mismatch")
    sums="".join(sha(b)+"  "+n+"\n" for n,b in sorted(entries.items())).encode("ascii");entries["SHA256SUMS.txt"]=sums
    with zipfile.ZipFile(packet,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(entries.items()):
            zi=zipfile.ZipInfo(n,date_time=(2026,12,30,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;zi.external_attr=0o100644<<16
            z.writestr(zi,b)
    return entries
def main():
    global STATUS
    need(sys.platform=="win32" and struct.calcsize("P")==8 and sys.version_info>=(3,12) and sys.flags.optimize==0,"requires Windows Python 3.12+ 64-bit unoptimized")
    need(os.environ.get("GITHUB_REPOSITORY")=="JukeNews/XenoLink-Observatory" and os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("RUNNER_ARCH")=="ARM64","wrong exact standard Windows ARM proof route")
    head=git("rev-parse","HEAD");need(head==os.environ["GITHUB_SHA"] and git("rev-parse","HEAD^")==PARENT,"unexpected proof branch parent/head")
    need(set(git("diff","--name-only",PARENT,head).splitlines())=={WORKFLOW,SCRIPT},"unexpected proof branch change")
    raw_pins()
    sys.path.insert(0,str(ROOT/"tools/blood/windows"));sys.path.insert(0,str(ROOT/"tools/blood/components"))
    from pe_probe import inspect,query_process
    from win_observe import run_observed
    from stage_archive import stage
    from windows_component_gate import xeno_fixtures
    selftest()
    pre=query_process();need(native_int(pre["host_machine"],ARM),"runner actual host is not ARM64")
    temp=Path(os.environ["RUNNER_TEMP"]);need(shutil.disk_usage(temp).free>=2*1024**3,"insufficient free storage")
    import ctypes
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_=[("length",ctypes.c_uint32),("load",ctypes.c_uint32)]+[(n,ctypes.c_uint64) for n in ("totalPhys","availPhys","totalPageFile","availPageFile","totalVirtual","availVirtual","availExtendedVirtual")]
    ms=MEMORYSTATUSEX();ms.length=ctypes.sizeof(ms);f=ctypes.WinDLL("kernel32.dll",use_last_error=True).GlobalMemoryStatusEx;f.argtypes=[ctypes.POINTER(MEMORYSTATUSEX)];f.restype=ctypes.c_int
    need(f(ctypes.byref(ms)) and ms.availPhys>=4*1024**3,"insufficient actual free physical memory")
    need(os.environ.get("VSCMD_ARG_TGT_ARCH","").lower()=="arm64" and os.environ.get("VSCMD_ARG_HOST_ARCH","").lower()=="arm64","ARM64 developer environment unavailable")
    libs=("msvcrt.lib","ucrt.lib","vcruntime.lib","legacy_stdio_definitions.lib","kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib")
    vc_value=env_value(os.environ,"VCToolsInstallDir");sdk_value=env_value(os.environ,"WindowsSdkDir");sdk_ver=env_value(os.environ,"WindowsSDKVersion")
    need(bool(vc_value and sdk_value and sdk_ver),"ARM64 MSVC/Windows SDK paths/version missing")
    vc_root=Path(vc_value).resolve(strict=True);sdk_root=Path(sdk_value).resolve(strict=True)
    need(vc_root.is_dir() and sdk_root.is_dir(),"MSVC/SDK roots unavailable")
    lib_dirs=[Path(x.strip('"')).resolve() for x in os.environ.get("LIB","").split(os.pathsep) if x.strip('"')]
    for n in libs:
        need(any(p.name.lower()=="arm64" and (p.is_relative_to(vc_root) or p.is_relative_to(sdk_root)) and (p/n).is_file() for p in lib_dirs),"missing matching ARM64 SDK/CRT library: "+n)
    clang_s=shutil.which("clang.exe");need(bool(clang_s),"preinstalled Clang unavailable")
    clang=Path(clang_s).resolve();lld=clang.with_name("lld-link.exe");need(lld.is_file(),"matching sibling lld-link absent")
    final=temp/"native-arm64-xeno-qualified";need(not final.exists(),"output directory already exists")
    with tempfile.TemporaryDirectory(prefix="xeno arm native ",dir=temp) as td:
        tmp=Path(td);env=fresh_env(tmp);env["PATH"]=str(clang.parent)+os.pathsep+env["PATH"];env["BLOOD_CC"]=str(clang)
        c=checked([clang,"--version"],tmp,env,"Clang version");l=checked([lld,"--version"],tmp,env,"lld-link version")
        ver=(c.stdout+c.stderr).decode("utf-8","replace");lver=(l.stdout+l.stderr).decode("utf-8","replace")
        need(re.search(r"clang version (?:1[6-9]|[2-9][0-9])\.",ver,re.I) is not None,"Clang below 16")
        tool={"clang_sha256":hashfile(clang),"clang_version":ver.strip(),"lld_sha256":hashfile(lld),"lld_version":lver.strip(),"vs_target":"arm64","sdk_version":env_value(env,"WindowsSDKVersion"),"msvc_version":Path(env_value(env,"VCToolsInstallDir")).name}
        print("PREINSTALLED_TOOLCHAIN",json.dumps(tool,sort_keys=True),flush=True)
        STATUS["stage"]="native-toolchain-preflight";save_status(STATUS)
        source=tmp/"preflight.c";source.write_bytes(b"int main(void){return 0;}\n");cbin=tmp/"preflight.exe"
        flags=[clang,"--target="+TARGET,"-fuse-ld=lld","-fms-runtime-lib=dll","-Wl,/machine:ARM64","-Wl,/NODEFAULTLIB:libcmt",source,"-o",cbin]
        dry=checked([*flags,"-###"],tmp,env,"Clang native target plan");raw=dry.stdout+dry.stderr
        print("CLANG_DRY_PLAN",raw[:65536].decode("utf-8","replace"),flush=True)
        plan=dry_plan(raw,clang,lld);need(hashfile(lld)==tool["lld_sha256"],"pinned linker bytes changed after dry plan");tool["dry_plan"]=plan
        checked(flags,tmp,env,"C ARM64 compile/link")
        ps=hashfile(cbin);pure(inspect(cbin),ps);ci=direct_imports(cbin)
        pe=product_env(env)
        r,out,err=run_observed(cbin,[],tmp,pe,ARM,ARM,timeout=10);cr=observed_record(r,ps,out,err)
        need(cr["rc"]==0 and not out and not err,"actual native C preflight failed")
        STATUS.update(stage="official-x64-seed",native_c_preflight=cr);save_status(STATUS)
        archive=tmp/"blood-0.0.28-windows-x86_64.zip";obtain_seed(archive)
        rt=tmp/"official";stage_info=stage(archive,rt,"0.0.28")
        blood=rt/"bin/blood.exe";need(hashfile(blood)==COMPILER_SHA and inspect(blood)["machine"]==X64,"official emulated seed mismatch")
        env["BLOOD_STD_STORE"]=str(rt/"share/blood/std-store")
        sr,so,se=run_observed(blood,["--version"],tmp,env,ARM,X64,timeout=10)
        a=sr["architecture"];need(sr["actual_image_matches"] is True and sr["process_executed"] is True and sr["image"]["sha256"]==COMPILER_SHA and native_int(a["artifact_machine"],X64) and native_int(a["host_machine"],ARM) and a["route"]=="windows-x64-on-arm64-compatibility" and native_int(sr["rc"],0) and not se and so.decode().strip()==COMPILER_BANNER,"actual x64 compiler seed identity differs")
        STATUS.update(stage="component-compiler-gates",seed_architecture=a,seed_sha256=COMPILER_SHA);save_status(STATUS)
        pkg=tmp/"source";pkg.mkdir()
        for n,h in SRC.items():
            b=(ROOT/"blood/rosetta_core"/n).read_bytes();need(sha(b)==h,"input source bytes changed");(pkg/n).write_bytes(b)
        commands=[(["check","--offline"],"ok: check"),(["--frozen","check","--offline"],"ok: check"),(["--frozen","test","--engine","vm","--dev","--offline"],"ok listed=0 picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0")]
        gates=[]
        for args,want in commands:
            rc=checked([blood,*args],pkg,env," ".join(args));need((rc.stdout+rc.stderr).decode().strip()==want,"compiler gate summary mismatch");gates.append({"args":args,"summary":want})
        STATUS["stage"]="arm64-component-link";save_status(STATUS)
        product=tmp/"rosetta_core-windows-arm64.exe"
        checked([blood,"--frozen","build","rosetta_compiler.main","--target",TARGET,"--release","--offline","-o",product],pkg,env,"ARM64 product build",timeout=300)
        image=inspect(product);p_sha=hashfile(product);pure(image,p_sha);imports=direct_imports(product)
        STATUS["stage"]="actual-arm64-product-fixtures";save_status(STATUS)
        rows=fixture_run(product,run_observed,inspect,xeno_fixtures,pe,tmp)
        for n,h in SRC.items():need(hashfile(pkg/n)==h,"compiler changed staged source")
        raw_pins();need(hashfile(blood)==COMPILER_SHA and hashfile(clang)==tool["clang_sha256"] and hashfile(lld)==tool["lld_sha256"],"compiler/tool bytes changed")
        pdir=tmp/"package";pdir.mkdir();shutil.copy2(product,pdir/product.name);shutil.copy2(ROOT/"LICENSE",pdir/"LICENSE")
        for n,h in NOTICES.items():
            b=(rt/n).read_bytes();need(sha(b)==h,"notice changed");(pdir/("BLOOD-"+("LICENSE.txt" if n=="LICENSE" else n))).write_bytes(b)
        readme=("Experimental standalone Windows ARM64 Rosetta CLI, Blood 0.0.28, current v0.6.5 source overlay only.\n"
                "Run in PowerShell: .\\rosetta_core-windows-arm64.exe stage 0\nExpected: Idle -> Presence legal=true\n"
                "Native ARM64 Windows 11 only, not x64 compatibility nor ARM64EC. Tested on hosted ARM64, not every PC or clean install.\n"
                "May need compatible Microsoft Visual C++ v14 ARM64 Runtime and Universal CRT if absent. No installer, compiler, external assets or full Observatory app included. Unsigned experimental component. Preserve license and notices.\n"
                "Source: https://github.com/JukeNews/XenoLink-Observatory/commit/"+head+"\nCI: https://github.com/JukeNews/XenoLink-Observatory/actions/runs/"+os.environ["GITHUB_RUN_ID"]+"\n")
        (pdir/"README.txt").write_bytes(readme.encode("utf-8"))
        receipt={"scope":"Native Windows ARM64 standalone Rosetta CLI only; x64 emulated compiler seed, no native compiler/app claim","head":head,"source_base":BASE,"source_commit":CANDIDATE,"source_sha256":SRC,"target":TARGET,"run_id":os.environ["GITHUB_RUN_ID"],"official_archive_sha256":ARCHIVE_SHA,"seed_banner":COMPILER_BANNER,"seed_sha256":COMPILER_SHA,"seed_architecture":a,"restored_std_proofs":stage_info["proof_files_restored"],"native_c_preflight":cr,"native_c_preflight_imports":ci,"toolchain":tool,"compiler_gates":gates,"image":image,"direct_import_dlls":imports,"delay_imports":False,"actual_native_processes":42,"actual_process_receipts":rows,"raw_output_aggregate":aggregate(rows),"native_arm64_execution_verified_for_component":True,"file_sha256":{p.name:hashfile(p) for p in sorted(pdir.iterdir())}}
        (pdir/"build-receipt.json").write_bytes(canonical(receipt))
        STATUS["stage"]="exact-extracted-zip-native-rerun";save_status(STATUS)
        packet=tmp/"Xeno-v065-Rosetta-Blood-028-Windows-native-ARM64-RC.zip"
        entries=build_packet(packet,pdir);repack=tmp/"extracted";repack.mkdir()
        with zipfile.ZipFile(packet) as z:
            need(z.testzip() is None and len(z.namelist())==len(entries) and set(z.namelist())==set(entries),"package membership/CRC mismatch")
            for n,b in entries.items():need(z.read(n)==b,"package member changed");(repack/n).write_bytes(b)
        rex=repack/product.name;need(hashfile(rex)==p_sha,"extracted executable differs")
        second=fixture_run(rex,run_observed,inspect,xeno_fixtures,pe,repack)
        need(second==rows and hashfile(rex)==p_sha,"extracted native product receipts differ")
        ext={"scope":receipt["scope"],"head":head,"run_id":os.environ["GITHUB_RUN_ID"],"archive":packet.name,"archive_bytes":packet.stat().st_size,"archive_sha256":hashfile(packet),"product_sha256":p_sha,"members":{n:sha(b) for n,b in sorted(entries.items())},"extracted_actual_processes":42,"raw_output_aggregate":aggregate(second),"actual_process_receipts":second,"native_arm64_execution_verified_for_component":True,"no_native_compiler_or_application_claim":True}
        final.mkdir();shutil.copy2(packet,final/packet.name);(final/"extracted-proof.json").write_bytes(canonical(ext))
        need(hashfile(final/packet.name)==ext["archive_sha256"],"final archive changed")
        STATUS.update(stage="complete",native_arm64_execution_verified_for_component=True,actual_processes=84,archive_sha256=ext["archive_sha256"],product_sha256=p_sha,aggregate=aggregate(second));save_status(STATUS)
        print("QUALIFIED_NATIVE_ARM64_COMPONENT",json.dumps({k:STATUS[k] for k in ("actual_processes","archive_sha256","product_sha256","aggregate")},sort_keys=True),flush=True)
def save_status(status):
    if sys.platform=="win32" and "RUNNER_TEMP" in os.environ:
        p=Path(os.environ["RUNNER_TEMP"])/"native-arm64-xeno-diagnostic.json";p.write_bytes(canonical(status))
STATUS={"stage":"entry","native_arm64_execution_verified_for_component":False}
if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:selftest()
    else:
        try:main()
        except Exception as e:
            STATUS.update(native_arm64_execution_verified_for_component=False,error_type=type(e).__name__,error=str(e)[:2000])
            save_status(STATUS);raise
