"""Offline fixture provisioning, real enclave keys and mTLS, no Approval signing."""
import hashlib, json, os, re, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True
from pathlib import Path

root = Path(__file__).resolve().parents[2]
os.chdir(root)
tools = root / "scripts/signer-acceptance"


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sign(p, suffix):
    run("codesign", "-f", "-s", "-", "--identifier", "org.anb.alice." + suffix,
        "--options", "runtime", "--timestamp=none", p)
    run("codesign", "--verify", "--strict", p)
    info = run("codesign", "-dv", "--verbose=3", p, capture_output=True).stderr.decode()
    cd = re.search(r"^CDHash=(\w+)", info, re.M)[1]
    print(p.name, "sha256", digest(p), "CDHash", cd, flush=True)
    return cd


def build_cli(d, name):
    cli = d / name
    inputs = {str(root / "internal/signeripc/install.go"): str(d / "install.go")}
    if name == "B":
        src = root / "cmd/alice/v4.go"
        changed = src.read_text().replace("Select an environment", "Choose an environment")
        assert changed != src.read_text()
        (d / "v4.go").write_text(changed)
        inputs[str(src)] = str(d / "v4.go")
    overlay = d / "cli.json"
    overlay.write_text(json.dumps({"Replace": inputs}))
    run("go", "build", "-trimpath", "-buildvcs=false", "-overlay", overlay, "-o", cli,
        "./cmd/alice", env=dict(os.environ, CGO_ENABLED="0"))
    cd = sign(cli, "cli")
    if name == "A":
        (d / "first").write_text(cd)
    else:
        assert digest(cli) != digest(d / "A") and cd != (d / "first").read_text()


def build_signer(d, kc):
    # Only the private fixture directory is trusted in this disposable build.
    paths = (root / "internal/signeripc/install.go").read_text()
    paths = paths.replace('"/Library/AnB"', json.dumps(str(d)))
    paths = paths.replace("const owner = 0", f"const owner = {os.getuid()}")
    paths = paths.replace(".Gid != 0", f".Gid != {os.getgid()}")
    paths = paths.replace("seen[p] = true", "seen[p] = true; if p==Base{break}")
    assert "/Library/AnB" not in paths
    (d / "install.go").write_text(paths)
    main = root / "cmd/alice-signer/main.go"
    marker = 'if len(os.Args) > 2 && os.Args[1] == "enroll"'
    assert marker in main.read_text()
    (d / "main.go").write_text(main.read_text().replace(marker,
        'if len(os.Args)==2 && os.Args[1]=="fixture"{ fixture();return };'+marker))
    hw = root / "internal/hardware/cryptokit.go"
    (d / "hw.go").write_text(hw.read_text()+"""
func FixturePair()(*Device,string,error){
 d,b,e:=newCryptoKit(approval.TouchID);defer clear(b);if e!=nil{return nil,"",e}
 pin:=access.Digest(b)
 _,e=protectedState(pin,b)
 return d,pin,e
}
""")
    inputs = {str(root / "internal/signeripc/install.go"): str(d/"install.go"),
              str(main): str(d/"main.go"), str(hw): str(d/"hw.go"),
              str(main.parent/"fixture.go"): str(tools/"fixture.go.in")}
    overlay = d / "signer.json"
    overlay.write_text(json.dumps({"Replace": inputs}))
    swift = root / "internal/hardware/swift"
    local = (swift/"LocalStorage.swift").read_text()
    local = local.replace("SecKeychainCopyDefault(&keychain)",f'SecKeychainOpen("{kc}", &keychain)')
    assert "SecKeychainCopyDefault" not in local and str(kc) in local
    (d/"LocalStorage.swift").write_text(local)
    sources = [p for p in swift.glob("*.swift") if p.name!="LocalStorage.swift"]
    run("xcrun","swiftc","-suppress-warnings","-D","ANB_LOCAL_ACL","-parse-as-library",
        "-O","-whole-module-optimization","-emit-object","-module-name","AnBEnclave",
        *sources,d/"LocalStorage.swift","-o",d/"enclave.o")
    lib = Path(run("xcrun","--find","swiftc",capture_output=True,text=True).stdout.strip()).parent.parent/"lib/swift/macosx"
    flags = f"-buildid= -linkmode external '-extldflags={d}/enclave.o -L/usr/lib/swift -L{lib}'"
    s = d/"bin/alice-signer"
    s.parent.mkdir(mode=0o755)
    run("go","build","-trimpath","-buildvcs=false","-overlay",overlay,"-tags","anb_cryptokit",
        "-ldflags",flags,"-o",s,"./cmd/alice-signer")
    s.chmod(0o755)
    sign(s,"signer")
    (d/"alice-signer.sha256").write_text(digest(s)+"\n")
    return s


def installation(d):
    # Keep the install logic and manifest changes. Substitute only the
    # installation root and ownership for a disposable unprivileged run.
    for name in ["alice","install.sh"]:
        src=(root/"scripts"/name).read_text()
        src=src.replace("/Library/AnB",str(d)).replace("in / /Library ","in ")
        src=src.replace("$EUID == 0",f"$EUID == {os.getuid()}")
        src=src.replace('stat -f %u "$1") == 0',f'stat -f %u "$1") == {os.getuid()}')
        src=src.replace("-o root -g wheel ","")
        assert "/Library" not in src and "-o root" not in src
        (d/name).write_text(src)
        (d/name).chmod(0o755)
    run(d/"install.sh","launcher-init",d/"alice",digest(d/"alice"))
    run(d/"install.sh","cli",d/"A",digest(d/"A"))
    run(d/"bin/alice","doctor","--installation")


def check(d):
    kc=d/"test.keychain"
    s=build_signer(d,kc)
    build_cli(d,"A")
    import negative
    negative.check(d)
    installation(d)
    run("xcrun","swiftc","-suppress-warnings",tools/"keychain.swift","-o",d/"kc")
    run(d/"kc",kc,"create")
    try:
        run(s,"fixture")
        print("fixture initialization 1",flush=True)
        run(d/"kc",kc,"count")
        cfg=d/"config"
        cfg.mkdir(mode=0o700)
        env=dict(os.environ,DOCKER_CONFIG=str(cfg),DOCKER_HOST="unix://"+str(Path.home()/".orbstack/run/docker.sock"),
                 ANB_TEST_IMAGE=os.environ["ANB_TEST_IMAGE"],
                 ANB_SPLIT_FIXTURE=str(d))
        env.pop("DOCKER_CONTEXT",None)
        run("go","test","-count=1","-v","-tags","anb_docker_test","-run","^TestSplitDocker$","./internal/access",env=env)
        run(d/"kc",kc,"count")
        for cmd in [[s,"version"],[d/"A","version"]]:
            start=time.monotonic()
            for _ in range(10):
                run(*cmd,stdout=subprocess.DEVNULL)
            print(cmd[0].name,"startup mean ms",round((time.monotonic()-start)*100,2))
    finally:
        run(d/"kc",kc,"delete")


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="B":
        d=Path(sys.argv[2])
        assert d.parent==Path("/private/tmp") and d.name.startswith("anb-split-")
        build_cli(d,"B")
    else:
        with tempfile.TemporaryDirectory(dir="/private/tmp",prefix="anb-split-") as tmp:
            check(Path(tmp))
