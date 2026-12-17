"""Disposable end-to-end restore. Supply the source checkout and pinned v5.0.1 fixture release."""

import hashlib, os, sys, json, subprocess as sp, tempfile, tarfile, re
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
pkg = Path(sys.argv[2]).resolve()
cmd = Path(__file__).resolve().with_name("anb-restore.command")
fixture = r"""package main
import("testing";"os";"path/filepath";"encoding/pem";"crypto/x509";"crypto/ecdsa";"crypto/elliptic";"crypto/rand";"fmt";"github.com/kaka-milan-22/AnB/v5/internal/access")
func TestDisasterFixture(t *testing.T){
 f:=fixture(t)
 cert,_:=pem.Decode(f["operator"]["client.crt"])
 leaf,e:=x509.ParseCertificate(cert.Bytes);must(t,e)
 k,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);must(t,e)
 pub,e:=k.PublicKey.Bytes();must(t,e)
 p:=[]byte(fmt.Sprintf(`{"version":401,"revision":7,"default":"deny","identities":{"operator":{"role":"operator","sha256":"%s","spki_sha256":"%s","approval_key":"%x","rate_limit":60}},"executors":{},"revoked":[]}`,access.Digest(leaf.Raw),access.Digest(leaf.RawSubjectPublicKeyInfo),pub))
 f["bob"]["policy.json"]=p;f["bob"]["policy.sha256"]=[]byte(access.Digest(p))
 d:=os.Getenv("ANB_DR_FIXTURE")
 must(t,os.WriteFile(filepath.Join(d,"test-policy"),p,0600))
 next,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);must(t,e)
 point,e:=next.PublicKey.Bytes();must(t,e)
 must(t,os.WriteFile(filepath.Join(d,"point"),point,0600))
 must(t,os.WriteFile(filepath.Join(d,"checkpoint"),[]byte(access.Digest(p)),0600))
 for n,s:=range f{file,e:=os.Create(filepath.Join(d,n+".tar"));must(t,e);must(t,pack(file,n,s));must(t,file.Close())}
}"""


def run(*a, **kw):
    return sp.run(a, check=True, **kw)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="anb-dr-fixture-") as td:
    d = Path(td)
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANB_")}
    env.update(
        ANB_DR_FIXTURE=td,
        ANB_AGE_IDENTITY=str(d / "primary"),
        ANB_OFFLINE_AGE_IDENTITY=str(d / "other"),
        RCLONE_CONFIG=str(d / "empty.conf"),
        DOCKER_HOST="unix://" + str(Path.home() / ".orbstack/run/docker.sock"),
    )
    (d / "empty.conf").touch()
    (d / "fixture.go").write_text(fixture)
    src = repo / "scripts/backup/main_test.go"
    (d / "fixture_test.go").write_text(
        src.read_text().replace("test-operator", "operator")
    )
    (d / "overlay").write_text(
        json.dumps(
            {
                "Replace": {
                    str(src): str(d / "fixture_test.go"),
                    str(repo / "scripts/backup/dr_test.go"): str(d / "fixture.go"),
                }
            }
        )
    )
    run(
        "go",
        "test",
        "-overlay",
        d / "overlay",
        "-count=1",
        "-run",
        "^TestDisasterFixture$",
        "./scripts/backup",
        cwd=repo,
        env=env,
    )

    def pair(n):
        run("age-keygen", "-pq", "-o", d / n, stderr=sp.DEVNULL)
        return sp.check_output(["age-keygen", "-y", d / n]).decode().strip()

    a, b = pair("primary"), pair("other")

    def seal(src, dest, key):
        run("age", "-r", key, "-o", dest, src)

    (d / "offline").mkdir()
    (d / "dummy").write_text("fixture")
    fp = json.loads((d / "test-policy").read_bytes())["identities"]["operator"]["sha256"]
    (d / "deployment").write_text("0" * 64 + " sha256:344f9afa22903f6d8ca1547f51655ec3e3c664cb07c4e018c2b103f296843b3b " + fp + " 7\n")
    with tarfile.open(d / "deploy.tar", "w") as t:
        t.add(d / "deployment", arcname="deployment")
    names = [
        "anb-401-bob-20260101T000000Z-123456789abc.tar.age",
        "anb-401-operator.tar.age",
        "offline/anb-401-offline.tar.age",
        "anb-bob-prod.log.age",
        "deployment.tar.age",
        "bob-image.tar.age",
    ]
    for name, src in zip(
        names, ["bob.tar", "operator.tar", "offline.tar", "dummy", "deploy.tar", "dummy"]
    ):
        seal(d / src, d / name, b if src == "offline.tar" else a)
    (d / "SHA256SUMS").write_text("".join(sha(d / n) + "  " + n + "\n" for n in names))
    with tarfile.open(d / "outer", "w") as t:
        for n in names + ["SHA256SUMS"]:
            t.add(d / n, arcname=n)
    (d / "remote").mkdir()
    seal(d / "outer", d / "full", a)
    h = sha(d / "full")
    archive = (
        d / "remote" / ("anb-401-full-rev7-20260101T000000Z-12345678-" + h + ".tar.age")
    )
    (d / "full").rename(archive)
    args = [
        "--release",
        pkg,
        "--remote",
        d / "remote",
        "--sha256",
        h,
        "--checkpoint",
        (d / "checkpoint").read_text(),
    ]
    for extra in [["--checkpoint", "0" * 64], ["--sha256", "0" * 64]]:
        assert sp.run([cmd, "verify", *args, *extra], env=env).returncode
    assert sp.run(
        [cmd, "verify", *args, "--file", archive, "--sha256", "f" * 64], env=env
    ).returncode
    run(cmd, "verify", *args, env=env)
    result = run(cmd, "restore", *args, env=env, stdout=sp.PIPE, text=True).stdout
    vol = re.search(r"stopped\): ([0-9a-f]{64})", result)[1]
    assert (
        sp.check_output(
            [
                "docker",
                "volume",
                "inspect",
                "-f",
                '{{index .Labels "anb.restore"}}',
                vol,
            ],
            env=env,
        ).strip()
        == b"quarantine"
    )
    try:
        print(result)
        assert not sp.check_output(
            ["docker", "ps", "-aq", "--filter", "volume=" + vol], env=env
        ).strip()
        import runpy, pty, select, time

        dr = runpy.run_path(str(cmd.with_name("anb_restore.py")))
        policy = json.loads((d / "test-policy").read_bytes())
        new = dr["rotate"](policy, "1" * 64, "2" * 64, (d / "point").read_bytes().hex())
        assert (
            new["revision"] == 8
            and len(new["revoked"]) == 2
            and new["executors"] == policy["executors"]
        )
        with tarfile.open(pkg, "r:gz") as tf:
            tf.extractall(d / "release", filter="data")

        # Synthetic fixture only. No production profile, CA, signer, or approval.
        def interactive(cid, policy_step):
            master, slave = pty.openpty()
            with sp.Popen(
                ["docker", "start", "-ai", cid],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env=env,
            ) as proc:
                os.close(slave)

                def waitfor(marker):
                    buf = b""
                    deadline = time.monotonic() + 30
                    while marker not in buf:
                        assert (
                            time.monotonic() < deadline
                            and select.select([master], [], [], 5)[0]
                        ), marker
                        buf += os.read(master, 8192)

                try:
                    waitfor(b"Bob master password:")
                    os.write(master, b"fixture\r")
                    if policy_step:
                        waitfor(b"[y/N]")
                        os.write(master, b"y\r")
                        assert proc.wait(15) == 0
                    else:
                        waitfor(b"SERVING")
                        run("docker", "stop", cid, env=env)
                finally:
                    os.close(master)
                    if proc.poll() is None:
                        proc.terminate()

        original = dr["run"]

        def runner(*a, **kw):
            if a[:3] == ("docker", "start", "-ai"):
                assert (
                    sp.check_output(
                        [
                            "docker",
                            "inspect",
                            "-f",
                            "{{range .Mounts}}{{.Name}}{{end}}",
                            a[3],
                        ],
                        env=env,
                    ).strip()
                    == vol.encode()
                )
                return interactive(a[3], True)
            return original(*a, **kw)

        dr["apply_policy"].__globals__.update(run=runner, confirm=lambda *a: None)
        os.environ.update(DOCKER_HOST=env["DOCKER_HOST"])
        dr["apply_policy"](d / "release" / dr["PACKAGE"], vol, new, d)
        cid = sp.check_output(
            [
                "docker",
                "create",
                "-it",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "-v",
                vol + ":/state",
                dr["IMAGE"],
            ],
            env=env,
            text=True,
        ).strip()
        try:
            interactive(cid, False)
        finally:
            run("docker", "rm", "-f", cid, env=env)
        print("PASS: fixture rotation, persisted checkpoint and isolated Bob SERVING")
    finally:
        run("docker", "volume", "rm", vol, env=env)
