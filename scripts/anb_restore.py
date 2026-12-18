"""Operator-only recovery for the encrypted AnB Wire 401 backup layout."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tarfile
import tempfile
import time

BASE = Path("/Library/AnB")
REMOTE = os.environ.get("ANB_BACKUP_REMOTE", "").rstrip("/") + "/AnB-401-full" if os.environ.get("ANB_BACKUP_REMOTE") else None
HEX = r"[0-9a-f]{64}"
SET = re.compile(
    r"anb-401-full-rev[1-9][0-9]*-\d{8}T\d{6}Z-[A-Za-z0-9]{8}-(" + HEX + r")\.tar\.age"
)
BOB = re.compile(r"anb-401-bob-\d{8}T\d{6}Z-[0-9a-f]{12}\.tar\.age")
OFF = "offline/anb-401-offline.tar.age"
OP = "anb-401-operator.tar.age"
FIXED = {OFF, OP, "deployment.tar.age", "bob-image.tar.age", "anb-bob-prod.log.age"}
PREVIOUS = {"anb-bob-previous.log.age", "anb-bob-prod-previous-500.log.age"}
IMAGE = None
TRUSTED = {
    "sha256:344f9afa22903f6d8ca1547f51655ec3e3c664cb07c4e018c2b103f296843b3b",
    "sha256:9e4aa3f10e9738064e2492f4f50a806fcd512b68836d5ea83a19b68f93c834f6",
    "sha256:7f59b29ea96d51e2cacfa52971189c72a72a333d854b2d554ed7a7a5c543ce3b",
    "sha256:aedeb6679474f87e453dc065e90b0bc2a8c70d5f440ccd92efc1f95f565393d0",
    "@IMAGE@",
}
MIB = 1024**2
APPROVAL_MODES = ("touch-id", "device-password")


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(*args, **kwargs):
    return sp.run(args, check=True, **kwargs)


def output(*args):
    return run(*args, stdout=sp.PIPE).stdout.decode().strip()


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def choices(remote):
    check(remote, "Set ANB_BACKUP_REMOTE or supply --remote")
    names = [
        n
        for n in output(
            "rclone", "lsf", "--files-only", "--max-depth", "1", "--", remote
        ).splitlines()
        if SET.fullmatch(n)
    ]
    check(
        names and len(names) == len(set(names)), "No matching sets or duplicate names"
    )
    return sorted(names, key=lambda n: (n.split("-")[4], n), reverse=True)


def release():
    root = Path(__file__).resolve().parent.parent
    check(re.fullmatch(HEX, "@ALICE@"), "Use the verified Darwin release package")
    for name, pin in {
        "alice": "@ALICE@", "alice-signer": "@SIGNER@", "bob": "@BOB@",
        "scripts/vault.sh": "@HELPER@",
        "scripts/codecs/darwin-arm64": "@DARWIN_CODEC@",
        "scripts/codecs/linux-arm64": "@LINUX_CODEC@",
    }.items():
        check(sha(root / name) == pin, "Invalid release member: " + name)
    return root


def allowed(name):
    return name in FIXED | PREVIOUS | {"SHA256SUMS"} or BOB.fullmatch(name)


def unpack(outer, tmp):
    seen = set()
    with tarfile.open(outer, "r:") as tf:
        for member in tf:
            n = member.name
            check(
                allowed(n)
                and n not in seen
                and member.isfile()
                and not member.sparse
                and 0 < member.size <= 2048 * MIB,
                "Unsafe, duplicate or oversized backup member",
            )
            seen.add(n)
            target = tmp / n
            target.parent.mkdir(exist_ok=True)
            with tf.extractfile(member) as src, target.open("xb") as out:
                shutil.copyfileobj(src, out)
    check(
        "SHA256SUMS" in seen and (tmp / "SHA256SUMS").stat().st_size <= 4096,
        "Invalid manifest",
    )
    seen.remove("SHA256SUMS")
    bob = [n for n in seen if BOB.fullmatch(n)]
    check(
        len(bob) == 1 and seen - {bob[0]} - PREVIOUS == FIXED and len(seen & PREVIOUS) <= 1,
        "Incomplete backup set",
    )
    hashes = {}
    for row in (tmp / "SHA256SUMS").read_text("ascii").splitlines():
        h, n = row.split("  ", 1)
        n = n.removeprefix("./")
        check(
            n in seen
            and n not in hashes
            and re.fullmatch(HEX, h)
            and sha(tmp / n) == h,
            "Invalid member checksum",
        )
        hashes[n] = h
    check(set(hashes) == seen, "Manifest mismatch")
    return bob[0], hashes


def age(path, identity, dest):
    run("age", "-d", "-i", identity, path, stdout=dest)


def snapshot(path, identity, names):
    # The release codec has validated the canonical tar, schema and certificate.
    data = run("age", "-d", "-i", identity, path, stdout=sp.PIPE).stdout
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        return {n: tf.extractfile(n).read() for n in names}


def cert(data):
    return digest(ssl.PEM_cert_to_DER_cert(data.decode("ascii")))


def recovery_mode(profile, requested):
    previous = profile.get("approval_mode", "touch-id")
    check(previous in APPROVAL_MODES, "Invalid archived approval mode")
    if requested is None:
        return previous
    check(requested in APPROVAL_MODES, "Invalid requested approval mode")
    return requested


def validate(tmp, tools, args):
    identity = os.environ["ANB_AGE_IDENTITY"]
    ca_id = os.environ.get("ANB_OFFLINE_AGE_IDENTITY") or identity
    outer = tmp / "set.tar.age"
    if args.file:
        shutil.copyfile(args.file, outer)
    else:
        matches = [
            n for n in choices(args.remote) if SET.fullmatch(n)[1] == args.sha256
        ]
        check(len(matches) == 1, "No unique backup for the supplied SHA-256")
        run(
            "rclone",
            "copyto",
            "--immutable",
            "--",
            args.remote.rstrip("/") + "/" + matches[0],
            outer,
        )
    check(sha(outer) == args.sha256, "Outer SHA-256 mismatch")
    with (tmp / "set.tar").open("xb") as f:
        age(outer, identity, f)
    bob, hashes = unpack(tmp / "set.tar", tmp)
    helper = tools / "scripts/vault.sh"
    for kind, n, key in [
        ("bob", bob, identity),
        ("operator", OP, identity),
        ("offline", OFF, ca_id),
    ]:
        run(helper, "verify", kind, tmp / n, "--sha256", hashes[n], "-i", key)
    for n in hashes.keys() - {bob, OP, OFF, "bob-image.tar.age", "deployment.tar.age"}:
        age(tmp / n, identity, sp.DEVNULL)
    global IMAGE
    record = snapshot(tmp / "deployment.tar.age", identity, ["deployment"])["deployment"]
    container, image, fp, rev = record.decode("ascii").split()
    check(re.fullmatch(r"sha256:" + HEX, image) and image in TRUSTED,
          "Untrusted deployment image")
    check_image(tmp / bob, image)
    IMAGE = image
    state = snapshot(tmp / bob, identity, ["ca.crt", "policy.json", "server.crt"])
    operator = snapshot(tmp / OP, identity, ["ca.crt", "client.crt", "profile.json"])
    offline = snapshot(tmp / OFF, ca_id, ["ca.crt"])
    check(
        state["ca.crt"] == operator["ca.crt"] == offline["ca.crt"],
        "Different CAs in this set",
    )
    check(digest(state["policy.json"]) == args.checkpoint, "Policy checkpoint mismatch")
    policy = json.loads(state["policy.json"])
    check(str(policy["revision"]) == rev and policy["identities"]["operator"]["sha256"] == fp,
          "Deployment and policy disagree")
    profile = json.loads(operator["profile.json"])
    name = profile["identity"]
    check(
        list(policy["identities"]) == [name]
        and policy["identities"][name]["sha256"] == cert(operator["client.crt"]),
        "Operator does not match policy",
    )
    public = tmp / "server.crt"
    public.write_bytes(state["server.crt"])
    run("openssl", "x509", "-in", public, "-noout", "-checkend", "0")
    check(
        ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(str(public))["notBefore"])
        <= time.time(),
        "Server certificate not yet valid",
    )
    server = ssl._ssl._test_decode_cert(str(public))
    check(
        ("DNS", "localhost") in server.get("subjectAltName", ()),
        "Expected localhost SAN",
    )
    print(
        "Verified set. Revision",
        policy["revision"],
        "CA SHA-256",
        cert(state["ca.crt"]),
        flush=True,
    )
    return policy, state["ca.crt"], tmp / bob, recovery_mode(profile, args.approval_mode)


def check_image(archive, expected, *, load=False):
    with tempfile.TemporaryFile(dir=archive.parent) as image:
        age(
            archive.parent / "bob-image.tar.age",
            os.environ["ANB_AGE_IDENTITY"],
            image,
        )
        image.seek(0)
        with tarfile.open(fileobj=image, mode="r:") as tf:
            members = tf.getmembers()
            check(
                len({m.name for m in members}) == len(members),
                "Duplicate image members",
            )
            check(
                all(
                    (m.isfile() or m.isdir())
                    and not m.name.startswith("/")
                    and ".." not in Path(m.name).parts
                    for m in members
                ),
                "Unsafe image members",
            )
            manifest = json.load(tf.extractfile("manifest.json"))
            check(
                len(manifest) == 1 and not manifest[0].get("RepoTags"),
                "Expected one untagged Bob image",
            )
            config = tf.extractfile(manifest[0]["Config"]).read()
            check("sha256:" + digest(config) == expected, "Unexpected archived image")
        if load:
            image.seek(0)
            run("docker", "image", "load", stdin=image)


def restore_volume(tools, archive):
    if sp.run(
        ["docker", "image", "inspect", IMAGE], stdout=sp.DEVNULL, stderr=sp.DEVNULL
    ).returncode:
        # A docker save by immutable ID is untagged. Never import arbitrary tags.
        check_image(archive, IMAGE, load=True)
    check(
        output(
            "docker",
            "image",
            "inspect",
            "-f",
            "{{.Id}} {{.Os}}/{{.Architecture}}",
            IMAGE,
        )
        == IMAGE + " linux/arm64",
        "Unexpected image ID or platform",
    )
    env = dict(
        os.environ, ANB_V4_BACKUP_IMAGE=IMAGE, ANB_V4_DOCKER=shutil.which("docker")
    )
    result = run(
        tools / "scripts/vault.sh",
        "restore",
        "bob",
        archive,
        "--new-volume",
        "--sha256",
        sha(archive),
        "-i",
        os.environ["ANB_AGE_IDENTITY"],
        env=env,
        stdout=sp.PIPE,
    ).stdout.decode()
    match = re.search(r"^Restored (" + HEX + r") ", result, re.M)
    check(match, "Missing quarantine volume ID")
    vol = match[1]
    check(
        output(
            "docker", "volume", "inspect", "-f", '{{index .Labels "anb.restore"}}', vol
        )
        == "quarantine",
        "Unexpected quarantine label",
    )
    print("Restored volume (stopped):", vol, flush=True)
    return vol


def rotate(p, fp, spki, approval):
    check(list(p["identities"]) == ["operator"], "Expected one operator")
    old = p["identities"]["operator"]
    revoked = p.get("revoked")
    if revoked is None:
        revoked = []
    check(isinstance(revoked, list) and all(isinstance(v, str) and re.fullmatch(HEX, v) for v in revoked),
          "Invalid revocation history")
    retired = set(revoked) | {old["sha256"], old["spki_sha256"]}
    check(
        all(re.fullmatch(HEX, x) and x not in retired for x in (fp, spki))
        and re.fullmatch("04[0-9a-f]{128}", approval)
        and approval != old["approval_key"],
        "Invalid or reused keys",
    )
    return dict(
        p,
        revision=p["revision"] + 1,
        revoked=sorted(retired),
        identities={
            "operator": dict(old, sha256=fp, spki_sha256=spki, approval_key=approval)
        },
    )


def confirm(word, text):
    check(input(text + " Type " + word + ": ") == word, "Cancelled")


def sudo(*args, **kw):
    return run("/usr/bin/sudo", *args, **kw)


def put(path, data, mode="644"):
    # Only fixed children of a newly created administrator-owned directory.
    check(
        path.is_relative_to(BASE) and ".." not in path.parts,
        "Invalid installation path",
    )
    sudo("/usr/bin/tee", path, input=data, stdout=sp.DEVNULL)
    sudo("/bin/chmod", mode, path)
    if mode != "600":
        check(sha(path) == digest(data), "Installed digest mismatch")


def install(tools, tmp, ca):
    prod = BASE / "production"
    sudo("-v")
    sudo("/bin/mkdir", "-m", "755", BASE)
    for d in [
        "bin",
        "scripts",
        "profiles",
        "profiles/prod",
        "production",
        "production/stage",
    ]:
        sudo("/bin/mkdir", "-m", "755", BASE / d)
    put(prod / "ca.crt", ca)
    for name in [
        "release",
        "release/scripts",
        "release/scripts/codecs",
        "release/docs",
    ]:
        sudo("/bin/mkdir", "-m", "755", BASE / name)
    for name in [
        "bob",
        "scripts/vault.sh",
        "scripts/trusted-images.txt",
        "scripts/codecs/darwin-arm64",
        "scripts/codecs/linux-amd64",
        "scripts/codecs/linux-arm64",
    ]:
        put(
            BASE / "release" / name,
            (tools / name).read_bytes(),
            "644" if name.endswith(".txt") else "755",
        )
    for doc in (tools / "docs").glob("*.md"):
        put(BASE / "release/docs" / doc.name, doc.read_bytes())
    cand = tools / "scripts"
    for name in ["install.sh", "deployment.sh"]:
        put(BASE / "scripts" / name, (cand / name).read_bytes(), "755")
    installer = BASE / "scripts/install.sh"
    check(
        sha(installer)
        == "5a019d7654ced9143a2a9cef62ed2092588799b6600b7db6dac641d4e1852444",
        "Installer mismatch",
    )
    for action, src, pin in [
        (
            "launcher-init",
            cand / "alice",
            "c583437935917eecbfa1de54ba9b70648c4e3bf29c7fa07fbb591af70f85a1e1",
        ),
        (
            "signer-init",
            tools / "alice-signer",
            "@SIGNER@",
        ),
        (
            "cli",
            tools / "alice",
            "@ALICE@",
        ),
    ]:
        sudo(installer, action, src, pin)
    put(prod / "stage/bob", (tools / "bob").read_bytes(), "755")
    check(
        sha(prod / "stage/bob")
        == "@BOB@",
        "Bob mismatch",
    )
    # The offline private key is never placed in a Docker mount or user-writable directory.
    offline = prod / "offline"
    sudo("/bin/mkdir", "-m", "700", offline)
    key = os.environ.get("ANB_OFFLINE_AGE_IDENTITY") or os.environ["ANB_AGE_IDENTITY"]
    parts = snapshot(tmp / OFF, key, ["ca.crt", "ca.key", "envelope.json"])
    check(parts["ca.crt"] == ca, "Offline CA changed")
    for name, data in parts.items():
        put(offline / name, data, "600")


def enroll(policy, ca, mode):
    stage = BASE / "production/stage"
    a = BASE / "bin/alice"
    bob = stage / "bob"
    label = "recover-" + secrets.token_hex(6)
    run(a, "--profile", "prod", "doctor", "--installation")
    print(
        "Verify approval mode", mode,
        "and record TLS SPKI, Approval public key and sealed pair SHA-256 from the trusted window. CA:",
        cert(ca),
        flush=True,
    )
    run(
        a,
        "--profile",
        label,
        "identity",
        "enroll",
        "--approval-mode",
        mode,
        "--name",
        "operator",
        "--label",
        label,
        "--bob",
        "127.0.0.1:8443",
        "--server-name",
        "localhost",
        "--ca",
        BASE / "production/ca.crt",
    )
    spki = input("Verified TLS SPKI SHA-256: ").strip().lower()
    ap = input("Verified Approval public key: ").strip().lower()
    sealed = input("Verified sealed pair SHA-256: ").strip().lower()
    check(
        re.fullmatch(HEX, spki)
        and re.fullmatch(HEX, sealed)
        and re.fullmatch("04[0-9a-f]{128}", ap),
        "Invalid public fields",
    )
    src = Path.home() / ".anb-v4/profiles" / label
    profile = dict(
        version=401,
        identity="operator",
        label=label,
        provider="cryptokit-local-acl",
        approval_mode=mode,
        address="127.0.0.1:8443",
        server="localhost",
        sealed_sha256=sealed,
    )
    check(
        json.loads((src / "profile.json").read_bytes()) == profile,
        "Enrollment mismatch",
    )
    sudo("-v")
    put(stage / "client.csr", (src / "client.csr").read_bytes())
    sudo(
        bob,
        "sign-operator",
        "--dir",
        BASE / "production/offline",
        "--spki",
        spki,
        "--out",
        stage / "client.crt",
        stage / "client.csr",
    )
    sudo("/bin/chmod", "644", stage / "client.crt")
    leaf = (stage / "client.crt").read_bytes()
    fp = cert(leaf)
    check(
        output(bob, "inspect", stage / "client.crt").startswith(
            f'CN="operator" sha256={fp} spki_sha256={spki} '
        ),
        "Certificate mismatch",
    )
    new = rotate(policy, fp, spki, ap)
    print("New certificate:", fp, "TLS SPKI:", spki, "Approval key:", ap, flush=True)
    for name, data in [
        ("profile.json", json.dumps(profile).encode()),
        ("client.crt", leaf),
        ("ca.crt", ca),
    ]:
        put(BASE / "profiles/prod" / name, data)
    return new


def idle(vol):
    check(
        not output("docker", "ps", "-q", "--filter", "volume=" + vol),
        "Another writer uses the volume",
    )


def apply_policy(tools, vol, new, tmp):
    idle(vol)
    data = json.dumps(new, sort_keys=True, separators=(",", ":")).encode()
    path = tmp / "next.json"
    path.write_bytes(data)
    path.chmod(0o644)
    run(tools / "bob", "policy-check", path)
    print(
        "Review revision", new["revision"], "and checkpoint", digest(data), flush=True
    )
    confirm(
        "ROTATE",
        "Confirm old credentials will be revoked and independent public keys verified.",
    )
    cid = output(
        "docker",
        "create",
        "-it",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--mount",
        f"type=volume,src={vol},dst=/state,volume-nocopy",
        IMAGE,
        "policy-apply",
        "--dir",
        "/state",
        "/tmp/next.json",
    )
    check(re.fullmatch(HEX, cid), "Invalid maintenance container")
    print("Maintenance container:", cid, flush=True)
    run("docker", "cp", path, cid + ":/tmp/next.json")
    run("docker", "start", "-ai", cid)
    check(
        output("docker", "inspect", "-f", "{{.State.Status}}:{{.State.ExitCode}}", cid)
        == "exited:0",
        "Policy update incomplete",
    )
    for n, expected in [
        ("policy.json", data),
        ("policy.sha256", digest(data).encode()),
    ]:
        packed = run("docker", "cp", cid + ":/state/" + n, "-", stdout=sp.PIPE).stdout
        with tarfile.open(fileobj=io.BytesIO(packed)) as tf:
            entries = tf.getmembers()
            check(
                len(entries) == 1
                and entries[0].isfile()
                and tf.extractfile(entries[0]).read() == expected,
                "Checkpoint mismatch",
            )
    run("docker", "rm", cid)
    return digest(data)


def fresh():
    check(
        sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty(),
        "Interactive terminal required",
    )
    check(
        not os.path.lexists(BASE), "Existing /Library/AnB: refusing in-place recovery"
    )
    check(
        not output("docker", "ps", "-aq", "--filter", "name=^/anb-bob-prod$"),
        "Production container exists",
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 8443))


def activate(vol, new, checkpoint):
    idle(vol)
    cid = output(
        "docker",
        "create",
        "--name",
        "anb-bob-prod",
        "-it",
        "--restart=no",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory=512m",
        "--memory-swap=1g",
        "--cpus=2",
        "--pids-limit=128",
        "--log-driver=json-file",
        "--log-opt",
        "max-size=20m",
        "--log-opt",
        "max-file=5",
        "--mount",
        f"type=volume,src={vol},dst=/state,volume-nocopy",
        "-p",
        "127.0.0.1:8443:8443",
        IMAGE,
    )
    check(re.fullmatch(HEX, cid), "Invalid container ID")
    fp = new["identities"]["operator"]["sha256"]
    rev = new["revision"]
    created = output("docker", "volume", "inspect", "-f", "{{.CreatedAt}}", vol)
    sudo("-v")
    put(BASE / "deployment", f"{cid} {IMAGE} {fp} {rev}\n".encode())
    put(
        BASE / "recovery.json",
        json.dumps(
            dict(
                volume=vol,
                created=created,
                checkpoint=checkpoint,
                revision=rev,
                operator=fp,
                container=cid,
                image=IMAGE,
            )
        ).encode(),
    )
    print(
        "Enter Bob master password. After SERVING detach with Ctrl+P then Ctrl+Q.",
        flush=True,
    )
    run("docker", "start", "-ai", cid)
    a = BASE / "bin/alice"
    result = json.loads(output(a, "--profile", "prod", "policy", "check"))
    check(
        all(
            result.get(k) == v
            for k, v in dict(
                status="ok",
                identity="operator",
                role="operator",
                sha256=fp,
                revision=rev,
                version=401,
                rate_limit=new["identities"]["operator"]["rate_limit"],
            ).items()
        ),
        "Live policy mismatch",
    )
    run(a, "--profile", "prod", "doctor")
    here = Path(__file__).resolve().parent
    run(here / "anb-start.command", "--check")
    print("Configure recipients and run scripts/vault.sh backup-all --check before the first new backup.")
    print(
        "Recovery verified. Record the new checkpoint and operator fingerprint independently:",
        checkpoint,
        fp,
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="AnB Wire 401 disaster recovery. Only recover installs a new production instance."
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="list",
        choices=["list", "verify", "restore", "recover"],
    )
    parser.add_argument("--remote", default=REMOTE)
    parser.add_argument(
        "--approval-mode", choices=APPROVAL_MODES,
        help="recover only: new Mac approval mode (default: archived mode, legacy Touch ID)",
    )
    parser.add_argument(
        "--file", type=Path, help="Local encrypted backup instead of rclone"
    )
    parser.add_argument("--sha256", help="Independent outer archive digest")
    parser.add_argument(
        "--checkpoint", help="Independently recorded current Policy SHA-256"
    )
    args = parser.parse_args()
    if args.approval_mode is not None and args.action != "recover":
        parser.error("--approval-mode is only valid with recover")
    check(os.geteuid() != 0, "Run without sudo")
    if args.action == "list":
        print(*choices(args.remote), sep="\n")
        return
    check(
        platform.system() == "Darwin" and platform.machine() == "arm64",
        "Requires Apple Silicon macOS",
    )
    check(
        all(re.fullmatch(HEX, x or "") for x in (args.sha256, args.checkpoint)),
        "Supply --sha256 and --checkpoint",
    )
    check(
        os.environ.get("ANB_AGE_IDENTITY"),
        "Set ANB_AGE_IDENTITY to the age identity path",
    )
    if args.action != "verify":
        sock = Path.home() / ".orbstack/run/docker.sock"
        check(sock.is_socket(), "Start OrbStack first")
        os.environ["DOCKER_HOST"] = "unix://" + str(sock)
        run("docker", "version", "--format", "{{.Server.Version}}")
    if args.action == "recover":
        fresh()
        check(
            Path("/usr/local/bin/docker").is_file(), "OrbStack CLI integration required"
        )
        for binary in ("jq", "codesign", "sudo", "age", "rclone"):
            check(shutil.which(binary), "Missing " + binary)
        for name in [
            "anb-start.command",
            "anb-backup-all.sh",
            "anb-backup-sets.py",
            "vault.sh",
        ]:
            check(
                os.access(Path(__file__).with_name(name), os.X_OK),
                "Missing recovery kit component: " + name,
            )
    with tempfile.TemporaryDirectory(prefix="anb-dr-", dir="/private/tmp") as folder:
        tmp = Path(folder)
        tools = release()
        policy, ca, archive, mode = validate(tmp, tools, args)
        if args.action == "verify":
            return
        if args.action == "recover":
            check(
                list(policy["identities"]) == ["operator"]
                and policy["identities"]["operator"]["rate_limit"] == 60,
                "Expected operator with rate 60",
            )
            check(policy["revision"] >= 4, "Pre-cutover policy rejected")
            # Probe the pinned kit before creating a volume or installing files.
            run(tools / "alice-signer", "check-approval", mode)
            confirm(
                "RECOVER",
                f"New Mac approval mode: {mode}. Verify CA, latest checkpoint and isolate the original device.",
            )
        vol = restore_volume(tools, archive)
        if args.action == "restore":
            print("Quarantine only. Do not serve this volume with old credentials.")
            return
        fresh()
        print(
            "Starting fresh installation. Retain this volume ID for incident recovery:",
            vol,
            flush=True,
        )
        install(tools, tmp, ca)
        new = enroll(policy, ca, mode)
        checkpoint = apply_policy(tools, vol, new, tmp)
        activate(vol, new, checkpoint)


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        KeyError,
        OSError,
        EOFError,
        tarfile.TarError,
        KeyboardInterrupt,
    ) as exc:
        sys.exit("Recovery stopped: " + str(exc))
    except sp.CalledProcessError as exc:
        sys.exit(
            f"Recovery stopped: {Path(exc.cmd[0]).name} exited {exc.returncode}. Inspect the last stage before retrying."
        )
