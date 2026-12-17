"""Negative tests against the same signed fixture. No session or user approval."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import select
import time
import shutil
import struct
import subprocess


def direct(s, request=None):
    # The lifetime pipe must cancel an otherwise incomplete request.
    with contextlib.ExitStack() as stack:
        def pipe():
            a, b = os.pipe()
            stack.callback(os.close, a)
            stack.callback(os.close, b)
            return os.dup(a), os.dup(b)
        incoming, sender = pipe()
        receiver, outgoing = pipe()
        watch, life = pipe()
        monitor, unexpected = pipe()
        actions = [(os.POSIX_SPAWN_DUP2, src, target) for src, target in
                   [(incoming, 3), (outgoing, 4), (watch, 5), (unexpected, 20)]]
        actions += [(os.POSIX_SPAWN_OPEN, fd, "/dev/null", os.O_RDWR, 0) for fd in range(3)]
        pid = os.posix_spawn(str(s), [str(s), "ipc"], {}, file_actions=actions)
        for fd in [incoming, outgoing, watch, unexpected]:
            os.close(fd)
        # Release duplicate pipe ends retained by the parent.
        stack.close()
        try:
            os.set_blocking(monitor,False)
            for i in range(100):
                try:
                    assert os.read(monitor,1)==b""
                    break
                except BlockingIOError:
                    time.sleep(0.02)
            else:
                raise AssertionError("extra FD remained open")
            if request is None:
                os.close(life)
                life = None
            else:
                body = json.dumps(request).encode()
                os.write(sender, struct.pack(">I",len(body))+body)
                os.close(sender)
                sender = None
            assert select.select([receiver], [], [], 3)[0]
            with os.fdopen(os.dup(receiver), "rb") as r:
                reply = r.read()
            status = os.waitpid(pid, 0)[1]
            pid = None
            if request is None:
                assert status and not reply
                return
            assert not status and len(reply) == 4+struct.unpack(">I",reply[:4])[0]
            result = json.loads(reply[4:])
            assert "result" not in result and "synthetic-value" not in repr(result)
            return result["error"]
        finally:
            if pid:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
            for fd in [monitor, receiver, sender, life]:
                if fd is not None:
                    os.close(fd)


def check(d):
    s = d/"bin/alice-signer"
    direct(s)
    for op, expected, extra in [
        ("reveal","terminal",{"key":"dev.hidden"}),
        ("sign_digest","upgrade",{}),
        ("status","invalid",{"digest":"untrusted"}),
        ("exec","invalid",{"executor":"github-api","args":["extra"]}),
        ("status","invalid",{"profile":"../prod"}),
        ("status","upgrade",{"version":2}),
    ]:
        assert direct(s, dict({"operation":op,"version":1,"profile":"test"},**extra))==expected
    print("PASS direct IPC, non-TTY, caller exit, extra FD closed",flush=True)

    def refused():
        result=subprocess.run([d/"A","--profile","test","status"],capture_output=True)
        assert result.returncode and b"untrusted" in result.stderr

    saved=d/"original"
    pin=d/"alice-signer.sha256"
    original=pin.read_bytes()
    s.rename(saved)
    try:
        s.symlink_to(saved)
        refused()
        s.unlink()
        shutil.copyfile(saved,s)
        s.chmod(0o755)
        pin.write_text("0"*64+"\n")
        refused()
        subprocess.run(["codesign","--remove-signature",s],check=True)
        pin.write_text(hashlib.sha256(s.read_bytes()).hexdigest()+"\n")
        refused()
        ent=d/"debug.plist"
        ent.write_text('<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>')
        subprocess.run(["codesign","-s","-","--options","runtime","--identifier",
                        "org.anb.alice.signer","--entitlements",ent,s],check=True)
        pin.write_text(hashlib.sha256(s.read_bytes()).hexdigest()+"\n")
        refused()
    finally:
        saved.replace(s)
        pin.write_bytes(original)
    print("PASS signer symlink, bad pin, unsigned and debug entitlement rejected",flush=True)
