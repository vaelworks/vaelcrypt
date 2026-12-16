"""Linux/macOS PTY acceptance for .vcrypt v1 and .age prompts (synthetic only)."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


INPUT = b"synthetic-source-password"
EXPORT = b"synthetic-new-output-password"
SSH = b"synthetic-ssh-password"
WRONG = b"synthetic-mismatch-password"
LONG = b"long-synthetic-password-" * 64
MAX_PASSWORD_BYTES = 65536
FIXTURES = (INPUT, EXPORT, SSH, WRONG, LONG, b"x" * 256)
SOURCE = b"Passphrase: "
CONFIRM = b"Confirm passphrase: "
NEW = b"New export passphrase: "
CONFIRM_NEW = b"Confirm new export passphrase: "
SSH_PROMPT = b"SSH identity passphrase: "
RECOVERY_PROMPT = b"Recovery key (VCR1...): "


class PromptProcess:
    def __init__(self, child, master, original):
        self.child = child
        self.master = master
        self.original = original
        self.output = b""
        self.offset = 0

    def read_prompt(self, label, *, stock_age=False):
        deadline = time.monotonic() + 30
        while (position := self.output.find(label, self.offset)) < 0:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([self.master], [], [], remaining)[0], (
                "expected prompt did not arrive"
            )
            self.output += os.read(self.master, 4096)
            assert len(self.output) <= 8192, "unexpected terminal data"
        self.offset = position + len(label)
        if stock_age:
            while termios.tcgetattr(self.master)[3] & termios.ECHO:
                assert time.monotonic() < deadline, "stock age did not disable echo"
                time.sleep(0.005)
        else:
            hidden = termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG
            assert termios.tcgetattr(self.master)[3] & hidden == 0, "prompt preceded echo disable"

    def answer(self, label, password):
        self.read_prompt(label)
        self.send(password + b"\n")

    def send(self, data):
        pending = memoryview(data)
        deadline = time.monotonic() + 30
        while pending:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([], [self.master], [], remaining)[1], (
                "terminal input queue did not drain"
            )
            pending = pending[os.write(self.master, pending[:256]):]

    def finish(self, *, code=0, error=None, signal_exit=None):
        status = self.child.wait(timeout=45)
        if signal_exit is not None and status == -signal_exit:
            error = None
        else:
            assert status == code, f"unexpected CLI exit status {status} (expected {code})"
        stdout, stderr = self.child.communicate(timeout=5)
        while select.select([self.master], [], [], 0)[0]:
            self.output += os.read(self.master, 4096)
            assert len(self.output) <= 8192, "unexpected terminal data"
        assert not stdout, "credential flow used stdout"
        assert termios.tcgetattr(self.master) == self.original, "child left altered terminal modes"
        assert not any(secret in self.output + stderr for secret in FIXTURES), "credential echoed"
        if error is not None:
            assert error in stderr, f"missing expected sanitized diagnostic {error!r} in {stderr!r}"


@contextmanager
def terminal(command, root, *, queued=b"", restrict_slave=False):
    master, slave = os.openpty()
    mode = os.fstat(slave).st_mode & 0o7777
    try:
        original = termios.tcgetattr(slave)
        original[3] |= termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG
        termios.tcsetattr(slave, termios.TCSANOW, original)
        if queued:
            os.write(master, queued)

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            if restrict_slave:
                os.fchmod(slave, 0)
                os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
                try:
                    reopened = os.open(os.ttyname(slave), os.O_RDONLY | os.O_NOCTTY)
                except PermissionError:
                    pass
                else:
                    os.close(reopened)
                    raise AssertionError("restricted slave fixture requires an unprivileged account")
            os.close(slave)

        with subprocess.Popen(
            command,
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=controlling_terminal,
            pass_fds=(slave,),
        ) as child:
            try:
                yield PromptProcess(child, master, original)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    finally:
        if restrict_slave:
            os.fchmod(slave, mode)
        os.close(slave)
        os.close(master)


def test_prompts(binary, root):
    original = b"synthetic original\0\xff"
    (root / "input").write_bytes(original)

    def args(*words):
        return [binary, "--no-progress", *words]

    def seal(name):
        return args("encrypt", "--public-metadata", "--passphrase", "-o", name, "input")

    def export(name):
        return args("export-age", "--passphrase", "--export-passphrase", "-o", name, "wrapped.vcrypt")

    # Pre-prompt queued input when echo is still on must be discarded.
    with terminal(seal("wrapped.vcrypt"), root, queued=b"public pre-prompt decoy\n") as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(CONFIRM, INPUT)
        tty.finish()
    with terminal(args("decrypt", "--passphrase", "-o", "recovered", "wrapped.vcrypt"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.finish()
    assert (root / "recovered").read_bytes() == original

    # Recovery key interactive prompt flow
    with terminal(args("encrypt", "--add-recovery-key", "--passphrase", "-o", "rk.vcrypt", "input"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(CONFIRM, INPUT)
        tty.finish()
    # Extract recovery key from child's stderr by testing encrypt with --to instead:
    id_res = subprocess.run(
        args("key", "generate", "age", "-o", "rk-id.key"),
        cwd=root,
        capture_output=True,
        check=True,
    )
    rk_pub = id_res.stdout.decode().strip()
    rk_enc = subprocess.run(
        args("encrypt", "--no-self", "--to", rk_pub, "--add-recovery-key", "-o", "rk2.vcrypt", "input"),
        cwd=root,
        capture_output=True,
        check=True,
    )
    rk_val = next(
        tok
        for tok in rk_enc.stderr.split()
        if tok.startswith(b"VCR1")
    )
    with terminal(args("decrypt", "--recovery-key", "-o", "rk-recovered", "rk2.vcrypt"), root) as tty:
        tty.answer(RECOVERY_PROMPT, rk_val)
        tty.finish()
    assert (root / "rk-recovered").read_bytes() == original

    with terminal(export("export.age"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(NEW, EXPORT)
        tty.answer(CONFIRM_NEW, EXPORT)
        tty.finish()
    with terminal(args("decrypt", "--passphrase", "-o", "exported", "export.age"), root) as tty:
        tty.answer(SOURCE, EXPORT)
        tty.finish()
    assert (root / "exported").read_bytes() == original

    with terminal(["age", "-p", "-o", "legacy.age", "input"], root) as tty:
        tty.read_prompt(b"Enter passphrase", stock_age=True)
        tty.send(LONG + b"\n")
        tty.read_prompt(b"Confirm passphrase", stock_age=True)
        tty.send(LONG + b"\n")
        tty.finish()
    with terminal(args("decrypt", "--passphrase", "-o", "legacy-original", "legacy.age"), root) as tty:
        tty.answer(SOURCE, LONG)
        tty.finish()
    assert (root / "legacy-original").read_bytes() == original

    with terminal(export("mismatch.age"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(NEW, EXPORT)
        tty.answer(CONFIRM_NEW, WRONG)
        tty.finish(code=1, error=b"passphrases do not match")
    assert not (root / "mismatch.age").exists()

    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", SSH.decode(), "-C", "synthetic-tty-fixture", "-f", "ssh"],
        cwd=root,
        check=True,
    )
    subprocess.run(
        args("encrypt", "--public-metadata", "--no-self", "--no-pq-warn", "--to", (root / "ssh.pub").read_text().strip(), "-o", "ssh.vcrypt", "input"),
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    with terminal(args("decrypt", "--no-pq-warn", "-i", "ssh", "-o", "ssh-original", "ssh.vcrypt"), root) as tty:
        tty.answer(SSH_PROMPT, SSH)
        tty.finish()
    assert (root / "ssh-original").read_bytes() == original

    oversized = b"x" * (MAX_PASSWORD_BYTES + 1)
    endings = [b"\x03", b"\x04", oversized, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP]
    if sys.platform != "darwin":
        endings.extend((signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU))
    for index, ending in enumerate(endings):
        destination = f"cancel-{index}.vcrypt"
        with terminal(seal(destination), root) as tty:
            tty.read_prompt(SOURCE)
            if isinstance(ending, bytes):
                tty.send(ending)
            else:
                os.kill(tty.child.pid, ending)
            expected = b"at most 65536 bytes" if ending is oversized else b"password entry cancelled"
            native_signal = ending if sys.platform == "darwin" and isinstance(ending, int) else None
            tty.finish(code=1, error=expected, signal_exit=native_signal)
        assert not (root / destination).exists()

    detached = subprocess.run(
        seal("detached.vcrypt"),
        cwd=root,
        start_new_session=True,
        input=INPUT + b"\n",
        capture_output=True,
        timeout=5,
    )
    assert detached.returncode == 1 and SOURCE not in detached.stdout + detached.stderr
    assert not (root / "detached.vcrypt").exists()


def test_ssh_unlock_abort(binary, root, *, standard_only=False):
    if not (root / "ssh.pub").exists():
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", SSH.decode(), "-C", "synthetic-tty-fixture", "-f", "ssh"],
            cwd=root,
            check=True,
        )
    subprocess.run(
        ["age-keygen", "-o", "fallback.identity"],
        cwd=root,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    fallback = subprocess.check_output(["age-keygen", "-y", "fallback.identity"], cwd=root, text=True).strip()
    recipients = ["--no-self", "--no-pq-warn", "--to", (root / "ssh.pub").read_text().strip(), "--to", fallback]
    for fmt, output in (("age", "ssh-multi.age"), ("vcrypt", "ssh-multi.vcrypt")):
        if standard_only and output.endswith(".vcrypt"):
            continue
        subprocess.run(
            [binary, "encrypt", "--format", fmt, *recipients, "-o", output, "input"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )

    flows = (
        (["decrypt", "--no-pq-warn"], "ssh-multi.age", "ssh-only.age"),
        (["decrypt", "--no-pq-warn"], "ssh-multi.vcrypt", "ssh-only.vcrypt"),
        (["export-age", "--no-pq-warn", "--no-self", "--to", fallback], "ssh-multi.vcrypt", "ssh-only.vcrypt"),
    )
    for fmt, output in (("age", "ssh-only.age"), ("vcrypt", "ssh-only.vcrypt")):
        if standard_only and output.endswith(".vcrypt"):
            continue
        subprocess.run(
            [binary, "encrypt", "--format", fmt, "--no-self", "--no-pq-warn", "--to", (root / "ssh.pub").read_text().strip(), "-o", output, "input"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
    subprocess.run(
        ["age-keygen", "-o", "nonmatching.identity"],
        cwd=root,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for index, (command, multi_source, ssh_source) in enumerate(flows[:1] if standard_only else flows):
        unlock_abort = [binary, "--no-progress", *command, "-i", "ssh", "-i", "nonmatching.identity"]
        for ending in ("ctrl-c", "sigint", "term"):
            destination = f"abort-{index}-{ending}"
            with terminal([*unlock_abort, "-o", destination, ssh_source], root) as tty:
                tty.read_prompt(SSH_PROMPT)
                if ending == "ctrl-c":
                    os.write(tty.master, b"\x03")
                    external = None
                else:
                    external = signal.SIGINT if ending == "sigint" else signal.SIGTERM
                    os.kill(tty.child.pid, external)
                native_signal = external if sys.platform == "darwin" else None
                tty.finish(code=1, error=b"password entry cancelled", signal_exit=native_signal)
            assert not (root / destination).exists(), "cancelled unlock published output"

        # When fallback.identity matches an unencrypted stanza/slot, detached execution succeeds
        # without requiring a terminal prompt.
        unlock_multi = [binary, "--no-progress", *command, "-i", "ssh", "-i", "fallback.identity"]
        unavailable = f"unavailable-{index}"
        detached = subprocess.run(
            [*unlock_multi, "-o", unavailable, multi_source],
            cwd=root,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
        )
        assert not detached.stdout and SSH_PROMPT not in detached.stderr
        assert detached.returncode == 0 and not detached.stderr
        if command[0] == "export-age":
            exported_plain = f"unavailable-plain-{index}"
            subprocess.run(
                [binary, "decrypt", "--no-pq-warn", "-i", "fallback.identity", "-o", exported_plain, unavailable],
                cwd=root,
                check=True,
                capture_output=True,
            )
            assert (root / exported_plain).read_bytes() == (root / "input").read_bytes()
        else:
            assert (root / unavailable).read_bytes() == (root / "input").read_bytes()

    failed = subprocess.run(
        [binary, "decrypt", "--no-pq-warn", "-i", "ssh", "-i", "nonmatching.identity", "-o", "unmatched", "ssh-multi.age"],
        cwd=root,
        start_new_session=True,
        input=SSH + b"\n",
        capture_output=True,
        timeout=5,
    )
    assert failed.returncode == 1 and not failed.stdout and SSH_PROMPT not in failed.stderr
    assert not (root / "unmatched").exists(), "stdin must not substitute for a terminal"

    ordinary = [binary, "--no-progress", "decrypt", "--no-pq-warn", "-i", "ssh", "-i", "nonmatching.identity"]
    with terminal([*ordinary, "-o", "unsafe-mode", "ssh-only.age"], root) as tty:
        tty.read_prompt(SSH_PROMPT)
        modes = termios.tcgetattr(tty.master)
        modes[3] |= termios.ECHO
        termios.tcsetattr(tty.master, termios.TCSANOW, modes)
        tty.send(b"public test input\n")
        tty.finish(code=1, error=b"secure password prompting failed")
    assert not (root / "unsafe-mode").exists(), "a failure after showing a prompt used another identity"

    if sys.platform == "linux":
        with terminal(
            [binary, "--no-progress", "decrypt", "--no-pq-warn", "-i", "ssh", "-o", "restricted-age", "ssh-only.age"],
            root,
            restrict_slave=True,
        ) as tty:
            tty.answer(SSH_PROMPT, SSH)
            tty.finish()
        assert (root / "restricted-age").read_bytes() == (root / "input").read_bytes()

    with terminal(
        [binary, "--no-progress", "decrypt", "--no-pq-warn", "-i", "ssh", "-i", "fallback.identity", "-o", "ssh-fallback-ok", "ssh-multi.age"],
        root,
    ) as tty:
        tty.finish()
    assert (root / "ssh-fallback-ok").read_bytes() == (root / "input").read_bytes()
    with terminal(
        [binary, "--no-progress", "decrypt", "--no-pq-warn", "-i", "ssh", "-o", "ssh-ordinary", "ssh-only.age"],
        root,
    ) as tty:
        tty.answer(SSH_PROMPT, SSH)
        tty.finish()
    assert (root / "ssh-ordinary").read_bytes() == (root / "input").read_bytes()


def test_terminal_lock_scope(binary, root):
    def encrypt(output):
        return [binary, "--no-progress", "encrypt", "--format", "age", "--passphrase", "-o", output, "input"]

    restricted = sys.platform == "linux"
    with terminal(encrypt("cancel-first.age"), root, restrict_slave=restricted) as first:
        first.read_prompt(SOURCE)
        with terminal(encrypt("independent.age"), root, restrict_slave=restricted) as second:
            second.read_prompt(SOURCE)
            first.send(b"\x03")
            first.finish(code=1, error=b"password entry cancelled")
            second.send(INPUT + b"\n")
            second.answer(CONFIRM, INPUT)
            second.finish()
    assert not (root / "cancel-first.age").exists()
    with terminal(["age", "-d", "-o", "independent-original", "independent.age"], root) as age:
        age.read_prompt(b"Enter passphrase", stock_age=True)
        age.send(INPUT + b"\n")
        age.finish()
    assert (root / "independent-original").read_bytes() == (root / "input").read_bytes()

    with terminal(
        [sys.executable, str(Path(__file__).resolve()), "--supervise-overlap", binary],
        root,
        restrict_slave=restricted,
    ) as tty:
        tty.read_prompt(SOURCE)
        tty.read_prompt(b"same terminal refused")
        assert tty.output.count(SOURCE) == 1
        tty.send(b"\x03")
        tty.finish()
    assert not (root / "first-shared.age").exists()
    assert not (root / "second-shared.age").exists()


def supervise_overlap(binary):
    def encrypt(name):
        return [binary, "--no-progress", "encrypt", "--format", "age", "--passphrase", "-o", name, "input"]

    fd = os.open("/dev/tty", os.O_RDWR)
    try:
        original = termios.tcgetattr(fd)
        with subprocess.Popen(
            encrypt("first-shared.age"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as first:
            try:
                deadline = time.monotonic() + 15
                while termios.tcgetattr(fd)[3] & termios.ECHO:
                    assert time.monotonic() < deadline, "first shared prompt did not acquire terminal"
                    time.sleep(0.005)
                hidden = termios.tcgetattr(fd)
                second = subprocess.run(
                    encrypt("second-shared.age"),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                )
                assert second.returncode == 1 and not second.stdout
                assert b"another password prompt is already active" in second.stderr
                assert termios.tcgetattr(fd) == hidden
                os.write(fd, b"same terminal refused\n")
                stdout, stderr = first.communicate(timeout=15)
                assert first.returncode == 1 and not stdout and b"password entry cancelled" in stderr
                assert termios.tcgetattr(fd) == original
            finally:
                if first.poll() is None:
                    first.kill()
                    first.wait()
    finally:
        os.close(fd)


def supervise_job(command):
    fd = os.open("/dev/tty", os.O_RDWR)
    original = termios.tcgetattr(fd)
    gate_read, gate_write = os.pipe()
    worker = os.fork()
    if worker == 0:
        os.close(gate_write)
        os.setpgid(0, 0)
        assert os.read(gate_read, 1) == b"!"
        os.close(gate_read)
        os.execv(command[0], command)

    os.close(gate_read)
    reaped = False
    try:
        os.setpgid(worker, worker)
        os.write(fd, f"job pid: {worker}\n".encode())
        os.tcsetpgrp(fd, worker)
        os.write(gate_write, b"!")

        def wait_job(flags):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                pid, status = os.waitpid(worker, flags | os.WNOHANG)
                if pid:
                    return status
                time.sleep(0.01)
            raise AssertionError("foreground job did not finish after cancellation")

        status = wait_job(os.WUNTRACED)
        if os.WIFSTOPPED(status):
            assert termios.tcgetattr(fd) == original, "job stopped before restoring terminal"
            os.kill(worker, signal.SIGCONT)
            status = wait_job(0)
        reaped = True
        result = os.waitstatus_to_exitcode(status)
        assert result in (1, -signal.SIGTERM, -signal.SIGINT), "unexpected job result"
    finally:
        os.close(gate_write)
        if not reaped:
            os.kill(worker, signal.SIGKILL)
            os.waitpid(worker, 0)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(fd, os.getpgrp())
        os.close(fd)


def test_job_control(binary, root):
    destination = "stop-continue.vcrypt"
    with terminal(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--supervise-job",
            binary,
            "--no-progress",
            "encrypt",
            "--public-metadata",
            "--passphrase",
            "-o",
            destination,
            "input",
        ],
        root,
    ) as tty:
        tty.read_prompt(SOURCE)
        pid = int(tty.output.split(b"job pid: ", 1)[1].splitlines()[0])
        os.kill(pid, signal.SIGTSTP)
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass
        tty.send(b"\x03")
        tty.finish()
    assert not (root / destination).exists()


if __name__ == "__main__":
    if sys.flags.optimize:
        sys.exit("Document PTY smoke requires Python assertions; run without -O or PYTHONOPTIMIZE.")
    os.environ.pop("PYTHONOPTIMIZE", None)
    if len(sys.argv) >= 2 and sys.argv[1] == "--supervise-job":
        supervise_job(sys.argv[2:])
        sys.exit(0)
    if len(sys.argv) >= 2 and sys.argv[1] == "--supervise-overlap":
        supervise_overlap(sys.argv[2])
        sys.exit(0)
    repo = Path(__file__).resolve().parents[2]
    binary_arg = sys.argv[1] if len(sys.argv) >= 2 else str(repo / "target" / "debug" / "vcrypt")
    binary = str(Path(binary_arg).resolve())
    with tempfile.TemporaryDirectory(prefix="vcrypt-tty-") as root:
        if "--standard-only" in sys.argv[2:]:
            (Path(root) / "input").write_bytes(b"synthetic ordinary age fixture\0\xff")
            test_terminal_lock_scope(binary, Path(root))
            if "--private-output" in sys.argv[2:]:
                test_ssh_unlock_abort(binary, Path(root), standard_only=True)
            print("Ordinary age PTY passed: stock-age interoperability, independent PTYs and same-terminal exclusion.")
            sys.exit(0)
        test_prompts(binary, Path(root))
        test_terminal_lock_scope(binary, Path(root))
        test_ssh_unlock_abort(binary, Path(root))
        test_job_control(binary, Path(root))
    print("Vcrypt PTY passed: immediate no-echo input, recovery key prompt, restore on exit/error/cancellation/signals, and exclusive prompts.")
