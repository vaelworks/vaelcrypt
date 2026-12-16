"""Check CLI indicatif progress bar, zero-cyan styling, foreground-TTY safety, and prompt ordering."""

from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


MIB = 1024 * 1024
SIZE = 4 * MIB + 13
OTHER = 37
CYAN_ANSI_PATTERNS = (
    rb"\x1b\[(?:36|96|46|106)m",
    rb"\x1b\[38;5;(?:6|14)m",
    rb"\x1b\[48;5;(?:6|14)m",
)


def assert_zero_cyan(output):
    for pat in CYAN_ANSI_PATTERNS:
        assert not re.search(pat, output), f"disallowed cyan ANSI sequence {pat!r} in {output!r}"


class Terminal:
    def __init__(self, master, child):
        self.master = master
        self.child = child
        self.output = b""

    def read(self, *, until=None):
        deadline = time.monotonic() + 20
        while until is None or until not in self.output:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([self.master], [], [], remaining)[0], (
                f"timed out waiting for terminal output {until!r}; got {self.output!r}"
            )
            try:
                data = os.read(self.master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                assert until is None, f"terminal closed before {until!r}; got {self.output!r}"
                break
            self.output = (self.output + data).replace(b"\r\n", b"\n")
            assert len(self.output) < 128 * 1024, "unexpectedly large terminal output"
        return self.output

    def finish(self, expected=0):
        output = self.read()
        assert self.child.wait(timeout=5) == expected, f"unexpected CLI exit status; output={output!r}"
        assert not self.child.stdout.read(), "streaming command wrote to stdout"
        assert_zero_cyan(output)
        return output

    def answer(self, prompt, password):
        output = self.read(until=prompt)
        assert b"Deriving passphrase key" not in output and b"Unlocking key slot" not in output, (
            "progress appeared before credential input ended"
        )
        self.send_password(password)

    def send_password(self, password):
        assert not termios.tcgetattr(self.master)[3] & (termios.ECHO | termios.ECHONL), (
            "prompt was visible before echo was disabled"
        )
        os.write(self.master, password + b"\n")

    def feed(self, data):
        fd = self.child.stdin.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + 20
        remaining_data = memoryview(data)
        while remaining_data:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([], [fd], [], remaining)[1], (
                "timed out while feeding stdin"
            )
            remaining_data = remaining_data[os.write(fd, remaining_data):]


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(2, termios.TIOCSCTTY, 0)


@contextmanager
def terminal(command, env, *, pipe=False):
    master, slave = os.openpty()
    try:
        with subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.PIPE if pipe else subprocess.DEVNULL,
            stderr=slave,
            stdout=subprocess.PIPE,
            preexec_fn=controlling_terminal,
        ) as child:
            os.close(slave)
            slave = None
            try:
                yield Terminal(master, child)
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


def redirected(command, env, *, status=0):
    result = subprocess.run(command, env=env, capture_output=True, timeout=20, check=False)
    assert result.returncode == status, f"unexpected redirected CLI exit status: {result.stderr!r}"
    assert b"\x1b" not in result.stderr and b"\r" not in result.stderr
    for marker in (b"Preparing", b"Streaming payload", b"Finalizing", b"Deriving passphrase"):
        assert marker not in result.stderr, "progress leaked to redirected stderr"
    return result


def test_packing(vcrypt, directory, env, recipient):
    options = ["--no-self", "--to", recipient]
    tree, extra = directory / "tree", directory / "other"
    member = tree / "private-source-name"
    native, flat, zip_dir = (
        directory / name for name in ("native.tar.zst.vcrypt", "flat.tar.zst.age", "zip")
    )
    extract = directory / "result"
    for command in (
        ["archive", *options, "-o", native, tree, extra],
        ["extract", "-i", directory / "identity", "-o", extract, native],
        ["archive", "--flat", "--format", "age", *options, "-o", flat, member, extra],
        ["zip", "create", *options, "-o", zip_dir, member, extra],
    ):
        with terminal([vcrypt, *command], env) as tty:
            output = tty.finish()
        assert b"private-source-name" not in output and b"identity" not in output
        assert any(tok in output for tok in (b"Streaming payload", b"Finalizing", b"%"))
    assert (extract / "tree" / member.name).stat().st_size == SIZE
    assert (extract / "tree" / "empty").is_dir()
    assert {p.name for p in zip_dir.iterdir()} == {"archive.zip", "password.age"}

    # Trailing data after zstd frame fails extraction cleanly without publishing destination.
    frame, malformed = directory / "frame", directory / "trailing.vcrypt"
    redirected([vcrypt, "decrypt", "-i", directory / "identity", "-o", frame, native], env)
    with frame.open("ab") as stream:
        stream.write(b"extra bytes outside the zstd frame")
    redirected([vcrypt, "encrypt", *options, "-o", malformed, frame], env)
    rejected = directory / "rejected-tree"
    with terminal(
        [vcrypt, "extract", "-i", directory / "identity", "-o", rejected, malformed], env
    ) as tty:
        tty.finish(expected=1)
    assert not rejected.exists()
    assert not list(directory.glob(".vaelcrypt-stage-*"))

    handoff = directory / "handoff"
    with terminal([vcrypt, "zip", "create", "--show-password", "-o", handoff, extra], env) as tty:
        output = tty.finish()
        assert len(re.findall(rb"Generated ZIP password: [0-9A-Za-z_-]{43}\n", output)) == 1
    assert {p.name for p in handoff.iterdir()} == {"archive.zip"}


def test_stream(vcrypt, directory, env, recipient):
    sealed, opened = directory / "sealed.vcrypt", directory / "opened"
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    decrypt = [vcrypt, "decrypt", "-i", directory / "identity", "-o"]
    payload = directory / "tree" / "private-source-name"
    assert not redirected([*encrypt, sealed, payload], env).stderr
    assert not redirected([*decrypt, opened, sealed], env).stderr
    assert payload.read_bytes() == opened.read_bytes()

    # Known-size single-file bar mode on PTY uses dark plum truecolor accent (`#DCA0EE` = 220;160;238)
    with terminal([*encrypt, directory / "bar.vcrypt", payload], env) as tty:
        out = tty.finish()
        assert b"%" in out or b"\xe2\x96\x88" in out  # `%` or `█`
        assert b"\x1b[38;2;220;160;238m" in out
        assert out.endswith(b"\x1b[2K") or b"\x1b[2K" in out

    with terminal([*decrypt, directory / "plain", sealed], env) as tty:
        out = tty.finish()
        assert b"%" in out or b"MiB" in out

    # --no-progress and --quiet and TERM=dumb and NO_COLOR hide/strip progress or colors cleanly
    with terminal([vcrypt, "--no-progress", "encrypt", "--no-self", "--to", recipient, "-o", directory / "np.vcrypt", payload], env) as tty:
        assert not tty.finish()
    with terminal([*encrypt, directory / "dumb.vcrypt", payload], dict(env, TERM="dumb")) as tty:
        assert not tty.finish()
    with terminal([*encrypt, directory / "nocolor.vcrypt", payload], dict(env, NO_COLOR="1")) as tty:
        out = tty.finish()
        assert b"\x1b[38;2;" not in out

    # Corrupt ciphertext fails cleanly without publishing output
    damaged = bytearray(sealed.read_bytes())
    damaged[-1] ^= 1
    corrupt, rejected = directory / "corrupt.vcrypt", directory / "rejected"
    corrupt.write_bytes(damaged)
    with terminal([*decrypt, rejected, corrupt], env) as tty:
        tty.finish(expected=1)
    assert not rejected.exists()
    assert redirected([*decrypt, rejected, corrupt], env, status=1).stderr

    # Unknown-size stdin stream + contested output fails with `output already exists`
    contested = directory / "contested.vcrypt"
    with terminal([*encrypt, contested, "-"], env, pipe=True) as tty:
        tty.feed(b"a" * MIB)
        time.sleep(0.1)
        assert not contested.exists()
        contested.write_bytes(b"untouched")
        tty.child.stdin.close()
        output = tty.finish(expected=1)
    assert b"output already exists" in output
    assert contested.read_bytes() == b"untouched"


def run_background_job(command):
    modes = termios.tcgetattr(2)
    modes[3] |= termios.TOSTOP
    termios.tcsetattr(2, termios.TCSANOW, modes)
    child = os.fork()
    if child == 0:
        os.setpgid(0, 0)
        os.execv(command[0], command)
    _, status = os.waitpid(child, os.WUNTRACED)
    if os.WIFSTOPPED(status):
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
        sys.exit("background CLI was stopped by the terminal")
    sys.exit(os.waitstatus_to_exitcode(status))


def test_background_job(vcrypt, directory, env, recipient):
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    source = directory / "other"
    background = directory / "background.vcrypt"
    command = [
        sys.executable,
        Path(__file__).resolve(),
        "--background-job",
        *encrypt,
        background,
        source,
    ]
    with terminal(command, env) as tty:
        assert not tty.finish(), "progress escaped to a background terminal"
    assert background.is_file()


def test_terminal_backpressure(vcrypt, directory, env, recipient):
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    source = directory / "tree" / "private-source-name"
    crowded = directory / "crowded.vcrypt"
    master, slave = os.openpty()
    try:
        original_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
        filler = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            for _ in range(20):
                for chunk in (b"x" * 4096, b"x"):
                    while True:
                        try:
                            os.write(filler, chunk)
                        except BlockingIOError:
                            break
                time.sleep(0.005)
            with subprocess.Popen(
                [*encrypt, crowded, source],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=slave,
                preexec_fn=controlling_terminal,
            ) as child:
                try:
                    assert child.wait(timeout=10) == 0, "full terminal prevented encryption"
                finally:
                    if child.poll() is None:
                        child.kill()
            assert crowded.is_file(), "full terminal prevented publication"
            assert fcntl.fcntl(slave, fcntl.F_GETFL) == original_flags, (
                "progress modified the inherited stderr flags"
            )
        finally:
            os.close(filler)
    finally:
        os.close(slave)
        os.close(master)


def test_prompt(vcrypt, directory, env):
    password = b"test-only progress passphrase"
    source, ciphertext, restored = (
        directory / name for name in ("other", "armored.age", "restored")
    )
    with terminal(
        [vcrypt, "encrypt", "--format", "age", "--passphrase", "--armor", "-o", ciphertext, source],
        env,
    ) as tty:
        tty.answer(b"Passphrase: ", password)
        tty.answer(b"Confirm passphrase: ", password)
        output = tty.finish()
    assert b"Confirm passphrase: " in output and password not in output
    assert output.index(b"Confirm passphrase: ") < output.index(b"Deriving passphrase key")

    with terminal([vcrypt, "decrypt", "--passphrase", "-o", restored, ciphertext], env) as tty:
        tty.answer(b"Passphrase: ", password)
        output = tty.finish()
    assert password not in output
    assert output.index(b"Passphrase: ") < output.index(b"Unlocking key slot")
    assert source.read_bytes() == restored.read_bytes()

    ssh = directory / "ssh"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", password, "-f", ssh],
        check=True,
        timeout=20,
    )
    ssh_ciphertext = directory / "ssh.vcrypt"
    redirected(
        [
            vcrypt,
            "encrypt",
            "--no-self",
            "--no-pq-warn",
            "--to",
            ssh.with_suffix(".pub").read_text().strip(),
            "-o",
            ssh_ciphertext,
            source,
        ],
        env,
    )
    ssh_restored = directory / "ssh-plain"
    with terminal(
        [vcrypt, "decrypt", "--no-pq-warn", "-i", ssh, "-o", ssh_restored, ssh_ciphertext], env
    ) as tty:
        prompt = b"SSH identity passphrase: "
        output = tty.read(until=prompt)
        assert b"Unlocking key slot" in output and b"Streaming payload" not in output
        tty.send_password(password)
        output = tty.finish()
    assert password not in output
    assert output.index(prompt) < output.rindex(b"\x1b[2K")
    assert source.read_bytes() == ssh_restored.read_bytes()


def main(vcrypt):
    with tempfile.TemporaryDirectory(prefix=".vaelcrypt-progress-", dir=Path.home()) as tmp:
        directory = Path(tmp)
        os.chmod(directory, 0o700)
        env = dict(
            os.environ,
            XDG_CONFIG_HOME=str(directory / "config"),
            TERM="xterm-256color",
            COLORTERM="truecolor",
        )
        env.pop("NO_COLOR", None)
        assert not redirected([vcrypt, "theme", "set", "dark"], env).stderr
        tree = directory / "tree"
        (tree / "empty").mkdir(parents=True)
        with (tree / "private-source-name").open("wb") as source:
            source.truncate(SIZE)
        (directory / "other").write_bytes(b"x" * OTHER)
        recipient = redirected([vcrypt, "key", "generate", "age", "-o", directory / "identity"], env)
        pubkey = recipient.stdout.decode().strip()
        test_stream(vcrypt, directory, env, pubkey)
        test_background_job(vcrypt, directory, env, pubkey)
        test_terminal_backpressure(vcrypt, directory, env, pubkey)
        test_packing(vcrypt, directory, env, pubkey)
        test_prompt(vcrypt, directory, env)
    print("CLI progress smoke: known-size bar, unknown-size spinner, zero-cyan, job control, backpressure, NO_COLOR, and prompt isolation passed.")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--background-job":
        run_background_job(sys.argv[2:])
    else:
        repo = Path(__file__).resolve().parents[2]
        vcrypt_path = Path(sys.argv[1]).resolve() if len(sys.argv) >= 2 else (repo / "target" / "debug" / "vcrypt")
        main(vcrypt_path)
