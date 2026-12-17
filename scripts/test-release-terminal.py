"""Exercise the packaged panic=abort CLI with a real controlling terminal."""
import errno
import fcntl
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


BINARY = str(Path(sys.argv[1]).resolve(strict=True))
PASSWORD = secrets.token_hex(24).encode()
VALUE = secrets.token_hex(16).encode()
PASTE_ON, PASTE_OFF = b"\x1b[?2004h", b"\x1b[?2004l"


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class Terminal:
    def __init__(self, env):
        self.master, self.slave = os.openpty()
        os.set_blocking(self.master, False)
        self.original = termios.tcgetattr(self.slave)
        self.data = bytearray()
        self.cursor = 0
        self.child = subprocess.Popen(
            [BINARY, "admin"], env=env, cwd=env["HOME"], stdin=self.slave,
            stdout=self.slave, stderr=self.slave, preexec_fn=controlling_terminal,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.child.poll() is None:
            self.child.kill()
            self.wait()
        for fd in (self.master, self.slave):
            if fd is not None:
                os.close(fd)

    def drain(self, delay):
        # A macOS session leader can wait for all output to be read at exit.
        if self.master is None:
            time.sleep(delay)
            return False
        if not select.select([self.master], [], [], delay)[0]:
            return False
        try:
            chunk = os.read(self.master, 65536)
        except OSError as e:
            if e.errno in (errno.EIO, errno.EAGAIN):
                return False
            raise
        self.data.extend(chunk)
        assert len(self.data) < 1024 * 1024, "unexpected terminal output volume"
        assert PASSWORD not in self.data and VALUE not in self.data, "hidden input echoed"
        return bool(chunk)

    def until(self, prompt):
        deadline = time.monotonic() + 30
        while True:
            at = self.data.find(prompt, self.cursor)
            if at >= 0:
                self.cursor = at + len(prompt)
                return
            assert time.monotonic() < deadline, "terminal prompt timed out"
            if not self.drain(0.05) and self.child.poll() is not None:
                assert self.drain(0), "CLI exited before expected terminal prompt"

    def send(self, data):
        deadline = time.monotonic() + 5
        while data:
            assert time.monotonic() < deadline, "terminal write timed out"
            if select.select([], [self.master], [], 0.05)[1]:
                data = data[os.write(self.master, data):]
            self.drain(0)

    def unlock(self):
        self.until(b"Master password: ")
        self.send(PASSWORD + b"\r")
        self.until(b"vaultos> ")

    def wait(self):
        deadline = time.monotonic() + 15
        while self.child.poll() is None:
            assert time.monotonic() < deadline, "CLI failed to leave the terminal"
            self.drain(0.02)
        while self.drain(0):
            assert time.monotonic() < deadline, "terminal output did not finish"
        return self.child.returncode

    def restored(self):
        after = termios.tcgetattr(self.slave)
        assert after == self.original, "terminal flags or control characters changed"
        assert self.data.rfind(PASTE_OFF) > self.data.rfind(PASTE_ON) >= 0, "paste mode still on"
        # Confirm canonical input and echo still work on the very same PTY.
        self.send(b"probe\n")
        self.until(b"probe")
        assert select.select([self.slave], [], [], 2)[0], "canonical line unavailable"
        assert os.read(self.slave, 64) == b"probe\n"


def run(home):
    env = {key: home for key in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                                "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "XDG_CACHE_HOME")}
    env.update(PATH=os.environ["PATH"], TERM="xterm-256color",
               VAULTOS_DATA_DIR=str(Path(home) / "data"), VAULTOS_SYNC_NUDGE="off")

    def cli(*args):
        return subprocess.run([BINARY, "--password-stdin", *args], cwd=home, env=env,
                              input=PASSWORD + b"\n", capture_output=True, timeout=60, check=True)

    cli("init")
    for where in ("password", "command", "value"):
        for event in ("Ctrl-C", "SIGTERM", "SIGHUP", "disconnect"):
            print("Checking", where, event, flush=True)
            with Terminal(env) as tty:
                if where == "password":
                    tty.until(b"Master password: ")
                else:
                    tty.unlock()
                if where == "value":
                    tty.send(b"add Demo INCOMPLETE\r")
                    tty.until(b"Value: ")
                    tty.send(b"\x1b[200~" + VALUE)
                if event == "Ctrl-C":
                    tty.send(b"\x03")
                elif event == "disconnect":
                    os.close(tty.master)
                    tty.master = None
                else:
                    tty.child.send_signal(getattr(signal, event))
                status = tty.wait()
                assert status != 0 or event == "disconnect", "interruption reported success"
                if event != "disconnect":
                    tty.restored()
                # A hung-up slave can no longer answer tcgetattr. The next
                # session must acquire the owner lock and use a fresh PTY.
    with Terminal(env) as tty:
        tty.unlock()
        tty.send(b"add Demo RAW\r")
        tty.until(b"Value: ")
        tty.send(VALUE + b"\n" + VALUE + b"\n")
        tty.until(b"Multiple input lines discarded")
        tty.until(b"vaultos> ")
        tty.send(b"add Demo WHOLE\r")
        tty.until(b"Value: ")
        tty.send(b"\x1b[200~" + VALUE + b"\r\n" + VALUE + b"\x1b[201~\r")
        tty.until(b'"stored"')
        tty.until(b"vaultos> ")
        tty.send(b"exit\r")
        assert tty.wait() == 0
        tty.restored()
    assert cli("read", "-n", "vault://Demo/WHOLE").stdout == VALUE + b"\n" + VALUE
    names = cli("keys", "Demo").stdout
    assert b"INCOMPLETE" not in names and b"RAW" not in names
    print("Release terminal restoration and paste checks passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="vaultos-pty-") as tmp:
        run(os.path.realpath(tmp))
