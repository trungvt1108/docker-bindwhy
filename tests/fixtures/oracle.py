"""Run as the selected process in a disposable lab container."""

import errno
import json
import os
import signal
import sys

operation, path, multi = sys.argv[1:]
# PID 1 only accepts signals with an installed handler. Consume them synchronously.
signal.signal(signal.SIGUSR1, lambda *_: sys.exit("Unexpected async signal"))
signal.signal(signal.SIGUSR2, lambda *_: sys.exit("Unexpected worker-stop signal"))
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1, signal.SIGUSR2})
if multi == "worker":
    child_pid = os.fork()
    if child_pid:
        while True:
            if signal.sigwait({signal.SIGUSR1, signal.SIGUSR2}) == signal.SIGUSR2:
                os.kill(child_pid, signal.SIGKILL)
                os.waitpid(child_pid, 0)
                print(json.dumps("WORKER_EXITED"), flush=True)
                continue
            os.kill(child_pid, signal.SIGUSR1)
    os.setgroups([])
    os.setgid(33)
    os.setuid(33)


def credentials():
    with open("/proc/self/status", encoding="ascii") as stream:
        status = dict(line.split(":", 1) for line in stream if ":" in line)
    return [os.getuid(), os.getgid(), os.getgroups(), int(status["CapEff"], 16)]


print(json.dumps(credentials()), flush=True)
while True:
    signal.sigwait({signal.SIGUSR1})
    result = "OK"
    try:
        if operation == "delete":
            os.unlink(path)
        elif operation == "exec":
            child = os.fork()
            if child == 0:
                try:
                    os.execv(path, [path])
                except OSError as exc:
                    os._exit(exc.errno)
            code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
            if code:
                result = errno.errorcode[code]
        else:
            if operation == "write" and os.path.isdir(path):
                destination = path + "/probe"
                action = "create"
            else:
                destination = path
                action = operation
            fd = os.open(
                destination,
                {
                    "read": os.O_RDONLY,
                    "write": os.O_WRONLY,
                    "create": os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                }[action],
                0o600,
            )
            os.close(fd)
    except OSError as exc:
        result = errno.errorcode[exc.errno]
    print(json.dumps([result, credentials()]), flush=True)
