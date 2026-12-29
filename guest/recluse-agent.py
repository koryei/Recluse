#!/usr/bin/env python3
"""Guest agent for recluse sandboxes.

Listens on AF_VSOCK port 5005 (reached through Firecracker's vsock UDS proxy).
Protocol is one request line per connection, one response line back:

  PING                         -> PONG
  RUN <base64(command)>        -> RC <exit_code> <base64(combined output)>
                                  or ERR <base64(message)>

Commands run through /bin/bash in /root with a fixed environment.
"""
import base64
import itertools
import os
import socket
import subprocess
import threading

PORT = 5005
OUTDIR = "/run/recluse-agent"
MAX_OUT = 4 << 20
MAX_REQ = 16 << 20
ENV = {
    "HOME": "/root",
    "USER": "root",
    "LOGNAME": "root",
    "SHELL": "/bin/bash",
    "TERM": "dumb",
    "LANG": "C.UTF-8",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
}
_ids = itertools.count(1)


def b64(data):
    return base64.b64encode(data)


def handle(conn):
    with conn:
        f = conn.makefile("rwb")
        line = f.readline(MAX_REQ + 1)
        if not line:
            return
        if len(line) > MAX_REQ:
            try:
                f.write(b"ERR " + b64(b"request too large") + b"\n")
                f.flush()
            except OSError:
                pass
            return
        parts = line.decode("utf-8", "replace").rstrip("\n").split(" ", 1)
        op = parts[0]
        try:
            if op == "PING":
                resp = b"PONG\n"
            elif op == "RUN":
                cmd = base64.b64decode(parts[1]).decode("utf-8", "replace")
                os.makedirs(OUTDIR, exist_ok=True)
                path = os.path.join(OUTDIR, "out-%d-%d" % (os.getpid(), next(_ids)))
                with open(path, "wb") as out:
                    p = subprocess.Popen(
                        ["/bin/bash", "-c", cmd],
                        stdin=subprocess.DEVNULL,
                        stdout=out,
                        stderr=subprocess.STDOUT,
                        cwd="/root",
                        env=ENV,
                        start_new_session=True,
                    )
                    rc = p.wait()
                if rc < 0:
                    rc = 128 - rc
                with open(path, "rb") as fh:
                    size = os.fstat(fh.fileno()).st_size
                    if size > MAX_OUT:
                        fh.seek(size - MAX_OUT)
                    data = fh.read(MAX_OUT)
                try:
                    os.unlink(path)
                except OSError:
                    pass
                resp = b"RC %d %s\n" % (rc, b64(data))
            else:
                resp = b"ERR " + b64(b"unknown op: " + op.encode()) + b"\n"
        except Exception as e:  # keep the agent alive whatever happens
            resp = b"ERR " + b64(("%s: %s" % (type(e).__name__, e)).encode()) + b"\n"
        try:
            f.write(resp)
            f.flush()
        except OSError:
            pass


def main():
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((socket.VMADDR_CID_ANY, PORT))
    s.listen(64)
    while True:
        try:
            conn, _ = s.accept()
        except OSError:
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
