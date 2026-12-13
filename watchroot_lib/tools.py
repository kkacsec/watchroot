"""Small bounded runner for optional, host-installed inventory tools."""
import os
from pathlib import Path
import selectors
import stat
import subprocess
import time

SYSTEM = '/usr/sbin:/usr/bin:/sbin:/bin'
TOOLS = {'bpftool','dpkg','dpkg-query','rpm','pacman','apk'}


class ToolError(Exception):
    pass


class ToolMissing(ToolError):
    """The host lacks a tool in the trusted search path."""


def executable(name):
    if name not in TOOLS:
        raise ToolError('unknown tool')
    blocked = False
    for folder in SYSTEM.split(':'):
        candidate = Path(folder)/name
        try:
            path = candidate.resolve(strict=True)
            st = path.stat()
        except (FileNotFoundError,NotADirectoryError):
            continue
        except RuntimeError as err:
            raise ToolError('cannot resolve system tool '+name) from err
        if not (stat.S_ISREG(st.st_mode) and st.st_mode & 0o111 and os.access(path, os.X_OK)):
            blocked = True
            continue
        for parent in (path, *path.parents):
            m = parent.stat()
            if m.st_uid != 0 or m.st_mode & 0o022:
                raise ToolError('untrusted system tool or directory for '+name)
        return str(path)
    if blocked:
        raise ToolError(name+' is present but cannot be executed')
    raise ToolMissing(name+' is unavailable in the system directories')


def run(args, timeout=10, limit=4*1024**2):
    env={'PATH':SYSTEM,'LC_ALL':'C','HOME':'/nonexistent','PAGER':'cat','TERM':'dumb'}
    proc=subprocess.Popen([executable(args[0]),*args[1:]], shell=False, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd='/')
    out,err=bytearray(),bytearray()
    end=time.monotonic()+timeout
    with proc, selectors.DefaultSelector() as selector:
        try:
            selector.register(proc.stdout,selectors.EVENT_READ,out)
            selector.register(proc.stderr,selectors.EVENT_READ,err)
            while selector.get_map():
                remaining=end-time.monotonic()
                if remaining<=0:
                    raise ToolError(args[0]+' exceeded time limit')
                for key,_ in selector.select(remaining):
                    block=os.read(key.fd,65536)
                    if block:
                        key.data.extend(block)
                        if len(out)+len(err)>limit:
                            raise ToolError(args[0]+' exceeded output limit')
                    else:
                        selector.unregister(key.fileobj)
            code=proc.wait(timeout=max(0,end-time.monotonic()))
            return code,bytes(out),bytes(err)
        except subprocess.TimeoutExpired as e:
            raise ToolError(args[0]+' exceeded time limit') from e
        finally:
            if proc.poll() is None:
                proc.kill()
