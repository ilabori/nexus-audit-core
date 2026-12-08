"""Platform-specific primitives for isolated Nexus Universal audit core."""
import os
import time
import stat
from contextlib import contextmanager
from pathlib import Path

@contextmanager
def exclusive_lock(path, timeout=15):
    path=Path(path)
    if path.is_symlink():
        raise ValueError("LOCK_SYMLINK")
    fd=os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600)
    locked=False
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or getattr(s,"st_file_attributes",0)&1024:
            raise ValueError("UNSAFE_LOCK_FILE")
        deadline=time.monotonic()+timeout
        while True:
            try:
                if os.name=="nt":
                    import msvcrt
                    os.lseek(fd,0,os.SEEK_SET)
                    msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                locked=True
                break
            except OSError as e:
                import errno
                if e.errno not in (errno.EACCES,errno.EAGAIN,errno.EDEADLK):
                    raise
                if time.monotonic()>=deadline:
                    raise TimeoutError("LOCK_BUSY") from e
                time.sleep(.025)
        yield
    finally:
        if locked and os.name=="nt":
            os.lseek(fd,0,os.SEEK_SET)
            msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
        os.close(fd)

def durable_replace(src,dst):
    if os.name=="nt":
        import ctypes
        from ctypes import wintypes
        fn=ctypes.WinDLL("kernel32",use_last_error=True).MoveFileExW
        fn.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD]
        fn.restype=wintypes.BOOL
        if not fn(str(src),str(dst),9):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        os.replace(src,dst)
        fd=os.open(Path(dst).parent,os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
