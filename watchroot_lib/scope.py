"""Mount-aware boundaries for recursive scans. Resolve names relative to held fds."""
import collections
import contextvars
import os
import re
import stat
from pathlib import Path

LOCAL = frozenset(("ext2 ext3 ext4 xfs btrfs f2fs jfs reiserfs zfs bcachefs overlay "
                  "tmpfs ramfs squashfs erofs vfat exfat ntfs ntfs3 udf iso9660 rootfs").split())
VIRTUAL = frozenset(("proc sysfs devtmpfs devpts cgroup cgroup2 pstore securityfs "
                    "debugfs tracefs fusectl mqueue hugetlbfs configfs binfmt_misc "
                    "efivarfs bpf nsfs rpc_pipefs autofs selinuxfs").split())
REMOTE = frozenset("nfs nfs4 cifs smb3 ceph glusterfs 9p virtiofs afs ncpfs".split())
BOUNDARY = contextvars.ContextVar('watchroot_scope',default=None)


def clean(text):
    return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),text)


def mount_id(fd):
    with open(f'/proc/self/fdinfo/{fd}',encoding='ascii') as f:
        for line in f:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise OSError("no mount id for open file")


def guard(path):
    policy=BOUNDARY.get()
    if policy and not policy.allowed(path):
        raise FileNotFoundError("outside recursive scope")


def checked_fd(fd, path):
    policy=BOUNDARY.get()
    if policy and policy.ids and mount_id(fd) not in policy.ids:
        raise OSError("mount changed during scan at "+path)


class Boundary:
    def __init__(self, base, live, scan):
        self.scan=scan
        self.live=live
        self.ids=set()
        self.blocked={'/proc':'virtual','/sys':'virtual'}
        self.unknown=set()
        self.active=set()
        self.seen_dirs=set()
        self.cache=collections.OrderedDict()
        self.skipped=collections.Counter()
        self.examples=[]
        self.full=scan.full
        root=os.readlink(f'/proc/self/fd/{base}')
        if not root.startswith("/") or root.endswith(' (deleted)'):
            raise OSError("cannot locate scan root")
        self.base=root.rstrip('/')
        root_id=mount_id(base)
        found=False
        with open('/proc/self/mountinfo',encoding='utf-8',errors='surrogateescape') as f:
            for n,line in enumerate(f):
                if n>65535 or len(line)>65536:
                    raise OSError("mount inventory exceeds safety limit")
                first,second=line.split(' - ',1)
                fields=first.split()
                ident=int(fields[0])
                point=clean(fields[4])
                fs=second.split()[0]
                if ident==root_id:
                    if fs not in LOCAL:
                        raise OSError("unsupported root mount type "+fs)
                    self.ids.add(ident)
                    found=True
                elif point.startswith(self.base+'/'):
                    self.register(point[len(self.base):],ident,fs,clean(fields[3]))
        if not found:
            raise OSError("scan root missing from mount inventory")

    def register(self, path, ident, fs, root):
        if not self.live:
            self.blocked[path]='nested image mount'
        elif path=='/dev':
            self.ids.add(ident)  # Only descend to the separately checked shm tree.
        elif fs in VIRTUAL:
            self.blocked[path]='virtual or automount'
        elif fs in REMOTE or fs.startswith('fuse.'):
            self.blocked[path]='remote or userspace mount'
        elif fs not in LOCAL:
            self.blocked[path]='unclassified mount'
            self.unknown.add(path)
        elif root!='/' and fs not in ('btrfs','zfs'):
            self.blocked[path]='bind mount'
        else:
            self.ids.add(ident)

    def allowed(self,path):
        while path:
            if path in self.blocked:
                return False
            path=path.rpartition('/')[0]
        return True

    def omit(self,path,reason):
        self.skipped[reason]+=1
        if len(self.examples)<30:
            self.examples.append((path,reason))

    def entry(self,path):
        reason=self.blocked.get(path)
        if reason:
            self.omit(path,reason)
            if path in self.unknown:
                self.scan.file_gap(path,'cannot classify mount safely',False,False)
            return False
        return True

    def directory(self,fd,path,s):
        checked_fd(fd,path)
        actual=os.fstat(fd)
        if not os.path.samestat(actual,s):
            raise OSError("directory changed during scan")
        key=(actual.st_dev,actual.st_ino)
        if key in self.active or key in self.seen_dirs:
            self.omit(path,"directory alias")
            return None
        self.active.add(key)
        # Keep a bounded set to recognize duplicate filesystem roots.
        if len(self.seen_dirs)<32768:
            self.seen_dirs.add(key)
        return key

    def finish(self):
        self.scan.inventory['excluded']={'counts':dict(self.skipped),'examples':self.examples}
        self.cache.clear()


def read_regular(scan,parent,name,path,s,limit,prefix,on_open):
    """Pin the inode before opening it for content. Never read a substituted device."""
    held=os.open(name,os.O_PATH | os.O_NOFOLLOW,dir_fd=parent)
    try:
        actual=os.fstat(held)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(s,actual):
            raise OSError('file changed before open')
        checked_fd(held,path)
        fd=os.open('/proc/self/fd/'+str(held),os.O_RDONLY | os.O_NONBLOCK)
    finally:
        os.close(held)
    import hashlib
    with os.fdopen(fd,'rb') as f:
        actual=os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(actual,s):
            raise OSError("type changed")
        if not scan.building and s.st_mode & 0o111:
            on_open(scan,fd,path,{'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid})
        key=(s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
        cache=scan.boundary.cache if scan.full and s.st_nlink>1 else None
        cached=cache.get(key) if cache is not None else None
        size=0
        if cached is not None:
            data,digest=cached
            size=s.st_size
            scan.counts['reused_hashes']+=1
        else:
            scan.monitor.file_size=s.st_size
            scan.monitor.file_read=0
            h=hashlib.sha256()
            data=b""
            while True:
                block=f.read(min(1024**2 if size else prefix,s.st_size-size+1))
                if not block:
                    break
                if size==0:
                    data=block
                size+=len(block)
                scan.monitor.file_read=size
                scan.counts['bytes_read']+=len(block)
                if size>s.st_size or (not scan.full and size>limit):
                    raise OSError("file grew during read")
                h.update(block)
            digest=h.hexdigest()
        end=os.fstat(fd)
        if (size!=s.st_size or s.st_ctime_ns!=end.st_ctime_ns or end.st_size!=size or
                s.st_mtime_ns!=end.st_mtime_ns or not os.path.samestat(s,end) or
                not os.path.samestat(s,os.stat(name,dir_fd=parent,follow_symlinks=False))):
            raise OSError('file changed during read')
        if cache is not None and cached is None:
            if len(cache)>=32:
                cache.popitem(last=False)
            cache[key]=(data,digest)
        return digest,data
