// ID translation for a shared directory.
//
// A server that runs without privileges serves every request as its own
// user, and the guest sees the host's IDs. A guest workload that runs as
// another user then finds the share owned by someone else, and the server
// refuses its writes. With a mapping, the server's own user and group appear
// in the guest as the guest's user and group, and requests from the guest's
// user are served as the server's own: files the guest user writes belong to
// the server's user on the host. Every other ID passes through unchanged.
//
// Without a mapping the wrapper passes everything through.

#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use std::ffi::CStr;
use std::io;
use std::sync::atomic::AtomicI32;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

use super::filesystem::{
    Context, DirEntry, Entry, Extensions, FileSystem, FsOptions, GetxattrReply, ListxattrReply,
    OpenOptions, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use super::fuse;
use crate::virtio::bindings;

type Inode = u64;
type Handle = u64;

/// The host's user and group, and the guest's that stand for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMapping {
    pub host_uid: u32,
    pub host_gid: u32,
    pub guest_uid: u32,
    pub guest_gid: u32,
}

impl IdMapping {
    /// The calling process's user and group, shown to the guest as
    /// `guest_uid` and `guest_gid`.
    pub fn for_this_process(guest_uid: u32, guest_gid: u32) -> Self {
        // SAFETY: geteuid and getegid cannot fail.
        let (host_uid, host_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Self {
            host_uid,
            host_gid,
            guest_uid,
            guest_gid,
        }
    }
}

pub struct IdMapFs<F> {
    inner: F,
    mapping: Option<IdMapping>,
}

impl<F> IdMapFs<F> {
    pub fn new(inner: F, mapping: Option<IdMapping>) -> Self {
        Self { inner, mapping }
    }

    /// A request from the guest's user is served as the host's.
    fn ctx(&self, mut ctx: Context) -> Context {
        if let Some(m) = self.mapping {
            if ctx.uid == m.guest_uid {
                ctx.uid = m.host_uid;
            }
            if ctx.gid == m.guest_gid {
                ctx.gid = m.host_gid;
            }
        }
        ctx
    }

    /// The host's user, as the guest sees it.
    fn stat(&self, mut st: bindings::stat64) -> bindings::stat64 {
        if let Some(m) = self.mapping {
            if st.st_uid == m.host_uid {
                st.st_uid = m.guest_uid;
            }
            if st.st_gid == m.host_gid {
                st.st_gid = m.guest_gid;
            }
        }
        st
    }

    fn entry(&self, mut entry: Entry) -> Entry {
        entry.attr = self.stat(entry.attr);
        entry
    }

    fn attr(
        &self,
        result: io::Result<(bindings::stat64, Duration)>,
    ) -> io::Result<(bindings::stat64, Duration)> {
        result.map(|(st, timeout)| (self.stat(st), timeout))
    }
}

impl<F: FileSystem<Inode = Inode, Handle = Handle>> FileSystem for IdMapFs<F> {
    type Inode = Inode;
    type Handle = Handle;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        self.inner.init(capable)
    }

    fn destroy(&self) {
        self.inner.destroy()
    }

    fn lookup(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        self.inner
            .lookup(self.ctx(ctx), parent, name)
            .map(|e| self.entry(e))
    }

    fn forget(&self, ctx: Context, inode: Inode, count: u64) {
        self.inner.forget(self.ctx(ctx), inode, count)
    }

    fn batch_forget(&self, ctx: Context, requests: Vec<(Inode, u64)>) {
        self.inner.batch_forget(self.ctx(ctx), requests)
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Option<Handle>,
    ) -> io::Result<(bindings::stat64, Duration)> {
        self.attr(self.inner.getattr(self.ctx(ctx), inode, handle))
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: Inode,
        mut attr: bindings::stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(bindings::stat64, Duration)> {
        if let Some(m) = self.mapping {
            if valid.contains(SetattrValid::UID) && attr.st_uid == m.guest_uid {
                attr.st_uid = m.host_uid;
            }
            if valid.contains(SetattrValid::GID) && attr.st_gid == m.guest_gid {
                attr.st_gid = m.host_gid;
            }
        }
        self.attr(
            self.inner
                .setattr(self.ctx(ctx), inode, attr, handle, valid),
        )
    }

    fn readlink(&self, ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        self.inner.readlink(self.ctx(ctx), inode)
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.inner
            .symlink(self.ctx(ctx), linkname, parent, name, extensions)
            .map(|e| self.entry(e))
    }

    fn mknod(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.inner
            .mknod(self.ctx(ctx), inode, name, mode, rdev, umask, extensions)
            .map(|e| self.entry(e))
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.inner
            .mkdir(self.ctx(ctx), parent, name, mode, umask, extensions)
            .map(|e| self.entry(e))
    }

    fn unlink(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.inner.unlink(self.ctx(ctx), parent, name)
    }

    fn rmdir(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.inner.rmdir(self.ctx(ctx), parent, name)
    }

    fn rename(
        &self,
        ctx: Context,
        olddir: Inode,
        oldname: &CStr,
        newdir: Inode,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        self.inner
            .rename(self.ctx(ctx), olddir, oldname, newdir, newname, flags)
    }

    fn link(
        &self,
        ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        self.inner
            .link(self.ctx(ctx), inode, newparent, newname)
            .map(|e| self.entry(e))
    }

    fn open(
        &self,
        ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.inner.open(self.ctx(ctx), inode, kill_priv, flags)
    }

    fn create(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        self.inner
            .create(
                self.ctx(ctx),
                parent,
                name,
                mode,
                kill_priv,
                flags,
                umask,
                extensions,
            )
            .map(|(e, handle, options)| (self.entry(e), handle, options))
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        w: W,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        flags: u32,
    ) -> io::Result<usize> {
        self.inner.read(
            self.ctx(ctx),
            inode,
            handle,
            w,
            size,
            offset,
            lock_owner,
            flags,
        )
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        r: R,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<usize> {
        self.inner.write(
            self.ctx(ctx),
            inode,
            handle,
            r,
            size,
            offset,
            lock_owner,
            delayed_write,
            kill_priv,
            flags,
        )
    }

    fn flush(&self, ctx: Context, inode: Inode, handle: Handle, lock_owner: u64) -> io::Result<()> {
        self.inner.flush(self.ctx(ctx), inode, handle, lock_owner)
    }

    fn fsync(&self, ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        self.inner.fsync(self.ctx(ctx), inode, datasync, handle)
    }

    fn fallocate(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        self.inner
            .fallocate(self.ctx(ctx), inode, handle, mode, offset, length)
    }

    fn release(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
        handle: Handle,
        flush: bool,
        flock_release: bool,
        lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.inner.release(
            self.ctx(ctx),
            inode,
            flags,
            handle,
            flush,
            flock_release,
            lock_owner,
        )
    }

    fn statfs(&self, ctx: Context, inode: Inode) -> io::Result<bindings::statvfs64> {
        self.inner.statfs(self.ctx(ctx), inode)
    }

    fn setxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        self.inner
            .setxattr(self.ctx(ctx), inode, name, value, flags)
    }

    fn getxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        self.inner.getxattr(self.ctx(ctx), inode, name, size)
    }

    fn listxattr(&self, ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        self.inner.listxattr(self.ctx(ctx), inode, size)
    }

    fn removexattr(&self, ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        self.inner.removexattr(self.ctx(ctx), inode, name)
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.inner.opendir(self.ctx(ctx), inode, flags)
    }

    fn readdir<A>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        add_entry: A,
    ) -> io::Result<()>
    where
        A: FnMut(DirEntry) -> io::Result<usize>,
    {
        self.inner
            .readdir(self.ctx(ctx), inode, handle, size, offset, add_entry)
    }

    fn readdirplus<A>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: A,
    ) -> io::Result<()>
    where
        A: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        self.inner
            .readdirplus(self.ctx(ctx), inode, handle, size, offset, |dir, entry| {
                add_entry(dir, self.entry(entry))
            })
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        self.inner.fsyncdir(self.ctx(ctx), inode, datasync, handle)
    }

    fn releasedir(&self, ctx: Context, inode: Inode, flags: u32, handle: Handle) -> io::Result<()> {
        self.inner.releasedir(self.ctx(ctx), inode, flags, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        self.inner.access(self.ctx(ctx), inode, mask)
    }

    fn lseek(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        self.inner
            .lseek(self.ctx(ctx), inode, handle, offset, whence)
    }

    fn copyfilerange(
        &self,
        ctx: Context,
        inode_in: Inode,
        handle_in: Handle,
        offset_in: u64,
        inode_out: Inode,
        handle_out: Handle,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> io::Result<usize> {
        self.inner.copyfilerange(
            self.ctx(ctx),
            inode_in,
            handle_in,
            offset_in,
            inode_out,
            handle_out,
            offset_out,
            len,
            flags,
        )
    }

    fn setupmapping(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        host_shm_base: u64,
        shm_size: u64,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> io::Result<()> {
        self.inner.setupmapping(
            self.ctx(ctx),
            inode,
            handle,
            foffset,
            len,
            flags,
            moffset,
            host_shm_base,
            shm_size,
            #[cfg(target_os = "macos")]
            map_sender,
        )
    }

    fn removemapping(
        &self,
        ctx: Context,
        requests: Vec<fuse::RemovemappingOne>,
        host_shm_base: u64,
        shm_size: u64,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> io::Result<()> {
        self.inner.removemapping(
            self.ctx(ctx),
            requests,
            host_shm_base,
            shm_size,
            #[cfg(target_os = "macos")]
            map_sender,
        )
    }

    fn ioctl(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        flags: u32,
        cmd: u32,
        arg: u64,
        in_size: u32,
        out_size: u32,
        exit_code: &Arc<AtomicI32>,
    ) -> io::Result<Vec<u8>> {
        self.inner.ioctl(
            self.ctx(ctx),
            inode,
            handle,
            flags,
            cmd,
            arg,
            in_size,
            out_size,
            exit_code,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped() -> IdMapFs<()> {
        IdMapFs::new(
            (),
            Some(IdMapping {
                host_uid: 501,
                host_gid: 20,
                guest_uid: 1000,
                guest_gid: 1000,
            }),
        )
    }

    #[test]
    fn the_guest_user_is_served_as_the_host_user_and_shown_back() {
        let fs = mapped();
        let ctx = fs.ctx(Context {
            uid: 1000,
            gid: 1000,
            pid: 1,
        });
        assert_eq!((ctx.uid, ctx.gid), (501, 20));
        let root = fs.ctx(Context {
            uid: 0,
            gid: 0,
            pid: 1,
        });
        assert_eq!((root.uid, root.gid), (0, 0));
        let mut st: bindings::stat64 = unsafe { std::mem::zeroed() };
        st.st_uid = 501;
        st.st_gid = 20;
        let shown = fs.stat(st);
        assert_eq!((shown.st_uid, shown.st_gid), (1000, 1000));
        st.st_uid = 7;
        assert_eq!(fs.stat(st).st_uid, 7);
    }

    #[test]
    fn without_a_mapping_everything_passes_through() {
        let fs = IdMapFs::new((), None);
        let ctx = fs.ctx(Context {
            uid: 1000,
            gid: 1000,
            pid: 1,
        });
        assert_eq!(ctx.uid, 1000);
    }
}
