// Quota wrapper for PassthroughFs.
//
// Bounds the logical size of a shared directory: the sizes of its regular
// files, and of its symlinks by their target's length. Directories and holes
// do not count. A request that would grow the share past the limit fails with
// ENOSPC, and statfs reports the limit as the filesystem's size.
//
// Growth is charged before a request is passed on: a write past a file's end,
// a setattr that grows a file, fallocate without KEEP_SIZE, copy_file_range
// past the destination's end, a symlink, and a hard link. What the host
// changes in the shared directory does not pass through here, and neither
// do removals, which are not tracked one by one. So the share is walked
// again before a charge whenever the count is older than RECOUNT_AFTER, and
// whenever the charge would pass the limit: the count catches up with what
// the guest removed, and with what the host wrote or removed, before
// anything is refused or let through.
//
// Every other request goes to the passthrough unchanged.

#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

use super::filesystem::{
    Context, DirEntry, Entry, Extensions, FileSystem, FsOptions, GetxattrReply, ListxattrReply,
    OpenOptions, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use super::fuse;
use super::inode_alloc::InodeAllocator;
use super::passthrough::{self, PassthroughFs};
use crate::virtio::bindings;

type Inode = u64;
type Handle = u64;

/// How old a count may be before a charge walks the share again. It bounds
/// what the host can write unseen to what it writes in this time.
const RECOUNT_AFTER: Duration = Duration::from_secs(1);

fn enospc() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSPC)
}

/// The logical size of the tree at `root`, following no symlink.
pub(crate) fn logical_size(root: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() || meta.file_type().is_symlink() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

/// What the share holds, as far as the wrapper knows.
struct Usage {
    /// The last walk, plus what requests settled since. None until the share
    /// is first walked.
    counted: Option<u64>,
    counted_at: Instant,
    /// Charged to requests still running. A walk does not see all of their
    /// growth yet, so it is kept apart from the count: a walk can only make
    /// the total too high, never too low.
    pending: u64,
}

impl Usage {
    fn recount(&mut self, root: &Path) -> io::Result<u64> {
        let counted = logical_size(root)?;
        self.counted = Some(counted);
        self.counted_at = Instant::now();
        Ok(counted)
    }
}

pub struct PassthroughFsQuota {
    inner: PassthroughFs,
    root: PathBuf,
    limit: u64,
    usage: Mutex<Usage>,
}

impl PassthroughFsQuota {
    pub fn new(
        cfg: passthrough::Config,
        limit: u64,
        inode_alloc: Arc<InodeAllocator>,
    ) -> io::Result<Self> {
        let root = PathBuf::from(&cfg.root_dir);
        Ok(Self {
            inner: PassthroughFs::new(cfg, inode_alloc)?,
            root,
            limit,
            usage: Mutex::new(Usage {
                counted: None,
                counted_at: Instant::now(),
                pending: 0,
            }),
        })
    }

    /// Reserves `grow` bytes for a request, or fails with ENOSPC if a fresh
    /// count of the share leaves no room for them. The request then calls
    /// `settle` with what it reserved and what it grew.
    fn charge(&self, grow: u64) -> io::Result<()> {
        if grow == 0 {
            return Ok(());
        }
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        let mut counted = match usage.counted {
            Some(counted) if usage.counted_at.elapsed() < RECOUNT_AFTER => counted,
            _ => usage.recount(&self.root)?,
        };
        if counted.saturating_add(usage.pending).saturating_add(grow) > self.limit {
            counted = usage.recount(&self.root)?;
            if counted.saturating_add(usage.pending).saturating_add(grow) > self.limit {
                return Err(enospc());
            }
        }
        usage.pending += grow;
        Ok(())
    }

    /// Ends a reservation: `grew` of the `reserved` bytes were used.
    fn settle(&self, reserved: u64, grew: u64) {
        if reserved == 0 && grew == 0 {
            return;
        }
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        usage.pending = usage.pending.saturating_sub(reserved);
        if let Some(counted) = usage.counted.as_mut() {
            *counted = counted.saturating_add(grew.min(reserved));
        }
    }

    /// Takes off what a request freed.
    fn shrink(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(counted) = usage.counted.as_mut() {
            *counted = counted.saturating_sub(bytes);
        }
    }

    fn size_of(&self, ctx: Context, inode: Inode, handle: Option<Handle>) -> io::Result<u64> {
        let (st, _) = self.inner.getattr(ctx, inode, handle)?;
        Ok(u64::try_from(st.st_size).unwrap_or(0))
    }
}

impl FileSystem for PassthroughFsQuota {
    type Inode = Inode;
    type Handle = Handle;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let opts = self.inner.init(capable)?;
        // A guest that buffers writes would see ENOSPC only at fsync or
        // close; without the writeback cache it sees it at the write.
        Ok(opts & !FsOptions::WRITEBACK_CACHE)
    }

    fn destroy(&self) {
        self.inner.destroy()
    }

    fn lookup(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        self.inner.lookup(ctx, parent, name)
    }

    fn forget(&self, ctx: Context, inode: Inode, count: u64) {
        self.inner.forget(ctx, inode, count)
    }

    fn batch_forget(&self, ctx: Context, requests: Vec<(Inode, u64)>) {
        self.inner.batch_forget(ctx, requests)
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Option<Handle>,
    ) -> io::Result<(bindings::stat64, Duration)> {
        self.inner.getattr(ctx, inode, handle)
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: Inode,
        attr: bindings::stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(bindings::stat64, Duration)> {
        if !valid.contains(SetattrValid::SIZE) {
            return self.inner.setattr(ctx, inode, attr, handle, valid);
        }
        let before = self.size_of(ctx, inode, handle)?;
        let after = u64::try_from(attr.st_size).unwrap_or(0);
        let grow = after.saturating_sub(before);
        self.charge(grow)?;
        let done = self.inner.setattr(ctx, inode, attr, handle, valid);
        match &done {
            Ok(_) => {
                self.settle(grow, grow);
                self.shrink(before.saturating_sub(after));
            }
            Err(_) => self.settle(grow, 0),
        }
        done
    }

    fn readlink(&self, ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        self.inner.readlink(ctx, inode)
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        let grow = linkname.to_bytes().len() as u64;
        self.charge(grow)?;
        let done = self.inner.symlink(ctx, linkname, parent, name, extensions);
        self.settle(grow, if done.is_ok() { grow } else { 0 });
        done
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
            .mknod(ctx, inode, name, mode, rdev, umask, extensions)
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
        self.inner.mkdir(ctx, parent, name, mode, umask, extensions)
    }

    fn unlink(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.inner.unlink(ctx, parent, name)
    }

    fn rmdir(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.inner.rmdir(ctx, parent, name)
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
            .rename(ctx, olddir, oldname, newdir, newname, flags)
    }

    fn link(
        &self,
        ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        // The walk counts a file once for each of its names.
        let grow = self.size_of(ctx, inode, None)?;
        self.charge(grow)?;
        let done = self.inner.link(ctx, inode, newparent, newname);
        self.settle(grow, if done.is_ok() { grow } else { 0 });
        done
    }

    fn open(
        &self,
        ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.inner.open(ctx, inode, kill_priv, flags)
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
            .create(ctx, parent, name, mode, kill_priv, flags, umask, extensions)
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
        self.inner
            .read(ctx, inode, handle, w, size, offset, lock_owner, flags)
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
        let before = self.size_of(ctx, inode, Some(handle))?;
        // O_APPEND writes land at the end, whatever the offset says.
        let start = if flags & libc::O_APPEND as u32 != 0 {
            before
        } else {
            offset
        };
        let grow = (start + u64::from(size)).saturating_sub(before);
        self.charge(grow)?;
        match self.inner.write(
            ctx,
            inode,
            handle,
            r,
            size,
            offset,
            lock_owner,
            delayed_write,
            kill_priv,
            flags,
        ) {
            Ok(written) => {
                self.settle(grow, (start + written as u64).saturating_sub(before));
                Ok(written)
            }
            Err(error) => {
                self.settle(grow, 0);
                Err(error)
            }
        }
    }

    fn flush(&self, ctx: Context, inode: Inode, handle: Handle, lock_owner: u64) -> io::Result<()> {
        self.inner.flush(ctx, inode, handle, lock_owner)
    }

    fn fsync(&self, ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        self.inner.fsync(ctx, inode, datasync, handle)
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
        // KEEP_SIZE allocates blocks without growing the file's size.
        let grow = if mode & bindings::LINUX_FALLOC_FL_KEEP_SIZE as u32 != 0 {
            0
        } else {
            let before = self.size_of(ctx, inode, Some(handle))?;
            (offset + length).saturating_sub(before)
        };
        self.charge(grow)?;
        let done = self
            .inner
            .fallocate(ctx, inode, handle, mode, offset, length);
        self.settle(grow, if done.is_ok() { grow } else { 0 });
        done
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
        self.inner
            .release(ctx, inode, flags, handle, flush, flock_release, lock_owner)
    }

    // The block sizes are u64 on 64-bit hosts but not on every target.
    #[allow(clippy::unnecessary_cast)]
    fn statfs(&self, ctx: Context, inode: Inode) -> io::Result<bindings::statvfs64> {
        let mut st = self.inner.statfs(ctx, inode)?;
        // Counted afresh: statfs is rare, and `df` must agree with ENOSPC.
        let used = {
            let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
            usage.recount(&self.root)?.saturating_add(usage.pending)
        };
        let unit = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        }
        .max(1);
        let total = self.limit / unit;
        let free = self.limit.saturating_sub(used) / unit;
        st.f_blocks = total as _;
        st.f_bfree = free as _;
        st.f_bavail = free as _;
        Ok(st)
    }

    fn setxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        self.inner.setxattr(ctx, inode, name, value, flags)
    }

    fn getxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        self.inner.getxattr(ctx, inode, name, size)
    }

    fn listxattr(&self, ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        self.inner.listxattr(ctx, inode, size)
    }

    fn removexattr(&self, ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        self.inner.removexattr(ctx, inode, name)
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.inner.opendir(ctx, inode, flags)
    }

    fn readdir<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        self.inner
            .readdir(ctx, inode, handle, size, offset, add_entry)
    }

    fn readdirplus<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        self.inner
            .readdirplus(ctx, inode, handle, size, offset, add_entry)
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        self.inner.fsyncdir(ctx, inode, datasync, handle)
    }

    fn releasedir(&self, ctx: Context, inode: Inode, flags: u32, handle: Handle) -> io::Result<()> {
        self.inner.releasedir(ctx, inode, flags, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        self.inner.access(ctx, inode, mask)
    }

    fn lseek(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        self.inner.lseek(ctx, inode, handle, offset, whence)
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
        let before = self.size_of(ctx, inode_out, Some(handle_out))?;
        let grow = (offset_out + len).saturating_sub(before);
        self.charge(grow)?;
        match self.inner.copyfilerange(
            ctx, inode_in, handle_in, offset_in, inode_out, handle_out, offset_out, len, flags,
        ) {
            Ok(copied) => {
                self.settle(grow, (offset_out + copied as u64).saturating_sub(before));
                Ok(copied)
            }
            Err(error) => {
                self.settle(grow, 0);
                Err(error)
            }
        }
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
        // A writable DAX mapping writes past the server: refuse it, so writes
        // go through `write`, where they are charged.
        if (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0 {
            return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
        }
        self.inner.setupmapping(
            ctx,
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
            ctx,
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
            ctx, inode, handle, flags, cmd, arg, in_size, out_size, exit_code,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::logical_size;
    use std::fs;

    #[test]
    fn logical_size_counts_files_and_symlinks_and_follows_none() {
        let dir = std::env::temp_dir().join(format!("quota-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/f"), vec![0u8; 1000]).unwrap();
        std::os::unix::fs::symlink("/usr", dir.join("out")).unwrap();
        assert_eq!(logical_size(&dir).unwrap(), 1000 + 4);
        fs::remove_dir_all(&dir).unwrap();
    }
}
