package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// The image's dnserv user and group. The updater talks to this ID only
// (see runUpdater), so the server always ends up running as it.
const appUID, appGID = 65532, 65532

// dropRoot runs when the container starts as root, which is the image's
// default. It makes sure the data folder belongs to the dnserv user, then
// switches to that user for good. That way a folder mounted from a NAS
// (Synology, Unraid, TrueNAS), which is usually owned by some other user,
// works without anyone having to change its permissions by hand.
//
// When the container is started as another user (docker run --user), or
// on a system that isn't root at all, it does nothing.
func dropRoot(log *slog.Logger, dirs ...string) {
	if os.Getuid() != 0 || os.Getenv("DNSERV_RUN_AS_ROOT") == "1" {
		return
	}
	for _, dir := range dirs {
		if err := ownTree(dir); err != nil {
			// Some network shares refuse chown even for root. Staying
			// root still works; it's just less tidy than the usual user.
			log.Warn("can't give the data folder to the dnserv user; carrying on as root", "dir", dir, "err", err)
			return
		}
	}
	// Groups first, so the write check below sees the same groups the
	// server will run with. Root keeps its capabilities either way.
	if err := syscall.Setgroups([]int{appGID}); err != nil {
		log.Warn("can't drop root; carrying on as root", "err", err)
		return
	}
	// Owning a folder isn't always enough. A Synology shared folder (and
	// some other NAS shares) carries its own access list, which can still
	// refuse the owner after the chown above. Check that the dnserv user
	// can really write, try to fix it, and stay root if it still can't:
	// root can write there, and the server keeps running instead of
	// stopping at "mkdir /data/cluster: permission denied".
	for _, dir := range dirs {
		if writableAs(dir) {
			continue
		}
		if err := grantOwner(dir); err != nil || !writableAs(dir) {
			log.Warn("the dnserv user can't write to the data folder even though it owns it (a NAS access list?); carrying on as root. To run as the usual user, give the folder to it on the host: sudo chown -R 65532:65532 <folder>", "dir", dir, "err", err)
			return
		}
		log.Info("gave the dnserv user write access to the data folder", "dir", dir)
	}
	if err := syscall.Setgid(appGID); err != nil {
		log.Warn("can't drop root; carrying on as root", "err", err)
		return
	}
	if err := syscall.Setuid(appUID); err != nil {
		log.Warn("can't drop root; carrying on as root", "err", err)
		return
	}
	os.Setenv("HOME", dirs[0])
}

// ownTree gives dir and everything in it to the dnserv user. A folder that
// already belongs to it is left alone, so normal restarts stay instant.
func ownTree(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if owned(dir) {
		return nil
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return os.Lchown(p, appUID, appGID)
		}
		return os.Chown(p, appUID, appGID)
	})
}

func owned(p string) bool {
	fi, err := os.Stat(p)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == appUID && st.Gid == appGID
}

// writableAs reports whether the dnserv user can create entries in dir.
// It checks as that user (through the thread's file system user and group,
// which Linux uses for permission checks) without leaving root.
func writableAs(dir string) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	syscall.Setfsgid(appGID)
	syscall.Setfsuid(appUID)
	defer func() {
		syscall.Setfsuid(0)
		syscall.Setfsgid(0)
	}()
	probe := filepath.Join(dir, ".dnserv-write-check")
	err := os.Mkdir(probe, 0o700)
	if err == nil {
		os.Remove(probe)
	}
	return err == nil || errors.Is(err, fs.ErrExist)
}

// grantOwner adds the owner's read and write bits (and search, for
// folders) across dir. On a Synology share, changing the mode from Linux
// replaces the folder's access list with plain permissions, which is what
// lets the owner in. Nothing else is opened up: group and other bits stay
// as they are.
func grantOwner(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		want := fi.Mode().Perm() | 0o600
		if d.IsDir() {
			want |= 0o100
		}
		if want == fi.Mode().Perm() {
			return nil
		}
		return os.Chmod(p, want)
	})
}
