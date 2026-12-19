package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWritableAsAndGrantOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// t.TempDir's folders are private to root; let the dnserv user reach dir.
	for p := filepath.Dir(dir); p != filepath.Dir(os.TempDir()); p = filepath.Dir(p) {
		if p == os.TempDir() {
			break
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if writableAs(dir) {
		t.Fatal("root's 0700 folder should not be writable by the dnserv user")
	}
	if err := ownTree(dir); err != nil {
		t.Fatal(err)
	}
	if !writableAs(dir) {
		t.Fatal("owned folder should be writable")
	}
	// Owned but with no owner bits, like a share whose access list hides
	// the mode: grantOwner adds the owner's bits back.
	sub := filepath.Join(dir, "cluster")
	if err := os.Mkdir(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	os.Chmod(sub, 0o000)
	os.Chown(sub, appUID, appGID)
	if writableAs(sub) {
		t.Fatal("mode 000 folder should not be writable")
	}
	if err := grantOwner(dir); err != nil {
		t.Fatal(err)
	}
	if !writableAs(sub) {
		t.Fatal("grantOwner should let the owner write")
	}
	if fi, _ := os.Stat(sub); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want only owner bits added", fi.Mode().Perm())
	}
	if os.Getuid() != 0 {
		t.Fatal("still root afterwards")
	}
}
