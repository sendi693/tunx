//go:build unix

package platform

import (
	"os"
	"syscall"
)

// IsRoot reports whether the current process runs as root.
func IsRoot() bool {
	return os.Geteuid() == 0
}

// DetachedProcAttr puts a background child into its own session so it
// survives the parent CLI exiting and the terminal going away.
func DetachedProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// TerminatePID asks a process to shut down gracefully.
func TerminatePID(pid int) error {
	return syscall.Kill(pid, syscall.SIGTERM)
}

// LockFile blocks until it holds an exclusive advisory lock on f. The lock is
// released when f is closed.
func LockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}
