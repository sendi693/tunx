//go:build windows

package platform

import (
	"os"
	"syscall"
)

// IsRoot reports whether the current process runs as root. Windows is not a
// supported deployment target, so this is always false.
func IsRoot() bool {
	return false
}

// DetachedProcAttr starts the child in its own process group the way Setsid
// does on Unix, so it is not torn down with the parent console.
func DetachedProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// TerminatePID terminates a process. Windows has no SIGTERM equivalent for
// arbitrary processes, so this is an unconditional kill.
func TerminatePID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

// LockFile is a no-op outside Unix: tunx only manages core installs on Linux
// hosts, and Windows deployments are unsupported.
func LockFile(*os.File) error {
	return nil
}
