//go:build unix

package platform

import (
	"os"
	"syscall"
)

func IsRoot() bool {
	return os.Geteuid() == 0
}

func DetachedProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

func TerminatePID(pid int) error {
	return syscall.Kill(pid, syscall.SIGTERM)
}

func LockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}
