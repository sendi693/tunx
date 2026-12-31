//go:build windows

package platform

import (
	"os"
	"syscall"
)

func IsRoot() bool {
	return false
}

func DetachedProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

func TerminatePID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

func LockFile(*os.File) error {
	return nil
}
