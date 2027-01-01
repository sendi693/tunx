package main

import "golang.org/x/sys/unix"

func inputReady(fd, ms int) (bool, error) {
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, ms)
	if err == unix.EINTR {
		return false, nil
	}
	return n > 0, err
}
