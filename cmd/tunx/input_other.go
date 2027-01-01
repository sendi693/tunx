//go:build !linux

package main

func inputReady(fd, ms int) (bool, error) { return true, nil }
