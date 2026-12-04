//go:build !windows

package proc

func currentUPN() string { return "" }
