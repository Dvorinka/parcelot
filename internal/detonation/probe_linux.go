//go:build linux

package detonation

import (
	"os"
	"strings"
	"syscall"
)

func collectSyscallTelemetry() SyscallTelemetry {
	telemetry := SyscallTelemetry{}
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "Seccomp:":
				telemetry.SeccompMode = fields[1]
			case "Seccomp_filters:":
				telemetry.SeccompFilters = fields[1]
			case "NoNewPrivs:":
				telemetry.NoNewPrivs = fields[1] == "1"
			}
		}
	}
	// Raw syscall enforcement probes run only when a seccomp filter is active
	// (the detonation sandbox); outside the sandbox they could alter process
	// state instead of failing closed.
	if telemetry.SeccompMode == "2" {
		// PTRACE_PEEKUSER with an invalid pid (-1) is read-only and fails with
		// ESRCH when ptrace is allowed, while a seccomp filter returns EPERM.
		// Never probe with PTRACE_TRACEME: that self-traces the process under a
		// container seccomp profile that permits ptrace and stops on SIGCHLD.
		_, _, errno := syscall.RawSyscall(syscall.SYS_PTRACE, 3 /* PTRACE_PEEKUSER */, ^uintptr(0), 0)
		telemetry.PTraceBlocked = errno == syscall.EPERM
		_, _, errno = syscall.RawSyscall(syscall.SYS_MOUNT, 0, 0, 0)
		telemetry.MountBlocked = errno == syscall.EPERM
		_, _, errno = syscall.RawSyscall(syscall.SYS_CHROOT, 0, 0, 0)
		telemetry.ChrootBlocked = errno == syscall.EPERM
	}
	return telemetry
}
