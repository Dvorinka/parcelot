//go:build !linux

package detonation

func collectSyscallTelemetry() SyscallTelemetry {
	return SyscallTelemetry{}
}
