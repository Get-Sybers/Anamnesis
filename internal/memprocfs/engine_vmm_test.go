//go:build memprocfs

package memprocfs

import "testing"

// With the user's path (2) instead of the kernel's, every process that has ended loses
// its path, and its children their parent's.
func TestAProcessIsAskedForTheKernelsPath(t *testing.T) {
	if got := [2]uint32{uint32(stringPathKernel), uint32(stringCmdline)}; got != [2]uint32{1, 3} {
		t.Errorf("Path and CommandLine are the strings %d, vmmdll.h has the kernel's path at 1 and the command line at 3", got)
	}
}

// The numbers are the kernel's, as MemProcFS hands them on: its own names for them
// (szSTATES in vmmnet.c) start with CLOSED at 0, leave out 10 and 11, and 13 is a UDP
// endpoint.
func TestTCPState(t *testing.T) {
	for state, want := range []string{
		"CLOSED", "LISTENING", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
		"CLOSE_WAIT", "CLOSING", "LAST_ACK", "", "", "TIME_WAIT", "", "",
	} {
		if got := tcpState(uint32(state)); got != want {
			t.Errorf("state %d is %q, want %q", state, got, want)
		}
	}
}
