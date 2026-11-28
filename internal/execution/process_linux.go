package execution

import (
	"os/exec"
	"syscall"
	"time"
)

func configureProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminateProcessGroup(pid int, grace time.Duration) {
	if pid <= 0 {
		return
	}
	groupID := -pid
	_ = syscall.Kill(groupID, syscall.SIGTERM)
	timer := time.NewTimer(grace)
	<-timer.C
	_ = syscall.Kill(groupID, syscall.SIGKILL)
}

func processExitState(state interface{ Sys() any }) (int, string) {
	if state == nil {
		return -1, ""
	}
	waitStatus, ok := state.Sys().(syscall.WaitStatus)
	if !ok {
		return -1, ""
	}
	if waitStatus.Exited() {
		return waitStatus.ExitStatus(), ""
	}
	if waitStatus.Signaled() {
		return -1, waitStatus.Signal().String()
	}
	return -1, ""
}
