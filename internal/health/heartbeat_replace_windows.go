//go:build windows

package health

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const (
	moveFileReplaceExisting = 0x00000001
	moveFileWriteThrough    = 0x00000008

	errorAccessDenied     = syscall.Errno(5)
	errorSharingViolation = syscall.Errno(32)
	errorLockViolation    = syscall.Errno(33)
	heartbeatReplaceRetry = 50
	heartbeatReplaceDelay = 10 * time.Millisecond
)

var moveFileExProc = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// replaceHeartbeatFile atomically replaces the destination using the Windows
// file API. Temporary sharing and access conflicts are retried for a bounded
// period before returning an error.
func replaceHeartbeatFile(sourcePath, destinationPath string) error {
	source, err := syscall.UTF16PtrFromString(sourcePath)
	if err != nil {
		return fmt.Errorf("encode temporary heartbeat path: %w", err)
	}

	destination, err := syscall.UTF16PtrFromString(destinationPath)
	if err != nil {
		return fmt.Errorf("encode destination heartbeat path: %w", err)
	}

	for attempt := 0; attempt <= heartbeatReplaceRetry; attempt++ {
		result, _, callErr := moveFileExProc.Call(
			uintptr(unsafe.Pointer(source)),
			uintptr(unsafe.Pointer(destination)),
			uintptr(moveFileReplaceExisting|moveFileWriteThrough),
		)

		if result != 0 {
			return nil
		}

		if callErr == syscall.Errno(0) {
			callErr = syscall.EINVAL
		}

		if !isRetryableHeartbeatReplaceError(callErr) {
			return fmt.Errorf("MoveFileExW: %w", callErr)
		}

		if attempt == heartbeatReplaceRetry {
			return fmt.Errorf(
				"MoveFileExW failed after %d attempts: %w",
				heartbeatReplaceRetry+1,
				callErr,
			)
		}

		time.Sleep(heartbeatReplaceDelay)
	}

	return syscall.EINVAL
}

func isRetryableHeartbeatReplaceError(err error) bool {
	return err == errorAccessDenied ||
		err == errorSharingViolation ||
		err == errorLockViolation
}
