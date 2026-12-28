//go:build windows

package health

import "golang.org/x/sys/windows"

const heartbeatObjectShareMode = windows.FILE_SHARE_READ |
	windows.FILE_SHARE_WRITE |
	windows.FILE_SHARE_DELETE
