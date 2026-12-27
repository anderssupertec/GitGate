package health

import "os"

func currentProcessID() int {
	return os.Getpid()
}
