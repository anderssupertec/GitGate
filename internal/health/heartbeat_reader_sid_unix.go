//go:build !windows

package health

// PrepareHeartbeatDirectoryForReaderSID is not supported outside Windows.
func PrepareHeartbeatDirectoryForReaderSID(
	directory string,
	heartbeatPath string,
	readerSID string,
) error {
	return errHeartbeatReaderSIDUnsupported
}
