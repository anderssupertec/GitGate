//go:build windows

package health

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const testHeartbeatReaderSID = "S-1-5-21-111111111-222222222-333333333-4444"

var (
	testAuthzDLL = syscall.NewLazyDLL("authz.dll")

	testAuthzInitializeResourceManager = testAuthzDLL.NewProc(
		"AuthzInitializeResourceManager",
	)
	testAuthzFreeResourceManager = testAuthzDLL.NewProc(
		"AuthzFreeResourceManager",
	)
	testAuthzInitializeContextFromSID = testAuthzDLL.NewProc(
		"AuthzInitializeContextFromSid",
	)
	testAuthzFreeContext = testAuthzDLL.NewProc(
		"AuthzFreeContext",
	)
	testAuthzAccessCheck = testAuthzDLL.NewProc(
		"AuthzAccessCheck",
	)
)

const (
	testFileReadData        uint32 = 0x00000001
	testFileWriteData       uint32 = 0x00000002
	testFileAppendData      uint32 = 0x00000004
	testFileReadAttributes  uint32 = 0x00000080
	testFileWriteAttributes uint32 = 0x00000100
	testFileDelete          uint32 = 0x00010000
	testReadControl         uint32 = 0x00020000
	testWriteDAC            uint32 = 0x00040000

	testDirectoryListDirectory   uint32 = 0x00000001
	testDirectoryAddFile         uint32 = 0x00000002
	testDirectoryAddSubdirectory uint32 = 0x00000004
	testDirectoryTraverse        uint32 = 0x00000020
	testDirectoryDeleteChild     uint32 = 0x00000040
)

type testLUID struct {
	LowPart  uint32
	HighPart int32
}

type testAuthzAccessRequest struct {
	DesiredAccess        uint32
	PrincipalSelfSID     uintptr
	ObjectTypeList       uintptr
	ObjectTypeListLength uint32
	OptionalArguments    uintptr
}

type testAuthzAccessReply struct {
	ResultListLength      uint32
	GrantedAccessMask     uintptr
	SaclEvaluationResults uintptr
	Error                 uintptr
}

func readHeartbeatDACL(t *testing.T, path string) string {
	t.Helper()

	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q) error = %v", path, err)
	}

	return descriptor.String()
}

func assertHeartbeatDACLContains(
	t *testing.T,
	description string,
	dacl string,
) {
	t.Helper()

	for _, expected := range []string{
		testHeartbeatReaderSID,
		"SY",
		"BA",
		"D:P",
	} {
		if !strings.Contains(dacl, expected) {
			t.Errorf(
				"%s DACL does not contain %q: %s",
				description,
				expected,
				dacl,
			)
		}
	}
}

func testAuthzContextForSID(
	t *testing.T,
	sid *windows.SID,
) windows.Handle {
	t.Helper()

	if err := testAuthzDLL.Load(); err != nil {
		t.Fatalf("load authz.dll: %v", err)
	}

	if err := testAuthzInitializeResourceManager.Find(); err != nil {
		t.Fatalf("resolve AuthzInitializeResourceManager: %v", err)
	}

	if err := testAuthzFreeResourceManager.Find(); err != nil {
		t.Fatalf("resolve AuthzFreeResourceManager: %v", err)
	}

	if err := testAuthzInitializeContextFromSID.Find(); err != nil {
		t.Fatalf("resolve AuthzInitializeContextFromSid: %v", err)
	}

	if err := testAuthzFreeContext.Find(); err != nil {
		t.Fatalf("resolve AuthzFreeContext: %v", err)
	}

	var resourceManager windows.Handle

	result, _, callErr := testAuthzInitializeResourceManager.Call(
		1, // AUTHZ_RM_FLAG_NO_AUDIT
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&resourceManager)),
	)
	if result == 0 {
		t.Fatalf(
			"AuthzInitializeResourceManager failed: %v",
			callErr,
		)
	}

	t.Cleanup(func() {
		result, _, callErr := testAuthzFreeResourceManager.Call(
			uintptr(resourceManager),
		)
		if result == 0 {
			t.Errorf(
				"AuthzFreeResourceManager failed: %v",
				callErr,
			)
		}
	})

	var context windows.Handle
	luid := testLUID{}

	result, _, callErr = testAuthzInitializeContextFromSID.Call(
		2, // AUTHZ_SKIP_TOKEN_GROUPS
		uintptr(unsafe.Pointer(sid)),
		uintptr(resourceManager),
		0,
		uintptr(unsafe.Pointer(&luid)),
		0,
		uintptr(unsafe.Pointer(&context)),
	)
	if result == 0 {
		t.Fatalf(
			"AuthzInitializeContextFromSid failed: %v",
			callErr,
		)
	}

	runtime.KeepAlive(sid)
	runtime.KeepAlive(&luid)

	t.Cleanup(func() {
		result, _, callErr := testAuthzFreeContext.Call(
			uintptr(context),
		)
		if result == 0 {
			t.Errorf("AuthzFreeContext failed: %v", callErr)
		}
	})

	return context
}

func testAuthzCheckAccess(
	t *testing.T,
	context windows.Handle,
	descriptor *windows.SECURITY_DESCRIPTOR,
	desiredAccess uint32,
) (uint32, uint32) {
	t.Helper()

	if err := testAuthzAccessCheck.Find(); err != nil {
		t.Fatalf("resolve AuthzAccessCheck: %v", err)
	}

	var grantedAccess uint32
	var accessError uint32

	request := testAuthzAccessRequest{
		DesiredAccess: desiredAccess,
	}

	reply := testAuthzAccessReply{
		ResultListLength:      1,
		GrantedAccessMask:     uintptr(unsafe.Pointer(&grantedAccess)),
		SaclEvaluationResults: 0,
		Error:                 uintptr(unsafe.Pointer(&accessError)),
	}

	result, _, callErr := testAuthzAccessCheck.Call(
		0,
		uintptr(context),
		uintptr(unsafe.Pointer(&request)),
		0,
		uintptr(unsafe.Pointer(descriptor)),
		0,
		0,
		uintptr(unsafe.Pointer(&reply)),
		0,
	)

	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(&request)
	runtime.KeepAlive(&reply)
	runtime.KeepAlive(&grantedAccess)
	runtime.KeepAlive(&accessError)

	if result == 0 {
		t.Fatalf("AuthzAccessCheck failed: %v", callErr)
	}

	return grantedAccess, accessError
}

func assertReaderAccess(
	t *testing.T,
	path string,
	readerSID string,
	allowed []uint32,
	denied []uint32,
) {
	t.Helper()

	sid, err := windows.StringToSid(readerSID)
	if err != nil {
		t.Fatalf("StringToSid() error = %v", err)
	}

	handle, err := windows.CreateFile(
		mustUTF16(t, path),
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|
			windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|
			windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		t.Fatalf("open object for access check: %v", err)
	}
	defer windows.CloseHandle(handle)

	descriptor, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.GROUP_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetSecurityInfo() error = %v", err)
	}

	context := testAuthzContextForSID(t, sid)

	for _, access := range allowed {
		granted, accessError := testAuthzCheckAccess(
			t,
			context,
			descriptor,
			access,
		)

		if accessError != 0 || granted&access != access {
			t.Errorf(
				"%s: expected access 0x%08X to be granted; granted=0x%08X error=0x%08X",
				path,
				access,
				granted,
				accessError,
			)
		}
	}

	for _, access := range denied {
		granted, accessError := testAuthzCheckAccess(
			t,
			context,
			descriptor,
			access,
		)

		if accessError == 0 && granted&access == access {
			t.Errorf(
				"%s: access 0x%08X unexpectedly granted",
				path,
				access,
			)
		}
	}
}

func mustUTF16(t *testing.T, path string) *uint16 {
	t.Helper()

	value, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("UTF16PtrFromString() error = %v", err)
	}

	return value
}

func TestPrepareHeartbeatDirectoryForReaderSID(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	if err := os.WriteFile(
		heartbeatPath,
		[]byte(`{"existing":true}`),
		0600,
	); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf(
			"PrepareHeartbeatDirectoryForReaderSID() error = %v",
			err,
		)
	}

	directoryDACL := readHeartbeatDACL(t, directory)
	assertHeartbeatDACLContains(t, "directory", directoryDACL)

	fileDACL := readHeartbeatDACL(t, heartbeatPath)
	assertHeartbeatDACLContains(t, "heartbeat file", fileDACL)
}

func TestPrepareHeartbeatDirectoryForReaderSIDDoesNotCreateParents(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing-parent")
	directory := filepath.Join(parent, "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}

	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Errorf(
			"parent directory unexpectedly exists or cannot be inspected: %v",
			err,
		)
	}
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsReaderWriterSID(t *testing.T) {
	writerSID, err := currentHeartbeatWriterSID()
	if err != nil {
		t.Fatalf("currentHeartbeatWriterSID() error = %v", err)
	}

	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	err = PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		writerSID.String(),
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}

func TestSetHeartbeatFilePermissionsForReaderSID(t *testing.T) {
	directory := t.TempDir()

	file, err := os.CreateTemp(directory, ".heartbeat-*")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	defer file.Close()

	if err := setHeartbeatFilePermissionsForReaderSID(
		file,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("setHeartbeatFilePermissionsForReaderSID() error = %v", err)
	}

	dacl := readHeartbeatDACL(t, file.Name())
	assertHeartbeatDACLContains(t, "temporary heartbeat", dacl)
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsNonDirectChild(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "nested", "heartbeat.json")

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsDirectoryAsHeartbeat(
	t *testing.T,
) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	if err := os.Mkdir(heartbeatPath, 0700); err != nil {
		t.Fatalf("Mkdir(heartbeat path) error = %v", err)
	}

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}

func TestPrepareHeartbeatDirectoryForReaderSIDRejectsReparsePoint(
	t *testing.T,
) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	directory := filepath.Join(root, "heartbeat-link")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatalf("Mkdir(target) error = %v", err)
	}

	if err := os.Symlink(target, directory); err != nil {
		t.Skipf("cannot create directory symbolic link: %v", err)
	}

	err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	)
	if err == nil {
		t.Fatal("PrepareHeartbeatDirectoryForReaderSID() error = nil, want error")
	}
}

func TestHeartbeatReaderSIDHasReadOnlyEffectiveAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "heartbeat")
	heartbeatPath := filepath.Join(directory, "heartbeat.json")

	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	if err := os.WriteFile(
		heartbeatPath,
		[]byte(`{"heartbeat":true}`),
		0600,
	); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if err := PrepareHeartbeatDirectoryForReaderSID(
		directory,
		heartbeatPath,
		testHeartbeatReaderSID,
	); err != nil {
		t.Fatalf("PrepareHeartbeatDirectoryForReaderSID() error = %v", err)
	}

	t.Run("heartbeat file", func(t *testing.T) {
		assertReaderAccess(
			t,
			heartbeatPath,
			testHeartbeatReaderSID,
			[]uint32{
				testFileReadData,
				testFileReadAttributes,
				testReadControl,
			},
			[]uint32{
				testFileWriteData,
				testFileAppendData,
				testFileWriteAttributes,
				testFileDelete,
				testWriteDAC,
			},
		)
	})

	t.Run("heartbeat directory", func(t *testing.T) {
		assertReaderAccess(
			t,
			directory,
			testHeartbeatReaderSID,
			[]uint32{
				testDirectoryListDirectory,
				testDirectoryTraverse,
				testFileReadAttributes,
				testReadControl,
			},
			[]uint32{
				testDirectoryAddFile,
				testDirectoryAddSubdirectory,
				testDirectoryDeleteChild,
				testFileWriteAttributes,
				testWriteDAC,
			},
		)
	})
}

func TestHeartbeatReaderSIDAccessCheckAPIAvailable(t *testing.T) {
	if err := testAuthzDLL.Load(); err != nil {
		t.Fatalf("Authz API unavailable: %v", err)
	}

	procedures := []struct {
		name string
		proc *syscall.LazyProc
	}{
		{
			name: "AuthzInitializeResourceManager",
			proc: testAuthzInitializeResourceManager,
		},
		{
			name: "AuthzFreeResourceManager",
			proc: testAuthzFreeResourceManager,
		},
		{
			name: "AuthzInitializeContextFromSid",
			proc: testAuthzInitializeContextFromSID,
		},
		{
			name: "AuthzFreeContext",
			proc: testAuthzFreeContext,
		},
		{
			name: "AuthzAccessCheck",
			proc: testAuthzAccessCheck,
		},
	}

	for _, procedure := range procedures {
		if err := procedure.proc.Find(); err != nil {
			t.Errorf(
				"%s unavailable: %v",
				procedure.name,
				err,
			)
		}
	}
}

func TestHeartbeatReaderSIDAccessMaskConstants(t *testing.T) {
	if heartbeatDirectoryReaderMask != "0x001200A9" {
		t.Fatalf(
			"unexpected heartbeat directory reader mask: %s",
			heartbeatDirectoryReaderMask,
		)
	}

	if fmt.Sprintf("0x%08X", testFileWriteData) != "0x00000002" {
		t.Fatal("unexpected FILE_WRITE_DATA test mask")
	}
}
