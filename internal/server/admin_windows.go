//go:build windows

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
)

const adminEndpointFilename = "admin-endpoint.json"

type windowsAdminEndpoint struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

type adminServer struct {
	endpointPath string
	listener     net.Listener
	httpSrv      *http.Server
}

func adminPathExceedsLimit(_ string) bool {
	return false
}

func defaultShortAdminRuntimeDir(tag string) string {
	if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
		return filepath.Join(base, "lighthop", "run-"+tag)
	}
	return filepath.Join(os.TempDir(), "lighthop-run-"+tag)
}

func startAdminServer(runtimeDir string, st *store.Store, hub *auth.RevocationHub) (*adminServer, error) {
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create admin runtime dir %s: %w", runtimeDir, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen windows admin endpoint: %w", err)
	}
	addr := ln.Addr().String()

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("generate admin bearer token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)

	endpointPath := filepath.Join(runtimeDir, adminEndpointFilename)
	payload, err := json.Marshal(windowsAdminEndpoint{Addr: addr, Token: token})
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err := writeOwnerOnlyWindowsFile(endpointPath, payload); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("write admin endpoint file %s: %w", endpointPath, err)
	}

	inner := newAdminHandler(st, hub)
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Header.Get("Origin") != "" {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "sec-fetch-") {
				http.Error(w, "forbidden header", http.StatusForbidden)
				return
			}
		}
		authHeaders := r.Header.Values("Authorization")
		if len(authHeaders) != 1 || !strings.HasPrefix(authHeaders[0], "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := authHeaders[0][len("Bearer "):]
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           protected,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &adminServer{
		endpointPath: endpointPath,
		listener:     ln,
		httpSrv:      srv,
	}, nil
}

func writeOwnerOnlyWindowsFile(dstPath string, data []byte) error {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("get current process token user: %w", err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tokenUser.User.Sid),
			},
		},
	}, nil)
	if err != nil {
		return fmt.Errorf("build owner-only ACL: %w", err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return fmt.Errorf("new security descriptor: %w", err)
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return fmt.Errorf("set security descriptor DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return fmt.Errorf("set protected DACL control: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	suffixBytes := make([]byte, 16)
	if _, err := rand.Read(suffixBytes); err != nil {
		return fmt.Errorf("generate admin endpoint temp suffix: %w", err)
	}
	tmpPath := fmt.Sprintf("%s.%s.tmp", dstPath, hex.EncodeToString(suffixBytes))
	tmpUTF16, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		tmpUTF16,
		windows.GENERIC_WRITE|windows.WRITE_DAC,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return fmt.Errorf("create protected temp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	); err != nil {
		_ = windows.CloseHandle(handle)
		return fmt.Errorf("enforce protected DACL: %w", err)
	}

	var written uint32
	if len(data) > 0 {
		if err := windows.WriteFile(handle, data, &written, nil); err != nil {
			_ = windows.CloseHandle(handle)
			return fmt.Errorf("write admin endpoint file: %w", err)
		}
		if int(written) != len(data) {
			_ = windows.CloseHandle(handle)
			return errors.New("short write on admin endpoint file")
		}
	}
	if err := windows.CloseHandle(handle); err != nil {
		return err
	}

	dstUTF16, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(tmpUTF16, dstUTF16, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return fmt.Errorf("move admin endpoint file into place: %w", err)
	}
	cleanupTmp = false
	return nil
}

func (a *adminServer) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	err := a.httpSrv.Shutdown(ctx)
	_ = a.listener.Close()
	_ = os.Remove(a.endpointPath)
	return err
}

func readNonReparseWindowsFile(path string) ([]byte, error) {
	pUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pUTF16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("admin endpoint file %s must not be a reparse point", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("admin endpoint file %s is a directory", path)
	}
	f := os.NewFile(uintptr(handle), path)
	defer func() {
		_ = f.Close()
	}()
	return io.ReadAll(io.LimitReader(f, 8<<10))
}

func notifyAdminRevocation(ctx context.Context, runtimeDir, userID string) error {
	endpointPath := filepath.Join(runtimeDir, adminEndpointFilename)
	raw, err := readNonReparseWindowsFile(endpointPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var ep windowsAdminEndpoint
	if err := json.Unmarshal(raw, &ep); err != nil || ep.Addr == "" || ep.Token == "" {
		return nil
	}
	validatedAddr, err := validateLoopbackAdminAddr(ep.Addr)
	if err != nil {
		return err
	}
	body, err := encodeAdminRevocationBody(userID)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+validatedAddr+adminRevocationPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("admin notify-revocation returned status %d", resp.StatusCode)
	}
	return nil
}
