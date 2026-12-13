//go:build windows

package host

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet                 = 2
	afInet6                = 23
	tcpTableOwnerPidListen = 3
	mibTcpStateListen      = 2
)

var (
	modIphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTb = modIphlpapi.NewProc("GetExtendedTcpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

func ntohs(p uint32) int {
	return int(((p & 0xff) << 8) | ((p >> 8) & 0xff))
}

func queryProcessExePath(pid uint32) (string, string) {
	if pid == 4 {
		return "HTTP.sys (Kernel / PID 4)", ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Sprintf("pid-%d", pid), ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return fmt.Sprintf("pid-%d", pid), ""
	}
	exePath := windows.UTF16ToString(buf[:size])
	comm := strings.TrimSuffix(filepath.Base(exePath), filepath.Ext(exePath))
	return comm, exePath
}

func enumerateWindowsTCPListeners(family uint32) ([]ListenerEntry, error) {
	const maxTableBytes = 16 * 1024 * 1024
	var size uint32
	r1, _, _ := procGetExtendedTcpTb.Call(0, uintptr(unsafe.Pointer(&size)), 1, uintptr(family), tcpTableOwnerPidListen, 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r1 != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(%d) size query returned %d", family, r1)
	}
	if size == 0 || size > maxTableBytes {
		return nil, nil
	}

	var buf []byte
	for attempt := 0; attempt < 3; attempt++ {
		allocSize := uint64(size) + 4096
		if allocSize > maxTableBytes {
			allocSize = maxTableBytes
		}
		buf = make([]byte, allocSize)
		reqSize := uint32(len(buf))
		r1, _, _ = procGetExtendedTcpTb.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&reqSize)), 1, uintptr(family), tcpTableOwnerPidListen, 0)
		if r1 == 0 {
			if int(reqSize) <= len(buf) {
				buf = buf[:reqSize]
			}
			break
		}
		if r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && reqSize > 0 && reqSize <= maxTableBytes {
			size = reqSize
			continue
		}
		return nil, fmt.Errorf("GetExtendedTcpTable(%d) returned %d", family, r1)
	}
	if r1 != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(%d) returned %d after retries", family, r1)
	}
	if len(buf) < 4 {
		return nil, nil
	}
	rawCount := int(binary.LittleEndian.Uint32(buf[:4]))

	if family == afInet {
		rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		maxRows := (len(buf) - 4) / rowSize
		count := rawCount
		if count < 0 || count > maxRows {
			count = maxRows
		}
		out := make([]ListenerEntry, 0, count)
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
			if row.State != mibTcpStateListen {
				continue
			}
			var ipBytes [4]byte
			binary.LittleEndian.PutUint32(ipBytes[:], row.LocalAddr)
			ipAddr := netip.AddrFrom4(ipBytes)
			ipStr := ipAddr.String()
			port := ntohs(row.LocalPort)
			out = append(out, ListenerEntry{
				Family:   "tcp",
				IP:       ipStr,
				Port:     port,
				Addr:     fmt.Sprintf("%s:%d", ipStr, port),
				Wildcard: ipAddr.IsUnspecified(),
				Owners:   []ProcessOwner{{PID: int(row.OwningPID)}},
			})
		}
		return out, nil
	}

	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	maxRows := (len(buf) - 4) / rowSize
	count := rawCount
	if count < 0 || count > maxRows {
		count = maxRows
	}
	out := make([]ListenerEntry, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[off]))
		if row.State != mibTcpStateListen {
			continue
		}
		ipAddr := netip.AddrFrom16(row.LocalAddr)
		ipStr := ipAddr.String()
		port := ntohs(row.LocalPort)
		out = append(out, ListenerEntry{
			Family:     "tcp6",
			IP:         ipStr,
			Port:       port,
			Addr:       fmt.Sprintf("[%s]:%d", ipStr, port),
			Wildcard:   ipAddr.IsUnspecified(),
			IPv4Mapped: ipAddr.Is4In6(),
			Owners:     []ProcessOwner{{PID: int(row.OwningPID)}},
		})
	}
	return out, nil
}

// DiscoverListenersAndProcesses enumerates local Windows TCP/TCP6 listening sockets via iphlpapi.dll and runs bounded
// static PE crypto inspection on owning local executables (zero external commands, zero writes).
func DiscoverListenersAndProcesses(_ string) *DiscoveryResult {
	res := &DiscoveryResult{
		NamespaceNote: "Windows native TCP/TCP6 listener discovery via iphlpapi.dll (GetExtendedTcpTable) with bounded static PE inspection.",
	}

	v4, err4 := enumerateWindowsTCPListeners(afInet)
	if err4 != nil {
		res.Warnings = append(res.Warnings, err4.Error())
	}
	v6, err6 := enumerateWindowsTCPListeners(afInet6)
	if err6 != nil {
		res.Warnings = append(res.Warnings, err6.Error())
	}

	all := append(v4, v6...)
	budget := &PEBudget{}
	pidCache := map[int]ProcessOwner{}

	for i := range all {
		if len(all[i].Owners) == 0 {
			all[i].OwnershipStatus = "not_found"
			continue
		}
		pid := all[i].Owners[0].PID
		owner, cached := pidCache[pid]
		if !cached {
			comm, exePath := queryProcessExePath(uint32(pid))
			owner = ProcessOwner{
				PID:     pid,
				Comm:    comm,
				ExePath: exePath,
			}
			if pid == 4 {
				owner.CryptoHints = []string{"kernel_http_sys_schannel"}
			} else if exePath != "" {
				peRes := ScanPEBinary(exePath, budget)
				owner.GoVersion = peRes.GoVersion
				owner.DTNeeded = peRes.ImportedDLLs
				owner.CryptoHints = peRes.CryptoHints
				if peRes.StaticError != "" && peRes.StaticError != "invalid_pe" {
					owner.InspectError = peRes.StaticError
				}
			} else if pid > 0 {
				owner.InspectError = "permission_denied"
				res.PermissionDeniedFD++
			}
			pidCache[pid] = owner
		}
		all[i].Owners[0] = owner
		if owner.InspectError == "permission_denied" {
			all[i].OwnershipStatus = "permission_denied"
		} else {
			all[i].OwnershipStatus = "resolved"
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].Port != all[j].Port {
			return all[i].Port < all[j].Port
		}
		return all[i].Addr < all[j].Addr
	})

	res.Listeners = all
	res.BudgetExhausted = budget.Exhausted
	return res
}
