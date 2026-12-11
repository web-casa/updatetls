//go:build windows

package host

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// ReadWindowsOSInfo reads HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion and classifies the OS.
func ReadWindowsOSInfo() (WindowsVersionInfo, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ClassifyWindowsVersion(WindowsRegistryVersion{}), false
	}
	defer k.Close()

	var raw WindowsRegistryVersion
	raw.ProductName, _, _ = k.GetStringValue("ProductName")
	raw.CurrentBuild, _, _ = k.GetStringValue("CurrentBuildNumber")
	if raw.CurrentBuild == "" {
		raw.CurrentBuild, _, _ = k.GetStringValue("CurrentBuild")
	}
	if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
		raw.UBR = uint32(ubr)
		raw.HasUBR = true
	}
	raw.DisplayVersion, _, _ = k.GetStringValue("DisplayVersion")
	if raw.DisplayVersion == "" {
		raw.DisplayVersion, _, _ = k.GetStringValue("ReleaseId")
	}
	raw.InstallationType, _, _ = k.GetStringValue("InstallationType")
	raw.EditionID, _, _ = k.GetStringValue("EditionID")
	return ClassifyWindowsVersion(raw), true
}

// ReadWindowsMachineGUID reads HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid for stable asset hashing.
// The raw GUID must NEVER be emitted in reports; callers hash it via SHA-256.
func ReadWindowsMachineGUID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

func readRegistryDWord(path, valueName string) RegistryDWordState {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return RegistryDWordState{State: "missing"}
		}
		return RegistryDWordState{State: "error", Err: err.Error()}
	}
	defer k.Close()

	v, valType, err := k.GetIntegerValue(valueName)
	if err != nil {
		if err == registry.ErrNotExist {
			return RegistryDWordState{State: "missing"}
		}
		if valType != 0 && valType != registry.DWORD && valType != registry.QWORD {
			return RegistryDWordState{State: "invalid_type", Err: fmt.Sprintf("unexpected registry type %d", valType)}
		}
		return RegistryDWordState{State: "error", Err: err.Error()}
	}
	return RegistryDWordState{State: "value", Value: uint32(v)}
}

func readCurveListFromKey(source, keyPath string) CurveListSnapshot {
	snap := CurveListSnapshot{Source: source}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return snap
	}
	defer k.Close()

	// Inspect value type first
	_, valType, err := k.GetValue("EccCurves", nil)
	if err != nil {
		if err == registry.ErrNotExist {
			return snap
		}
		snap.Present = true
		snap.ParseError = err.Error()
		return snap
	}
	snap.Present = true

	switch valType {
	case registry.MULTI_SZ:
		snap.RawType = "REG_MULTI_SZ"
		multi, _, err := k.GetStringsValue("EccCurves")
		if err != nil {
			snap.ParseError = err.Error()
			return snap
		}
		snap.Curves, snap.ParseError = ParseEccCurveRaw("REG_MULTI_SZ", multi, "")
	case registry.SZ, registry.EXPAND_SZ:
		snap.RawType = "REG_SZ"
		single, _, err := k.GetStringValue("EccCurves")
		if err != nil {
			snap.ParseError = err.Error()
			return snap
		}
		snap.Curves, snap.ParseError = ParseEccCurveRaw("REG_SZ", nil, single)
	default:
		snap.RawType = fmt.Sprintf("type_%d", valType)
		snap.Curves, snap.ParseError = ParseEccCurveRaw(snap.RawType, nil, "")
	}
	return snap
}

// CollectWindowsSchannelSnapshot reads OS version, GPO & Local EccCurves, and Schannel TLS protocol keys.
func CollectWindowsSchannelSnapshot() (WindowsSchannelSnapshot, bool) {
	osInfo, ok := ReadWindowsOSInfo()
	snap := WindowsSchannelSnapshot{
		OS:                           osInfo,
		PolicyCurves:                 readCurveListFromKey("gpo", `SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`),
		LocalCurves:                  readCurveListFromKey("local", `SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002`),
		TLS13ServerEnabled:           readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server`, "Enabled"),
		TLS13ServerDisabledByDefault: readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server`, "DisabledByDefault"),
		TLS10ServerEnabled:           readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server`, "Enabled"),
		TLS10ServerDisabledByDefault: readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server`, "DisabledByDefault"),
		TLS11ServerEnabled:           readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server`, "Enabled"),
		TLS11ServerDisabledByDefault: readRegistryDWord(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server`, "DisabledByDefault"),
	}
	return snap, ok
}
