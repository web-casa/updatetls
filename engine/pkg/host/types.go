package host

// MappedCryptoLib represents a deduplicated crypto shared library mapped in a process's address space.
type MappedCryptoLib struct {
	Path            string `json:"path"`
	DeviceInode     string `json:"deviceInode"`
	AddrRange       string `json:"-"` // Raw /proc/<pid>/maps address range for O(1) /proc/<pid>/map_files/<range> lookup
	Deleted         bool   `json:"deleted"`
	LibraryKind     string `json:"libraryKind"`               // "libssl" | "libcrypto" | "libgnutls" | "libnss" | "libwolfssl"
	ForkFamily      string `json:"forkFamily,omitempty"`      // "openssl" | "aws-lc" | "boringssl" | "libressl" | "gnutls" | "nss" | "wolfssl"
	EmbeddedVersion string `json:"embeddedVersion,omitempty"` // Parsed directly from mapped .so bytes (e.g. "3.5.9")
}

// ProcessOwner describes a Linux process associated with a listening socket inode.
type ProcessOwner struct {
	PID          int               `json:"pid"`
	Comm         string            `json:"comm"`
	SystemdUnit  string            `json:"systemdUnit,omitempty"`
	ExePath      string            `json:"exePath,omitempty"`
	ExeDeleted   bool              `json:"exeDeleted,omitempty"`
	CryptoLibs   []MappedCryptoLib `json:"cryptoLibs,omitempty"`
	GoVersion    string            `json:"goVersion,omitempty"`
	DTNeeded     []string          `json:"dtNeeded,omitempty"`
	CryptoHints  []string          `json:"cryptoHints,omitempty"`
	InspectError string            `json:"inspectError,omitempty"`
}

// ListenerEntry describes a TCP/TCP6 LISTEN socket discovered from /proc/net/tcp*.
type ListenerEntry struct {
	Family          string         `json:"family"` // "tcp" | "tcp6"
	IP              string         `json:"ip"`
	Port            int            `json:"port"`
	Addr            string         `json:"addr"`
	Inode           string         `json:"inode"`
	Wildcard        bool           `json:"wildcard"`
	IPv4Mapped      bool           `json:"ipv4Mapped,omitempty"`
	Owners          []ProcessOwner `json:"owners,omitempty"`
	OwnershipStatus string         `json:"ownershipStatus"` // "resolved" | "permission_denied" | "budget_exhausted" | "not_found"
}

// DiscoveryResult contains bounded procfs listener and process crypto attribution results.
type DiscoveryResult struct {
	Listeners          []ListenerEntry `json:"listeners"`
	NamespaceNote      string          `json:"namespaceNote"`
	Warnings           []string        `json:"warnings,omitempty"`
	PermissionDeniedFD int             `json:"permissionDeniedFds"`
	BudgetExhausted    bool            `json:"budgetExhausted"`
}
