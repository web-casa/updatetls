package cfgparse

import (
	"bufio"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// SSHDDirective records a parsed sshd_config directive with exact file, line, and Match context.
type SSHDDirective struct {
	Key          string `json:"key"`
	RawValue     string `json:"rawValue"`
	Modifier     string `json:"modifier,omitempty"` // "", "+", "-", "^"
	InMatchBlock bool   `json:"inMatchBlock"`
	MatchCond    string `json:"matchCond,omitempty"`
	Effective    bool   `json:"effective"` // true only for first-obtained global value (OpenSSH semantics)
	File         string `json:"file"`
	Line         int    `json:"line"`
}

// SSHDConfigResult captures OpenSSH sshd_config parsing with first-match-wins semantics,
// in-place Include resolution relative to /etc/ssh, and verbatim +/-/^ modifier preservation.
type SSHDConfigResult struct {
	RootDir            string          `json:"rootDir"`
	EntryFile          string          `json:"entryFile"`
	EffectiveKex       *SSHDDirective  `json:"effectiveKex,omitempty"`
	AllKexDirectives   []SSHDDirective `json:"allKexDirectives"`
	HasMatchBlocks     bool            `json:"hasMatchBlocks"`
	IncompleteIncludes []string        `json:"incompleteIncludes,omitempty"`
}

// ParseSSHDConfig inspects sshd_config and in-place Include directives strictly inside rootDir (default /etc/ssh).
func ParseSSHDConfig(rootDir, entryRel string) (*SSHDConfigResult, error) {
	return ParseSSHDConfigWithDropIns(rootDir, entryRel, "")
}

// ParseSSHDConfigWithDropIns supports usr-merge distributions (e.g. openSUSE Leap 16 / MicroOS)
// where vendor config lives in /usr/etc/ssh/sshd_config while admin overrides live in /etc/ssh/sshd_config.d.
// Both directories remain strictly confined by separate os.OpenRoot instances.
func ParseSSHDConfigWithDropIns(rootDir, entryRel, adminDropInDir string) (*SSHDConfigResult, error) {
	return ParseSSHDConfigWithLogical(rootDir, entryRel, adminDropInDir, rootDir, adminDropInDir)
}

// ParseSSHDConfigWithLogical supports --host-root auditing by mapping host-perspective absolute Include
// paths under logicalRootDir (e.g. /etc/ssh/sshd_config.d/*.conf) into the confined os.Root.
func ParseSSHDConfigWithLogical(rootDir, entryRel, adminDropInDir, logicalRootDir, logicalAdminDir string) (*SSHDConfigResult, error) {
	if rootDir == "" {
		rootDir = "/etc/ssh"
	}
	if entryRel == "" {
		entryRel = "sshd_config"
	}
	reader, err := OpenSafeRootWithLogical(rootDir, logicalRootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	res := &SSHDConfigResult{
		RootDir:          reader.RootDir,
		EntryFile:        entryRel,
		AllKexDirectives: []SSHDDirective{},
	}

	// Parse admin drop-in directory first (first-match-wins) when vendor config is in /usr/etc/ssh.
	adminPrefixes := []string{}
	if adminDropInDir != "" && filepath.Clean(adminDropInDir) != filepath.Clean(rootDir) {
		if dropReader, dErr := OpenSafeRootWithLogical(adminDropInDir, logicalAdminDir); dErr == nil {
			defer dropReader.Close()
			adminPrefixes = append(adminPrefixes, filepath.Clean(adminDropInDir))
			if strings.TrimSpace(logicalAdminDir) != "" && filepath.Clean(logicalAdminDir) != filepath.Clean(adminDropInDir) {
				adminPrefixes = append(adminPrefixes, filepath.Clean(logicalAdminDir))
			}
			if entries, rErr := fs.ReadDir(dropReader.root.FS(), "."); rErr == nil {
				var confs []string
				for _, e := range entries {
					name := e.Name()
					if !e.IsDir() && strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") {
						confs = append(confs, name)
					}
				}
				sort.Strings(confs)
				for _, cf := range confs {
					parseSSHDFile(dropReader, cf, 1, false, "", res)
				}
			}
			res.IncompleteIncludes = append(res.IncompleteIncludes, dropReader.IncompleteIncludes...)
		}
	}

	parseSSHDFile(reader, entryRel, 0, false, "", res)
	for _, inc := range reader.IncompleteIncludes {
		handled := false
		for _, pfx := range adminPrefixes {
			if pfx != "" && strings.Contains(inc, pfx) {
				handled = true
				break
			}
		}
		if handled {
			continue // Already parsed safely via dedicated os.OpenRoot(adminDropInDir)
		}
		res.IncompleteIncludes = append(res.IncompleteIncludes, inc)
	}
	return res, nil
}

// parseSSHDFile passes inMatch/matchCond by value so a Match block inside an Included drop-in
// cannot poison subsequent top-level directives in the parent sshd_config (Pi P1-4).
func parseSSHDFile(reader *SafeRootReader, relPath string, depth int, inMatch bool, matchCond string, res *SSHDConfigResult) {
	data, err := reader.ReadFileBounded(relPath, depth)
	if err != nil {
		return
	}
	reader.PushActive(relPath)
	defer reader.PopActive(relPath)

	displayFile := filepath.Join(reader.RootDir, filepath.FromSlash(relPath))
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripSSHDComment(sc.Text()))
		if line == "" {
			continue
		}
		key, val := splitSSHDDirective(line)
		if key == "" {
			continue
		}
		lowKey := strings.ToLower(key)
		switch lowKey {
		case "match":
			// OpenSSH `Match all` resets conditional scope back to unconditional rules (Pi P1-4).
			if strings.EqualFold(strings.TrimSpace(val), "all") {
				inMatch = false
				matchCond = ""
			} else {
				inMatch = true
				matchCond = val
				res.HasMatchBlocks = true
			}
		case "include":
			// OpenSSH Include takes one or more whitespace-separated glob patterns resolved relative to /etc/ssh
			for _, pat := range strings.Fields(val) {
				pat = strings.Trim(pat, "\"'")
				matches, _ := reader.GlobInsideRoot(pat, "")
				for _, m := range matches {
					parseSSHDFile(reader, m, depth+1, inMatch, matchCond, res)
				}
			}
		case "kexalgorithms":
			cleanVal := strings.Trim(val, "\"'")
			mod := ""
			if strings.HasPrefix(cleanVal, "+") || strings.HasPrefix(cleanVal, "-") || strings.HasPrefix(cleanVal, "^") {
				mod = cleanVal[:1]
			}
			d := SSHDDirective{
				Key:          "KexAlgorithms",
				RawValue:     cleanVal,
				Modifier:     mod,
				InMatchBlock: inMatch,
				MatchCond:    matchCond,
				File:         displayFile,
				Line:         lineNo,
			}
			// OpenSSH global semantics: first obtained value wins!
			if !inMatch && res.EffectiveKex == nil {
				d.Effective = true
				cp := d
				res.EffectiveKex = &cp
			}
			res.AllKexDirectives = append(res.AllKexDirectives, d)
		}
	}
}

func stripSSHDComment(line string) string {
	inDouble := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inDouble = !inDouble
		} else if line[i] == '#' && !inDouble {
			return line[:i]
		}
	}
	return line
}

func splitSSHDDirective(line string) (string, string) {
	// OpenSSH allows whitespace or '=' between keyword and arguments
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return line, ""
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx:])
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	return key, rest
}
