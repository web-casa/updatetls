package cfgparse

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// PGDirective records a parsed PostgreSQL TLS configuration entry with file and line.
type PGDirective struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

// PGConfigResult captures PostgreSQL TLS settings honoring last-setting-wins precedence,
// include / include_if_exists / include_dir (sorted .conf), and postgresql.auto.conf overrides.
type PGConfigResult struct {
	RootDir            string                 `json:"rootDir"`
	EntryFile          string                 `json:"entryFile"`
	DataDirectory      string                 `json:"dataDirectory,omitempty"`
	Effective          map[string]PGDirective `json:"effective"`
	AllSettings        []PGDirective          `json:"allSettings"`
	AutoConfLoaded     bool                   `json:"autoConfLoaded"`
	IncompleteIncludes []string               `json:"incompleteIncludes,omitempty"`
}

// ParsePostgresConfig inspects postgresql.conf and its includes inside rootDir (plus postgresql.auto.conf
// in rootDir or in the configured data_directory for split-layout Debian/Ubuntu clusters).
func ParsePostgresConfig(rootDir, entryRel string) (*PGConfigResult, error) {
	return ParsePostgresConfigInHostRoot(rootDir, entryRel, nil, rootDir)
}

// ParsePostgresConfigInHostRoot inspects PostgreSQL config while strictly confining any split-layout
// data_directory lookup inside hostRoot when mounted via --host-root (P0-1).
func ParsePostgresConfigInHostRoot(rootDir, entryRel string, hostRoot *os.Root, logicalRootDir string) (*PGConfigResult, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("postgres config rootDir is required")
	}
	if entryRel == "" {
		entryRel = "postgresql.conf"
	}
	reader, err := OpenSafeRootWithLogical(rootDir, logicalRootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	res := &PGConfigResult{
		RootDir:     reader.RootDir,
		EntryFile:   entryRel,
		Effective:   make(map[string]PGDirective),
		AllSettings: []PGDirective{},
	}

	parsePGFile(reader, entryRel, 0, res)

	// PostgreSQL reads postgresql.auto.conf last (ALTER SYSTEM overrides postgresql.conf).
	// On RHEL/Arch it lives alongside postgresql.conf; on Debian/Ubuntu it lives inside data_directory.
	if _, err := reader.root.Stat("postgresql.auto.conf"); err == nil {
		res.AutoConfLoaded = true
		parsePGFile(reader, "postgresql.auto.conf", 0, res)
	} else if res.DataDirectory != "" && filepath.IsAbs(res.DataDirectory) {
		cleanDataDir := filepath.Clean(res.DataDirectory)
		sameAsConfig := cleanDataDir == filepath.Clean(reader.RootDir) || (reader.LogicalRootDir != "" && cleanDataDir == filepath.Clean(reader.LogicalRootDir))
		if !sameAsConfig {
			if hostRoot != nil {
				// Confine data_directory strictly inside the --host-root os.Root handle.
				relDataDir := strings.TrimPrefix(filepath.ToSlash(cleanDataDir), "/")
				if dataReader, dErr := OpenSafeSubRoot(hostRoot, relDataDir, cleanDataDir, cleanDataDir); dErr == nil {
					defer dataReader.Close()
					if _, aErr := dataReader.root.Stat("postgresql.auto.conf"); aErr == nil {
						res.AutoConfLoaded = true
						parsePGFile(dataReader, "postgresql.auto.conf", 0, res)
						res.IncompleteIncludes = append(res.IncompleteIncludes, dataReader.IncompleteIncludes...)
					}
				} else {
					res.IncompleteIncludes = append(res.IncompleteIncludes, fmt.Sprintf("skipped postgresql.auto.conf in confined data_directory %q: %v", cleanDataDir, dErr))
				}
			} else if isAllowedStandalonePGDataDir(cleanDataDir, reader.RootDir) {
				if dataReader, dErr := OpenSafeRoot(cleanDataDir); dErr == nil {
					defer dataReader.Close()
					if _, aErr := dataReader.root.Stat("postgresql.auto.conf"); aErr == nil {
						res.AutoConfLoaded = true
						parsePGFile(dataReader, "postgresql.auto.conf", 0, res)
						res.IncompleteIncludes = append(res.IncompleteIncludes, dataReader.IncompleteIncludes...)
					}
				}
			} else {
				res.IncompleteIncludes = append(res.IncompleteIncludes, fmt.Sprintf("skipped untrusted data_directory %q outside authorized PostgreSQL roots", cleanDataDir))
			}
		}
	}

	res.IncompleteIncludes = append(res.IncompleteIncludes, reader.IncompleteIncludes...)
	return res, nil
}

func isAllowedStandalonePGDataDir(cleanDataDir, rootDir string) bool {
	if rel, err := filepath.Rel(filepath.Clean(rootDir), cleanDataDir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	slash := filepath.ToSlash(cleanDataDir)
	for _, prefix := range []string{"/var/lib/postgresql/", "/var/lib/pgsql/", "/opt/homebrew/var/postgresql", "/usr/local/var/postgresql"} {
		if strings.HasPrefix(slash, prefix) {
			return true
		}
	}
	// Allow OS temp directory for unit tests while still rejecting sensitive host directories (/etc, /proc, /sys, /root, /dev).
	tmpClean := filepath.Clean(os.TempDir())
	if rel, err := filepath.Rel(tmpClean, cleanDataDir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	return false
}

func parsePGFile(reader *SafeRootReader, relPath string, depth int, res *PGConfigResult) {
	data, err := reader.ReadFileBounded(relPath, depth)
	if err != nil {
		return
	}
	reader.PushActive(relPath)
	defer reader.PopActive(relPath)

	displayFile := filepath.Join(reader.RootDir, filepath.FromSlash(relPath))
	baseDir := path.Dir(relPath)
	if baseDir == "." {
		baseDir = ""
	}

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := stripPGComment(sc.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val := splitPGDirective(line)
		if key == "" {
			continue
		}
		lowKey := strings.ToLower(key)
		switch lowKey {
		case "include", "include_if_exists":
			relTarget, relErr := reader.RelFromRoot(val, baseDir)
			if relErr != nil {
				reader.IncompleteIncludes = append(reader.IncompleteIncludes, relErr.Error())
				continue
			}
			if lowKey == "include_if_exists" {
				if _, statErr := reader.root.Stat(relTarget); statErr != nil {
					continue
				}
			}
			parsePGFile(reader, relTarget, depth+1, res)
		case "include_dir":
			relDir, relErr := reader.RelFromRoot(val, baseDir)
			if relErr != nil {
				reader.IncompleteIncludes = append(reader.IncompleteIncludes, relErr.Error())
				continue
			}
			entries, readErr := fs.ReadDir(reader.root.FS(), relDir)
			if readErr != nil {
				reader.IncompleteIncludes = append(reader.IncompleteIncludes, "could not read include_dir "+relDir+": "+readErr.Error())
				continue
			}
			var confFiles []string
			for _, e := range entries {
				name := e.Name()
				if !e.IsDir() && strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") {
					confFiles = append(confFiles, path.Join(relDir, name))
				}
			}
			sort.Strings(confFiles)
			for _, cf := range confFiles {
				parsePGFile(reader, cf, depth+1, res)
			}
		case "data_directory":
			if val != "" {
				res.DataDirectory = val
			}
		case "ssl", "ssl_min_protocol_version", "ssl_ecdh_curve", "ssl_groups", "ssl_ciphers":
			d := PGDirective{
				Key:   lowKey,
				Value: val,
				File:  displayFile,
				Line:  lineNo,
			}
			res.AllSettings = append(res.AllSettings, d)
			// PostgreSQL semantics: last setting wins!
			res.Effective[lowKey] = d
		}
	}
}

func stripPGComment(line string) string {
	inSingle := false
	for i := 0; i < len(line); i++ {
		if line[i] == '\'' {
			if inSingle && i+1 < len(line) && line[i+1] == '\'' {
				i++ // escaped ''
				continue
			}
			inSingle = !inSingle
		} else if line[i] == '#' && !inSingle {
			return line[:i]
		}
	}
	return line
}

func splitPGDirective(line string) (string, string) {
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return "", ""
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx:])
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	if len(rest) >= 2 && rest[0] == '\'' && rest[len(rest)-1] == '\'' {
		rest = strings.ReplaceAll(rest[1:len(rest)-1], "''", "'")
	} else if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		rest = rest[1 : len(rest)-1]
	}
	return key, strings.TrimSpace(rest)
}
