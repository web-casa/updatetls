package cfgparse

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	MaxIncludeDepth = 8
	MaxConfigFiles  = 128
	MaxTotalBytes   = 2 * 1024 * 1024 // 2 MiB
	MaxSingleFile   = 512 * 1024      // 512 KiB
)

// SafeRootReader performs traversal-resistant config file reads strictly confined to a root directory
// using Go 1.24+/1.27 os.Root, tracking an active recursion stack (not a global visited set) for cycle detection.
type SafeRootReader struct {
	RootDir            string
	root               *os.Root
	filesRead          int
	bytesRead          int64
	activeStack        map[string]bool
	IncompleteIncludes []string
}

// OpenSafeRoot opens rootDir with os.OpenRoot for directory-confined read-only config inspection.
func OpenSafeRoot(rootDir string) (*SafeRootReader, error) {
	cleanRoot := filepath.Clean(rootDir)
	r, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, err
	}
	return &SafeRootReader{
		RootDir:     cleanRoot,
		root:        r,
		activeStack: make(map[string]bool),
	}, nil
}

func (s *SafeRootReader) Close() error {
	if s.root != nil {
		return s.root.Close()
	}
	return nil
}

// RelFromRoot converts an absolute or root-relative config path into a clean root-relative slash path.
// Returns an error if the path attempts to escape RootDir.
func (s *SafeRootReader) RelFromRoot(p string, baseRelDir string) (string, error) {
	cleaned := strings.TrimSpace(p)
	if cleaned == "" {
		return "", errors.New("empty path")
	}
	var rel string
	if filepath.IsAbs(cleaned) {
		r, err := filepath.Rel(s.RootDir, filepath.Clean(cleaned))
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("path %q is outside authorized root %q", cleaned, s.RootDir)
		}
		rel = filepath.ToSlash(r)
	} else {
		joined := path.Clean(path.Join(baseRelDir, filepath.ToSlash(cleaned)))
		if joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
			return "", fmt.Errorf("relative path %q escapes authorized root %q", cleaned, s.RootDir)
		}
		rel = joined
	}
	if rel == "." || rel == "" {
		return "", errors.New("path refers to root directory itself")
	}
	return rel, nil
}

// GlobInsideRoot expands a glob pattern confined strictly inside the os.Root filesystem in sorted lexical order.
func (s *SafeRootReader) GlobInsideRoot(pattern string, baseRelDir string) ([]string, error) {
	relPat, err := s.RelFromRoot(pattern, baseRelDir)
	if err != nil {
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("skipped out-of-root include %q (%v)", pattern, err))
		return nil, nil
	}
	matches, err := fs.Glob(s.root.FS(), relPat)
	if err != nil {
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("invalid include glob %q (%v)", pattern, err))
		return nil, nil
	}
	sort.Strings(matches)
	return matches, nil
}

// ReadFileBounded reads a single regular file inside os.Root while enforcing depth, active cycle stack,
// file count, and total byte budgets.
func (s *SafeRootReader) ReadFileBounded(relPath string, depth int) ([]byte, error) {
	if depth > MaxIncludeDepth {
		msg := fmt.Sprintf("include depth exceeded (%d > %d) at %s", depth, MaxIncludeDepth, relPath)
		s.IncompleteIncludes = append(s.IncompleteIncludes, msg)
		return nil, errors.New(msg)
	}
	if s.activeStack[relPath] {
		msg := fmt.Sprintf("cyclic include detected at %s", relPath)
		s.IncompleteIncludes = append(s.IncompleteIncludes, msg)
		return nil, errors.New(msg)
	}
	if s.filesRead >= MaxConfigFiles {
		msg := fmt.Sprintf("max config file budget (%d) reached before reading %s", MaxConfigFiles, relPath)
		s.IncompleteIncludes = append(s.IncompleteIncludes, msg)
		return nil, errors.New(msg)
	}

	f, err := s.root.Open(relPath)
	if err != nil {
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("could not open %s: %v", relPath, err))
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("could not stat %s: %v", relPath, err))
		return nil, err
	}
	if !st.Mode().IsRegular() {
		msg := fmt.Sprintf("skipped non-regular file %s", relPath)
		s.IncompleteIncludes = append(s.IncompleteIncludes, msg)
		return nil, errors.New(msg)
	}

	remaining := MaxTotalBytes - s.bytesRead
	if remaining <= 0 {
		msg := fmt.Sprintf("total config byte budget (%d bytes) exhausted before reading %s", MaxTotalBytes, relPath)
		s.IncompleteIncludes = append(s.IncompleteIncludes, msg)
		return nil, errors.New(msg)
	}
	capBytes := int64(MaxSingleFile)
	if remaining < capBytes {
		capBytes = remaining
	}

	data, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("read error in %s: %v", relPath, err))
		return nil, err
	}
	if int64(len(data)) > capBytes {
		data = data[:capBytes]
		s.IncompleteIncludes = append(s.IncompleteIncludes, fmt.Sprintf("truncated %s at %d bytes", relPath, capBytes))
	}

	s.filesRead++
	s.bytesRead += int64(len(data))
	return data, nil
}

// PushActive marks relPath on the active recursion stack.
func (s *SafeRootReader) PushActive(relPath string) {
	s.activeStack[relPath] = true
}

// PopActive removes relPath from the active recursion stack so legitimate repeated includes remain allowed.
func (s *SafeRootReader) PopActive(relPath string) {
	delete(s.activeStack, relPath)
}
