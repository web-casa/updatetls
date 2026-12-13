package cfgparse

import (
	"path/filepath"
	"strings"
)

// NginxDirective records a single parsed Nginx TLS-relevant directive with exact file, line, and block scope.
type NginxDirective struct {
	Name  string   `json:"name"`
	Args  []string `json:"args"`
	Scope string   `json:"scope"` // e.g. "http > server"
	File  string   `json:"file"`
	Line  int      `json:"line"`
}

// NginxConfigResult holds bounded, traversal-safe parsed Nginx TLS directives.
type NginxConfigResult struct {
	RootDir            string           `json:"rootDir"`
	EntryFile          string           `json:"entryFile"`
	Directives         []NginxDirective `json:"directives"`
	IncompleteIncludes []string         `json:"incompleteIncludes,omitempty"`
	HasLegacyCurveLock bool             `json:"hasLegacyCurveLock"`
	HasExplicitMLKEM   bool             `json:"hasExplicitMlKem"`
	HasTLS13           bool             `json:"hasTls13"`
	HasTLS13Missing    bool             `json:"hasTls13Missing"`
}

type ngxToken struct {
	text string
	line int
}

// ParseNginxConfig inspects nginx.conf and in-place glob includes confined strictly inside rootDir (default /etc/nginx).
func ParseNginxConfig(rootDir, entryRel string) (*NginxConfigResult, error) {
	return ParseNginxConfigWithLogical(rootDir, entryRel, rootDir)
}

// ParseNginxConfigWithLogical inspects nginx.conf while resolving host-perspective absolute includes
// under logicalRootDir (e.g. /etc/nginx when auditing /host/etc/nginx via --host-root).
func ParseNginxConfigWithLogical(rootDir, entryRel, logicalRootDir string) (*NginxConfigResult, error) {
	if rootDir == "" {
		rootDir = "/etc/nginx"
	}
	if entryRel == "" {
		entryRel = "nginx.conf"
	}
	reader, err := OpenSafeRootWithLogical(rootDir, logicalRootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	res := &NginxConfigResult{
		RootDir:    reader.RootDir,
		EntryFile:  entryRel,
		Directives: []NginxDirective{},
	}

	var scopeStack []string
	parseNginxFile(reader, entryRel, 0, &scopeStack, res)
	res.IncompleteIncludes = reader.IncompleteIncludes

	// Evaluate conservative flags across observed directives
	for _, d := range res.Directives {
		switch d.Name {
		case "ssl_protocols":
			has13 := false
			for _, a := range d.Args {
				if strings.EqualFold(a, "TLSv1.3") {
					has13 = true
				}
			}
			if has13 {
				res.HasTLS13 = true
			} else {
				res.HasTLS13Missing = true
			}
		case "ssl_ecdh_curve":
			val := strings.Join(d.Args, " ")
			up := strings.ToUpper(val)
			if strings.Contains(up, "MLKEM") {
				res.HasExplicitMLKEM = true
			} else if !strings.EqualFold(strings.TrimSpace(val), "auto") && strings.TrimSpace(val) != "" {
				res.HasLegacyCurveLock = true
			}
		case "ssl_conf_command":
			if len(d.Args) >= 2 && (strings.EqualFold(d.Args[0], "Groups") || strings.EqualFold(d.Args[0], "Curves")) {
				up := strings.ToUpper(strings.Join(d.Args[1:], " "))
				if strings.Contains(up, "MLKEM") {
					res.HasExplicitMLKEM = true
				} else {
					res.HasLegacyCurveLock = true
				}
			}
		}
	}

	return res, nil
}

func parseNginxFile(reader *SafeRootReader, relPath string, depth int, scopeStack *[]string, res *NginxConfigResult) {
	data, err := reader.ReadFileBounded(relPath, depth)
	if err != nil {
		return
	}
	reader.PushActive(relPath)
	defer reader.PopActive(relPath)

	// Guard against unbalanced braces in an included file corrupting caller scope (Pi P2-16)
	savedDepth := len(*scopeStack)
	defer func() {
		if len(*scopeStack) != savedDepth {
			reader.IncompleteIncludes = append(reader.IncompleteIncludes, "unbalanced braces detected in "+relPath)
			if len(*scopeStack) > savedDepth {
				*scopeStack = (*scopeStack)[:savedDepth]
			}
		}
	}()

	tokens := tokenizeNginx(string(data))
	var stmt []ngxToken
	displayFile := filepath.Join(reader.RootDir, filepath.FromSlash(relPath))

	for _, tok := range tokens {
		switch tok.text {
		case ";":
			if len(stmt) > 0 {
				name := stmt[0].text
				args := make([]string, 0, len(stmt)-1)
				for _, a := range stmt[1:] {
					args = append(args, a.text)
				}
				if name == "include" && len(args) >= 1 {
					// Nginx resolves relative include paths relative to its conf directory (rootDir)
					matches, _ := reader.GlobInsideRoot(args[0], "")
					for _, m := range matches {
						parseNginxFile(reader, m, depth+1, scopeStack, res)
					}
				} else if isInterestingNginxDirective(name) {
					scope := "main"
					if len(*scopeStack) > 0 {
						scope = strings.Join(*scopeStack, " > ")
					}
					res.Directives = append(res.Directives, NginxDirective{
						Name:  name,
						Args:  args,
						Scope: scope,
						File:  displayFile,
						Line:  stmt[0].line,
					})
				}
				stmt = stmt[:0]
			}
		case "{":
			blockName := "block"
			if len(stmt) > 0 {
				blockName = stmt[0].text
				if len(stmt) > 1 && (blockName == "server" || blockName == "http" || blockName == "stream") {
					blockName = stmt[0].text
				}
			}
			*scopeStack = append(*scopeStack, blockName)
			stmt = stmt[:0]
		case "}":
			if len(*scopeStack) > 0 {
				*scopeStack = (*scopeStack)[:len(*scopeStack)-1]
			}
			stmt = stmt[:0]
		default:
			stmt = append(stmt, tok)
		}
	}
}

func isInterestingNginxDirective(name string) bool {
	switch name {
	case "ssl_protocols", "ssl_ecdh_curve", "ssl_conf_command", "listen", "server_name":
		return true
	default:
		return false
	}
}

func tokenizeNginx(src string) []ngxToken {
	var out []ngxToken
	line := 1
	i := 0
	n := len(src)

	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			out = append(out, ngxToken{text: string(c), line: line})
			i++
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			startLine := line
			i++
			var sb strings.Builder
			for i < n && src[i] != quote {
				if src[i] == '\\' && i+1 < n {
					i++
					sb.WriteByte(src[i])
					i++
					continue
				}
				if src[i] == '\n' {
					line++
				}
				sb.WriteByte(src[i])
				i++
			}
			if i < n && src[i] == quote {
				i++
			}
			out = append(out, ngxToken{text: sb.String(), line: startLine})
			continue
		}
		startLine := line
		var sb strings.Builder
		for i < n {
			ch := src[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{' || ch == '}' || ch == '#' {
				break
			}
			if ch == '\\' && i+1 < n {
				i++
				sb.WriteByte(src[i])
				i++
				continue
			}
			sb.WriteByte(ch)
			i++
		}
		if sb.Len() > 0 {
			out = append(out, ngxToken{text: sb.String(), line: startLine})
		}
	}
	return out
}
