package dvc

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// PointerFile represents a DVC-compatible .dvc YAML file.
type PointerFile struct {
	Outs []Out
}

// Out represents a single tracked output in a .dvc file.
type Out struct {
	MD5     string
	Size    int64
	NFiles  int
	Hash    string
	Path    string
	Cache   *bool
	Persist *bool
	Desc    string
}

// IsDir reports whether the output tracks a directory (.dir manifest).
func (o Out) IsDir() bool {
	return strings.HasSuffix(o.MD5, ".dir")
}

// CacheEnabled reports whether this output uses cache (default true in DVC).
func (o Out) CacheEnabled() bool {
	if o.Cache == nil {
		return true
	}
	return *o.Cache
}

// DirEntry is one entry in a DVC .dir manifest JSON array.
type DirEntry struct {
	MD5     string `json:"md5"`
	RelPath string `json:"relpath"`
}

// ReadPointer parses a .dvc file from disk.
func ReadPointer(path string) (PointerFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PointerFile{}, fmt.Errorf("read pointer %s: %w", path, err)
	}
	return ParsePointer(data)
}

// ParsePointer parses DVC .dvc YAML bytes with zero external dependencies.
func ParsePointer(data []byte) (PointerFile, error) {
	var pf PointerFile
	inOuts := false
	curIdx := -1

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Top-level key (no leading whitespace, not a list item).
		if raw[0] != ' ' && raw[0] != '\t' && raw[0] != '-' {
			if strings.HasPrefix(trimmed, "outs:") {
				inOuts = true
			} else {
				inOuts = false
			}
			continue
		}
		if !inOuts {
			continue
		}
		line := trimmed
		if strings.HasPrefix(line, "- ") || line == "-" {
			pf.Outs = append(pf.Outs, Out{})
			curIdx = len(pf.Outs) - 1
			line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
			if line == "" {
				continue
			}
		}
		if curIdx < 0 {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := unquoteYAMLValue(strings.TrimSpace(line[colon+1:]))
		applyOutField(&pf.Outs[curIdx], key, val)
	}
	if err := scanner.Err(); err != nil {
		return PointerFile{}, err
	}
	if len(pf.Outs) == 0 {
		return PointerFile{}, errors.New("dvc file has no outs")
	}
	return pf, nil
}

func unquoteYAMLValue(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

func applyOutField(o *Out, key, val string) {
	switch key {
	case "md5":
		o.MD5 = val
	case "size":
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			o.Size = n
		}
	case "nfiles":
		if n, err := strconv.Atoi(val); err == nil {
			o.NFiles = n
		}
	case "hash":
		o.Hash = val
	case "path":
		o.Path = val
	case "desc":
		o.Desc = val
	case "cache":
		b := strings.EqualFold(val, "true")
		o.Cache = &b
	case "persist":
		b := strings.EqualFold(val, "true")
		o.Persist = &b
	}
}

// MarshalPointer serializes a PointerFile in canonical DVC 3.x YAML style.
func MarshalPointer(pf PointerFile) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("outs:\n")
	for _, o := range pf.Outs {
		first := true
		writeField := func(k, v string) {
			if first {
				fmt.Fprintf(&buf, "- %s: %s\n", k, v)
				first = false
			} else {
				fmt.Fprintf(&buf, "  %s: %s\n", k, v)
			}
		}
		if o.MD5 != "" {
			writeField("md5", o.MD5)
		}
		if o.Size > 0 {
			writeField("size", strconv.FormatInt(o.Size, 10))
		}
		if o.NFiles > 0 {
			writeField("nfiles", strconv.Itoa(o.NFiles))
		}
		if o.Hash != "" {
			writeField("hash", o.Hash)
		}
		if o.Path != "" {
			writeField("path", yamlSafeScalar(o.Path))
		}
		if o.Cache != nil {
			writeField("cache", strconv.FormatBool(*o.Cache))
		}
		if o.Persist != nil {
			writeField("persist", strconv.FormatBool(*o.Persist))
		}
		if o.Desc != "" {
			writeField("desc", yamlSafeScalar(o.Desc))
		}
	}
	return buf.Bytes(), nil
}

func yamlSafeScalar(s string) string {
	if strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`\n") || strings.TrimSpace(s) != s {
		b, _ := json.Marshal(s)
		return string(b)
	}
	return s
}

// WritePointer atomically writes a .dvc pointer file.
func WritePointer(path string, pf PointerFile) error {
	data, err := MarshalPointer(pf)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gvc-ptr-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// EncodeDirManifest encodes directory entries in DVC's exact Python json.dumps
// format: sorted by relpath, keys in alphabetical order ("md5", "relpath"),
// separators (", ", ": "), and no trailing newline. This guarantees bit-for-bit
// identical .dir MD5 hashes with DVC 3.x.
func EncodeDirManifest(entries []DirEntry) ([]byte, string, error) {
	sorted := make([]DirEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RelPath < sorted[j].RelPath
	})

	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, e := range sorted {
		if i > 0 {
			buf.WriteString(", ")
		}
		md5JSON, err := marshalJSONString(e.MD5)
		if err != nil {
			return nil, "", err
		}
		relJSON, err := marshalJSONString(e.RelPath)
		if err != nil {
			return nil, "", err
		}
		buf.WriteString(`{"md5": `)
		buf.Write(md5JSON)
		buf.WriteString(`, "relpath": `)
		buf.Write(relJSON)
		buf.WriteByte('}')
	}
	buf.WriteByte(']')

	raw := buf.Bytes()
	sum := md5.Sum(raw)
	return raw, hex.EncodeToString(sum[:]) + ".dir", nil
}

func marshalJSONString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ParseDirManifest parses a DVC .dir JSON manifest.
func ParseDirManifest(data []byte) ([]DirEntry, error) {
	var entries []DirEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse .dir manifest: %w", err)
	}
	return entries, nil
}

// HashFileMD5 computes the hex MD5 digest and byte size of a file.
func HashFileMD5(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := md5.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// DiscoverPointers finds all .dvc files under root (skipping .git, .dvc, .gvc,
// node_modules, and .worktrees).
func DiscoverPointers(root string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".dvc" || name == ".gvc" || name == "node_modules" || name == ".worktrees" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".dvc") {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(found)
	return found, nil
}
