package dvc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// EnsureGitignore adds /<name> to the .gitignore file inside dir if not already present.
func EnsureGitignore(dir, name string) error {
	gitignorePath := filepath.Join(dir, ".gitignore")
	entry := "/" + strings.TrimPrefix(filepath.ToSlash(name), "/")

	var lines []string
	if data, err := os.ReadFile(gitignorePath); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == entry {
				return nil
			}
			lines = append(lines, line)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Trim trailing empty lines, append entry, and ensure single trailing newline.
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines, entry)
	content := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(gitignorePath, []byte(content), 0o644)
}
