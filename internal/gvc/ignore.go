package gvc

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

// RemoveGitignore removes /<name> from the .gitignore file inside dir if present.
// If the file becomes empty after removal, it is deleted.
func RemoveGitignore(dir, name string) error {
	gitignorePath := filepath.Join(dir, ".gitignore")
	data, err := os.ReadFile(gitignorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entry := "/" + strings.TrimPrefix(filepath.ToSlash(name), "/")

	var kept []string
	removed := false
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == entry {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return nil
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	hasContent := false
	for _, line := range kept {
		if strings.TrimSpace(line) != "" {
			hasContent = true
			break
		}
	}
	if !hasContent {
		if err := os.Remove(gitignorePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(gitignorePath, []byte(strings.Join(kept, "\n")+"\n"), 0o644)
}
