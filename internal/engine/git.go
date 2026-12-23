package engine

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/detailyang/gvc/internal/gvc"
)

type gitPointer struct {
	Source  string
	Pointer gvc.PointerFile
}

// collectGitPointers scans Git refs/commits according to opts and returns all
// unique .gvc pointer files referenced across those trees.
func collectGitPointers(ctx context.Context, repoRoot string, opts GCOptions) ([]gitPointer, error) {
	if !opts.AllBranches && !opts.AllTags && !opts.AllCommits {
		return nil, nil
	}
	if _, err := runGit(ctx, repoRoot, "rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("git history scan requires a git repository: %w", err)
	}

	commitSet := make(map[string]bool)
	var commits []string
	addLines := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			sha := strings.TrimSpace(line)
			if sha != "" && !commitSet[sha] {
				commitSet[sha] = true
				commits = append(commits, sha)
			}
		}
	}

	if opts.AllCommits {
		out, err := runGit(ctx, repoRoot, "rev-list", "--all")
		if err != nil {
			return nil, fmt.Errorf("git rev-list --all: %w", err)
		}
		addLines(out)
	} else {
		if opts.AllBranches {
			out, err := runGit(ctx, repoRoot, "for-each-ref", "--format=%(objectname)", "refs/heads")
			if err != nil {
				return nil, fmt.Errorf("git for-each-ref refs/heads: %w", err)
			}
			addLines(out)
		}
		if opts.AllTags {
			out, err := runGit(ctx, repoRoot, "for-each-ref", "--format=%(objectname)", "refs/tags")
			if err != nil {
				return nil, fmt.Errorf("git for-each-ref refs/tags: %w", err)
			}
			addLines(out)
		}
	}

	if len(commits) == 0 {
		return nil, nil
	}

	// Collect unique .gvc blob SHAs across all selected commits/tags.
	blobSource := make(map[string]string)
	var blobSHAs []string
	for _, oid := range commits {
		out, err := runGitBytes(ctx, repoRoot, "ls-tree", "-r", "--full-tree", "-z", oid)
		if err != nil {
			// Skip non-treeish objects (e.g. a tag pointing directly to a blob).
			continue
		}
		for _, rec := range bytes.Split(out, []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			tab := bytes.IndexByte(rec, '\t')
			if tab <= 0 {
				continue
			}
			meta := strings.Fields(string(rec[:tab]))
			if len(meta) < 3 || meta[1] != "blob" {
				continue
			}
			relPath := string(rec[tab+1:])
			if !strings.HasSuffix(relPath, ".gvc") {
				continue
			}
			if relPath == ".gvc" || strings.HasPrefix(relPath, ".gvc/") || strings.Contains(relPath, "/.gvc/") {
				continue
			}
			sha := meta[2]
			if _, seen := blobSource[sha]; !seen {
				shortOID := oid
				if len(shortOID) > 12 {
					shortOID = shortOID[:12]
				}
				blobSource[sha] = fmt.Sprintf("git:%s:%s", shortOID, relPath)
				blobSHAs = append(blobSHAs, sha)
			}
		}
	}

	if len(blobSHAs) == 0 {
		return nil, nil
	}
	sort.Strings(blobSHAs)

	blobs, err := gitCatFileBatch(ctx, repoRoot, blobSHAs)
	if err != nil {
		return nil, err
	}

	pointers := make([]gitPointer, 0, len(blobSHAs))
	for _, sha := range blobSHAs {
		data, ok := blobs[sha]
		if !ok {
			continue
		}
		pf, err := gvc.ParsePointer(data)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", blobSource[sha], err)
		}
		pointers = append(pointers, gitPointer{
			Source:  blobSource[sha],
			Pointer: pf,
		})
	}
	return pointers, nil
}

// gitWorktreeRoots returns the absolute paths of all git worktrees for repoRoot,
// or nil if repoRoot is not inside a git repository.
func gitWorktreeRoots(ctx context.Context, repoRoot string) []string {
	out, err := runGit(ctx, repoRoot, "worktree", "list", "--porcelain")
	if err != nil {
		return nil
	}
	var roots []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "worktree ") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "worktree "))
			if p != "" {
				roots = append(roots, filepath.Clean(p))
			}
		}
	}
	return roots
}

func runGit(ctx context.Context, repoRoot string, args ...string) (string, error) {
	b, err := runGitBytes(ctx, repoRoot, args...)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func runGitBytes(ctx context.Context, repoRoot string, args ...string) ([]byte, error) {
	cmdArgs := append([]string{"-C", repoRoot}, args...)
	cmd := exec.CommandContext(ctx, "git", cmdArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func gitCatFileBatch(ctx context.Context, repoRoot string, shas []string) (map[string][]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "cat-file", "--batch")
	var input bytes.Buffer
	for _, sha := range shas {
		input.WriteString(sha)
		input.WriteByte('\n')
	}
	cmd.Stdin = &input
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	br := bufio.NewReader(stdout)
	out := make(map[string][]byte, len(shas))
	for _, want := range shas {
		header, err := br.ReadString('\n')
		if err != nil {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git cat-file --batch read header for %s: %w", want, err)
		}
		fields := strings.Fields(strings.TrimSpace(header))
		if len(fields) < 2 {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git cat-file --batch unexpected header %q", strings.TrimSpace(header))
		}
		if fields[1] == "missing" {
			continue
		}
		if len(fields) < 3 {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git cat-file --batch unexpected header %q", strings.TrimSpace(header))
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil || size < 0 {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git cat-file --batch invalid size in %q", strings.TrimSpace(header))
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			_ = cmd.Wait()
			return nil, fmt.Errorf("git cat-file --batch read body for %s: %w", want, err)
		}
		// Consume trailing newline written by git cat-file --batch after each object.
		if b, err := br.ReadByte(); err != nil || b != '\n' {
			_ = cmd.Wait()
			if err != nil {
				return nil, fmt.Errorf("git cat-file --batch read delimiter for %s: %w", want, err)
			}
			return nil, fmt.Errorf("git cat-file --batch expected newline delimiter for %s", want)
		}
		out[fields[0]] = buf
	}
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git cat-file --batch: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("git cat-file --batch: %w", err)
	}
	return out, nil
}
