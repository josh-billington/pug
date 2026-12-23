package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/josh-billington/pug/internal/tools"
	"github.com/josh-billington/pug/skills"
)

var skillTargets = []struct {
	name    string
	markers []string
	parent  string
}{
	{name: "skill-claude-code", markers: []string{".claude"}, parent: ".claude"},
	{name: "skill-codex-cursor", markers: []string{".agents", ".codex", ".cursor"}, parent: ".agents"},
}

func (e engine) skills(ctx context.Context, options Options, progress *progressLog) (results []Tool) {
	defer func() {
		for _, tool := range results {
			progress.tool(tool)
		}
	}()
	if ctx.Err() != nil {
		return []Tool{{Name: "skill", Status: "failed", Detail: cancelled}}
	}
	userHome, err := e.userHome()
	if err != nil {
		return []Tool{{Name: "skill", Status: "failed", Detail: tools.Summarize("cannot find your home directory: "+err.Error(), detailLimit)}}
	}
	return installSkills(userHome, options.CheckOnly)
}

func installSkills(userHome string, checkOnly bool) []Tool {
	results := []Tool{}
	for _, target := range skillTargets {
		detected := false
		for _, marker := range target.markers {
			info, err := os.Stat(filepath.Join(userHome, marker))
			detected = detected || err == nil && info.IsDir()
		}
		if !detected {
			continue
		}
		results = append(results, installSkill(target.name, filepath.Join(userHome, target.parent, "skills", "pug"), checkOnly))
	}
	if len(results) == 0 {
		results = append(results, Tool{Name: "skill", Status: "missing", Detail: "no Claude Code, Codex, or Cursor directory found in your home directory"})
	}
	return results
}

func installSkill(name, dir string, checkOnly bool) Tool {
	path := filepath.Join(dir, "SKILL.md")
	tool := Tool{Name: name, Status: "failed", Path: path}
	info, err := os.Lstat(dir)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		if _, err := os.Stat(path); err != nil {
			tool.Detail = "the skill directory is a broken link; remove it and rerun pug setup --skill"
			return tool
		}
		tool.Status, tool.Detail = "ready", "managed by another installer; left unchanged"
		return tool
	}
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		tool.Detail = err.Error()
		return tool
	}
	exists := err == nil
	if exists && bytes.Equal(current, skills.Pug) {
		tool.Status = "ready"
		return tool
	}
	if checkOnly {
		tool.Status, tool.Detail = "missing", "run pug setup --skill to install or update it"
		return tool
	}
	backup, err := writeSkill(dir, path, exists)
	if err != nil {
		tool.Detail = err.Error()
		return tool
	}
	tool.Status = "installed"
	if backup != "" {
		tool.Detail = "previous version saved as " + filepath.Base(backup)
	}
	return tool
}

func writeSkill(dir, path string, exists bool) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, ".skill-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(skills.Pug)
	if err := errors.Join(writeErr, file.Chmod(0o644), file.Close()); err != nil {
		return "", err
	}
	backup := ""
	if exists {
		if backup, err = backupSkill(path); err != nil {
			return "", fmt.Errorf("keep previous skill: %w", err)
		}
	}
	return backup, os.Rename(file.Name(), path)
}

func backupSkill(path string) (string, error) {
	backup := path + ".previous"
	for n := 2; ; n++ {
		err := os.Link(path, backup)
		if !errors.Is(err, fs.ErrExist) {
			return backup, err
		}
		backup = fmt.Sprintf("%s.previous-%d", path, n)
	}
}
