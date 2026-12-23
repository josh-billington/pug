package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const ZAPImage = "ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"

func Home() (string, error) {
	if home := os.Getenv("PUG_HOME"); home != "" {
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("PUG_HOME must be an absolute path")
		}
		return home, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "pug"), nil
}

func IsolatedEnv(tool, dir string) []string {
	if tool != "naabu" {
		return nil
	}
	return append(os.Environ(), "HOME="+dir, "XDG_CONFIG_HOME="+dir, "DISABLE_CLOUD_UPLOAD=true", "PDCP_API_KEY=")
}

func LookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil || filepath.Base(name) != name {
		return path, err
	}
	home, homeErr := Home()
	if homeErr != nil {
		return "", homeErr
	}
	path, managedErr := exec.LookPath(filepath.Join(home, "bin", name))
	if managedErr == nil {
		return path, nil
	}
	return "", err
}
