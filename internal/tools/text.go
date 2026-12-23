package tools

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ansiEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

func Sanitize(text string) string {
	return sanitize(text, false)
}

func SanitizeText(text string) string {
	return sanitize(text, true)
}

func sanitize(text string, layout bool) string {
	text = ansiEscape.ReplaceAllString(text, "")
	return strings.Map(func(r rune) rune {
		if layout && (r == '\n' || r == '\t') {
			return r
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
}

func Summarize(text string, limit int) string {
	text = strings.Join(strings.Fields(Sanitize(text)), " ")
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}

func VersionArgs(tool string) []string {
	switch tool {
	case "actionlint", "nuclei", "naabu":
		return []string{"-version"}
	}
	return []string{"--version"}
}

func VersionLine(stdout, stderr []byte) string {
	output := string(stdout)
	if strings.TrimSpace(output) == "" {
		output = string(stderr)
	}
	first := ""
	for _, line := range strings.Split(output, "\n") {
		line = Summarize(line, 300)
		if line != "" && first == "" {
			first = line
		}
		if strings.Contains(strings.ToLower(line), "version") {
			return line
		}
	}
	return first
}
