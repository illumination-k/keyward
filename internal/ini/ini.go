// Package ini parses the INI dialect used by the AWS and Azure CLIs:
// [section] headers, key = value pairs, # and ; comments.
package ini

import (
	"bufio"
	"bytes"
	"strings"

	"github.com/illumination-k/keyward/internal/secret"
)

// Section is one [section]. Keys named as secret when parsing land in
// Secrets, which records only their presence; every other key lands in
// Values.
type Section struct {
	Name    string
	Values  map[string]string
	Secrets map[string]secret.Value
}

// Parse returns the sections of data in file order. Keys before the first
// header land in a section named "". secretKeys (case-insensitive) are never
// stored as strings.
func Parse(data []byte, secretKeys ...string) []Section {
	isSecret := map[string]bool{}
	for _, k := range secretKeys {
		isSecret[strings.ToLower(k)] = true
	}
	var sections []Section
	cur := -1
	newSection := func(name string) {
		sections = append(sections, Section{Name: name, Values: map[string]string{}, Secrets: map[string]secret.Value{}})
		cur = len(sections) - 1
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			newSection(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if cur < 0 {
			newSection("")
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if isSecret[key] {
			sections[cur].Secrets[key] = secret.FromString(strings.TrimSpace(value))
			continue
		}
		sections[cur].Values[key] = strings.TrimSpace(value)
	}
	return sections
}

// Get returns the value of a non-secret key in the first section named name.
func Get(sections []Section, name, key string) (string, bool) {
	for _, s := range sections {
		if s.Name == name {
			v, ok := s.Values[strings.ToLower(key)]
			return v, ok
		}
	}
	return "", false
}
