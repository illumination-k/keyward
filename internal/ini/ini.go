// Package ini parses the INI dialect used by the AWS and Azure CLIs:
// [section] headers, key = value pairs, # and ; comments.
package ini

import (
	"bufio"
	"bytes"
	"strings"
)

// Section is one [section] with its keys in file order.
type Section struct {
	Name   string
	Values map[string]string
}

// Parse returns the sections of data in file order. Keys before the first
// header land in a section named "".
func Parse(data []byte) []Section {
	var sections []Section
	cur := -1
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			sections = append(sections, Section{Name: strings.TrimSpace(line[1 : len(line)-1]), Values: map[string]string{}})
			cur = len(sections) - 1
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if cur < 0 {
			sections = append(sections, Section{Values: map[string]string{}})
			cur = 0
		}
		sections[cur].Values[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	return sections
}

// Get returns the value of key in the first section named name.
func Get(sections []Section, name, key string) (string, bool) {
	for _, s := range sections {
		if s.Name == name {
			v, ok := s.Values[strings.ToLower(key)]
			return v, ok
		}
	}
	return "", false
}
