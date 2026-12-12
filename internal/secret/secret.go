// Package secret holds credential fields without holding their values.
//
// keyward only ever needs to know whether a credential is there, never what
// it is. A Value is decoded straight from JSON, YAML or INI and keeps a
// single bit: whether the field was non-empty. The bytes are dropped during
// decoding, so no later formatting, logging or marshaling mistake can leak
// them — there is nothing left to leak.
package secret

import (
	"bytes"
	"fmt"
	"log/slog"

	"go.yaml.in/yaml/v3"
)

const (
	redacted = "[REDACTED]"
	empty    = "[EMPTY]"
)

// Value records whether a credential field was present. Its zero value is
// absent.
type Value struct {
	present bool
}

// FromString returns a Value for a field read as a string, e.g. from an INI
// file. The string itself is not retained.
func FromString(s string) Value {
	return Value{present: s != ""}
}

// Present reports whether the field held a non-empty value.
func (v Value) Present() bool { return v.present }

func (v Value) placeholder() string {
	if v.present {
		return redacted
	}
	return empty
}

// String implements fmt.Stringer.
func (v Value) String() string { return v.placeholder() }

// GoString implements fmt.GoStringer, which %#v uses.
func (v Value) GoString() string { return "secret.Value(" + v.placeholder() + ")" }

// Format implements fmt.Formatter so that every verb, including %x and %q,
// prints the placeholder.
func (v Value) Format(f fmt.State, verb rune) {
	switch verb {
	case 'v':
		if f.Flag('#') {
			_, _ = fmt.Fprint(f, v.GoString())
			return
		}
		_, _ = fmt.Fprint(f, v.placeholder())
	case 'q':
		_, _ = fmt.Fprintf(f, "%q", v.placeholder())
	default:
		_, _ = fmt.Fprint(f, v.placeholder())
	}
}

// LogValue implements slog.LogValuer.
func (v Value) LogValue() slog.Value { return slog.StringValue(v.placeholder()) }

// MarshalJSON renders the placeholder, never a value.
func (v Value) MarshalJSON() ([]byte, error) {
	return []byte(`"` + v.placeholder() + `"`), nil
}

// MarshalText renders the placeholder, never a value.
func (v Value) MarshalText() ([]byte, error) {
	return []byte(v.placeholder()), nil
}

// UnmarshalJSON records whether data is a non-empty JSON value and discards
// it. null, "" and empty arrays and objects count as absent.
func (v *Value) UnmarshalJSON(data []byte) error {
	switch string(bytes.TrimSpace(data)) {
	case "", "null", `""`, "[]", "{}":
		v.present = false
	default:
		v.present = true
	}
	return nil
}

// UnmarshalYAML records whether node is a non-empty YAML value and discards
// it.
func (v *Value) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		v.present = node.Value != "" && node.Tag != "!!null"
	case yaml.MappingNode, yaml.SequenceNode:
		v.present = len(node.Content) > 0
	default:
		v.present = false
	}
	return nil
}
