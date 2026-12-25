package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/tailscale/hujson"
)

// canon returns compact JSON with object keys sorted and numbers preserved.
func canon(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("invalid JSON: %w", err)
	}
	if dec.More() {
		return "", fmt.Errorf("invalid JSON: trailing data")
	}
	return encode(v)
}

func encode(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// parseObject parses a HuJSON document into its top-level members.
func parseObject(doc []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(doc)) == 0 {
		return nil, nil
	}
	std, err := hujson.Standardize(slices.Clone(doc))
	if err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(std, &members); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return members, nil
}

func canonAll(raws []json.RawMessage) ([]string, error) {
	out := make([]string, len(raws))
	for i, r := range raws {
		c, err := canon(r)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// sortedList canonicalises list entries as a sorted multiset, optionally deduplicated.
func sortedList(entries []string, dedupe bool) []string {
	out := slices.Clone(entries)
	slices.Sort(out)
	if dedupe {
		out = slices.Compact(out)
	}
	return out
}

func rawArray(entries []string) json.RawMessage {
	if len(entries) == 0 {
		return json.RawMessage("[]")
	}
	return json.RawMessage("[" + strings.Join(entries, ",") + "]")
}

func rawObject(members map[string]string) json.RawMessage {
	if len(members) == 0 {
		return json.RawMessage("{}")
	}
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := encode(k)
		b.WriteString(kj)
		b.WriteByte(':')
		b.WriteString(members[k])
	}
	b.WriteByte('}')
	return json.RawMessage(b.String())
}

// normalize returns the canonical form of one managed block. Absent or null
// blocks normalise to the empty value so that "missing" equals "empty".
func normalize(key string, raw json.RawMessage, dedupe bool) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	isNull := len(trimmed) == 0 || string(trimmed) == "null"
	switch keyKinds[key] {
	case kindList:
		var items []json.RawMessage
		if !isNull {
			if err := json.Unmarshal(trimmed, &items); err != nil {
				return nil, fmt.Errorf("%s: expected an array: %w", key, err)
			}
		}
		c, err := canonAll(items)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		return rawArray(sortedList(c, dedupe)), nil
	case kindMap:
		return normalizeObject(key, trimmed, isNull, nil)
	default:
		return normalizeObject(key, trimmed, isNull, func(name, c string) (string, bool, error) {
			return normalizeAutoApprover(name, c, dedupe)
		})
	}
}

// normalizeAutoApprover drops empty members and sorts exitNode as a multiset (a set when dedupe).
func normalizeAutoApprover(name, canonical string, dedupe bool) (string, bool, error) {
	switch name {
	case "routes":
		return canonical, canonical == "{}", nil
	case "exitNode":
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(canonical), &items); err != nil {
			return "", false, fmt.Errorf("autoApprovers.exitNode: expected an array: %w", err)
		}
		c, err := canonAll(items)
		if err != nil {
			return "", false, err
		}
		return string(rawArray(sortedList(c, dedupe))), len(c) == 0, nil
	}
	return canonical, false, nil
}

// normalizeObject canonicalises an object block. per, when set, may rewrite a member
// (returning the replacement and whether to drop it).
func normalizeObject(key string, raw []byte, isNull bool, per func(name, canonical string) (string, bool, error)) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if !isNull {
		if err := json.Unmarshal(raw, &members); err != nil {
			return nil, fmt.Errorf("%s: expected an object: %w", key, err)
		}
	}
	out := make(map[string]string, len(members))
	for name, v := range members {
		c, err := canon(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		if per != nil {
			var drop bool
			if c, drop, err = per(name, c); err != nil {
				return nil, err
			}
			if drop {
				continue
			}
		}
		out[name] = c
	}
	return rawObject(out), nil
}
