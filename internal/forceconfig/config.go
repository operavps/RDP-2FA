// Package forceconfig reads the optional administrator password-change gate
// from the management executable's XML configuration file.
package forceconfig

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var passwordAttribute = regexp.MustCompile(`(?i)(\s+password\s*=\s*)(["'])([^"']*)(["'])`)

// Enabled reports the value of <force><change password="..."/></force>.
// A missing force section means the optional gate is disabled.
func Enabled(data []byte) (bool, error) {
	_, _, enabled, found, err := locate(data)
	if err != nil || !found {
		return false, err
	}
	return enabled, nil
}

// Disable changes the force flag to false while preserving the rest of the XML.
// It reports whether a true flag was changed.
func Disable(data []byte) ([]byte, bool, error) {
	start, end, enabled, found, err := locate(data)
	if err != nil {
		return nil, false, err
	}
	if !found || !enabled {
		return data, false, nil
	}
	tag := data[start:end]
	match := passwordAttribute.FindSubmatchIndex(tag)
	if match == nil || len(match) < 8 {
		return nil, false, errors.New("force change element has no password attribute")
	}
	updated := make([]byte, 0, len(data))
	updated = append(updated, data[:start]...)
	updated = append(updated, tag[:match[6]]...)
	updated = append(updated, "false"...)
	updated = append(updated, tag[match[7]:]...)
	updated = append(updated, data[end:]...)
	return updated, true, nil
}

func locate(data []byte) (tagStart, tagEnd int, enabled, found bool, err error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	stack := make([]string, 0, 8)
	for {
		token, tokenErr := decoder.Token()
		if tokenErr != nil {
			if errors.Is(tokenErr, io.EOF) {
				break
			}
			return 0, 0, false, false, fmt.Errorf("invalid RDP-2FA application configuration: %w", tokenErr)
		}
		switch value := token.(type) {
		case xml.StartElement:
			if value.Name.Local == "change" && len(stack) > 0 && stack[len(stack)-1] == "force" {
				if found {
					return 0, 0, false, false, errors.New("multiple force change elements are configured")
				}
				found = true
				for _, attribute := range value.Attr {
					if attribute.Name.Local == "password" {
						enabled = strings.EqualFold(strings.TrimSpace(attribute.Value), "true")
					}
				}
				if !hasPasswordAttribute(value.Attr) {
					return 0, 0, false, false, errors.New("force change element has no password attribute")
				}
				offset := int(decoder.InputOffset())
				if offset > len(data) {
					return 0, 0, false, false, errors.New("invalid force change element position")
				}
				tagStart = bytes.LastIndexByte(data[:offset], '<')
				if tagStart < 0 {
					return 0, 0, false, false, errors.New("invalid force change element")
				}
				relativeEnd := bytes.IndexByte(data[tagStart:offset], '>')
				if relativeEnd < 0 {
					return 0, 0, false, false, errors.New("invalid force change element")
				}
				tagEnd = tagStart + relativeEnd + 1
			}
			stack = append(stack, value.Name.Local)
		case xml.EndElement:
			if len(stack) == 0 {
				return 0, 0, false, false, errors.New("invalid configuration element nesting")
			}
			stack = stack[:len(stack)-1]
		}
	}
	return tagStart, tagEnd, enabled, found, nil
}

func hasPasswordAttribute(attributes []xml.Attr) bool {
	for _, attribute := range attributes {
		if attribute.Name.Local == "password" {
			return true
		}
	}
	return false
}
