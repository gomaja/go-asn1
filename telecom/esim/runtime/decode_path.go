// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/decode_path.go; SHA-256 f9467378c5bd908b2ce35c598aa5592e2cf03255629c709e84dfee0570d39fbe.
package runtime

import "strings"

// DecodePathError records the generated ASN.1 field path at which decoding
// failed while preserving the underlying codec error.
type DecodePathError struct {
	Path string
	Err  error
}

// Error prefixes the underlying diagnostic with its component path.
func (e *DecodePathError) Error() string {
	return "decoding " + e.Path + ": " + e.Err.Error()
}

// Unwrap returns the underlying decode error.
func (e *DecodePathError) Unwrap() error {
	return e.Err
}

// WrapDecodePath prepends one generated ASN.1 type, field, or index segment to
// a decode error.
func WrapDecodePath(err error, segment string) error {
	if err == nil {
		return nil
	}
	if pathErr, ok := err.(*DecodePathError); ok {
		if strings.HasPrefix(pathErr.Path, segment+"[") {
			return pathErr
		}
		separator := "."
		if strings.HasPrefix(pathErr.Path, "[") {
			separator = ""
		}
		return &DecodePathError{Path: segment + separator + pathErr.Path, Err: pathErr.Err}
	}
	return &DecodePathError{Path: segment, Err: err}
}
