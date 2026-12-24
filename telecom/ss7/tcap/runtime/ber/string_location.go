// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/string_location.go; SHA-256 84a25f68498dcaa2f3551f4d32504685f9d9278359d2ef3b51d5bf0950d3ae04.
package ber

import (
	"math"
	"strconv"
	"strings"
)

// A structural scan knows the physical identifier before a generated decoder
// supplies its field name. Preserve that original position across both passes.
func scannedUTF8Location(data []byte, offset int, stack []berScanFrame, index int, config decodeConfig, options []DecodeOption, recordOrigin ...stringReportOrigin) (Violation, error) {
	v := Violation{Path: qualifyConstraintPath(options, "")}
	if !config.tolerant {
		return v, nil
	}
	relative := scanChildIndexes(stack, index)
	v.ChildIndexes = relative
	if config.location != nil {
		// Root slices and reconstructed IMPLICIT child buffers map through
		// their decode location to the received identifier.
		absolute, ok := config.location.wireOffset(data[offset:])
		if !ok {
			return Violation{}, ErrInvalidLength
		}
		offset = absolute
		// String records retain only the physical offset and local path;
		// their reporting step discards ancestry metadata.
	}
	if len(recordOrigin) != 0 && config.location == nil {
		origin := recordOrigin[0]
		absolute, ok := berSubsliceOffset(origin.input, data[offset:])
		if !ok {
			return Violation{}, ErrInvalidLength
		}
		offset = absolute
		relative = append([]int{externalChoiceIndex(origin.external), 0}, relative...)
		v.ChildIndexes = relative
	}
	v.Offset = new(offset)
	v.Path = stringChildPath(v.Path, relative)
	return v, nil
}

func scanChildIndexes(stack []berScanFrame, index int) []int {
	if len(stack) <= 1 {
		return nil
	}
	indexes := make([]int, 0, len(stack)-1)
	for _, ancestor := range stack[2:] {
		indexes = append(indexes, ancestor.index)
	}
	return append(indexes, index)
}

// Format one path per finding without copying each intermediate prefix.
func stringChildPath(prefix string, indexes []int) string {
	if len(indexes) == 0 {
		return prefix
	}
	var path strings.Builder
	const step = len(".child[0]")
	if len(indexes) <= (math.MaxInt-len(prefix))/step {
		path.Grow(len(prefix) + step*len(indexes))
	}
	path.WriteString(prefix)
	for _, index := range indexes {
		if path.Len() != 0 {
			path.WriteByte('.')
		}
		path.WriteString("child[")
		path.WriteString(strconv.Itoa(index))
		path.WriteByte(']')
	}
	return path.String()
}
