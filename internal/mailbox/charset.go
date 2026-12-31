package mailbox

import (
	"bytes"
	"io"
	"mime"
	netmail "net/mail"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding"
)

// otherNames are names of character sets that emails use and the list for browsers lacks.
var otherNames = map[string]string{
	"latin-1": "iso-8859-1", "latin9": "iso-8859-15", "latin-9": "iso-8859-15",
	"cp932": "shift_jis", "cp936": "gbk", "cp949": "euc-kr", "cp950": "big5",
}

var (
	wordDecoder = &mime.WordDecoder{CharsetReader: func(name string, r io.Reader) (io.Reader, error) {
		data, err := io.ReadAll(r)
		return strings.NewReader(toUTF8(name, data)), err
	}}
	// Without the decoder, it refuses an address whose name has another character set.
	addressParser = netmail.AddressParser{WordDecoder: wordDecoder}
)

// toUTF8 returns text that can be stored, whatever its sender says about it.
func toUTF8(name string, data []byte) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if other, ok := otherNames[name]; ok {
		name = other
	}
	var from encoding.Encoding
	switch name {
	case "utf-8", "utf8":
	default:
		var canonical string
		// "replacement" is for those that browsers refuse. It would leave nothing of the text.
		if from, canonical = charset.Lookup(name); from != nil && canonical != "replacement" && name != "us-ascii" && name != "ascii" {
			break
		}
		// Nobody said which one it is, or it isn't known. HTML may name it itself.
		from = nil
		if !utf8.Valid(data) {
			from, _, _ = charset.DetermineEncoding(data, "")
		}
	}
	if from != nil {
		if decoded, err := from.NewDecoder().Bytes(data); err == nil {
			data = decoded
		}
	}
	return string(bytes.ReplaceAll(bytes.ToValidUTF8(data, []byte("\uFFFD")), []byte{0}, nil))
}
