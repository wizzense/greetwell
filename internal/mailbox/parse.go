package mailbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/occupysaas/greetwell/internal/files"
	"github.com/occupysaas/greetwell/internal/richtext"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	// MaxRawBytes caps raw inbound RFC 5322 messages at 25 MiB.
	MaxRawBytes = 25 << 20

	maxMIMEDepth = 8
	maxMIMEParts = 50
	maxSubject   = 500
	maxBodyRunes = 100_000
	maxMessageID = 512
)

// ParsedMessage is a structured, sanitized view of an inbound RFC 5322 email.
type ParsedMessage struct {
	MessageID   string
	InReplyTo   string
	References  []string
	FromAddress string
	FromName    string
	ToAddresses []string
	EnvelopeTo  []string
	Subject     string
	Date        *time.Time
	Headers     netmail.Header
	ContentType string
	BodyHTML    string
	BodyText    string
	QuotedHTML  string
	Attachments []files.File
	IsDSN       bool
}

// ParseRaw parses and sanitizes a raw RFC 5322 email message.
func ParseRaw(raw []byte) (ParsedMessage, error) {
	if len(raw) == 0 {
		return ParsedMessage{}, errors.New("email message is empty")
	}
	if len(raw) > MaxRawBytes {
		return ParsedMessage{}, fmt.Errorf("email message exceeds %d bytes", MaxRawBytes)
	}
	msg, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ParsedMessage{}, fmt.Errorf("parse email: %w", err)
	}
	out := ParsedMessage{
		Headers:     msg.Header,
		ContentType: msg.Header.Get("Content-Type"),
		MessageID:   normalizeMessageID(msg.Header.Get("Message-ID")),
		InReplyTo:   normalizeMessageID(msg.Header.Get("In-Reply-To")),
		References:  parseReferences(msg.Header["References"]),
		Subject:     cleanHeaderLine(decodeRFC2047(msg.Header.Get("Subject")), maxSubject),
	}
	if fromList, err := parseAddressList(msg.Header.Get("From")); err == nil && len(fromList) > 0 {
		out.FromAddress = strings.ToLower(strings.TrimSpace(fromList[0].Address))
		out.FromName = cleanHeaderLine(decodeRFC2047(fromList[0].Name), 200)
	}
	if toList, err := parseAddressList(msg.Header.Get("To")); err == nil {
		for _, a := range toList {
			addr := strings.ToLower(strings.TrimSpace(a.Address))
			if addr != "" && !slices.Contains(out.ToAddresses, addr) {
				out.ToAddresses = append(out.ToAddresses, addr)
			}
		}
	}
	out.EnvelopeTo = collectEnvelopeRecipients(msg.Header)
	if dateStr := strings.TrimSpace(msg.Header.Get("Date")); dateStr != "" {
		if parsed, err := netmail.ParseDate(dateStr); err == nil {
			now := time.Now()
			if !parsed.After(now.Add(time.Minute)) && parsed.Year() >= 2000 {
				t := parsed.UTC()
				out.Date = &t
			}
		}
	}

	var acc mimeAccumulator
	if err := acc.walk(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Header.Get("Content-Disposition"), msg.Body, 0); err != nil {
		return ParsedMessage{}, err
	}
	out.IsDSN = acc.isDSN
	out.Attachments = acc.attachments

	if acc.htmlBody != "" {
		freshHTML, quotedHTML := splitHTMLQuote(acc.htmlBody)
		out.BodyHTML = cleanBoundedHTML(freshHTML)
		if quotedHTML != "" {
			out.QuotedHTML = cleanBoundedHTML(quotedHTML)
		}
	} else if acc.textBody != "" {
		freshText, quotedText := splitPlainQuote(acc.textBody)
		out.BodyHTML = cleanBoundedText(freshText)
		if quotedText != "" {
			out.QuotedHTML = cleanBoundedText(quotedText)
		}
	}
	if out.BodyHTML != "" {
		out.BodyText = richtext.Text(out.BodyHTML)
	}
	return out, nil
}

func cleanBoundedHTML(src string) string {
	cleaned := richtext.Clean(src)
	if utf8.RuneCountInString(cleaned) > maxBodyRunes {
		cleaned = string([]rune(cleaned)[:maxBodyRunes])
		cleaned = richtext.Clean(cleaned)
	}
	return cleaned
}

func cleanBoundedText(src string) string {
	if utf8.RuneCountInString(src) > maxBodyRunes {
		src = string([]rune(src)[:maxBodyRunes])
	}
	return richtext.FromText(src)
}

type mimeAccumulator struct {
	parts       int
	textBody    string
	htmlBody    string
	attachments []files.File
	attachBytes int
	isDSN       bool
}

func (a *mimeAccumulator) walk(contentType, transferEncoding, disposition string, r io.Reader, depth int) error {
	if depth > maxMIMEDepth {
		return errors.New("email MIME nesting depth exceeded")
	}
	a.parts++
	if a.parts > maxMIMEParts {
		return errors.New("email MIME part count exceeded")
	}
	mediaType := "text/plain"
	params := map[string]string{}
	if strings.TrimSpace(contentType) != "" {
		mt, p, err := mime.ParseMediaType(contentType)
		if err == nil && mt != "" {
			mediaType = strings.ToLower(mt)
			params = p
		}
	}
	if mediaType == "message/delivery-status" {
		a.isDSN = true
		return nil
	}
	if mediaType == "multipart/report" && strings.EqualFold(params["report-type"], "delivery-status") {
		a.isDSN = true
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return nil
		}
		mr := multipart.NewReader(r, boundary)
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				// Tolerate trailing garbage after final boundary if we already parsed parts.
				if a.textBody != "" || a.htmlBody != "" || len(a.attachments) > 0 || a.isDSN {
					break
				}
				return fmt.Errorf("read MIME part: %w", err)
			}
			err = a.walk(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				depth+1,
			)
			_ = part.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}

	decoded := decodeTransfer(r, transferEncoding)
	dispType, dispParams, _ := mime.ParseMediaType(disposition)
	dispType = strings.ToLower(dispType)
	filename := decodeRFC2047(dispParams["filename"])
	if filename == "" {
		filename = decodeRFC2047(params["name"])
	}
	isAttachment := dispType == "attachment" || (mediaType != "text/plain" && mediaType != "text/html")

	if !isAttachment && mediaType == "text/plain" {
		data, err := readLimited(decoded, files.Largest)
		if err != nil {
			return err
		}
		if a.textBody == "" {
			a.textBody = toUTF8(params["charset"], data)
		}
		return nil
	}
	if !isAttachment && mediaType == "text/html" {
		data, err := readLimited(decoded, files.Largest)
		if err != nil {
			return err
		}
		if a.htmlBody == "" {
			a.htmlBody = toUTF8(params["charset"], data)
		}
		return nil
	}

	// Skip non-attachment delivery-status/rfc822 headers or empty inline parts.
	if mediaType == "message/rfc822" || mediaType == "text/rfc822-headers" {
		return nil
	}
	if len(a.attachments) >= files.Most {
		return nil
	}
	data, err := readLimited(decoded, files.Largest+1)
	if err != nil || len(data) == 0 || len(data) > files.Largest {
		return nil
	}
	if a.attachBytes+len(data) > files.LargestTogether {
		return nil
	}
	if filename == "" {
		filename = "attachment"
	}
	f, err := files.New(filename, mediaType, data)
	if err != nil {
		return nil
	}
	a.attachments = append(a.attachments, f)
	a.attachBytes += len(f.Data)
	return nil
}

func decodeTransfer(r io.Reader, encoding string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &whitespaceFilterReader{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

type whitespaceFilterReader struct{ r io.Reader }

func (w *whitespaceFilterReader) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	j := 0
	for i := 0; i < n; i++ {
		switch p[i] {
		case ' ', '\t', '\r', '\n':
		default:
			p[j] = p[i]
			j++
		}
	}
	return j, err
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

func decodeRFC2047(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	decoded, err := wordDecoder.DecodeHeader(s)
	if err != nil {
		return s
	}
	return decoded
}

func cleanHeaderLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > maxRunes {
		s = string(runes[:maxRunes])
	}
	return s
}

var msgIDPattern = regexp.MustCompile(`<([^<>\s]+)>`)

func normalizeMessageID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if m := msgIDPattern.FindStringSubmatch(raw); len(m) == 2 {
		raw = m[1]
	}
	raw = cleanHeaderLine(strings.Trim(raw, "<> "), maxMessageID)
	if strings.ContainsAny(raw, " \t\r\n<>") {
		return ""
	}
	return raw
}

func parseReferences(headers []string) []string {
	var ids []string
	for _, h := range headers {
		matches := msgIDPattern.FindAllStringSubmatch(h, -1)
		if len(matches) > 0 {
			for _, m := range matches {
				if id := normalizeMessageID(m[1]); id != "" && !slices.Contains(ids, id) {
					ids = append(ids, id)
				}
			}
			continue
		}
		for _, tok := range strings.Fields(h) {
			if id := normalizeMessageID(tok); id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func parseAddressList(raw string) ([]*netmail.Address, error) {
	raw = strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	if raw == "" {
		return nil, nil
	}
	if list, err := addressParser.ParseList(raw); err == nil {
		return list, nil
	}
	if single, err := addressParser.Parse(raw); err == nil {
		return []*netmail.Address{single}, nil
	}
	return nil, errors.New("invalid address list")
}

func collectEnvelopeRecipients(h netmail.Header) []string {
	var out []string
	add := func(raw string) {
		list, err := parseAddressList(raw)
		if err != nil {
			return
		}
		for _, a := range list {
			addr := strings.ToLower(strings.TrimSpace(a.Address))
			if addr != "" && !slices.Contains(out, addr) {
				out = append(out, addr)
			}
		}
	}
	for _, key := range []string{"To", "Cc", "Delivered-To", "X-Original-To", "Envelope-To"} {
		for _, val := range h[key] {
			add(val)
		}
	}
	return out
}

// Quote and signature stripping for HTML and plain text messages.

var (
	plainOnWrotePattern = regexp.MustCompile(`(?i)^on .+ wrote:\s*$`)
	plainOrigMsgPattern = regexp.MustCompile(`(?i)^-{2,}\s*original message\s*-{2,}\s*$`)
	plainFromHeader     = regexp.MustCompile(`(?i)^from:\s+.+@.+`)
)

func splitPlainQuote(text string) (fresh, quoted string) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")

	cutAt := len(lines)
	isQuote := false

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		// Standard RFC 3676 signature separator ("-- " or "--" on its own line).
		if lines[i] == "-- " || trimmed == "--" {
			cutAt = i
			isQuote = false
			break
		}
		if plainOnWrotePattern.MatchString(trimmed) || plainOrigMsgPattern.MatchString(trimmed) {
			cutAt = i
			isQuote = true
			break
		}
		// Wrapped "On <date>\n<person> wrote:" across two lines.
		if i+1 < len(lines) && strings.HasPrefix(strings.ToLower(trimmed), "on ") &&
			strings.HasSuffix(strings.ToLower(strings.TrimSpace(lines[i+1])), "wrote:") {
			cutAt = i
			isQuote = true
			break
		}
		// Outlook-style forwarded/replied header block: "From: ..." followed by "Sent:" or "Date:".
		if i > 0 && plainFromHeader.MatchString(trimmed) && i+1 < len(lines) {
			next := strings.ToLower(strings.TrimSpace(lines[i+1]))
			if strings.HasPrefix(next, "sent:") || strings.HasPrefix(next, "date:") || strings.HasPrefix(next, "to:") {
				cutAt = i
				isQuote = true
				break
			}
		}
		// Trailing block of '>' quoted lines.
		if strings.HasPrefix(trimmed, ">") && allQuotedOrBlank(lines[i:]) {
			cutAt = i
			isQuote = true
			break
		}
	}

	fresh = strings.TrimSpace(strings.Join(lines[:cutAt], "\n"))
	if isQuote && cutAt < len(lines) {
		quoted = strings.TrimSpace(strings.Join(lines[cutAt:], "\n"))
	}
	return fresh, quoted
}

func allQuotedOrBlank(lines []string) bool {
	sawQuote := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if !strings.HasPrefix(t, ">") {
			return false
		}
		sawQuote = true
	}
	return sawQuote
}

func splitHTMLQuote(rawHTML string) (fresh, quoted string) {
	body := &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), body)
	if err != nil {
		return rawHTML, ""
	}
	root := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	for _, n := range nodes {
		root.AppendChild(n)
	}
	var quotedNodes []*html.Node
	extractQuotedNodes(root, &quotedNodes)

	var freshBuf bytes.Buffer
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		_ = html.Render(&freshBuf, c)
	}
	var quotedBuf bytes.Buffer
	for _, q := range quotedNodes {
		_ = html.Render(&quotedBuf, q)
	}
	return freshBuf.String(), quotedBuf.String()
}

func extractQuotedNodes(parent *html.Node, quoted *[]*html.Node) {
	for c := parent.FirstChild; c != nil; {
		next := c.NextSibling
		if c.Type == html.ElementNode {
			switch classifyHTMLNode(c) {
			case htmlNodeQuote:
				parent.RemoveChild(c)
				*quoted = append(*quoted, c)
				c = next
				continue
			case htmlNodeSignature:
				parent.RemoveChild(c)
				c = next
				continue
			case htmlNodeCutRest:
				// Outlook #appendonsend / #divRplyFwdMsg marks everything from here onward as quoted.
				for cur := c; cur != nil; {
					n2 := cur.NextSibling
					parent.RemoveChild(cur)
					*quoted = append(*quoted, cur)
					cur = n2
				}
				return
			}
			extractQuotedNodes(c, quoted)
		}
		c = next
	}
}

type htmlNodeKind int

const (
	htmlNodeNormal htmlNodeKind = iota
	htmlNodeQuote
	htmlNodeSignature
	htmlNodeCutRest
)

func classifyHTMLNode(n *html.Node) htmlNodeKind {
	id := strings.ToLower(strings.TrimSpace(htmlAttr(n, "id")))
	classes := strings.Fields(strings.ToLower(htmlAttr(n, "class")))
	hasClass := func(name string) bool { return slices.Contains(classes, name) }

	switch id {
	case "appendonsend", "divrplyfwdmsg":
		return htmlNodeCutRest
	case "signature":
		return htmlNodeSignature
	}
	if hasClass("gmail_signature") || hasClass("signature") {
		return htmlNodeSignature
	}
	if hasClass("gmail_quote") || hasClass("yahoo_quoted") || hasClass("outlookmessageheader") || hasClass("moz-cite-prefix") {
		return htmlNodeQuote
	}
	if n.DataAtom == atom.Blockquote && strings.EqualFold(htmlAttr(n, "type"), "cite") {
		return htmlNodeQuote
	}
	return htmlNodeNormal
}

func htmlAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}
