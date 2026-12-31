package mailbox_test

import (
	"encoding/base64"
	netmail "net/mail"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/occupysaas/greetwell/internal/auth"
	"github.com/occupysaas/greetwell/internal/mail"
	"github.com/occupysaas/greetwell/internal/mail/mailtest"
	"github.com/occupysaas/greetwell/internal/mailbox"
	"github.com/occupysaas/greetwell/internal/store/storetest"
)

// Emails come in many character sets, and some are broken. None may get lost.
func TestIngestCharacterSets(t *testing.T) {
	t.Parallel()
	db := storetest.New(t)
	id, _ := setupMailbox(t, db, "support@example.com", true, 120)
	svc := &mailbox.Service{DB: db, NotificationFrom: "noreply@example.com", SiteHost: "help.example.com"}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, c := range []struct{ name, contentType, bytes, want string }{
		{"Hebrew", "text/plain; charset=windows-1255", "\xf9\xec\xe5\xed", "שלום"},
		{"Hebrew, logical order", "text/plain; charset=iso-8859-8-i", "\xf9\xec\xe5\xed", "שלום"},
		{"Russian", "text/plain; charset=windows-1251", "\xcf\xf0\xe8\xe2\xe5\xf2", "Привет"},
		{"Russian, KOI8-R", `text/plain; charset="KOI8-R"`, "\xf0\xd2\xc9\xd7\xc5\xd4", "Привет"},
		{"Japanese", "text/plain; charset=shift_jis", "\x82\xb1\x82\xf1", "こん"},
		{"Japanese, 7 bits", "text/plain; charset=iso-2022-jp", "\x1b$B$3$s\x1b(B", "こん"},
		{"Chinese", "text/plain; charset=gb2312", "\xc4\xe3\xba\xc3", "你好"},
		{"Korean", "text/plain; charset=ks_c_5601-1987", "\xb0\xa1", "가"},
		{"Polish", "text/plain; charset=iso-8859-2", "\xb1\xe6", "ąć"},
		{"a name that isn't official", "text/plain; charset=latin-1", "caf\xe9", "café"},
		{"UTF-16", "text/plain; charset=utf-16le", "h\x00i\x00", "hi"},
		{"no character set, UTF-8", "text/plain", "café", "café"},
		{"no character set, not UTF-8", "text/plain", "caf\xe9", "café"},
		{"called ASCII, but UTF-8", "text/plain; charset=us-ascii", "café", "café"},
		{"unknown", "text/plain; charset=x-made-up", "café", "café"},
		{"one that browsers refuse", "text/plain; charset=iso-2022-kr", "order 77", "order 77"},
		{"broken UTF-8", "text/plain; charset=utf-8", "order \xff 77", "order \uFFFD 77"},
		{"a zero byte", "text/plain; charset=utf-8", "order\x00 77", "order 77"},
		{"HTML", "text/html; charset=windows-1255", "<p>\xf9\xec\xe5\xed</p>", "שלום"},
		{"HTML that names it itself", "text/html", `<meta charset="windows-1255"><p>` + "\xf9\xec\xe5\xed</p>", "שלום"},
		{"HTML in UTF-8, with the first accent late", "text/html", "<p>" + strings.Repeat("a", 2000) + "é</p>", strings.Repeat("a", 2000) + "é"},
	} {
		res, err := svc.Ingest(t.Context(), id, []byte("From: rosa@example.com\r\nTo: support@example.com\r\nContent-Type: "+c.contentType+"\r\nContent-Transfer-Encoding: base64\r\n\r\n"+b64(c.bytes)+"\r\n"))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got string
		if res.Status == "created" {
			if err := db.QueryRow(t.Context(), "SELECT coalesce(body_text, '') FROM conversation_parts WHERE id = $1", res.PartID).Scan(&got); err != nil {
				t.Fatal(err)
			}
		}
		if got != c.want {
			t.Errorf("%s: %+v has %q, want %q", c.name, res, got, c.want)
		}
	}
}

// Go's own address parser knows only UTF-8 and Latin 1. Without the sender, an email counts as a bounce.
func TestIngestCharacterSetsInHeaders(t *testing.T) {
	t.Parallel()
	db := storetest.New(t)
	id, _ := setupMailbox(t, db, "support@example.com", true, 120)
	svc := &mailbox.Service{DB: db, NotificationFrom: "noreply@example.com", SiteHost: "help.example.com"}
	word := func(charset, s string) string {
		return "=?" + charset + "?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
	}
	for _, c := range []struct{ email, header, name, subject string }{
		{"a@example.com", word("windows-1255", "\xf9\xec\xe5\xed"), "שלום", "שלום"},
		{"b@example.com", word("shift_jis", "\x82\xb1\x82\xf1"), "こん", "こん"},
		{"c@example.com", word("x-made-up", "Rosa"), "Rosa", "Rosa"},
		{"d@example.com", "Rosa \xf9\xec", "Rosa", "Rosa"}, // against the rules, but it happens
		{"e@example.com", "Rosa שלום", "Rosa שלום", "Rosa שלום"},
	} {
		res, err := svc.Ingest(t.Context(), id, []byte("From: "+c.header+" <"+c.email+">\r\nTo: "+c.header+" <support@example.com>\r\nSubject: "+c.header+"\r\n\r\nHello\r\n"))
		if err != nil || res.Status != "created" {
			t.Errorf("%s: %+v, %v", c.email, res, err)
			continue
		}
		var name, subject string
		if err := db.QueryRow(t.Context(), "SELECT coalesce(name, ''), (SELECT subject FROM conversations WHERE id = $2) FROM contacts WHERE email = $1", c.email, res.ConversationID).Scan(&name, &subject); err != nil {
			t.Fatal(err)
		}
		if name != c.name || subject != c.subject {
			t.Errorf("%s: name %q, subject %q, want %q and %q", c.email, name, subject, c.name, c.subject)
		}
	}
}

// SMTP allows 998 characters in a line. Longer ones may be refused or cut.
func TestOutboundHeadersAreFolded(t *testing.T) {
	t.Parallel()
	db := storetest.New(t)
	ctx := t.Context()
	if _, err := auth.AddUser(ctx, db, auth.User{Email: "ada@example.com", Name: strings.Repeat("🚲", 100), Administrator: true}, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	server := mailtest.New(t)
	sender, err := mail.New(mail.Config{Addr: server.Addr, From: "noreply@example.com", TLS: "off"}, "https://help.example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := setupMailbox(t, db, "support@example.com", true, 120)
	svc := &mailbox.Service{DB: db, NotificationFrom: "noreply@example.com", SiteHost: "help.example.com"}
	var conversation string
	var want []string
	for i := range 15 {
		message := strings.Repeat("x", 90) + string(rune('a'+i)) + "@example.com"
		headers := ""
		if i > 0 {
			headers = "In-Reply-To: <" + want[0] + ">\r\n"
		}
		res, err := svc.Ingest(ctx, id, []byte("From: rosa@example.com\r\nTo: support@example.com\r\nSubject: Long\r\nMessage-ID: <"+message+">\r\n"+headers+"\r\nHello\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		conversation, want = res.ConversationID, append(want, message)
	}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var in, part int64
		if err := tx.QueryRow(ctx, `INSERT INTO conversation_parts (conversation_id, kind, author_type, admin, public, state, body, body_text)
			VALUES ($1::text::bigint, 'comment', 'admin', 1, true, 'open', '<p>Answer</p>', 'Answer') RETURNING conversation_id, id`, conversation).Scan(&in, &part); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO conversation_files (id, part_id, position, name, content_type, data) VALUES ('0123456789abcdef01234567', $1, 0, $2, 'application/pdf', 'x')", part, strings.Repeat("ש", 196)+".pdf"); err != nil {
			return err
		}
		return mailbox.EnqueueReply(ctx, tx, in, part)
	}); err != nil {
		t.Fatal(err)
	}
	if err := (mailbox.Worker{DB: db, Mail: sender, Now: func() time.Time { return time.Now().Add(time.Second) }}).SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	sent := server.Messages()
	if len(sent) != 1 {
		t.Fatalf("%d emails were sent", len(sent))
	}
	for line := range strings.SplitSeq(sent[0].Data, "\n") {
		if n := len(strings.TrimSuffix(line, "\r")); n > 998 {
			t.Errorf("a line has %d characters: %.20s…", n, line)
		}
	}
	m, err := netmail.ReadMessage(strings.NewReader(sent[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Header.Get("References"); got != "<"+strings.Join(want, "> <")+">" {
		t.Errorf("References after unfolding: %q", got)
	}
	if !strings.Contains(sent[0].Data, "%D7%A9.pdf") {
		t.Error("the file lost its name or ending")
	}
	from, err := netmail.ParseAddress(m.Header.Get("From"))
	if err != nil || from.Address != "support@example.com" || from.Name != strings.Repeat("🚲", 100)+" (Support)" {
		t.Errorf("From after unfolding: %v, %v", from, err)
	}
}
