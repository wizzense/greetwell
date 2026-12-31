package mailbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/occupysaas/greetwell/internal/mail"
	"github.com/occupysaas/greetwell/internal/richtext"
)

const (
	maxOutboxAttempts = 8
	outboxLease       = 2 * time.Minute
	maxReferences     = 20
)

// EnqueueReply schedules an outbound customer email for a teammate's public
// reply inside the caller's write transaction. It reads only from customer_parts
// so private notes can never be queued.
func EnqueueReply(ctx context.Context, tx pgx.Tx, convID, partID int64) error {
	// Strictly verify via the customer_parts view (never conversation_parts).
	var kind, authorType string
	var body, bodyText *string
	err := tx.QueryRow(ctx,
		`SELECT kind, author_type, body, body_text FROM customer_parts WHERE id = $1 AND conversation_id = $2`,
		partID, convID).Scan(&kind, &authorType, &body, &bodyText)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if authorType != "admin" || kind == "note" {
		return nil
	}

	var convMailboxID *int64
	var subject string
	if err := tx.QueryRow(ctx, `SELECT mailbox_id, subject FROM conversations WHERE id = $1`, convID).
		Scan(&convMailboxID, &subject); err != nil {
		return err
	}

	var toAddress string
	err = tx.QueryRow(ctx, `SELECT c.email
		FROM conversation_contacts cc
		JOIN contacts c ON c.id = cc.contact_id
		WHERE cc.conversation_id = $1
			AND c.email IS NOT NULL
			AND NOT c.blocked
			AND NOT c.unsubscribed_from_emails
			AND NOT c.has_hard_bounced
		ORDER BY cc.added_at ASC, c.seq ASC
		LIMIT 1`, convID).Scan(&toAddress)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	var mailboxID int64
	outKind := "reply"
	delaySeconds := 0

	if convMailboxID != nil {
		err = tx.QueryRow(ctx, `SELECT id FROM mailboxes WHERE id = $1 AND enabled`, *convMailboxID).Scan(&mailboxID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	} else {
		// Widget / in-app conversation: queue delayed widget-to-email handoff
		// using the default enabled mailbox, if one is configured.
		err = tx.QueryRow(ctx, `SELECT id, handoff_delay_seconds FROM mailboxes WHERE is_default AND enabled LIMIT 1`).
			Scan(&mailboxID, &delaySeconds)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		outKind = "handoff"
	}

	_, err = tx.Exec(ctx, `INSERT INTO email_outbox
		(mailbox_id, conversation_id, part_id, to_address, subject, kind, send_at)
		VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))
		ON CONFLICT (part_id) DO NOTHING`,
		mailboxID, convID, partID, toAddress, subject, outKind, delaySeconds)
	return err
}

// CancelHandoff cancels pending widget-to-email handoff messages for a
// conversation when the customer shows activity (for example, replying in the
// widget or via email before the handoff timer fires).
func CancelHandoff(ctx context.Context, tx pgx.Tx, convID int64) error {
	_, err := tx.Exec(ctx, `UPDATE email_outbox
		SET cancelled_at = now()
		WHERE conversation_id = $1 AND kind = 'handoff' AND sent_at IS NULL AND cancelled_at IS NULL`,
		convID)
	return err
}

// DropOutbox cancels all unsent outbound emails after a backup restore so old
// replies are not sent again.
func DropOutbox(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `UPDATE email_outbox
		SET cancelled_at = now(), last_error = 'dropped after backup restore'
		WHERE sent_at IS NULL AND cancelled_at IS NULL`)
	return err
}

// Worker delivers due outbound customer emails from email_outbox over SMTP.
type Worker struct {
	DB   *pgxpool.Pool
	Mail *mail.Sender
	Now  func() time.Time
}

// Run polls email_outbox until ctx is cancelled.
func (w Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := w.SendDue(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("outbound customer emails could not be sent", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type outboxJob struct {
	id             int64
	mailboxID      int64
	conversationID int64
	partID         int64
	toAddress      string
	subject        string
	kind           string
	attempts       int
	now            time.Time
}

// SendDue sends every due row currently in email_outbox.
func (w Worker) SendDue(ctx context.Context) error {
	if w.Mail == nil {
		return nil
	}
	for ctx.Err() == nil {
		job, err := w.claim(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		whole := context.WithoutCancel(ctx)
		if err := w.deliverOne(whole, job); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (w Worker) claim(ctx context.Context) (outboxJob, error) {
	var job outboxJob
	err := pgx.BeginFunc(ctx, w.DB, func(tx pgx.Tx) error {
		if w.Now != nil {
			job.now = w.Now()
		} else if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&job.now); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE email_outbox
			SET attempts = attempts + 1, send_at = $2
			WHERE id = (
				SELECT id FROM email_outbox
				WHERE sent_at IS NULL AND cancelled_at IS NULL AND send_at <= $1
				ORDER BY send_at, id
				LIMIT 1
				FOR UPDATE SKIP LOCKED
			)
			RETURNING id, mailbox_id, conversation_id, part_id, to_address, subject, kind, attempts`,
			job.now, job.now.Add(outboxLease)).Scan(
			&job.id, &job.mailboxID, &job.conversationID, &job.partID,
			&job.toAddress, &job.subject, &job.kind, &job.attempts)
		return err
	})
	return job, err
}

type outboundAttachment struct {
	name        string
	contentType string
	data        []byte
}

func (w Worker) deliverOne(ctx context.Context, job outboxJob) error {
	// Strictly read from customer_parts and customer_files views so private
	// notes and private files can never be sent.
	var bodyHTML, bodyText, adminName *string
	var redacted bool
	err := w.DB.QueryRow(ctx,
		`SELECT body, body_text, admin_name, redacted FROM customer_parts WHERE id = $1 AND conversation_id = $2`,
		job.partID, job.conversationID).Scan(&bodyHTML, &bodyText, &adminName, &redacted)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && redacted) {
		return w.cancelJob(ctx, job.id, "part is no longer public or was redacted")
	}
	if err != nil {
		return w.retryJob(ctx, job, err)
	}

	var mb mailboxRow
	err = w.DB.QueryRow(ctx,
		`SELECT id, name, address, reply_domain, reply_secret, enabled FROM mailboxes WHERE id = $1`,
		job.mailboxID).Scan(&mb.id, &mb.name, &mb.address, &mb.replyDomain, &mb.replySecret, &mb.enabled)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !mb.enabled) {
		return w.cancelJob(ctx, job.id, "mailbox is disabled or deleted")
	}
	if err != nil {
		return w.retryJob(ctx, job, err)
	}

	// Verify recipient contact is still deliverable (not blocked/unsubscribed/bounced).
	var deliverable bool
	err = w.DB.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM conversation_contacts cc
		JOIN contacts c ON c.id = cc.contact_id
		WHERE cc.conversation_id = $1 AND c.email = lower($2)
			AND NOT c.blocked AND NOT c.unsubscribed_from_emails AND NOT c.has_hard_bounced
	)`, job.conversationID, job.toAddress).Scan(&deliverable)
	if err != nil {
		return w.retryJob(ctx, job, err)
	}
	if !deliverable {
		return w.cancelJob(ctx, job.id, "contact is no longer deliverable")
	}

	fileRows, err := w.DB.Query(ctx,
		`SELECT name, content_type, data FROM customer_files WHERE part_id = $1 ORDER BY position ASC`,
		job.partID)
	if err != nil {
		return w.retryJob(ctx, job, err)
	}
	attachments, err := pgx.CollectRows(fileRows, func(r pgx.CollectableRow) (outboundAttachment, error) {
		var a outboundAttachment
		err := r.Scan(&a.name, &a.contentType, &a.data)
		return a, err
	})
	if err != nil {
		return w.retryJob(ctx, job, err)
	}

	// Load prior thread Message-IDs for In-Reply-To and References headers.
	refRows, err := w.DB.Query(ctx,
		`SELECT message_id FROM email_messages WHERE conversation_id = $1 ORDER BY created_at ASC, id ASC`,
		job.conversationID)
	if err != nil {
		return w.retryJob(ctx, job, err)
	}
	priorIDs, err := pgx.CollectRows(refRows, pgx.RowTo[string])
	if err != nil {
		return w.retryJob(ctx, job, err)
	}
	if len(priorIDs) > maxReferences {
		priorIDs = priorIDs[len(priorIDs)-maxReferences:]
	}

	replyDomain := ReplyDomain(mb.address, mb.replyDomain)
	replyTo := FormatReplyAddress(job.conversationID, mb.id, mb.replySecret, replyDomain)
	messageID := fmt.Sprintf("reply-%d-%d-%s@%s", job.conversationID, job.partID, randomHex(6), replyDomain)
	inReplyTo := ""
	if len(priorIDs) > 0 {
		inReplyTo = priorIDs[len(priorIDs)-1]
	}
	subject := replySubject(job.subject, job.conversationID)

	htmlStr := ""
	if bodyHTML != nil {
		htmlStr = *bodyHTML
	}
	textStr := ""
	if bodyText != nil {
		textStr = *bodyText
	} else if htmlStr != "" {
		textStr = richtext.Text(htmlStr)
	}
	if textStr == "" && len(attachments) > 0 {
		textStr = "(attachment)"
	}

	senderName := mb.name
	if adminName != nil && strings.TrimSpace(*adminName) != "" {
		senderName = strings.TrimSpace(*adminName) + " (" + mb.name + ")"
	}

	rawBytes, err := buildOutboundRFC5322(outboundEmail{
		fromName:    senderName,
		fromAddress: mb.address,
		replyTo:     replyTo,
		toAddress:   job.toAddress,
		subject:     subject,
		messageID:   messageID,
		inReplyTo:   inReplyTo,
		references:  priorIDs,
		date:        job.now,
		bodyText:    textStr,
		bodyHTML:    htmlStr,
		attachments: attachments,
	})
	if err != nil {
		return w.cancelJob(ctx, job.id, err.Error())
	}

	sendErr := w.Mail.SendRaw(ctx, mb.address, job.toAddress, rawBytes)
	switch {
	case sendErr == nil:
		return w.markSent(ctx, job, mb.id, mb.address, subject, messageID, inReplyTo, priorIDs)
	case errors.Is(sendErr, mail.ErrRefused), errors.Is(sendErr, mail.ErrUnsure):
		slog.Warn("outbound customer email refused", "outbox_id", job.id, "conversation_id", job.conversationID, "error", sendErr)
		return w.cancelJob(ctx, job.id, sendErr.Error())
	default:
		slog.Warn("outbound customer email will retry", "outbox_id", job.id, "conversation_id", job.conversationID, "error", sendErr)
		return w.retryJob(ctx, job, sendErr)
	}
}

func (w Worker) markSent(ctx context.Context, job outboxJob, mailboxID int64, fromAddr, subject, messageID, inReplyTo string, refs []string) error {
	if refs == nil {
		refs = []string{}
	}
	return pgx.BeginFunc(ctx, w.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`UPDATE email_outbox SET sent_at = now(), last_error = '' WHERE id = $1`,
			job.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO email_messages
			(mailbox_id, conversation_id, part_id, direction, message_id, in_reply_to, references_ids, from_address, to_addresses, subject)
			VALUES ($1, $2, $3, 'outbound', $4, $5, $6, $7, $8, $9)
			ON CONFLICT (mailbox_id, message_id) DO NOTHING`,
			mailboxID, job.conversationID, job.partID, messageID, inReplyTo, refs, fromAddr, []string{job.toAddress}, subject); err != nil {
			return err
		}
		// Attach the mailbox to handoff conversations so the customer's email reply
		// threads straight back into the same conversation.
		_, err := tx.Exec(ctx, `UPDATE conversations SET mailbox_id = $2 WHERE id = $1 AND mailbox_id IS NULL`,
			job.conversationID, mailboxID)
		return err
	})
}

func (w Worker) cancelJob(ctx context.Context, id int64, reason string) error {
	_, err := w.DB.Exec(ctx,
		`UPDATE email_outbox SET cancelled_at = now(), last_error = $2 WHERE id = $1`,
		id, cleanHeaderLine(reason, 500))
	return err
}

func (w Worker) retryJob(ctx context.Context, job outboxJob, cause error) error {
	msg := cleanHeaderLine(cause.Error(), 500)
	if job.attempts >= maxOutboxAttempts {
		return w.cancelJob(ctx, job.id, "gave up after retries: "+msg)
	}
	pause := min(time.Minute<<min(2*(job.attempts-1), 8), 4*time.Hour)
	_, err := w.DB.Exec(ctx,
		`UPDATE email_outbox SET send_at = $2, last_error = $3 WHERE id = $1`,
		job.id, job.now.Add(pause), msg)
	return err
}

func replySubject(subject string, convID int64) string {
	s := cleanHeaderLine(subject, maxSubject)
	if s == "" {
		return "Support conversation #" + strconv.FormatInt(convID, 10)
	}
	if strings.HasPrefix(strings.ToLower(s), "re:") {
		return s
	}
	return "Re: " + s
}

type outboundEmail struct {
	fromName    string
	fromAddress string
	replyTo     string
	toAddress   string
	subject     string
	messageID   string
	inReplyTo   string
	references  []string
	date        time.Time
	bodyText    string
	bodyHTML    string
	attachments []outboundAttachment
}

var outboundHTMLPage = template.Must(template.New("reply").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="color-scheme" content="light dark"></head>
<body style="margin:20px;max-width:600px;font-family:sans-serif;font-size:15px;line-height:1.5">
{{.Body}}
</body>
</html>
`))

func buildOutboundRFC5322(m outboundEmail) ([]byte, error) {
	altBody, altBoundary, err := buildAlternativePart(m.bodyText, m.bodyHTML)
	if err != nil {
		return nil, err
	}

	var body bytes.Buffer
	contentType := `multipart/alternative; boundary="` + altBoundary + `"`
	if len(m.attachments) > 0 {
		mixed := multipart.NewWriter(&body)
		altPart, err := mixed.CreatePart(textproto.MIMEHeader{
			"Content-Type": {contentType},
		})
		if err != nil {
			return nil, err
		}
		if _, err := altPart.Write(altBody); err != nil {
			return nil, err
		}
		for _, att := range m.attachments {
			ct := att.contentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			disp := mime.FormatMediaType("attachment", map[string]string{"filename": att.name})
			// It can't be folded. The end stays, because it says what kind of file it is.
			for name := []rune(att.name); len(disp) > 900 && len(name) > 1; {
				name = name[len(name)/4+1:]
				disp = mime.FormatMediaType("attachment", map[string]string{"filename": string(name)})
			}
			if disp == "" {
				disp = `attachment; filename="file"`
			}
			p, err := mixed.CreatePart(textproto.MIMEHeader{
				"Content-Type":              {ct},
				"Content-Disposition":       {disp},
				"Content-Transfer-Encoding": {"base64"},
			})
			if err != nil {
				return nil, err
			}
			if err := writeWrappedBase64(p, att.data); err != nil {
				return nil, err
			}
		}
		if err := mixed.Close(); err != nil {
			return nil, err
		}
		contentType = `multipart/mixed; boundary="` + mixed.Boundary() + `"`
	} else {
		body.Write(altBody)
	}

	var out bytes.Buffer
	header := func(name, value string) {
		out.WriteString(name + ": " + value + "\r\n")
	}
	header("From", fold((&netmail.Address{Name: cleanHeaderLine(m.fromName, 120), Address: m.fromAddress}).String()))
	header("To", (&netmail.Address{Address: m.toAddress}).String())
	header("Reply-To", (&netmail.Address{Address: m.replyTo}).String())
	header("Subject", encodeRFC2047Subject(m.subject))
	header("Date", m.date.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+m.messageID+">")
	if m.inReplyTo != "" {
		header("In-Reply-To", "<"+m.inReplyTo+">")
	}
	if len(m.references) > 0 {
		wrapped := make([]string, len(m.references))
		for i, id := range m.references {
			wrapped[i] = "<" + id + ">"
		}
		header("References", fold(strings.Join(wrapped, " ")))
	}
	header("MIME-Version", "1.0")
	header("Content-Type", contentType)
	out.WriteString("\r\n")
	out.Write(body.Bytes())
	return out.Bytes(), nil
}

// fold breaks a long header at its spaces. SMTP allows 998 characters in a line, and
// RFC 5322 recommends 78.
func fold(value string) string {
	var out strings.Builder
	length := 0
	for i, word := range strings.Split(value, " ") {
		switch {
		case i == 0:
			length = len("References: ")
		case length+1+len(word) > 78 && word != "":
			out.WriteString("\r\n ")
			length = 1
		default:
			out.WriteString(" ")
			length++
		}
		out.WriteString(word)
		length += len(word)
	}
	return out.String()
}

func buildAlternativePart(bodyText, bodyHTML string) ([]byte, string, error) {
	var buf bytes.Buffer
	parts := multipart.NewWriter(&buf)

	writeQP := func(mediaType, content string) error {
		w, err := parts.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {mediaType + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write([]byte(content)); err != nil {
			return err
		}
		return qp.Close()
	}

	if err := writeQP("text/plain", bodyText+"\n"); err != nil {
		return nil, "", err
	}
	if bodyHTML == "" {
		bodyHTML = richtext.FromText(bodyText)
	}
	var rendered bytes.Buffer
	// bodyHTML comes exclusively from customer_parts.body (sanitized by richtext.Clean).
	if err := outboundHTMLPage.Execute(&rendered, map[string]any{
		"Body": template.HTML(bodyHTML),
	}); err != nil {
		return nil, "", err
	}
	if err := writeQP("text/html", rendered.String()); err != nil {
		return nil, "", err
	}
	if err := parts.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), parts.Boundary(), nil
}

func encodeRFC2047Subject(subject string) string {
	encoded := mime.BEncoding.Encode("utf-8", subject)
	return strings.ReplaceAll(encoded, "?= =?", "?=\r\n =?")
}

func writeWrappedBase64(w interface{ Write([]byte) (int, error) }, data []byte) error {
	encoded := base64.StdEncoding.EncodeToString(data)
	for len(encoded) > 76 {
		if _, err := w.Write([]byte(encoded[:76] + "\r\n")); err != nil {
			return err
		}
		encoded = encoded[76:]
	}
	if len(encoded) > 0 {
		if _, err := w.Write([]byte(encoded + "\r\n")); err != nil {
			return err
		}
	}
	return nil
}
