package store

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// OpQueryExport sets (or, with nothing to send to, turns off) where every
// node sends a copy of each query.
const OpQueryExport = "export.set" // QueryExport

// QueryExport sends a copy of every query, as it is answered, to a syslog
// server, an HTTP endpoint, or both. Every node sends its own queries.
// It can hold a secret (the HTTP token), so like the backup targets it is
// kept out of settings, their history and backups, and the API never
// returns the token.
type QueryExport struct {
	// Syslog is host:port of a syslog server ("": none). Messages are RFC
	// 5424 with the query as JSON.
	Syslog string `json:"syslog,omitempty"`
	// SyslogProto is "udp" (the default), "tcp", or "tls" (TCP with TLS,
	// RFC 5425; the server's certificate is checked).
	SyslogProto string `json:"syslog_proto,omitempty"`
	// URL receives batches of queries as JSON lines (NDJSON) by POST
	// ("": none).
	URL string `json:"url,omitempty"`
	// Header and Token, when set, are sent with each POST as
	// "Header: Token" (Header defaults to Authorization).
	Header string `json:"header,omitempty"`
	Token  string `json:"token,omitempty"`
	// Only is "" for every query or "blocked" for blocked ones only.
	Only string `json:"only,omitempty"`
}

// On reports whether anything is set to receive queries.
func (q *QueryExport) On() bool { return q != nil && (q.Syslog != "" || q.URL != "") }

// Clean trims and checks the target.
func (q *QueryExport) Clean() error {
	q.Syslog, q.URL = strings.TrimSpace(q.Syslog), strings.TrimSpace(q.URL)
	q.Header, q.Token = strings.TrimSpace(q.Header), strings.TrimSpace(q.Token)
	q.SyslogProto = strings.ToLower(strings.TrimSpace(q.SyslogProto))
	if q.Syslog != "" {
		host, port, err := net.SplitHostPort(q.Syslog)
		if err != nil {
			if strings.Contains(q.Syslog, ":") && !strings.HasPrefix(q.Syslog, "[") {
				return fmt.Errorf("%q isn't a server address like 192.168.1.30:514", q.Syslog)
			}
			host, port = strings.Trim(q.Syslog, "[]"), "514"
			if strings.EqualFold(strings.TrimSpace(q.SyslogProto), "tls") {
				port = "6514"
			}
		}
		if host == "" || strings.ContainsAny(host, " /") {
			return fmt.Errorf("%q isn't a server address like 192.168.1.30:514", q.Syslog)
		}
		q.Syslog = net.JoinHostPort(host, port)
	}
	switch q.SyslogProto {
	case "", "udp":
		q.SyslogProto = ""
	case "tcp", "tls":
	default:
		return errors.New("syslog_proto must be udp, tcp or tls")
	}
	if q.URL != "" {
		u, err := url.Parse(q.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%q isn't a web address (http:// or https://)", q.URL)
		}
		if u.User != nil {
			return errors.New("put a password in the token, not the web address")
		}
	}
	if q.Header != "" && !validHeaderName(q.Header) {
		return fmt.Errorf("%q isn't a header name", q.Header)
	}
	if len(q.Token) > 4096 || strings.ContainsAny(q.Token, "\r\n") {
		return errors.New("the token can't contain line breaks")
	}
	switch q.Only {
	case "", "blocked":
	default:
		return errors.New(`only must be "" or "blocked"`)
	}
	return nil
}

func validHeaderName(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return len(s) <= 64
}

func applyQueryExport(st *State, dec func(any) error) (any, *AuditEntry, error) {
	var d QueryExport
	if err := dec(&d); err != nil {
		return nil, nil, err
	}
	if err := d.Clean(); err != nil {
		return nil, nil, err
	}
	if !d.On() {
		st.QueryExport = nil
		return nil, audit("turned off query export", nil, nil), nil
	}
	st.QueryExport = &d
	// The audit log gets where, never the token.
	return nil, audit("set where queries are exported", nil, map[string]any{
		"syslog": d.Syslog, "syslog_proto": d.SyslogProto, "url": d.URL, "only": d.Only, "token": d.Token != ""}), nil
}
