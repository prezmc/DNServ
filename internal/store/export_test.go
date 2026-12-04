package store

import "testing"

func TestQueryExportSyslogTLS(t *testing.T) {
	q := QueryExport{Syslog: "logs.example", SyslogProto: "TLS"}
	if err := q.Clean(); err != nil || q.Syslog != "logs.example:6514" || q.SyslogProto != "tls" {
		t.Fatalf("tls default port: %+v %v", q, err)
	}
	q = QueryExport{Syslog: "logs.example"}
	if err := q.Clean(); err != nil || q.Syslog != "logs.example:514" {
		t.Fatalf("udp default port: %+v %v", q, err)
	}
	q = QueryExport{Syslog: "logs.example", SyslogProto: "quic"}
	if err := q.Clean(); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}
