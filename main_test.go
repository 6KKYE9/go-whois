package main

import "testing"

func TestPickServer(t *testing.T) {
	if pickServer("example.com") != "whois.verisign-grs.com" {
		t.Fatal("com 该走 verisign")
	}
	if pickServer("example.cn") != "whois.cnnic.cn" {
		t.Fatal("cn 该走 cnnic")
	}
	if pickServer("weird.xyz") != "" {
		t.Fatal("没表的后缀应返回空")
	}
}

func TestParseReferral(t *testing.T) {
	if got := parseReferral("Registrar WHOIS Server: whois.nic.dev"); got != "whois.nic.dev" {
		t.Fatalf("解析不对: %q", got)
	}
	if parseReferral("no colon here") != "" {
		t.Fatal("没冒号应返回空")
	}
}

func TestQueryNoPanicOnBadServer(t *testing.T) {
	// 连一个不可能通的地址，确认不 panic、返回错误文案
	out, ref := query("127.0.0.1:1", "example.com", 0)
	if ref != "" {
		t.Fatal("失败不该有 referral")
	}
	if out == "" {
		t.Fatal("至少应有错误文案")
	}
}
