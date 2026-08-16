package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// whoisServer 按后缀粗略选 WHOIS 服务器。
// 真正的 WHOIS 要递归（从 IANA 拿到权威服务器再查一次），这里只做常见后缀直查，
// 够日常查域名用；查不到的尾巴信息可以要求 -follow 再追一次。
var suffixServer = map[string]string{
	".com":  "whois.verisign-grs.com",
	".net":  "whois.verisign-grs.com",
	".org":  "whois.pir.org",
	".cn":   "whois.cnnic.cn",
	".io":   "whois.nic.io",
	".dev":  "whois.nic.dev",
	".ai":   "whois.nic.ai",
	".co":   "whois.nic.co",
	".info": "whois.afilias.net",
}

func main() {
	follow := flag.Bool("follow", false, "解析到 ReferralServer 后追查一次")
	timeout := flag.Duration("timeout", 10*time.Second, "超时")
	flag.Parse()

	domain := flag.Arg(0)
	if domain == "" {
		fmt.Println("用法: go-whois [-follow] example.com")
		os.Exit(2)
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")

	server := pickServer(domain)
	if server == "" {
		// 没有对应后缀表，兜底走 IANA
		server = "whois.iana.org"
	}

	out, ref := query(server, domain, *timeout)
	fmt.Print(out)
	if *follow && ref != "" {
		// ref 形如 "whois: whois.nic.xxx"
		next := parseReferral(ref)
		if next != "" && next != server {
			fmt.Printf("\n=== 追查 %s ===\n", next)
			out2, _ := query(next, domain, *timeout)
			fmt.Print(out2)
		}
	}
}

func pickServer(domain string) string {
	for suf, srv := range suffixServer {
		if strings.HasSuffix(domain, suf) {
			return srv
		}
	}
	return ""
}

func query(server, domain string, timeout time.Duration) (string, string) {
	conn, err := net.DialTimeout("tcp", server+":43", timeout)
	if err != nil {
		return fmt.Sprintf("连 %s 失败: %v\n", server, err), ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	conn.Write([]byte(domain + "\r\n"))

	var sb strings.Builder
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var referral string
	for scanner.Scan() {
		line := scanner.Text()
		sb.WriteString(line)
		sb.WriteByte('\n')
		if strings.HasPrefix(strings.ToLower(line), "registrar whois server:") ||
			strings.HasPrefix(strings.ToLower(line), "whois:") {
			referral = line
		}
	}
	return sb.String(), referral
}

func parseReferral(line string) string {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(line[idx+1:])
}
