# go-whois

想查个域名谁注册的、什么时候到期，机器上没 `whois` 命令。go-whois 直接连 43 端口查，纯标准库：

```bash
go-whois example.com
go-whois -follow example.dev   # 追查权威 WHOIS 服务器（更全）
```

常用后缀（com/net/org/cn/io/dev/ai 等）内置了对应服务器；没匹配的走 IANA 兜底。要更完整的信息加 `-follow`，会从返回里的 `Registrar WHOIS Server` 再追一次。

## License

MIT
