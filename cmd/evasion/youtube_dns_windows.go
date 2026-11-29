package main

import "golang.org/x/sys/windows"

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flushDNSCache сбрасывает кэш DNS Windows (как ipconfig /flushdns): отказы
// провайдера, закэшированные до подмены, больше не мешают.
func flushDNSCache() {
	if procDnsFlushResolverCache.Find() == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}
