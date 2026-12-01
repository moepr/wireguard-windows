/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/services"
)

// SRV/TXT 单次 DNS 查询超时。
const dnsLookupTimeout = 30 * time.Second

// 运行期重解析的最大尝试次数。定时器约每 30 秒会再触发，因此这里只做有限重试。
const dnsLookupMaxTries = 2

// 重试间隔。
const dnsLookupRetryDelay = 2 * time.Second

func resolveHostname(name string) (resolvedIPString string, err error) {
	maxTries := 10
	if services.StartedAtBoot() {
		maxTries *= 3
	}
	for i := 0; i < maxTries; i++ {
		if i > 0 {
			time.Sleep(time.Second * 4)
		}
		resolvedIPString, err = resolveHostnameOnce(name)
		if err == nil {
			return
		}
		if err == windows.WSATRY_AGAIN {
			log.Printf("Temporary DNS error when resolving %s, so sleeping for 4 seconds", name)
			continue
		}
		if err == windows.WSAHOST_NOT_FOUND && services.StartedAtBoot() {
			log.Printf("Host not found when resolving %s at boot time, so sleeping for 4 seconds", name)
			continue
		}
		return
	}
	return
}

func resolveHostnameOnce(name string) (resolvedIPString string, err error) {
	hints := windows.AddrinfoW{
		Family:   windows.AF_UNSPEC,
		Socktype: windows.SOCK_DGRAM,
		Protocol: windows.IPPROTO_IP,
	}
	var result *windows.AddrinfoW
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	err = windows.GetAddrInfoW(name16, nil, &hints, &result)
	if err != nil {
		return
	}
	if result == nil {
		err = windows.WSAHOST_NOT_FOUND
		return
	}
	defer windows.FreeAddrInfoW(result)
	var v6 netip.Addr
	for ; result != nil; result = result.Next {
		if result.Family != windows.AF_INET && result.Family != windows.AF_INET6 {
			continue
		}
		addr := (*winipcfg.RawSockaddrInet)(unsafe.Pointer(result.Addr)).Addr()
		if addr.Is4() {
			return addr.String(), nil
		} else if !v6.IsValid() && addr.Is6() {
			v6 = addr
		}
	}
	if v6.IsValid() {
		return v6.String(), nil
	}
	err = windows.WSAHOST_NOT_FOUND
	return
}

func isInvalidResolvedIP(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::" || host == "[::]"
}

func (config *Config) ResolveEndpoints() error {
	for i := range config.Peers {
		if config.Peers[i].Endpoint.IsEmpty() {
			continue
		}

		configPort := config.Peers[i].Endpoint.Port
		configHostName := config.Peers[i].Endpoint.Host
		config.Peers[i].Endpoint.RawHost = configHostName

		// 启动阶段 SRV/TXT 只尝试 1 次，失败记为未解析，由定时器继续重试，避免 SCM 启动超时。
		if configPort == 0 && (strings.Contains(configHostName, "._tcp.") || strings.Contains(configHostName, "._udp.")) {
			host, port, ok := resolveSrvCtx(context.Background(), configHostName, 1)
			if ok {
				config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port = host, port
			} else {
				config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port = "0.0.0.0", 0
			}
			continue
		}
		if configPort == 0 && strings.Contains(configHostName, ".txt.") {
			host, port, ok := resolveTxtCtx(context.Background(), configHostName, 1)
			if ok {
				config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port = host, port
			} else {
				config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port = "0.0.0.0", 0
			}
			continue
		}

		host, err := resolveHostname(configHostName)
		if err != nil {
			return err
		}
		config.Peers[i].Endpoint.Host = host
	}
	return nil
}

// ResolveSingleEndpoint 在无取消语义时重解析单个 peer。
func (config *Config) ResolveSingleEndpoint(peerIndex int) error {
	return config.ResolveSingleEndpointCtx(context.Background(), peerIndex)
}

// ResolveEndpointFromRaw 按 RawHost 解析端点，不修改任何配置。
// currentPort 仅用于普通域名（SRV/TXT 自带端口）。
func ResolveEndpointFromRaw(ctx context.Context, rawHost string, currentPort uint16) (host string, port uint16, err error) {
	if err = ctx.Err(); err != nil {
		return "", 0, err
	}
	if len(rawHost) == 0 {
		return "", 0, nil
	}

	switch {
	case strings.Contains(rawHost, "._tcp.") || strings.Contains(rawHost, "._udp."):
		log.Printf("重新解析SRV记录:%s", rawHost)
		var ok bool
		host, port, ok = resolveSrvCtx(ctx, rawHost, dnsLookupMaxTries)
		if !ok {
			return "", 0, fmt.Errorf("resolve SRV failed: %s", rawHost)
		}
	case strings.Contains(rawHost, ".txt."):
		log.Printf("重新解析TXT记录:%s", rawHost)
		var ok bool
		host, port, ok = resolveTxtCtx(ctx, rawHost, dnsLookupMaxTries)
		if !ok {
			return "", 0, fmt.Errorf("resolve TXT failed: %s", rawHost)
		}
	default:
		log.Printf("重新解析域名:%s", rawHost)
		// 运行期只查一次，避免长时间阻塞；GetAddrInfoW 本身无法被 ctx 取消。
		var resolved string
		resolved, err = resolveHostnameOnce(rawHost)
		if err != nil {
			return "", 0, err
		}
		if isInvalidResolvedIP(resolved) {
			return "", 0, fmt.Errorf("resolve hostname got invalid address: %s", resolved)
		}
		host = resolved
		port = currentPort
	}

	if isInvalidResolvedIP(host) {
		return "", 0, fmt.Errorf("resolve got invalid address: %s", host)
	}
	if err = ctx.Err(); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// ResolveSingleEndpointCtx 重解析单个 peer。
// 成功前不会改写已有 Host/Port；失败返回 error 并保留旧端点。
func (config *Config) ResolveSingleEndpointCtx(ctx context.Context, peerIndex int) error {
	if peerIndex < 0 || peerIndex >= len(config.Peers) {
		return fmt.Errorf("invalid peer index %d", peerIndex)
	}
	rawHost := config.Peers[peerIndex].Endpoint.RawHost
	currentPort := config.Peers[peerIndex].Endpoint.Port
	host, port, err := ResolveEndpointFromRaw(ctx, rawHost, currentPort)
	if err != nil {
		return err
	}
	if len(rawHost) == 0 {
		return nil
	}
	// 仅在成功且未取消时写回。
	config.Peers[peerIndex].Endpoint.Host = host
	config.Peers[peerIndex].Endpoint.Port = port
	return nil
}

func resolveSrvCtx(ctx context.Context, name string, maxTries int) (string, uint16, bool) {
	if maxTries < 1 {
		maxTries = 1
	}
	log.Printf("开始解析Srv地址:%s", name)

	hostSplit := strings.Split(name, ".")
	if len(hostSplit) < 3 || len(hostSplit[0]) < 2 || len(hostSplit[1]) < 2 {
		log.Printf("解析Srv地址失败,域名格式无效:%s", name)
		return "", 0, false
	}
	if hostSplit[0][0] != '_' || hostSplit[1][0] != '_' {
		log.Printf("解析Srv地址失败,缺少服务/协议前缀:_service._proto:%s", name)
		return "", 0, false
	}

	service := hostSplit[0][1:]
	proto := hostSplit[1][1:]
	hostname := strings.TrimSuffix(strings.Join(hostSplit[2:], "."), ".")
	if service == "" || proto == "" || hostname == "" {
		log.Printf("解析Srv地址失败,域名分割结果无效:service=%q proto=%q hostname=%q", service, proto, hostname)
		return "", 0, false
	}
	log.Printf("域名分割查询参数:service:%v proto:%v hostname:%v", service, proto, hostname)

	resolver := &net.Resolver{}
	for try := 0; try < maxTries; try++ {
		if err := ctx.Err(); err != nil {
			log.Printf("解析Srv地址取消:%v", err)
			return "", 0, false
		}
		if try > 0 {
			log.Printf("SRV解析重试第%d次:%s", try, name)
			select {
			case <-ctx.Done():
				log.Printf("解析Srv地址取消:%v", ctx.Err())
				return "", 0, false
			case <-time.After(dnsLookupRetryDelay):
			}
		}

		lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
		_, srvs, err := resolver.LookupSRV(lookupCtx, service, proto, hostname)
		cancel()
		if err != nil {
			log.Printf("解析Srv地址失败,Error:%v", err)
			continue
		}
		if len(srvs) == 0 {
			log.Printf("解析Srv地址失败,无SRV记录")
			continue
		}

		// LookupSRV 已按 Priority/Weight 排序，取第一条。
		resolvedHostName := strings.TrimSuffix(srvs[0].Target, ".")
		resolvedPort := srvs[0].Port
		if resolvedHostName == "" || resolvedPort == 0 {
			log.Printf("解析Srv地址失败,目标无效 host=%q port=%d", resolvedHostName, resolvedPort)
			continue
		}

		ipCtx, cancelIP := context.WithTimeout(ctx, dnsLookupTimeout)
		iprecords, err := resolver.LookupIP(ipCtx, "ip", resolvedHostName)
		cancelIP()
		if err != nil || len(iprecords) == 0 {
			log.Printf("解析Srv目标主机IP失败,host:%s err:%v", resolvedHostName, err)
			continue
		}

		var resolvedIPString string
		for _, ipbyte := range iprecords {
			if v4 := ipbyte.To4(); v4 != nil {
				resolvedIPString = v4.String()
				break
			}
			if resolvedIPString == "" {
				resolvedIPString = ipbyte.String()
			}
		}
		if isInvalidResolvedIP(resolvedIPString) {
			log.Printf("解析Srv地址结果无效:%s", resolvedIPString)
			continue
		}

		log.Printf("解析Srv地址结果:%s %d", resolvedIPString, resolvedPort)
		return resolvedIPString, resolvedPort, true
	}

	log.Printf("解析Srv地址最终失败(已尝试%d次):%s", maxTries, name)
	return "", 0, false
}

// expandTxtWildcard 把 TXT 主机名中第一个 '*' 替换为当前 Unix 秒级时间戳，
// 每次重解析都用新名字，绕开 DNS 缓存。与 android 端 SrvTxtResolver.expandTxtWildcard 一致：
// 支持 "*.txt.example.com"（→ "<ts>.txt.example.com"）和
// "wg-*.txt.example.com"（→ "wg-<ts>.txt.example.com"）两种写法。
// 无 '*' 时原样返回。
func expandTxtWildcard(name string) string {
	star := strings.IndexByte(name, '*')
	if star < 0 {
		return name
	}
	return name[:star] + strconv.FormatInt(time.Now().Unix(), 10) + name[star+1:]
}

func resolveTxtCtx(ctx context.Context, name string, maxTries int) (string, uint16, bool) {
	if maxTries < 1 {
		maxTries = 1
	}
	log.Printf("开始解析TXT记录:%s", name)

	baseName := name
	lookupName := expandTxtWildcard(name)
	if lookupName != name {
		log.Printf("替换后域名:%s", lookupName)
	}

	resolver := &net.Resolver{}
	for try := 0; try < maxTries; try++ {
		if err := ctx.Err(); err != nil {
			log.Printf("解析TXT记录取消:%v", err)
			return "", 0, false
		}
		if try > 0 {
			log.Printf("TXT解析重试第%d次:%s", try, lookupName)
			// 每次重试都重新展开，确保用查询时刻的时间戳（绕开 DNS 缓存）。
			lookupName = expandTxtWildcard(baseName)
			log.Printf("重试替换后域名:%s", lookupName)
			select {
			case <-ctx.Done():
				log.Printf("解析TXT记录取消:%v", ctx.Err())
				return "", 0, false
			case <-time.After(dnsLookupRetryDelay):
			}
		}

		lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
		records, err := resolver.LookupTXT(lookupCtx, lookupName)
		cancel()
		if err != nil {
			log.Printf("解析TXT记录失败,Error:%v", err)
			continue
		}
		log.Printf("TXT记录原始内容:%v", records)

		for _, record := range records {
			record = strings.TrimSpace(record)
			record = strings.Trim(record, "\"")
			host, portStr, ok := splitHostPort(record)
			if !ok {
				log.Printf("TXT记录格式无效(期望 ip:port):%s", record)
				continue
			}
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil || port == 0 {
				log.Printf("TXT记录端口无效:%s", portStr)
				continue
			}
			if isInvalidResolvedIP(host) {
				log.Printf("TXT记录IP无效:%s", host)
				continue
			}
			if _, err := netip.ParseAddr(host); err != nil {
				log.Printf("TXT记录IP格式无效:%s", host)
				continue
			}
			log.Printf("解析TXT记录结果:%s %d", host, port)
			return host, uint16(port), true
		}
		log.Printf("TXT记录没有有效数据:%s", lookupName)
	}

	log.Printf("解析TXT记录最终失败(已尝试%d次):%s", maxTries, name)
	return "", 0, false
}

// splitHostPort 解析 host:port，兼容 IPv6（含方括号或裸写）。
func splitHostPort(s string) (host, port string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	// [ipv6]:port
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 || end+1 >= len(s) || s[end+1] != ':' {
			return "", "", false
		}
		host = s[1:end]
		port = s[end+2:]
		if host == "" || port == "" {
			return "", "", false
		}
		return host, port, true
	}
	// 从右侧找最后一个冒号，兼容 IPv4:port 与裸 IPv6:port。
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 || idx == len(s)-1 {
		return "", "", false
	}
	host = s[:idx]
	port = s[idx+1:]
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", "", false
		}
	}
	return host, port, true
}

// 16进制字符串转int
func stringTohex(hexString string) int64 {
	hexValue, err := strconv.ParseInt(hexString, 16, 64)
	if err != nil {
		fmt.Println("转换错误:", err)
		return 0
	}
	return hexValue
}
