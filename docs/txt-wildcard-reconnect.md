# TXT 泛解析 + 握手超时自动重连（Windows 端）

本文档记录 `moepr/wireguard-windows` 分支中 **TXT 记录泛解析**与**握手超时自动重连**的实现、与 Android 端的对齐修复，以及排障过程。

Android 端对应文档见 `wireguard-android/docs/txt-wildcard-reconnect.md`。

## 1. 功能概述

服务端 IP 会变动时，客户端通过 DNS TXT 记录发现当前地址。为绕开 DNS 缓存，TXT 主机名支持**泛解析**：主机名中第一个 `*` 在每次查询时被替换为当前 Unix 秒级时间戳，每次查到不同名字。

当 WireGuard 握手超过 `HandshakeTimeout` 秒未完成时，后台定时器自动重新解析 TXT（用新时间戳前缀），把新地址写回驱动。

相关文件：

| 文件 | 职责 |
| --- | --- |
| `conf/dnsresolver_windows.go` | SRV/TXT/普通域名解析、泛解析 `expandTxtWildcard`、DNS 超时/重试 |
| `conf/config.go` | Endpoint 结构、`IsUnresolved`/`NeedResolve`、握手时间格式化 |
| `conf/parser.go` | 配置解析（含从驱动读取 peer 时的 FILETIME 转换） |
| `conf/writer.go` | 生成驱动配置，拦截 0.0.0.0/:: 黑洞 |
| `tunnel/service.go` | 30 秒定时器、`checkAndReResolve` 触发重解析 |
| `tunnel/interfacewatcher.go` | 接口事件处理、适配器重初始化 |

## 2. 配置约定

```ini
[Interface]
HandshakeTimeout = 180        # 秒；未设置时默认 300 秒（5 分钟）

[Peer]
Endpoint = wg-*.txt.example.com:0
```

- **TXT**：主机名含 `.txt.`（大小写不敏感），端口写 `0`。
- **泛解析**：主机名中**第一个 `*`** 替换为 Unix 秒级时间戳：
  - `*.txt.example.com` → `<时间戳>.txt.example.com`
  - `wg-*.txt.example.com` → `wg-<时间戳>.txt.example.com`
- **TXT 值**：`ip:port` 或 `[ipv6]:port`，必须是纯 IP（不接受域名）。
- **默认超时**：`handshakeTimeout = 5 * time.Minute`（`tunnel/service.go:33`），`HandshakeTimeout=0` 也走默认值。

## 3. 重连链路

```
30 秒 ticker（service.go:258）
  → checkAndReResolve（带 resolveBusy 防重入，后台 goroutine 执行）
  → 按公钥匹配驱动 peer 与配置 peer（PeerCount 遍历，避免 NextPeer 崩溃）
  → 触发条件（满足其一）：
      a) 端点 0.0.0.0/空 → 立即重解析
      b) 曾握手且 now - handshakeTime > timeout
      c) 从未握手且 now - serviceStart > timeout
  → conf.ResolveEndpointFromRaw(ctx, rawHost, oldPort)（纯函数，不改 config）
  → resolveTxtCtx → expandTxtWildcard（新时间戳）→ LookupTXT → 解析 ip:port
  → 校验 IP 有效性（失败保留旧端点，continue）
  → 加 configMu 写回 config + SetConfiguration 更新驱动
```

关键设计点：

1. **后台 goroutine + context**：重解析不阻塞服务控制；退出时 `resolveCancel` + `WaitGroup` 等待，规避 use-after-close。架构上不存在 Android 的"监视器自杀"问题。
2. **失败不覆盖旧端点**：DNS 失败、返回 0.0.0.0/::、context 取消，均 `continue` 保留旧 Host/Port。
3. **有符号 FILETIME 转换**：握手时间用 `int64(LastHandshake) - epoch`，过滤异常值，避免 uint64 下溢。
4. **configMu 串行化**：config 内存读写与 driver 配置写入都纳入同一把锁，避免与 interfaceWatcher 交错覆盖。
5. **0.0.0.0 不进驱动**：`IsUnresolved()` + `addr.IsUnspecified()` 双重拦截，启动期解析失败写 0.0.0.0 仅作占位，触发运行期立即重解析。

## 4. 已修复的 Bug

| # | 现象 | 根因 | 修复 |
| --- | --- | --- | --- |
| 1 | **【致命】`wg-*.txt.` 写法永不解析成功** | 泛解析只认开头 `*.`（`strings.HasPrefix(name, "*.")`），`*` 在中间时不替换，直接拿含字面 `*` 的主机名查 DNS → NXDOMAIN → 端点永久 0.0.0.0 | 抽出 `expandTxtWildcard`，替换**第一个** `*` 为时间戳，对齐 Android；重试时也重新展开 |
| 2 | UI 握手时间显示异常（"System clock wound backward"） | `conf/parser.go` 从驱动读 peer 时 FILETIME 用 uint64 无符号减法，异常值下溢成巨大数 | 改为 `LastHandshake > epoch` 判断 + int64 范围校验后再转换 |
| 3 | 驱动端点与 config 不一致（竞态） | `adapter.SetConfiguration` 在 configMu 锁外调用，与 interfaceWatcher 全量重初始化交错 | service.go 与 interfacewatcher.go 两侧都把 driver 写入纳入 configMu |

> 说明：Android 端还修了"重连后重置 monitorStartMillis"，Windows 端未做对应改动——Windows 在握手一直不成功时每 30 秒持续换前缀重解析，这正是超时换前缀机制期望的行为（持续找新地址），故保留。

## 5. 测试

新增 `conf/dnsresolver_test.go`：

- `TestExpandTxtWildcard` — 验证 `*.`、`wg-*.`、多个 `*` 三种写法，断言第一个 `*` 被替换为当前 Unix 秒时间戳
- `TestExpandTxtWildcardNoStar` — 无 `*` 时原样返回

运行结果：

```
=== RUN   TestExpandTxtWildcard       PASS
=== RUN   TestExpandTxtWildcardNoStar PASS
=== RUN   TestFromWgQuick              PASS
```

`go build ./tunnel/` 通过（BUILD_EXIT=0），全部代码改动编译无误。

注：`conf` 包的 `TestStorage` 需写系统配置目录（管理员权限），普通权限运行会报 "Access is denied"，与本次改动无关。

## 6. 构建与验证环境

- Go 1.27.4（GOOS=windows / GOARCH=amd64）
- 验证命令：
  ```powershell
  go test ./conf/ -run "TestExpandTxtWildcard|TestExpandTxtWildcardNoStar|TestFromWgQuick" -v
  go build ./tunnel/
  ```
- `go vet` 唯一告警为 `dnsresolver_windows.go:85` 的 `unsafe.Pointer`（Windows API 调用，既有代码）。

## 7. 两端对照

| 机制 | Android | Windows |
| --- | --- | --- |
| 泛解析替换规则 | 第一个 `*` → 时间戳 | 第一个 `*` → 时间戳（本次对齐） |
| TXT 类型判定 | 含 `.txt.` | 含 `.txt.` |
| DNS 服务器 | 公共 DNS（223.5.5.5/8.8.8.8/1.1.1.1） | 系统 DNS（net.Resolver） |
| 缓存绕过 | 时间戳子域 + 禁用 dnsjava cache | 时间戳子域 |
| 默认超时 | 300 秒 | 300 秒 |
| 检测周期 | ≤30 秒 | 30 秒 |
| 从未握手 | 按 monitorStartMillis 计时 | 按 serviceStart 计时 |
| 失败保护 | 保留旧 resolved | 保留旧 Host/Port |
| 重连线程 | 独立 executor（避免自杀） | 后台 goroutine + context |
