/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/elevate"
	"golang.zx2c4.com/wireguard/windows/ringlogger"
	"golang.zx2c4.com/wireguard/windows/services"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type tunnelService struct {
	Path string
}

const handshakeTimeout = 5 * time.Minute

// 退出时等待后台 DNS 结束的最长时间（单次查询 30s + 重试间隔，留余量）。
const resolveShutdownWait = 70 * time.Second

func (service *tunnelService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	serviceState := svc.StartPending
	changes <- svc.Status{State: serviceState}

	var watcher *interfaceWatcher
	var adapter *driver.Adapter
	var luid winipcfg.LUID
	var config *conf.Config
	var err error
	serviceError := services.ErrorSuccess

	// 后台重解析生命周期。注意 Go defer 是 LIFO：
	// 必须保证“取消并等待后台”在“关闭 adapter”之前执行。
	var resolveWG sync.WaitGroup
	var resolveBusy bool
	var resolveMu sync.Mutex
	resolveCtx, resolveCancel := context.WithCancel(context.Background())

	defer func() {
		svcSpecificEC, exitCode = services.DetermineErrorCode(err, serviceError)
		logErr := services.CombineErrors(err, serviceError)
		if logErr != nil {
			log.Println(logErr)
		}
		serviceState = svc.StopPending
		changes <- svc.Status{State: serviceState}

		// 1) 先取消后台 DNS，并等待其结束，再关 adapter，避免 use-after-close。
		resolveCancel()
		done := make(chan struct{})
		go func() {
			resolveWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(resolveShutdownWait):
			log.Println("Timed out waiting for endpoint re-resolve goroutine to finish")
		}

		stopIt := make(chan bool, 1)
		go func() {
			t := time.NewTicker(time.Second * 30)
			for {
				select {
				case <-t.C:
					t.Stop()
					buf := make([]byte, 1024)
					for {
						n := runtime.Stack(buf, true)
						if n < len(buf) {
							buf = buf[:n]
							break
						}
						buf = make([]byte, 2*len(buf))
					}
					lines := bytes.Split(buf, []byte{'\n'})
					log.Println("Failed to shutdown after 30 seconds. Probably dead locked. Printing stack and killing.")
					for _, line := range lines {
						if len(bytes.TrimSpace(line)) > 0 {
							log.Println(string(line))
						}
					}
					os.Exit(777)
					return
				case <-stopIt:
					t.Stop()
					return
				}
			}
		}()

		if logErr == nil && adapter != nil && config != nil {
			logErr = runScriptCommand(config.Interface.PreDown, config.Name)
		}
		if watcher != nil {
			watcher.Destroy()
		}
		if adapter != nil {
			adapter.Close()
		}
		if logErr == nil && adapter != nil && config != nil {
			_ = runScriptCommand(config.Interface.PostDown, config.Name)
		}
		stopIt <- true
		log.Println("Shutting down")
	}()

	var logFile string
	logFile, err = conf.LogFile(true)
	if err != nil {
		serviceError = services.ErrorRingloggerOpen
		return
	}
	err = ringlogger.InitGlobalLogger(logFile, "TUN")
	if err != nil {
		serviceError = services.ErrorRingloggerOpen
		return
	}

	config, err = conf.LoadFromPath(service.Path)
	if err != nil {
		serviceError = services.ErrorLoadConfiguration
		return
	}
	config.DeduplicateNetworkEntries()

	log.SetPrefix(fmt.Sprintf("[%s] ", config.Name))

	services.PrintStarting()

	if services.StartedAtBoot() {
		if m, err := mgr.Connect(); err == nil {
			if lockStatus, err := m.LockStatus(); err == nil && lockStatus.IsLocked {
				/* If we don't do this, then the driver installation will block forever, because
				 * installing a network adapter starts the driver service too. Apparently at boot time,
				 * Windows 8.1 locks the SCM for each service start, creating a deadlock if we don't
				 * announce that we're running before starting additional services.
				 */
				log.Printf("SCM locked for %v by %s, marking service as started", lockStatus.Age, lockStatus.Owner)
				serviceState = svc.Running
				changes <- svc.Status{State: serviceState}
			}
			m.Disconnect()
		}
	}

	evaluateStaticPitfalls()

	log.Println("Watching network interfaces")
	watcher, err = watchInterface()
	if err != nil {
		serviceError = services.ErrorSetNetConfig
		return
	}

	log.Println("Resolving DNS names")
	err = config.ResolveEndpoints()
	if err != nil {
		serviceError = services.ErrorDNSLookup
		return
	}

	log.Println("Creating network adapter")
	for i := range 15 {
		if i > 0 {
			time.Sleep(time.Second)
			log.Printf("Retrying adapter creation after failure because system just booted (T+%v): %v", windows.DurationSinceBoot(), err)
		}
		adapter, err = driver.CreateAdapter(config.Name, "WireGuard", deterministicGUID(config))
		if err == nil || !services.StartedAtBoot() {
			break
		}
	}
	if err != nil {
		err = fmt.Errorf("Error creating adapter: %w", err)
		serviceError = services.ErrorCreateNetworkAdapter
		return
	}
	luid = adapter.LUID()
	driverVersion, err := driver.RunningVersion()
	if err != nil {
		log.Printf("Warning: unable to determine driver version: %v", err)
	} else {
		log.Printf("Using WireGuardNT/%d.%d", (driverVersion>>16)&0xffff, driverVersion&0xffff)
	}
	err = adapter.SetLogging(driver.AdapterLogOn)
	if err != nil {
		err = fmt.Errorf("Error enabling adapter logging: %w", err)
		serviceError = services.ErrorCreateNetworkAdapter
		return
	}

	err = runScriptCommand(config.Interface.PreUp, config.Name)
	if err != nil {
		serviceError = services.ErrorRunScript
		return
	}

	err = enableFirewall(config, luid)
	if err != nil {
		serviceError = services.ErrorFirewall
		return
	}

	log.Println("Dropping privileges")
	err = elevate.DropAllPrivileges(true)
	if err != nil {
		serviceError = services.ErrorDropPrivileges
		return
	}

	log.Println("Setting interface configuration")
	err = adapter.SetConfiguration(config.ToDriverConfiguration())
	if err != nil {
		serviceError = services.ErrorDeviceSetConfig
		return
	}
	err = adapter.SetAdapterState(driver.AdapterStateUp)
	if err != nil {
		serviceError = services.ErrorDeviceBringUp
		return
	}
	watcher.Configure(adapter, config, luid)

	err = runScriptCommand(config.Interface.PostUp, config.Name)
	if err != nil {
		serviceError = services.ErrorRunScript
		return
	}

	changes <- svc.Status{State: serviceState, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	var (
		started      bool
		serviceStart time.Time
	)
	handshakeCheck := time.NewTicker(30 * time.Second)
	defer handshakeCheck.Stop()

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				return
			case svc.Interrogate:
				changes <- c.CurrentStatus
			default:
				log.Printf("Unexpected service control request #%d\n", c)
			}
		case <-watcher.started:
			if !started {
				serviceState = svc.Running
				changes <- svc.Status{State: serviceState, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				log.Println("Startup complete")
				started = true
				// 从未握手超时从“接口就绪”开始算，避免启动耗时误触发重解析。
				serviceStart = time.Now()
			}
		case e := <-watcher.errors:
			serviceError, err = e.serviceError, e.err
			return
		case <-handshakeCheck.C:
			if !started {
				continue
			}
			resolveMu.Lock()
			busy := resolveBusy
			if !busy {
				resolveBusy = true
			}
			resolveMu.Unlock()
			if busy {
				continue
			}
			// DNS 可能较久，放到后台，避免阻塞服务控制响应。
			resolveWG.Add(1)
			go func() {
				defer resolveWG.Done()
				defer func() {
					resolveMu.Lock()
					resolveBusy = false
					resolveMu.Unlock()
				}()
				if reErr := checkAndReResolve(resolveCtx, adapter, config, serviceStart); reErr != nil {
					// context 取消属于正常退出，不打错误日志。
					if resolveCtx.Err() == nil {
						log.Printf("Re-resolve error: %v", reErr)
					}
				}
			}()
		}
	}
}

func checkAndReResolve(ctx context.Context, adapter *driver.Adapter, config *conf.Config, serviceStart time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	timeout := handshakeTimeout
	if config.Interface.HandshakeTimeout > 0 {
		timeout = time.Duration(config.Interface.HandshakeTimeout) * time.Second
	}

	driverIface, err := adapter.Configuration()
	if err != nil {
		return fmt.Errorf("get driver config: %w", err)
	}
	if driverIface == nil {
		return nil
	}

	// 按公钥匹配驱动 peer 与配置 peer，避免顺序不一致。
	peerIndexByKey := make(map[[32]byte]int, len(config.Peers))
	for i := range config.Peers {
		peerIndexByKey[config.Peers[i].PublicKey] = i
	}

	now := time.Now()
	for peer := driverIface.FirstPeer(); peer != nil; peer = peer.NextPeer() {
		if err := ctx.Err(); err != nil {
			return err
		}

		i, ok := peerIndexByKey[peer.PublicKey]
		if !ok {
			continue
		}
		if !config.Peers[i].Endpoint.NeedResolve() {
			continue
		}

		// LastHandshake is Windows FILETIME (100ns intervals since 1601-01-01 UTC)
		var handshakeTime time.Time
		if peer.LastHandshake != 0 {
			handshakeTime = time.Unix(0, int64(peer.LastHandshake-116444736000000000)*100)
		}

		// 触发重解析:
		// 1) 端点是 0.0.0.0/空（解析失败）——立即重试，不等握手超时
		// 2) 曾握手但已超时
		// 3) 从未握手且接口就绪后已超过超时（端点 IP 可能已失效）
		endpointUnresolved := config.Peers[i].Endpoint.IsUnresolved()
		var handshakeStale bool
		if handshakeTime.IsZero() {
			if !serviceStart.IsZero() {
				handshakeStale = now.Sub(serviceStart) > timeout
			}
		} else {
			handshakeStale = now.Sub(handshakeTime) > timeout
		}
		if !endpointUnresolved && !handshakeStale {
			continue
		}

		if endpointUnresolved {
			log.Printf("Peer[%d] endpoint is unresolved (%s), re-resolving", i, config.Peers[i].Endpoint.Host)
		} else if handshakeTime.IsZero() {
			log.Printf("Peer[%d] no handshake since start (%v), re-resolving", i, now.Sub(serviceStart).Round(time.Second))
		} else {
			log.Printf("Peer[%d] last handshake %v ago, exceeding timeout, re-resolving", i, now.Sub(handshakeTime).Round(time.Second))
		}

		oldHost, oldPort := config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port
		// 解析失败时不会覆盖旧端点。
		if reErr := config.ResolveSingleEndpointCtx(ctx, i); reErr != nil {
			log.Printf("Peer[%d] re-resolve failed (keep old %s:%d): %v", i, oldHost, oldPort, reErr)
			continue
		}
		// DNS 返回后若服务已停止，不再写驱动。
		if err := ctx.Err(); err != nil {
			return err
		}
		if config.Peers[i].Endpoint.IsUnresolved() {
			log.Printf("Peer[%d] re-resolve still unresolved, restoring %s:%d", i, oldHost, oldPort)
			config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port = oldHost, oldPort
			continue
		}

		updateIface, updateSize := config.ToPeerEndpointUpdate(i)
		if updateIface == nil {
			continue
		}
		if setErr := adapter.SetConfiguration(updateIface, updateSize); setErr != nil {
			log.Printf("Peer[%d] update endpoint failed: %v", i, setErr)
		} else if config.Peers[i].Endpoint.Host == oldHost && config.Peers[i].Endpoint.Port == oldPort {
			log.Printf("Peer[%d] endpoint re-applied %s:%d", i, oldHost, oldPort)
		} else {
			log.Printf("Peer[%d] endpoint updated %s:%d -> %s:%d", i, oldHost, oldPort, config.Peers[i].Endpoint.Host, config.Peers[i].Endpoint.Port)
		}
	}
	return nil
}

func Run(confPath string) error {
	name, err := conf.NameFromPath(confPath)
	if err != nil {
		return err
	}
	serviceName, err := conf.ServiceNameOfTunnel(name)
	if err != nil {
		return err
	}
	return svc.Run(serviceName, &tunnelService{confPath})
}
