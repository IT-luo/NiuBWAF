package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"niubwaf/internal/api"
	"niubwaf/internal/background"
	"niubwaf/internal/certmgr"
	"niubwaf/internal/engine"
	"niubwaf/internal/geodata"
	"niubwaf/internal/installstats"
	"niubwaf/internal/monitor"
	"niubwaf/internal/programupdate"
	"niubwaf/internal/proxy"
	"niubwaf/internal/store"
	"niubwaf/internal/web"
)

// version is set by the release build with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if handled := handleServiceCommand(os.Args[1:]); handled {
		return
	}
	runWAF(context.Background(), nil)
}

// Only the candidate started by the service updater inherits live sessions.
// A normal service start rotates the scope, including after a database restore.
func windowsConsoleScope(st *store.Store, updating bool) (string, error) {
	const key = "windows_console_scope"
	if updating {
		if scope := st.GetSetting(key); scope != "" {
			return scope, nil
		}
	}
	scope := store.RandToken()
	return scope, st.SetSetting(key, scope)
}

func runWAF(parent context.Context, ready func()) {
	if handled, err := runProgramUpdateCommand(os.Args[1:]); handled {
		if err != nil {
			var processErr *exec.ExitError
			if errors.As(err, &processErr) && processErr.ExitCode() > 0 {
				os.Exit(processErr.ExitCode())
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	showVersion := flag.Bool("version", false, "显示 NiuB WAF 版本")
	checkPorts := flag.Bool("check-ports", false, "检查配置的监听地址能否绑定，然后退出")
	proxyAddr := flag.String("proxy", ":80", "防护代理 HTTP 监听地址")
	tlsAddr := flag.String("tls", ":443", "防护代理 HTTPS 监听地址")
	publicHTTPSPort := flag.String("public-https-port", os.Getenv("NIUBWAF_PUBLIC_HTTPS_PORT"), "对外 HTTPS 端口，用于 HTTP 跳转（默认使用 -tls 的端口）")
	certFile := flag.String("cert", "", "代理默认证书文件（PEM），留空则自动生成自签名证书")
	keyFile := flag.String("key", "", "代理默认私钥文件（PEM）")
	adminAddr := flag.String("admin", "127.0.0.1:9443", "管理控制台监听地址")
	adminCert := flag.String("admin-cert", "", "管理控制台证书文件（PEM），留空自动生成自签名证书")
	adminKey := flag.String("admin-key", "", "管理控制台私钥文件（PEM）")
	dataDir := flag.String("data", "./data", "数据目录")
	geoAutoUpdate := flag.Bool("geo-auto-update", os.Getenv("NIUBWAF_GEO_AUTO_UPDATE") == "on", "每日检查并自动更新 DB-IP Lite 和 ip2region 离线库")
	geoUpdateMirror := flag.String("geo-update-mirror", os.Getenv("NIUBWAF_GEO_UPDATE_MIRROR"), "IP 离线库 HTTPS 镜像目录")
	geoUpdateKey := flag.String("geo-update-public-key", os.Getenv("NIUBWAF_GEO_UPDATE_PUBLIC_KEY"), "IP 离线库镜像的 Ed25519 公钥（Base64）")
	geoDownload := flag.Bool("geo-download", false, "检查并下载 DB-IP Lite 离线库后退出")
	geoActivate := flag.String("geo-activate", "", "选择下次启动使用的 DB-IP Lite 版本（YYYY-MM 或 legacy）后退出")
	logStorageDefault := os.Getenv("NIUBWAF_LOG_STORAGE")
	if logStorageDefault == "" {
		logStorageDefault = store.LogStorageFile
	}
	logStorage := flag.String("log-storage", logStorageDefault, "攻击和审计日志存储（file 或 sqlite）")
	upstreamConnections := flag.Int("upstream-connections", proxy.DefaultUpstreamConnections, "每个上游源站的连接和代理并发上限（0 取消该上限）")
	screenEgressLocation := flag.Bool("screen-egress-location", false, "允许实时大屏在需要时通过公网出口 IP 估算归属地")
	// Accept the retired option so existing service units can upgrade.
	flag.String("acme-http", "", "deprecated compatibility option")
	hotUpgrade := flag.Bool("hot-upgrade", os.Getenv("NIUBWAF_HOT_UPGRADE") == "1", "Linux 二进制热升级（SIGHUP）")
	flag.Parse()
	if *showVersion {
		fmt.Println("NiuB WAF", version)
		return
	}
	if *checkPorts {
		if err := checkListenPorts(*proxyAddr, *tlsAddr, *adminAddr); err != nil {
			log.Fatalf("端口预检失败: %v", err)
		}
		fmt.Printf("端口预检通过（HTTP %s，HTTPS %s，管理台 %s）\n", *proxyAddr, *tlsAddr, *adminAddr)
		return
	}
	if *geoDownload || *geoActivate != "" {
		if *geoDownload && *geoActivate != "" {
			log.Fatal("-geo-download 和 -geo-activate 必须分别运行")
		}
		if err := runGeoDataCommand(*dataDir, *geoUpdateMirror, *geoUpdateKey, *geoActivate); err != nil {
			log.Fatalf("地域库操作失败: %v", err)
		}
		return
	}
	if *upstreamConnections < 0 {
		log.Fatal("-upstream-connections 不能为负数")
	}
	if *logStorage != store.LogStorageFile && *logStorage != store.LogStorageSQLite {
		log.Fatal("-log-storage 必须为 file 或 sqlite")
	}
	var publicHTTPSAddr string
	if *publicHTTPSPort != "" {
		port, err := strconv.Atoi(*publicHTTPSPort)
		if err != nil || port < 1 || port > 65535 {
			log.Fatal("-public-https-port 必须为 1 到 65535 的整数")
		}
		publicHTTPSAddr = net.JoinHostPort("", strconv.Itoa(port))
	}

	fmt.Println("==============================================")
	fmt.Println("  NiuB WAF - 新一代智能 Web 应用防火墙")
	fmt.Println("  版本:", version)
	fmt.Println("  基于 Coraza 引擎 + OWASP CRS 规则集")
	fmt.Println("==============================================")

	if err := preparePrivateDataDir(*dataDir); err != nil {
		log.Fatalf("无法保护数据目录: %v", err)
	}
	if ready != nil {
		serviceLog, err := os.OpenFile(filepath.Join(*dataDir, "windows-service.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			log.Fatalf("无法写入服务日志: %v", err)
		}
		defer serviceLog.Close()
		log.SetOutput(serviceLog)
		defer log.SetOutput(os.Stderr)
	}

	dbPath := filepath.Join(*dataDir, "niubwaf.db")
	var worker *upgradeWorker
	if *hotUpgrade {
		// Preserve the listener layout for handoff from existing supervisors.
		var supervisor bool
		var err error
		worker, supervisor, err = startHotUpgrade(true, []string{*adminAddr, *tlsAddr, *proxyAddr, ""})
		if err != nil {
			log.Fatalf("热升级服务失败: %v", err)
		}
		if supervisor {
			return
		}
		defer worker.Close()
		*tlsAddr, err = inheritedHTTPSAddress(worker)
		if err != nil {
			log.Fatalf("无法读取继承的 HTTPS 监听地址: %v", err)
		}
	}

	st, err := store.OpenWithLogStorage(dbPath, *logStorage)
	if err != nil {
		log.Fatalf("打开数据存储失败: %v", err)
	}
	if programupdate.ValidVersion(version) {
		st.SetRuntimeProgramVersion(version)
	}
	log.Printf("攻击和审计日志存储: %s", *logStorage)
	installReporter, err := installstats.NewReporter(*dataDir,
		os.Getenv("NIUBWAF_INSTALL_STATS_URL"), os.Getenv("NIUBWAF_INSTALL_STATS_TOKEN"))
	if err != nil {
		log.Printf("装机统计配置无效，已跳过上报: %v", err)
	}

	log.Println("正在加载检测引擎与 OWASP CRS 规则集...")
	start := time.Now()
	eng, err := engine.New()
	if err != nil {
		log.Fatalf("引擎初始化失败: %v", err)
	}
	log.Printf("引擎就绪（OWASP CRS %s，平衡/严格双模式），耗时 %s", engine.CRSVersion, time.Since(start).Round(time.Millisecond))

	geoUpdater, err := geodata.NewWithPublicKey(*dataDir, *geoUpdateMirror, *geoUpdateKey)
	if err != nil {
		log.Fatalf("地域库更新配置无效: %v", err)
	}
	geoBundle, err := geodata.ActiveBundle(*dataDir)
	if err != nil {
		log.Printf("已选地域库不可用，加载原数据目录: %v", err)
		geoBundle = ""
	}
	geo := proxy.NewGeoIPWithMMDBDir(*dataDir, geoBundle)
	defer geo.CloseMMDB()
	if err := followLiveXDB(geo, *dataDir); err != nil {
		log.Printf("已选 ip2region 库不可用，保留原数据目录的库: %v", err)
	}
	var geoSwitchMu sync.Mutex
	applyGeoUpdate := func(month string) error {
		geoSwitchMu.Lock()
		defer geoSwitchMu.Unlock()
		return applyGeoVersion(geo, *dataDir, month)
	}
	if geo.Available() || geo.CityAvailable() {
		log.Printf("IP 归属库已加载（城市归属可用=%v ip2region=%v 离线城市库=%v ASN库=%v）", geo.CityAvailable(), geo.XDBAvailable(), geo.CityDatabaseAvailable(), geo.ASNAvailable())
		if !geo.ASNAvailable() {
			log.Printf("可选 ASN 库未加载。请检查数据目录 %s 下的 dbip-asn-lite.mmdb", *dataDir)
		}
	} else {
		log.Println("未找到 IP 归属库（ip2region_v4.xdb、dbip-country-lite.mmdb 或 dbip-city-lite.mmdb），地理位置功能暂不可用")
	}

	secret := st.GetSetting("cookie_secret")
	if secret == "" {
		secret = store.RandToken()
		st.SetSetting("cookie_secret", secret)
	}

	tasks := new(background.Registry)
	intelCtx := tasks.Context(context.Background())
	idc := proxy.NewIDCMatcherContext(intelCtx, *dataDir)
	defer idc.Close()
	tor := proxy.NewTorListContext(intelCtx, *dataDir)
	defer tor.Close()
	log.Printf("IP 情报源就绪（IDC CIDR %d 条 / Tor 出口 %d 个，后台自动刷新）", idc.Status()["count"], tor.Status()["count"])

	p := proxy.NewPausedWithTasks(st, eng, geo, idc, tor, secret, *upstreamConnections, tasks)
	p.DROP = &proxy.DROPFeed{}
	defer p.DROP.Close()
	if worker == nil {
		p.ResumeBackgroundJobs()
	}
	// A cold start keeps the console available for repairs. A replacement
	// must never displace a working process without a published configuration.
	if worker != nil && os.Getenv(upgradeCandidateEnv) == "1" {
		worker.validate = p.ApplyConfig
	}
	if p.Cap.ConfigureTurnstile(os.Getenv("NIUBWAF_TURNSTILE_SITE_KEY"), os.Getenv("NIUBWAF_TURNSTILE_SECRET_KEY")) {
		log.Println("Turnstile 人机验证已配置")
	}
	p.HTTPSAddr = *tlsAddr
	p.HTTPAddr = *proxyAddr
	if publicHTTPSAddr != "" {
		p.HTTPSAddr = publicHTTPSAddr
	}
	a := api.New(st, p)
	a.Version = version
	a.DataDir = *dataDir
	a.ScreenEgressEnabled = *screenEgressLocation
	a.Certificates = certmgr.New(st.DB, *dataDir, p.Reload, p.Notify)
	if worker != nil {
		a.ConsoleSessionScope = worker.SessionScope()
	} else if ready != nil {
		_, updating := parent.Value(serviceUpdateProofKey{}).(func(string) error)
		a.ConsoleSessionScope, err = windowsConsoleScope(st, updating)
		if err != nil {
			log.Fatalf("无法初始化 Windows 服务登录会话: %v", err)
		}
	}
	// 管理台默认强制 HTTPS：未显式提供证书时自动生成自签名管理证书
	adminCertPath, adminKeyPath := *adminCert, *adminKey
	if adminCertPath == "" || adminKeyPath == "" {
		cp, kp, err := ensureAdminCert(*dataDir)
		if err != nil {
			log.Fatalf("管理台自签名证书生成失败: %v", err)
		}
		adminCertPath, adminKeyPath = cp, kp
		log.Println("管理台使用自动生成的自签名证书（生产环境请通过 -admin-cert/-admin-key 配置正式证书）")
	}
	a.AdminTLS = true

	if *certFile != "" && *keyFile != "" {
		certPEM, err := os.ReadFile(*certFile)
		if err != nil {
			log.Fatalf("读取证书失败: %v", err)
		}
		keyPEM, err := os.ReadFile(*keyFile)
		if err != nil {
			log.Fatalf("读取私钥失败: %v", err)
		}
		if err := p.SetDefaultCert(certPEM, keyPEM); err != nil {
			log.Fatalf("默认证书无效: %v", err)
		}
		log.Printf("代理默认证书已加载: %s", *certFile)
	} else {
		if err := loadOrGenerateCert(p, *dataDir); err != nil {
			log.Fatalf("自签名证书生成失败: %v", err)
		}
		log.Println("代理使用自动生成的自签名证书（生产环境请通过 -cert/-key 或控制台配置正式证书）")
	}

	defaultCertPath := filepath.Join(*dataDir, "default_cert.pem")
	if *certFile != "" && *keyFile != "" {
		defaultCertPath = *certFile
	}
	geoRuntime := geodata.Runtime{
		ActiveDBIP:         geo.CompleteMMDBBuildMonth,
		ActiveXDB:          func() string { return geodata.XDBVersion(*dataDir, geo.XDBPath()) },
		ActiveXDBGitDigest: func() string { _, digest := geo.XDBIdentity(); return digest },
		ApplyDBIP:          applyGeoUpdate,
		ApplyXDB: func(path string, selectVersion func() error) error {
			geoSwitchMu.Lock()
			defer geoSwitchMu.Unlock()
			return geo.ReloadXDB(path, selectVersion)
		},
	}
	inspector, err := monitor.New(monitor.Config{
		Tasks: tasks,
		Store: st, DataDir: *dataDir, DefaultCertFile: defaultCertPath, AdminCertFile: adminCertPath,
		UpstreamSource: monitor.UpstreamSourceFunc(func(ctx context.Context) ([]monitor.UpstreamStatus, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			statuses := p.UpstreamHealth()
			out := make([]monitor.UpstreamStatus, 0, len(statuses))
			for _, status := range statuses {
				item := monitor.UpstreamStatus{SiteID: status.SiteID, Domain: status.Domain, Targets: make([]monitor.TargetStatus, 0, len(status.Targets))}
				for _, target := range status.Targets {
					item.Targets = append(item.Targets, monitor.TargetStatus{URL: target.URL, Up: target.Up})
				}
				out = append(out, item)
			}
			return out, nil
		}),
		GeoSource: monitor.GeoSourceFunc(func(ctx context.Context) ([]monitor.GeoData, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			statuses := geo.DataStatus()
			out := make([]monitor.GeoData, 0, len(statuses))
			for _, status := range statuses {
				out = append(out, monitor.GeoData{Kind: status.Kind, Path: status.Path, BuildTime: status.BuildTime, ModTime: status.ModTime})
			}
			return out, nil
		}),
		GeoUpdateStatus: func() geodata.Status {
			status := geoUpdater.Status()
			if status.XDB == nil {
				status.XDB = &geodata.XDBStatus{}
			}
			path, digest := geo.XDBIdentity()
			status.XDB.SetActive(digest, geodata.XDBVersion(*dataDir, path))
			return status
		},
		ActiveGeoBundle: geoRuntime.ActiveDBIP,
		Notifier:        p,
	})
	if err != nil {
		log.Fatalf("巡检模块初始化失败: %v", err)
	}
	a.Inspector = inspector

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx = p.Tasks.Context(ctx)
	maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
	defer stopMaintenance()
	geoRequest := func(ctx context.Context, run func(context.Context) error) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stopOnRetire := context.AfterFunc(maintenanceCtx, cancel)
		defer stopOnRetire()
		if err := maintenanceCtx.Err(); err != nil {
			return err
		}
		return run(ctx)
	}
	var hotUpgradeStatus func(context.Context) api.HotUpgradeStatus
	if worker != nil {
		hotUpgradeStatus = worker.hotUpgradeStatus
	}
	var atRetiringLimit func(context.Context) bool
	if hotUpgradeStatus != nil {
		atRetiringLimit = func(ctx context.Context) bool { return hotUpgradeStatus(ctx).AtLimit() }
	}
	a.ProgramUpdate = a.ProgramUpdateHandler(version, worker != nil, programUpdatePublicKey, hotUpgradeStatus)
	if ready != nil {
		a.StartWindowsUpdate = startWindowsServiceUpdate
	}
	a.GeoDiscover = func(ctx context.Context) error {
		return geoRequest(ctx, func(ctx context.Context) error {
			return geoUpdater.Refresh(ctx, geoRuntime, nil, false)
		})
	}
	a.GeoInstall = func(ctx context.Context, selection geodata.Selection) (geodata.Selection, error) {
		var installed geodata.Selection
		err := geoRequest(ctx, func(ctx context.Context) error {
			var err error
			installed, err = geoUpdater.InstallSelection(ctx, geoRuntime, selection)
			return err
		})
		return installed, err
	}

	consoleFiles := http.FileServer(http.FS(web.FS))
	console := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		consoleFiles.ServeHTTP(w, r)
	})
	checkProgramReadiness := func(ctx context.Context) error {
		current := p.ConfigStatus()
		if current.Version == 0 || current.Error != "" {
			return errors.New("proxy configuration is not ready")
		}
		return st.DB.PingContext(ctx)
	}

	adminServer := &http.Server{
		Addr:              *adminAddr,
		Handler:           withProgramHealth(a.Handler(console), version, checkProgramReadiness, atRetiringLimit),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	proxyTLSServer := &http.Server{
		Addr:              *tlsAddr,
		Handler:           p,
		TLSConfig:         p.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	proxyServer := &http.Server{
		Addr:              *proxyAddr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	// ReadTimeout 约束从接受到读完请求体的时间；不设置全局 WriteTimeout，避免截断 SSE/WebSocket 长响应。
	services := []httpService{
		{name: "管理控制台", server: adminServer, useTLS: true, certFile: adminCertPath, keyFile: adminKeyPath, maxConnections: 32, shutdownOnRetire: true},
		{name: "HTTPS 防护代理", server: proxyTLSServer, useTLS: true, maxConnections: 1024},
		{name: "HTTP 防护代理", server: proxyServer, maxConnections: 1024},
	}
	log.Printf("管理控制台: https://%s （首次登录需修改初始密码）", *adminAddr)
	log.Printf("防护代理 HTTPS 监听: %s（按站点 SNI 证书，可在控制台配置）", *tlsAddr)
	log.Printf("防护代理 HTTP 监听: %s", *proxyAddr)

	var upgrade serviceUpgrade
	var settingsDone <-chan struct{}
	if worker != nil {
		if err := p.Hub.ConnectRelay(ctx, worker.HubRelayAddress()); err != nil {
			log.Fatalf("无法连接热升级运行事件总线: %v", err)
		}
		upgrade = worker
		settingsDone = watchSharedSettings(ctx, st.RefreshSharedSettings, p.ApplyConfig)
	}
	var maintenanceTasks serviceJoins
	runErr := runHTTPServices(ctx, services, upgrade, func(bound []boundService) {
		if confirm, ok := parent.Value(serviceUpdateProofKey{}).(func(string) error); ok {
			if err := checkProgramReadiness(ctx); err != nil {
				log.Printf("升级后的配置未就绪: %v", err)
				stop()
				return
			}
			if err := verifyProgramListeners(ctx, bound); err != nil {
				log.Printf("升级后的监听检查失败: %v", err)
				stop()
				return
			}
			if err := confirm(*dataDir); err != nil {
				log.Printf("无法记录更新后的就绪状态: %v", err)
				stop()
				return
			}
		}
		if ready != nil {
			ready()
		}
		p.DROP.Start(tasks.Context(maintenanceCtx))
		maintenanceTasks.track(installReporter.Start(maintenanceCtx))
		p.ResumeBackgroundJobs()
		maintenanceTasks.track(geoUpdater.RunRefresh(maintenanceCtx, geoRuntime, *geoAutoUpdate))
		if worker != nil {
			maintenanceTasks.track(watchLiveGeoBundle(maintenanceCtx, func() error {
				geoSwitchMu.Lock()
				defer geoSwitchMu.Unlock()
				return errors.Join(followLiveGeoBundle(geo, *dataDir), followLiveXDB(geo, *dataDir))
			}))
		}
		inspector.Start(maintenanceCtx)
		maintenanceTasks = append(maintenanceTasks, inspector.Wait)
		maintenanceTasks.track(runMaintenance(maintenanceCtx, a.Maintenance()))
		maintenanceTasks.track(a.RunProgramUpdateAudit(maintenanceCtx, version))
		maintenanceTasks.track(a.Certificates.Run(maintenanceCtx))
	}, func() {
		stopMaintenance()
		p.Hub.Retire()
		p.RetireBackgroundJobs()
	})
	stopMaintenance()
	runErr = errors.Join(runErr, p.FinishBackgroundJobs(ctx))
	stop()
	if settingsDone != nil {
		<-settingsDone
	}
	maintenanceTasks.wait()
	st.Close()
	if runErr != nil {
		log.Fatalf("HTTP 服务异常终止: %v", runErr)
	}
}

func applyGeoVersion(geo *proxy.GeoIP, dataDir, month string) error {
	root := filepath.Join(dataDir, "geo-data")
	if geo.CompleteMMDBBuildMonth() > month {
		return nil
	}
	if err := geo.ReloadMMDB(filepath.Join(root, month), func() error {
		return geodata.ActivateLive(dataDir, month)
	}); err != nil {
		return err
	}
	log.Printf("DB-IP Lite 已热切换至 %s", month)
	return nil
}

func inheritedHTTPSAddress(worker serviceUpgrade) (string, error) {
	listener, err := worker.Listener(1)
	if err != nil {
		return "", err
	}
	if listener == nil {
		return "", errors.New("缺少继承的 HTTPS 监听器")
	}
	return listener.Addr().String(), nil
}

func followLiveGeoBundle(geo *proxy.GeoIP, dataDir string) error {
	month := geo.ActiveMMDBVersion(filepath.Join(dataDir, "geo-data"))
	bundle, err := geodata.LiveBundle(dataDir, month)
	if err != nil || bundle == "" {
		return err
	}
	return geo.ReloadMMDB(bundle, nil)
}

func followLiveXDB(geo *proxy.GeoIP, dataDir string) error {
	path, err := geodata.LiveXDB(dataDir, geodata.XDBVersion(dataDir, geo.XDBPath()))
	if err != nil || path == "" {
		return err
	}
	return geo.ReloadXDB(path, nil)
}

func watchLiveGeoBundle(ctx context.Context, follow func() error) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		const pollInterval = time.Second
		t := background.Open(ctx, "geo.follow")
		defer t.Close()
		const maxRetryInterval = time.Minute
		timer := time.NewTimer(0)
		defer timer.Stop()
		delay := pollInterval
		var lastError string
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if ctx.Err() != nil {
				return
			}
			t.Begin()
			err := follow()
			t.End(ctx, err)
			if err == nil {
				lastError = ""
				delay = pollInterval
				timer.Reset(delay)
			} else {
				if lastError != err.Error() {
					lastError = err.Error()
					log.Printf("同步热切换地域库失败: %v", err)
				}
				timer.Reset(delay)
				delay = min(2*delay, maxRetryInterval)
			}
		}
	}()
	return done
}

func runGeoDataCommand(dataDir, mirror, publicKey, activate string) error {
	if activate != "" {
		if err := geodata.Activate(dataDir, activate); err != nil {
			return err
		}
		fmt.Printf("已选择地域库版本 %s，重启服务后生效\n", activate)
		return nil
	}
	if err := preparePrivateDataDir(dataDir); err != nil {
		return err
	}
	updater, err := geodata.NewWithPublicKey(dataDir, mirror, publicKey)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	version, err := updater.Check(ctx)
	if err == nil {
		fmt.Printf("DB-IP Lite %s 已校验，可激活\n", version)
	}
	return err
}

func generateSelfSigned(certPath, keyPath string) error {
	if _, err := os.Stat(certPath); err == nil {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "NiuBWAF", Organization: []string{"NiuBWAF"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost", "niubwaf.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
}

func loadOrGenerateCert(p *proxy.Proxy, dataDir string) error {
	certPath := filepath.Join(dataDir, "default_cert.pem")
	keyPath := filepath.Join(dataDir, "default_key.pem")
	if err := generateSelfSigned(certPath, keyPath); err != nil {
		return err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	return p.SetDefaultCert(certPEM, keyPEM)
}

func ensureAdminCert(dataDir string) (string, string, error) {
	certPath := filepath.Join(dataDir, "admin_cert.pem")
	keyPath := filepath.Join(dataDir, "admin_key.pem")
	if err := generateSelfSigned(certPath, keyPath); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
