package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xmg665/acc-pro-relay/internal/config"
	"github.com/xmg665/acc-pro-relay/internal/model"
)

const (
	systemdServiceName = "acc-pro-relay"
	systemdUnitPath    = "/etc/systemd/system/acc-pro-relay.service"
	winRunRegKey       = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	winRunRegVal       = "acc-pro-relay"
	maxUploadBinaryMB  = 64
	minUploadBinaryB   = 512 * 1024 // 512 KB sanity floor for production builds
)

// SysOpsHooks allows tests to safely inspect/override destructive OS actions (exec path, restart, verify).
type SysOpsHooks struct {
	ExecPathFn     func() (string, error)
	VerifyBinaryFn func(tmpPath string) (string, error)
	RestartFn      func(execPath string)
	MinUploadBytes int64
}

func (s *Server) resolveExecPath() (string, error) {
	if s.sysHooks != nil && s.sysHooks.ExecPathFn != nil {
		return s.sysHooks.ExecPathFn()
	}
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if realPath, err := filepath.EvalSymlinks(p); err == nil {
		return realPath, nil
	}
	return p, nil
}

func expectedBinaryAssetName() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("acc-pro-relay-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
}

func hasSystemctl() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".relay-writecheck-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func runQuickCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func checkWindowsAutostart() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	_, err := runQuickCmd(3*time.Second, "reg", "query", winRunRegKey, "/v", winRunRegVal)
	return err == nil
}

func buildWindowsRunCommand(execPath string, cfg config.Config) string {
	var parts []string
	parts = append(parts, fmt.Sprintf(`"%s"`, execPath))
	if cfg.AdminAddr != "" {
		parts = append(parts, "-admin-addr", fmt.Sprintf(`"%s"`, cfg.AdminAddr))
	}
	if cfg.HTTPAddr != "" {
		parts = append(parts, "-http-addr", fmt.Sprintf(`"%s"`, cfg.HTTPAddr))
	}
	if cfg.HTTPSAddr != "" {
		parts = append(parts, "-https-addr", fmt.Sprintf(`"%s"`, cfg.HTTPSAddr))
	}
	if cfg.DBPath != "" {
		dbAbs := cfg.DBPath
		if abs, err := filepath.Abs(dbAbs); err == nil {
			dbAbs = abs
		}
		parts = append(parts, "-db", fmt.Sprintf(`"%s"`, dbAbs))
	}
	if cfg.AdminPath != "" {
		parts = append(parts, "-admin-path", fmt.Sprintf(`"%s"`, cfg.AdminPath))
	}
	return strings.Join(parts, " ")
}

func (s *Server) collectSystemInfo() model.SystemInfo {
	ver := strings.TrimSpace(s.cfg.Version)
	if ver == "" {
		ver = "dev"
	}
	execPath, _ := s.resolveExecPath()
	gs, _ := s.store.GetSettings()
	m := s.engine.Metrics()

	info := model.SystemInfo{
		Version:       ver,
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		ExpectedAsset: expectedBinaryAssetName(),
		ExecPath:      execPath,
		DBPath:        s.cfg.DBPath,
		PID:           os.Getpid(),
		IsRoot:        runtime.GOOS != "windows" && os.Geteuid() == 0,
		ProxyPaused:   gs.ProxyPaused,
		CanSelfUpdate: execPath != "" && isDirWritable(filepath.Dir(execPath)),
		UptimeSec:     m.UptimeSec,
	}

	if hasSystemctl() {
		info.SystemdAvailable = true
		if _, err := os.Stat(systemdUnitPath); err == nil {
			info.SystemdInstalled = true
		}
		if out, err := runQuickCmd(3*time.Second, "systemctl", "is-active", systemdServiceName); err == nil && out == "active" {
			info.ServiceActive = true
		}
		if out, err := runQuickCmd(3*time.Second, "systemctl", "is-enabled", systemdServiceName); err == nil && out == "enabled" {
			info.AutostartEnabled = true
		}
		info.CanManageService = info.IsRoot
	} else if runtime.GOOS == "windows" {
		info.AutostartEnabled = checkWindowsAutostart()
		info.CanManageService = execPath != ""
	}
	return info
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.collectSystemInfo())
}

func (s *Server) handleProxySwitch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paused bool `json:"paused"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	gs, err := s.store.GetSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取全局配置失败")
		return
	}
	gs.ProxyPaused = body.Paused
	if err := s.store.SaveSettings(gs); err != nil {
		writeError(w, http.StatusInternalServerError, "保存总开关状态失败")
		return
	}
	_, warnings, _ := s.reloadEngine()
	msg := "反代服务总开关已开启，恢复正常对外转发"
	if gs.ProxyPaused {
		msg = "反代服务总开关已关闭（对外反代已暂停，管理面板仍可正常访问）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"proxy_paused": gs.ProxyPaused,
		"warnings":     warnings,
		"message":      msg,
	})
}

func (s *Server) ensureSystemdUnit(execPath string) error {
	if _, err := os.Stat(systemdUnitPath); err == nil {
		return nil
	}
	workDir := filepath.Dir(execPath)
	envFile := filepath.Join(workDir, "relay.env")
	if _, err := os.Stat(envFile); err != nil {
		dbAbs := s.cfg.DBPath
		if !filepath.IsAbs(dbAbs) {
			if abs, aerr := filepath.Abs(dbAbs); aerr == nil {
				dbAbs = abs
			}
		}
		envContent := fmt.Sprintf(
			"RELAY_DB_PATH=%s\nRELAY_ADMIN_ADDR=%s\nRELAY_HTTP_ADDR=%s\nRELAY_HTTPS_ADDR=%s\nRELAY_ADMIN_PATH=%s\n",
			dbAbs, s.cfg.AdminAddr, s.cfg.HTTPAddr, s.cfg.HTTPSAddr, s.cfg.AdminPath,
		)
		if werr := os.WriteFile(envFile, []byte(envContent), 0600); werr != nil {
			return fmt.Errorf("写入环境配置失败: %w", werr)
		}
	}
	unit := fmt.Sprintf(`[Unit]
Description=acc-pro-relay Online Reverse Proxy & Edge Acceleration Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=-%s
ExecStart=%s
Restart=always
RestartSec=2
LimitNOFILE=1048576
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`, workDir, envFile, execPath)
	if err := os.WriteFile(systemdUnitPath, []byte(unit), 0644); err != nil {
		return fmt.Errorf("写入 systemd 服务文件失败: %w", err)
	}
	_, _ = runQuickCmd(5*time.Second, "systemctl", "daemon-reload")
	return nil
}

func (s *Server) handleSystemAutostart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	execPath, err := s.resolveExecPath()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法定位当前程序路径: "+err.Error())
		return
	}

	// Windows: Current-user Run registry key (zero admin privilege required)
	if runtime.GOOS == "windows" {
		if body.Enabled {
			cmdVal := buildWindowsRunCommand(execPath, s.cfg)
			if out, err := runQuickCmd(5*time.Second, "reg", "add", winRunRegKey, "/v", winRunRegVal, "/t", "REG_SZ", "/d", cmdVal, "/f"); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("开启 Windows 开机自启失败: %v (%s)", err, out))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                true,
				"autostart_enabled": true,
				"message":           "已开启 Windows 开机自启（已写入当前用户启动项）",
				"system":            s.collectSystemInfo(),
			})
			return
		}
		if checkWindowsAutostart() {
			if out, err := runQuickCmd(5*time.Second, "reg", "delete", winRunRegKey, "/v", winRunRegVal, "/f"); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("关闭 Windows 开机自启失败: %v (%s)", err, out))
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"autostart_enabled": false,
			"message":           "已关闭 Windows 开机自启（已移除当前用户启动项）",
			"system":            s.collectSystemInfo(),
		})
		return
	}

	if runtime.GOOS != "linux" || !hasSystemctl() {
		writeError(w, http.StatusBadRequest, "开机自启开关仅支持 Linux systemd 与 Windows 环境（当前系统: "+runtime.GOOS+"）")
		return
	}
	if os.Geteuid() != 0 {
		writeError(w, http.StatusForbidden, "需要以 root 权限运行才能修改 systemd 开机自启")
		return
	}
	if body.Enabled {
		if err := s.ensureSystemdUnit(execPath); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if out, err := runQuickCmd(8*time.Second, "systemctl", "enable", systemdServiceName); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("开启开机自启失败: %v (%s)", err, out))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"autostart_enabled": true,
			"message":           "已开启开机自启（systemd enable 成功）",
			"system":            s.collectSystemInfo(),
		})
		return
	}

	if _, err := os.Stat(systemdUnitPath); err == nil {
		if out, err := runQuickCmd(8*time.Second, "systemctl", "disable", systemdServiceName); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("关闭开机自启失败: %v (%s)", err, out))
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"autostart_enabled": false,
		"message":           "已关闭开机自启（systemd disable 成功）",
		"system":            s.collectSystemInfo(),
	})
}

func (s *Server) triggerAsyncRestart(execPath string) {
	if s.sysHooks != nil && s.sysHooks.RestartFn != nil {
		s.sysHooks.RestartFn(execPath)
		return
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		if runtime.GOOS == "linux" && hasSystemctl() && os.Geteuid() == 0 {
			if _, err := os.Stat(systemdUnitPath); err == nil {
				cmd := exec.Command("sh", "-c", "sleep 0.2; systemctl restart "+systemdServiceName)
				if err := cmd.Start(); err == nil {
					return
				}
			}
		}
		// Fallback: spawn fresh process and exit cleanly (systemd Restart=always also recovers if managed)
		cmd := exec.Command(execPath, os.Args[1:]...)
		cmd.Env = os.Environ()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			log.Printf("[System] failed to respawn %s: %v", execPath, err)
		}
		os.Exit(0)
	}()
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, r *http.Request) {
	execPath, err := s.resolveExecPath()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法定位程序路径: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"restarting": true,
		"message":    "服务正在重启，页面将在几秒后自动重连...",
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	s.triggerAsyncRestart(execPath)
}

func checkBinaryMagic(header []byte) error {
	if len(header) < 4 {
		return fmt.Errorf("上传文件过小，不是合法可执行文件")
	}
	switch runtime.GOOS {
	case "linux":
		if !bytes.Equal(header[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return fmt.Errorf("文件格式不匹配：当前服务器为 Linux，请上传 Linux ELF 二进制 (%s)，不要上传 .exe 或压缩包", expectedBinaryAssetName())
		}
	case "windows":
		if header[0] != 'M' || header[1] != 'Z' {
			return fmt.Errorf("文件格式不匹配：当前为 Windows，请上传 .exe 可执行文件 (%s)", expectedBinaryAssetName())
		}
	case "darwin":
		isMachO := bytes.Equal(header[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(header[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
			bytes.Equal(header[:4], []byte{0xca, 0xfe, 0xba, 0xbe})
		if !isMachO {
			return fmt.Errorf("文件格式不匹配：当前为 macOS，请上传 macOS 二进制 (%s)", expectedBinaryAssetName())
		}
	}
	return nil
}

func copyFileContent(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// updateStep is one entry of the online-update execution record returned to the UI.
type updateStep struct {
	Time   string `json:"time"`
	Status string `json:"status"` // ok | error | info
	Msg    string `json:"msg"`
	Ms     int64  `json:"ms"`
}

type updateStepLog struct {
	steps []updateStep
	last  time.Time
}

func newUpdateStepLog() *updateStepLog { return &updateStepLog{last: time.Now()} }

func (l *updateStepLog) add(status, msg string) {
	now := time.Now()
	l.steps = append(l.steps, updateStep{
		Time:   now.Format("15:04:05"),
		Status: status,
		Msg:    msg,
		Ms:     now.Sub(l.last).Milliseconds(),
	})
	l.last = now
}

func (l *updateStepLog) ok(format string, a ...any)   { l.add("ok", fmt.Sprintf(format, a...)) }
func (l *updateStepLog) info(format string, a ...any) { l.add("info", fmt.Sprintf(format, a...)) }

// fail records the error step and writes it together with the full execution record.
func (l *updateStepLog) fail(w http.ResponseWriter, status int, msg string) {
	l.add("error", msg)
	writeJSON(w, status, map[string]any{"error": msg, "steps": l.steps})
}

// handleUploadUpdate enables China servers without GitHub access to upload a compiled binary
// directly in the Web UI, verify architecture & `-version`, atomically swap the executable, and self-restart.
func (s *Server) handleUploadUpdate(w http.ResponseWriter, r *http.Request) {
	steps := newUpdateStepLog()
	execPath, err := s.resolveExecPath()
	if err != nil {
		steps.fail(w, http.StatusInternalServerError, "无法定位当前二进制路径: "+err.Error())
		return
	}
	execDir := filepath.Dir(execPath)
	if !isDirWritable(execDir) {
		steps.fail(w, http.StatusForbidden, "程序目录无写权限，无法在线替换二进制: "+execDir)
		return
	}
	steps.ok("定位当前程序 %s，目录可写", execPath)

	r.Body = http.MaxBytesReader(w, r.Body, (maxUploadBinaryMB+2)<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		steps.fail(w, http.StatusBadRequest, fmt.Sprintf("解析上传文件失败（最大支持 %dMB）: %v", maxUploadBinaryMB, err))
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	file, hdr, err := r.FormFile("file")
	if err != nil {
		steps.fail(w, http.StatusBadRequest, "请选择要上传的新版本二进制文件 (字段名 file)")
		return
	}
	defer file.Close()
	steps.ok("接收上传文件 %s (%d 字节)", hdr.Filename, hdr.Size)

	// Write uploaded binary to a temp file in the SAME directory so os.Rename is atomic
	tmpPattern := ".acc-pro-relay-update-*.bin"
	if runtime.GOOS == "windows" {
		tmpPattern = ".acc-pro-relay-update-*.exe"
	}
	tmpFile, err := os.CreateTemp(execDir, tmpPattern)
	if err != nil {
		steps.fail(w, http.StatusInternalServerError, "创建临时更新文件失败: "+err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	var headBuf [8]byte
	nHead, readErr := io.ReadFull(file, headBuf[:])
	if readErr != nil && readErr != io.ErrUnexpectedEOF {
		_ = tmpFile.Close()
		steps.fail(w, http.StatusBadRequest, "读取上传文件失败")
		return
	}
	if err := checkBinaryMagic(headBuf[:nHead]); err != nil {
		_ = tmpFile.Close()
		steps.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := tmpFile.Write(headBuf[:nHead]); err != nil {
		_ = tmpFile.Close()
		steps.fail(w, http.StatusInternalServerError, "写入临时文件失败: "+err.Error())
		return
	}
	_, _ = hasher.Write(headBuf[:nHead])
	steps.ok("文件头校验通过（%s/%s 可执行格式）", runtime.GOOS, runtime.GOARCH)

	copied, err := io.Copy(io.MultiWriter(tmpFile, hasher), file)
	if err != nil {
		_ = tmpFile.Close()
		steps.fail(w, http.StatusInternalServerError, "保存上传文件失败: "+err.Error())
		return
	}
	totalBytes := int64(nHead) + copied
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		steps.fail(w, http.StatusInternalServerError, "刷新临时文件失败: "+err.Error())
		return
	}
	if err := tmpFile.Close(); err != nil {
		steps.fail(w, http.StatusInternalServerError, "关闭临时文件失败: "+err.Error())
		return
	}

	minBytes := int64(minUploadBinaryB)
	if s.sysHooks != nil && s.sysHooks.MinUploadBytes > 0 {
		minBytes = s.sysHooks.MinUploadBytes
	}
	if totalBytes < minBytes {
		steps.fail(w, http.StatusBadRequest, fmt.Sprintf("文件体积异常 (%d 字节)，请上传完整编译的 %s 二进制", totalBytes, expectedBinaryAssetName()))
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpPath, 0755)
	}
	steps.ok("写入临时文件完成 (%d 字节, SHA256 %s)", totalBytes, hex.EncodeToString(hasher.Sum(nil)))

	// Self-verify uploaded binary executes `-version` cleanly (catches wrong CPU arch arm64/amd64 or corrupt file!)
	var newVersion string
	if s.sysHooks != nil && s.sysHooks.VerifyBinaryFn != nil {
		newVersion, err = s.sysHooks.VerifyBinaryFn(tmpPath)
	} else {
		var out string
		out, err = runQuickCmd(5*time.Second, tmpPath, "-version")
		if err == nil && !strings.Contains(out, "acc-pro-relay") {
			err = fmt.Errorf("程序输出不匹配 (%q)，请确认上传的是 acc-pro-relay 二进制", out)
		}
		newVersion = out
	}
	if err != nil {
		steps.fail(w, http.StatusBadRequest, fmt.Sprintf("新版本自检未通过（可能架构不匹配或文件损坏，请核对 %s）: %v", expectedBinaryAssetName(), err))
		return
	}
	steps.ok("新版本自检通过：%s", strings.TrimSpace(newVersion))

	// Backup current binary before swapping
	bakPath := execPath + ".bak"
	if err := copyFileContent(execPath, bakPath, 0755); err != nil {
		steps.info("备份旧版失败（继续更新）: %v", err)
	} else {
		steps.ok("已备份旧版为 %s", bakPath)
	}

	// Atomic replace: on Linux os.Rename replaces directory entry cleanly without ETXTBSY;
	// on Windows rename running .exe to .old first, then move new binary into place.
	if runtime.GOOS == "windows" {
		oldPath := execPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(execPath, oldPath); err != nil {
			steps.fail(w, http.StatusInternalServerError, "替换 Windows 可执行文件失败: "+err.Error())
			return
		}
		if err := os.Rename(tmpPath, execPath); err != nil {
			_ = os.Rename(oldPath, execPath) // rollback
			steps.fail(w, http.StatusInternalServerError, "写入新版可执行文件失败（已回滚）: "+err.Error())
			return
		}
	} else {
		if err := os.Rename(tmpPath, execPath); err != nil {
			steps.fail(w, http.StatusInternalServerError, "原子替换二进制失败: "+err.Error())
			return
		}
	}
	cleanupTmp = false
	steps.ok("原子替换可执行文件完成")
	steps.info("即将平滑重启服务，重启后页面自动重连")

	sumHex := hex.EncodeToString(hasher.Sum(nil))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"filename":    hdr.Filename,
		"size_bytes":  totalBytes,
		"sha256":      sumHex,
		"new_version": newVersion,
		"restarting":  true,
		"steps":       steps.steps,
		"message":     fmt.Sprintf("新版本 (%s) 校验并替换成功，旧版已备份为 .bak，正在平滑重启...", newVersion),
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	s.triggerAsyncRestart(execPath)
}

func (s *Server) handleSystemUninstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm   string `json:"confirm"`
		PurgeData bool   `json:"purge_data"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(body.Confirm) != "UNINSTALL" {
		writeError(w, http.StatusBadRequest, "请输入大写的 UNINSTALL 确认卸载操作")
		return
	}
	if runtime.GOOS != "linux" || !hasSystemctl() {
		writeError(w, http.StatusBadRequest, "网页一键卸载仅支持 Linux systemd 环境；本地直接结束进程并删除可执行文件即可")
		return
	}
	if os.Geteuid() != 0 {
		writeError(w, http.StatusForbidden, "需要 root 权限才能卸载 systemd 服务，请在 SSH 运行 sudo bash deploy.sh --uninstall")
		return
	}

	execPath, _ := s.resolveExecPath()
	installDir := filepath.Dir(execPath)

	var sb strings.Builder
	sb.WriteString("sleep 1; ")
	sb.WriteString("systemctl stop " + systemdServiceName + " 2>/dev/null || true; ")
	sb.WriteString("systemctl disable " + systemdServiceName + " 2>/dev/null || true; ")
	sb.WriteString("rm -f " + systemdUnitPath + "; ")
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true; ")
	if execPath != "" && execPath != "/" {
		sb.WriteString(fmt.Sprintf("rm -f %q %q; ", execPath, execPath+".bak"))
	}
	// Safety guard: only purge installDir when it is the dedicated /opt/acc-pro-relay directory
	if body.PurgeData && filepath.Clean(installDir) == "/opt/acc-pro-relay" {
		sb.WriteString("rm -rf /opt/acc-pro-relay; ")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"purge_data": body.PurgeData,
		"message":    "卸载任务已触发，服务将在 1 秒后停止并移除",
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	go func() {
		cmd := exec.Command("sh", "-c", sb.String())
		_ = cmd.Start()
	}()
}
