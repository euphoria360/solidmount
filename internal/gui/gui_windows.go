//go:build windows

package gui

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"solidmount/internal/sec"
	"solidmount/internal/winfsp"
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsVisible      = 0x10000000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	wsGroup        = 0x00020000
	wsClipChildren = 0x02000000
	wsVScroll      = 0x00200000
	wsExClientEdge = 0x00000200

	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esAutoHScroll = 0x0080
	esPassword    = 0x0020
	esReadOnly    = 0x0800

	bsPushButton      = 0x00000000
	bsDefPushButton   = 0x00000001
	bsAutoCheckBox    = 0x00000003
	bsAutoRadioButton = 0x00000009
	cbsDropDownList   = 0x0003
	ssLeft            = 0x00000000
	ssCenterImage     = 0x00000200
	ssEtchedHorz      = 0x00000010

	wmCreate       = 0x0001
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmSetFont      = 0x0030
	wmCommand      = 0x0111
	wmCtlColorEdit = 0x0133
	wmCtlColorBtn  = 0x0135
	wmCtlColorStat = 0x0138
	wmApp          = 0x8000
	wmMountOK      = wmApp + 1
	wmMountEr      = wmApp + 2
	wmInspectOK    = wmApp + 3
	wmInspectEr    = wmApp + 4
	wmLogUpdate    = wmApp + 5

	bnClicked       = 0
	idOK            = 1
	mbYesNo         = 0x00000004
	mbIconInfo      = 0x00000040
	mbIconWarn      = 0x00000030
	mbIconError     = 0x00000010
	idYes           = 6
	transparentMode = 1

	bmGetCheck      = 0x00F0
	bmSetCheck      = 0x00F1
	bstChecked      = 1
	emSetSel        = 0x00B1
	emScrollCaret   = 0x00B7
	emSetPasswordCh = 0x00CC
	emSetCueBanner  = 0x1501
	cbAddString     = 0x0143
	cbGetCurSel     = 0x0147
	cbSetCurSel     = 0x014E
	cbGetLBText     = 0x0148

	swShow     = 5
	swHide     = 0
	smCxScreen = 0
	smCyScreen = 1
	imageIcon  = 1
	cfUnicode  = 13
	gmemMove   = 0x0002

	dwmwaUseImmersiveDarkMode   = 20
	dwmwaWindowCornerPreference = 33
	dwmwcpRound                 = 2

	hkeyCurrentUser = uintptr(0x80000001)
	rrfRtRegDword   = 0x00000010

	baseWinW     = 576
	compactWinH  = 488
	expandedWinH = 668

	idTitleLbl   = 100
	idSubLbl     = 101
	idVaultEdit  = 102
	idBrowseBtn  = 103
	idDriveCombo = 104
	idPassEdit   = 105
	idShowPass   = 106
	idModeRO     = 107
	idModeRW     = 108
	idMountBtn   = 109
	idInspectBtn = 110
	idOpenBtn    = 111
	idStatusLbl  = 112
	idDetail1    = 113
	idDetail2    = 114
	idDetail3    = 115
	idDriverLbl  = 116
	idGetWinFsp  = 117
	idToggleLog  = 118
	idLogEdit    = 119
	idCopyLogBtn = 120
	idClearLog   = 121
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	uxtheme  = syscall.NewLazyDLL("uxtheme.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procRegisterClassExW          = user32.NewProc("RegisterClassExW")
	procCreateWindowExW           = user32.NewProc("CreateWindowExW")
	procDefWindowProcW            = user32.NewProc("DefWindowProcW")
	procShowWindow                = user32.NewProc("ShowWindow")
	procUpdateWindow              = user32.NewProc("UpdateWindow")
	procGetMessageW               = user32.NewProc("GetMessageW")
	procTranslateMessage          = user32.NewProc("TranslateMessage")
	procDispatchMessageW          = user32.NewProc("DispatchMessageW")
	procPostQuitMessage           = user32.NewProc("PostQuitMessage")
	procDestroyWindow             = user32.NewProc("DestroyWindow")
	procSendMessageW              = user32.NewProc("SendMessageW")
	procPostMessageW              = user32.NewProc("PostMessageW")
	procGetWindowTextW            = user32.NewProc("GetWindowTextW")
	procSetWindowTextW            = user32.NewProc("SetWindowTextW")
	procEnableWindow              = user32.NewProc("EnableWindow")
	procInvalidateRect            = user32.NewProc("InvalidateRect")
	procMessageBoxW               = user32.NewProc("MessageBoxW")
	procLoadCursorW               = user32.NewProc("LoadCursorW")
	procLoadImageW                = user32.NewProc("LoadImageW")
	procIsDialogMessageW          = user32.NewProc("IsDialogMessageW")
	procGetSystemMetrics          = user32.NewProc("GetSystemMetrics")
	procGetDpiForWindow           = user32.NewProc("GetDpiForWindow")
	procSetProcessDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware        = user32.NewProc("SetProcessDPIAware")
	procSetFocus                  = user32.NewProc("SetFocus")
	procMoveWindow                = user32.NewProc("MoveWindow")
	procGetWindowRect             = user32.NewProc("GetWindowRect")
	procOpenClipboard             = user32.NewProc("OpenClipboard")
	procEmptyClipboard            = user32.NewProc("EmptyClipboard")
	procSetClipboardData          = user32.NewProc("SetClipboardData")
	procCloseClipboard            = user32.NewProc("CloseClipboard")

	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procSetBkMode        = gdi32.NewProc("SetBkMode")
	procSetTextColor     = gdi32.NewProc("SetTextColor")
	procSetBkColor       = gdi32.NewProc("SetBkColor")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procGetConsoleWindow = kernel32.NewProc("GetConsoleWindow")
	procGetLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")

	procSHBrowseForFolderW   = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW = shell32.NewProc("SHGetPathFromIDListW")
	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
	procCoUninitialize       = ole32.NewProc("CoUninitialize")
	procCoCreateInstance     = ole32.NewProc("CoCreateInstance")
	procInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")
	procDwmSetWindowAttr     = dwmapi.NewProc("DwmSetWindowAttribute")
	procSetWindowTheme       = uxtheme.NewProc("SetWindowTheme")
	procRegGetValueW         = advapi32.NewProc("RegGetValueW")
)

type initCommonControlsExStruct struct {
	Size uint32
	ICC  uint32
}

type rectStruct struct {
	Left, Top, Right, Bottom int32
}

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type msgStruct struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	PtX     int32
	PtY     int32
}

type browseInfoW struct {
	HwndOwner      uintptr
	PidlRoot       uintptr
	PszDisplayName *uint16
	LpszTitle      *uint16
	UlFlags        uint32
	Lpfn           uintptr
	LParam         uintptr
	IImage         int32
}

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	clsidFileOpenDialog = guid{0xDC1C5A9C, 0xE88A, 0x4DDE, [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	iidIFileOpenDialog  = guid{0xD57C7288, 0xD4AD, 0x4768, [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60}}
)

type appState struct {
	hwnd       uintptr
	dpi        int
	darkMode   bool
	bgColor    uint32
	logBgColor uint32
	textColor  uint32
	mutedColor uint32
	okColor    uint32
	errColor   uint32
	bgBrush    uintptr
	logBrush   uintptr

	fontTitle uintptr
	fontLabel uintptr
	fontBody  uintptr
	fontSmall uintptr
	fontMono  uintptr

	titleLbl    uintptr
	subLbl      uintptr
	vaultEdit   uintptr
	browseBtn   uintptr
	driveCombo  uintptr
	passEdit    uintptr
	showPass    uintptr
	modeRO      uintptr
	modeRW      uintptr
	mountBtn    uintptr
	inspectBtn  uintptr
	openBtn     uintptr
	statusLbl   uintptr
	detail1Lbl  uintptr
	detail2Lbl  uintptr
	detail3Lbl  uintptr
	driverLbl   uintptr
	getWinFsp   uintptr
	toggleLog   uintptr
	logEdit     uintptr
	copyLogBtn  uintptr
	clearLogBtn uintptr
	mutedLabels map[uintptr]bool

	winfspOK    bool
	logExpanded bool
	session     *winfsp.MountSession
	busy        bool

	mu         sync.Mutex
	logLines   []string
	lastErr    string
	lastStatus string
	lastD1     string
	lastD2     string
	lastD3     string
}

var ui *appState

func rgb(r, g, b byte) uint32 {
	return uint32(r) | (uint32(g) << 8) | (uint32(b) << 16)
}

func isSystemDarkMode() bool {
	subPtr, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`)
	valPtr, _ := syscall.UTF16PtrFromString("AppsUseLightTheme")
	var val uint32 = 1
	size := uint32(4)
	r, _, _ := procRegGetValueW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(valPtr)),
		rrfRtRegDword,
		0,
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return false
	}
	return val == 0
}

func initDPIAndControls() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		neg4 := ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
		procSetProcessDpiAwarenessCtx.Call(neg4)
	} else if procSetProcessDPIAware.Find() == nil {
		procSetProcessDPIAware.Call()
	}
	icc := initCommonControlsExStruct{
		Size: uint32(unsafe.Sizeof(initCommonControlsExStruct{})),
		ICC:  0x00004000 | 0x000000FF,
	}
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
}

// HideConsole hides the attached Windows console window if any exists.
func HideConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd != 0 {
		procShowWindow.Call(hwnd, swHide)
	}
}

// Run launches the native Windows 10/11 SolidMount desktop GUI.
func Run() error {
	// Pin the UI goroutine to one OS thread so Win32 HWND ownership, GetMessageW,
	// and COM STA (IFileOpenDialog) always run on the exact same OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	initDPIAndControls()
	procCoInitializeEx.Call(0, 2) // COINIT_APARTMENTTHREADED
	defer procCoUninitialize.Call()

	dark := isSystemDarkMode()
	ui = &appState{
		dpi:         96,
		darkMode:    dark,
		mutedLabels: make(map[uintptr]bool),
	}
	if dark {
		ui.bgColor = rgb(32, 32, 32)
		ui.logBgColor = rgb(24, 24, 24)
		ui.textColor = rgb(243, 243, 243)
		ui.mutedColor = rgb(166, 166, 166)
		ui.okColor = rgb(108, 203, 95)
		ui.errColor = rgb(255, 153, 164)
	} else {
		ui.bgColor = rgb(243, 243, 243)
		ui.logBgColor = rgb(252, 252, 252)
		ui.textColor = rgb(26, 26, 26)
		ui.mutedColor = rgb(95, 95, 95)
		ui.okColor = rgb(15, 123, 15)
		ui.errColor = rgb(196, 43, 28)
	}
	ui.bgBrush, _, _ = procCreateSolidBrush.Call(uintptr(ui.bgColor))
	ui.logBrush, _, _ = procCreateSolidBrush.Call(uintptr(ui.logBgColor))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("SolidMountModernWindowV12")
	cursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW
	iconBig, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 32, 32, 0)
	iconSm, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 16, 16, 0)

	wc := wndClassExW{
		Size:       uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:    syscall.NewCallback(wndProc),
		Instance:   hInst,
		Icon:       iconBig,
		IconSm:     iconSm,
		Cursor:     cursor,
		Background: ui.bgBrush,
		ClassName:  clsName,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW: %v", err)
	}

	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int(scrW) - baseWinW) / 2
	posY := (int(scrH) - compactWinH) / 2
	if posX < 40 {
		posX = 40
	}
	if posY < 40 {
		posY = 40
	}

	title, _ := syscall.UTF16PtrFromString("SolidMount")
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren | wsVisible)

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(title)),
		style,
		uintptr(posX), uintptr(posY),
		uintptr(baseWinW), uintptr(compactWinH),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %v", err)
	}
	ui.hwnd = hwnd
	ui.applyDWM(hwnd)

	if ui.dpi != 96 {
		scaledW := ui.sc(baseWinW)
		scaledH := ui.sc(compactWinH)
		sx := (int(scrW) - scaledW) / 2
		sy := (int(scrH) - scaledH) / 2
		if sx < 20 {
			sx = 20
		}
		if sy < 20 {
			sy = 20
		}
		procMoveWindow.Call(hwnd, uintptr(sx), uintptr(sy), uintptr(scaledW), uintptr(scaledH), 1)
	}

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetFocus.Call(ui.vaultEdit)

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		if handled, _, _ := procIsDialogMessageW.Call(hwnd, uintptr(unsafe.Pointer(&m))); handled == 0 {
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}

	if ui.bgBrush != 0 {
		procDeleteObject.Call(ui.bgBrush)
	}
	if ui.logBrush != 0 {
		procDeleteObject.Call(ui.logBrush)
	}
	return nil
}

func (a *appState) sc(px int) int {
	return (px * a.dpi) / 96
}

func (a *appState) applyDWM(hwnd uintptr) {
	if procDwmSetWindowAttr.Find() != nil {
		return
	}
	if a.darkMode {
		val := int32(1)
		procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&val)), 4)
	}
	corner := int32(dwmwcpRound)
	procDwmSetWindowAttr.Call(hwnd, dwmwaWindowCornerPreference, uintptr(unsafe.Pointer(&corner)), 4)
}

func (a *appState) applyControlTheme(ctl uintptr) {
	if !a.darkMode || procSetWindowTheme.Find() != nil {
		return
	}
	theme, _ := syscall.UTF16PtrFromString("DarkMode_Explorer")
	procSetWindowTheme.Call(ctl, uintptr(unsafe.Pointer(theme)), 0)
}

func (a *appState) appendLog(format string, args ...any) {
	ts := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s", ts, fmt.Sprintf(format, args...))
	a.mu.Lock()
	a.logLines = append(a.logLines, line)
	if len(a.logLines) > 500 {
		a.logLines = a.logLines[len(a.logLines)-500:]
	}
	a.mu.Unlock()
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmLogUpdate, 0, 0)
	}
}

func (a *appState) syncLogControl() {
	a.mu.Lock()
	text := strings.Join(a.logLines, "\r\n")
	a.mu.Unlock()
	setText(a.logEdit, text)
	// Scroll to bottom
	end := uintptr(len(text))
	procSendMessageW.Call(a.logEdit, emSetSel, end, end)
	procSendMessageW.Call(a.logEdit, emScrollCaret, 0, 0)
}

func wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCreate:
		ui.hwnd = hwnd
		if procGetDpiForWindow.Find() == nil {
			if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
				ui.dpi = int(d)
			}
		}
		ui.buildControls(hwnd)
		return 0

	case wmCtlColorStat, wmCtlColorBtn:
		hdc := wParam
		ctl := lParam
		if ctl == ui.logEdit {
			procSetBkColor.Call(hdc, uintptr(ui.logBgColor))
			procSetTextColor.Call(hdc, uintptr(ui.textColor))
			return ui.logBrush
		}
		procSetBkMode.Call(hdc, transparentMode)
		procSetBkColor.Call(hdc, uintptr(ui.bgColor))
		switch {
		case ctl == ui.driverLbl:
			if ui.winfspOK {
				procSetTextColor.Call(hdc, uintptr(ui.okColor))
			} else {
				procSetTextColor.Call(hdc, uintptr(ui.errColor))
			}
		case ui.mutedLabels[ctl]:
			procSetTextColor.Call(hdc, uintptr(ui.mutedColor))
		default:
			procSetTextColor.Call(hdc, uintptr(ui.textColor))
		}
		return ui.bgBrush

	case wmCtlColorEdit:
		if lParam == ui.logEdit {
			procSetBkColor.Call(wParam, uintptr(ui.logBgColor))
			procSetTextColor.Call(wParam, uintptr(ui.textColor))
			return ui.logBrush
		}

	case wmCommand:
		id := int(wParam & 0xFFFF)
		code := int((wParam >> 16) & 0xFFFF)
		if code != bnClicked {
			return 0
		}
		switch id {
		case idBrowseBtn:
			if p := pickFolderModern(hwnd, "Select Solid Explorer encrypted (.sec) folder"); p != "" {
				setText(ui.vaultEdit, p)
				ui.appendLog("Selected folder: %s", p)
				procSetFocus.Call(ui.passEdit)
			}
		case idShowPass:
			checked, _, _ := procSendMessageW.Call(ui.showPass, bmGetCheck, 0, 0)
			if checked == bstChecked {
				procSendMessageW.Call(ui.passEdit, emSetPasswordCh, 0, 0)
			} else {
				procSendMessageW.Call(ui.passEdit, emSetPasswordCh, uintptr('●'), 0)
			}
			procInvalidateRect.Call(ui.passEdit, 0, 1)
		case idMountBtn, idOK:
			if id == idOK && code != bnClicked {
				break
			}
			ui.onMountToggle()
		case idInspectBtn:
			ui.onInspectVault()
		case idOpenBtn:
			if ui.session != nil {
				target := ui.session.MountPoint() + `\`
				ui.appendLog("Opening %s in Explorer", target)
				openURLOrPath(target)
			}
		case idGetWinFsp:
			ui.appendLog("Opening WinFsp download page: %s", winfsp.WinFspDownloadURL)
			openURLOrPath(winfsp.WinFspDownloadURL)
		case idToggleLog:
			ui.toggleLogDrawer()
		case idCopyLogBtn:
			ui.copyLogToClipboard()
		case idClearLog:
			ui.mu.Lock()
			ui.logLines = nil
			ui.mu.Unlock()
			ui.syncLogControl()
		}
		return 0

	case wmLogUpdate:
		ui.syncLogControl()
		return 0

	case wmMountOK:
		ui.busy = false
		setText(ui.mountBtn, "Unmount Drive")
		procEnableWindow.Call(ui.mountBtn, 1)
		procEnableWindow.Call(ui.inspectBtn, 0)
		procEnableWindow.Call(ui.openBtn, 1)
		ui.applyResultLabels()
		return 0

	case wmMountEr:
		ui.busy = false
		ui.setInputsEnabled(true)
		setText(ui.mountBtn, "Mount Drive")
		procEnableWindow.Call(ui.mountBtn, 1)
		procEnableWindow.Call(ui.inspectBtn, 1)
		procEnableWindow.Call(ui.openBtn, 0)
		setText(ui.statusLbl, "Mount failed — see log for details.")
		ui.mu.Lock()
		errMsg := ui.lastErr
		ui.mu.Unlock()
		msgBox(hwnd, "SolidMount", errMsg, mbIconError)
		return 0

	case wmInspectOK:
		ui.busy = false
		ui.setInputsEnabled(true)
		procEnableWindow.Call(ui.mountBtn, 1)
		procEnableWindow.Call(ui.inspectBtn, 1)
		setText(ui.inspectBtn, "Inspect / Verify")
		ui.applyResultLabels()
		return 0

	case wmInspectEr:
		ui.busy = false
		ui.setInputsEnabled(true)
		procEnableWindow.Call(ui.mountBtn, 1)
		procEnableWindow.Call(ui.inspectBtn, 1)
		setText(ui.inspectBtn, "Inspect / Verify")
		setText(ui.statusLbl, "Verification failed — wrong password or invalid vault.")
		ui.mu.Lock()
		errMsg := ui.lastErr
		ui.mu.Unlock()
		msgBox(hwnd, "Verification Failed", errMsg, mbIconError)
		return 0

	case wmClose:
		if ui.session != nil {
			ui.appendLog("Unmounting %s before exit...", ui.session.MountPoint())
			_ = ui.session.Unmount()
			ui.session = nil
		}
		procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		for _, f := range []uintptr{ui.fontTitle, ui.fontLabel, ui.fontBody, ui.fontSmall, ui.fontMono} {
			if f != 0 {
				procDeleteObject.Call(f)
			}
		}
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

func (a *appState) makeFont(faceName string, pt int, weight int) uintptr {
	h := -((pt * a.dpi) / 72)
	face, _ := syscall.UTF16PtrFromString(faceName)
	f, _, _ := procCreateFontW.Call(
		uintptr(int32(h)), 0, 0, 0, uintptr(weight), 0, 0, 0,
		1, 0, 0, 5, 0, uintptr(unsafe.Pointer(face)),
	)
	return f
}

func (a *appState) buildControls(hwnd uintptr) {
	a.fontTitle = a.makeFont("Segoe UI", 15, 600)
	a.fontLabel = a.makeFont("Segoe UI", 9, 600)
	a.fontBody = a.makeFont("Segoe UI", 9, 400)
	a.fontSmall = a.makeFont("Segoe UI", 8, 400)
	a.fontMono = a.makeFont("Consolas", 8, 400)

	const pad = 24
	const fullW = 512 // right edge = 536 inside 576px window

	// Header
	a.titleLbl = a.createCtl("STATIC", "SolidMount", wsChild|wsVisible|ssLeft, 0, pad, 16, fullW, 28, idTitleLbl, a.fontTitle)
	a.subLbl = a.createCtl("STATIC", "Mount Solid Explorer (.sec) encrypted folders as a local Windows drive", wsChild|wsVisible|ssLeft, 0, pad, 46, fullW, 18, idSubLbl, a.fontSmall)
	a.mutedLabels[a.subLbl] = true

	// Encrypted folder (24px tall edit box centers single-line text cleanly)
	a.createCtl("STATIC", "Encrypted folder (.sec)", wsChild|wsVisible|ssLeft, 0, pad, 76, fullW, 18, 0, a.fontLabel)
	a.vaultEdit = a.createCtl("EDIT", "", wsChild|wsVisible|wsTabStop|esAutoHScroll, wsExClientEdge, pad, 98, 412, 24, idVaultEdit, a.fontBody)
	setCueBanner(a.vaultEdit, "Select a .sec folder...")
	a.applyControlTheme(a.vaultEdit)
	a.browseBtn = a.createCtl("BUTTON", "Browse...", wsChild|wsVisible|wsTabStop|bsPushButton, 0, pad+420, 96, 92, 28, idBrowseBtn, a.fontBody)
	a.applyControlTheme(a.browseBtn)

	// Password (Show checkbox aligned cleanly to right edge)
	a.createCtl("STATIC", "Password", wsChild|wsVisible|ssLeft, 0, pad, 136, fullW, 18, 0, a.fontLabel)
	a.passEdit = a.createCtl("EDIT", "", wsChild|wsVisible|wsTabStop|esAutoHScroll|esPassword, wsExClientEdge, pad, 158, 444, 24, idPassEdit, a.fontBody)
	procSendMessageW.Call(a.passEdit, emSetPasswordCh, uintptr('●'), 0)
	setCueBanner(a.passEdit, "Enter vault password...")
	a.applyControlTheme(a.passEdit)
	a.showPass = a.createCtl("BUTTON", "Show", wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 0, pad+454, 158, 58, 24, idShowPass, a.fontBody)

	// Drive letter & Access mode side by side (aligned to right edge)
	a.createCtl("STATIC", "Drive letter", wsChild|wsVisible|ssLeft, 0, pad, 196, 110, 18, 0, a.fontLabel)
	a.driveCombo = a.createCtl("COMBOBOX", "", wsChild|wsVisible|wsTabStop|cbsDropDownList|wsVScroll, 0, pad, 218, 106, 220, idDriveCombo, a.fontBody)
	a.applyControlTheme(a.driveCombo)
	a.populateDrives()

	a.createCtl("STATIC", "Access mode", wsChild|wsVisible|ssLeft, 0, pad+132, 196, 380, 18, 0, a.fontLabel)
	a.modeRO = a.createCtl("BUTTON", "Read-Only (Safe)", wsChild|wsVisible|wsTabStop|wsGroup|bsAutoRadioButton, 0, pad+132, 218, 162, 24, idModeRO, a.fontBody)
	a.modeRW = a.createCtl("BUTTON", "Read / Write (Sync back)", wsChild|wsVisible|wsTabStop|bsAutoRadioButton, 0, pad+312, 218, 200, 24, idModeRW, a.fontBody)
	procSendMessageW.Call(a.modeRO, bmSetCheck, bstChecked, 0)

	// Primary action buttons (3 equal buttons spanning exact 512px width: 162*3 + 13*2 = 512)
	a.mountBtn = a.createCtl("BUTTON", "Mount Drive", wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, pad, 260, 162, 32, idMountBtn, a.fontLabel)
	a.applyControlTheme(a.mountBtn)
	a.inspectBtn = a.createCtl("BUTTON", "Inspect / Verify", wsChild|wsVisible|wsTabStop|bsPushButton, 0, pad+175, 260, 162, 32, idInspectBtn, a.fontBody)
	a.applyControlTheme(a.inspectBtn)
	a.openBtn = a.createCtl("BUTTON", "Open in Explorer", wsChild|wsVisible|wsTabStop|bsPushButton, 0, pad+350, 260, 162, 32, idOpenBtn, a.fontBody)
	a.applyControlTheme(a.openBtn)
	procEnableWindow.Call(a.openBtn, 0)

	// Status line
	a.statusLbl = a.createCtl("STATIC", "Ready — choose a .sec folder and verify or mount.", wsChild|wsVisible|ssLeft, 0, pad, 304, fullW, 18, idStatusLbl, a.fontSmall)
	a.mutedLabels[a.statusLbl] = true

	// Divider + Vault Details section
	a.createCtl("STATIC", "", wsChild|wsVisible|ssEtchedHorz, 0, pad, 328, fullW, 2, 0, 0)
	a.createCtl("STATIC", "Vault details", wsChild|wsVisible|ssLeft, 0, pad, 338, fullW, 18, 0, a.fontLabel)
	a.detail1Lbl = a.createCtl("STATIC", "Format & KDF will appear here after inspecting or mounting a vault.", wsChild|wsVisible|ssLeft, 0, pad, 358, fullW, 17, idDetail1, a.fontSmall)
	a.detail2Lbl = a.createCtl("STATIC", "", wsChild|wsVisible|ssLeft, 0, pad, 376, fullW, 17, idDetail2, a.fontSmall)
	a.detail3Lbl = a.createCtl("STATIC", "", wsChild|wsVisible|ssLeft, 0, pad, 394, fullW, 17, idDetail3, a.fontSmall)
	a.mutedLabels[a.detail1Lbl] = true
	a.mutedLabels[a.detail2Lbl] = true
	a.mutedLabels[a.detail3Lbl] = true

	// Footer row: WinFsp status + optional Download button + Show Log toggle
	a.createCtl("STATIC", "", wsChild|wsVisible|ssEtchedHorz, 0, pad, 418, fullW, 2, 0, 0)
	a.driverLbl = a.createCtl("STATIC", "", wsChild|wsVisible|ssLeft|ssCenterImage, 0, pad, 426, 250, 26, idDriverLbl, a.fontSmall)
	a.getWinFsp = a.createCtl("BUTTON", "Download WinFsp...", wsChild|wsTabStop|bsPushButton, 0, pad+258, 426, 136, 26, idGetWinFsp, a.fontSmall)
	a.applyControlTheme(a.getWinFsp)
	a.toggleLog = a.createCtl("BUTTON", "Show Log ▾", wsChild|wsVisible|wsTabStop|bsPushButton, 0, pad+406, 426, 106, 26, idToggleLog, a.fontSmall)
	a.applyControlTheme(a.toggleLog)

	// Collapsible Activity Log drawer (hidden initially)
	a.logEdit = a.createCtl(
		"EDIT", "",
		wsChild|wsVScroll|esMultiline|esReadOnly|esAutoVScroll,
		wsExClientEdge,
		pad, 464, fullW, 132, idLogEdit, a.fontMono,
	)
	a.applyControlTheme(a.logEdit)
	a.copyLogBtn = a.createCtl("BUTTON", "Copy Log", wsChild|wsTabStop|bsPushButton, 0, pad+338, 604, 86, 26, idCopyLogBtn, a.fontSmall)
	a.clearLogBtn = a.createCtl("BUTTON", "Clear", wsChild|wsTabStop|bsPushButton, 0, pad+432, 604, 80, 26, idClearLog, a.fontSmall)
	a.applyControlTheme(a.copyLogBtn)
	a.applyControlTheme(a.clearLogBtn)

	a.refreshDriverStatus()
	a.appendLog("SolidMount v1.3.1 started")
	if drv := winfsp.LocateDriver(); drv.Installed {
		a.appendLog("WinFsp detected: %s", drv.DLLPath)
	} else {
		a.appendLog("WinFsp not installed (download: %s)", winfsp.WinFspDownloadURL)
	}
}

func (a *appState) toggleLogDrawer() {
	a.logExpanded = !a.logExpanded
	var rc rectStruct
	procGetWindowRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := int(rc.Right - rc.Left)
	var newH int
	if a.logExpanded {
		newH = a.sc(expandedWinH)
		setText(a.toggleLog, "Hide Log ▴")
		procShowWindow.Call(a.logEdit, swShow)
		procShowWindow.Call(a.copyLogBtn, swShow)
		procShowWindow.Call(a.clearLogBtn, swShow)
		a.syncLogControl()
	} else {
		newH = a.sc(compactWinH)
		setText(a.toggleLog, "Show Log ▾")
		procShowWindow.Call(a.logEdit, swHide)
		procShowWindow.Call(a.copyLogBtn, swHide)
		procShowWindow.Call(a.clearLogBtn, swHide)
	}
	procMoveWindow.Call(a.hwnd, uintptr(rc.Left), uintptr(rc.Top), uintptr(w), uintptr(newH), 1)
}

func (a *appState) copyLogToClipboard() {
	a.mu.Lock()
	text := strings.Join(a.logLines, "\r\n")
	a.mu.Unlock()
	if text == "" {
		return
	}
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return
	}
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMove, byteLen)
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16)), u16)
	procGlobalUnlock.Call(hMem)

	if r, _, _ := procOpenClipboard.Call(a.hwnd); r != 0 {
		procEmptyClipboard.Call()
		procSetClipboardData.Call(cfUnicode, hMem)
		procCloseClipboard.Call()
		a.appendLog("Copied activity log to clipboard.")
	}
}

func (a *appState) refreshDriverStatus() {
	drv := winfsp.LocateDriver()
	a.winfspOK = drv.Installed
	setText(a.driverLbl, drv.String())
	if drv.Installed {
		procShowWindow.Call(a.getWinFsp, swHide)
	} else {
		procShowWindow.Call(a.getWinFsp, swShow)
	}
	procInvalidateRect.Call(a.driverLbl, 0, 1)
}

func (a *appState) createCtl(class, text string, style, exStyle uint32, x, y, w, h, id int, font uintptr) uintptr {
	clsPtr, _ := syscall.UTF16PtrFromString(class)
	txtPtr, _ := syscall.UTF16PtrFromString(text)
	hInst, _, _ := procGetModuleHandleW.Call(0)
	ctl, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(txtPtr)),
		uintptr(style),
		uintptr(a.sc(x)), uintptr(a.sc(y)),
		uintptr(a.sc(w)), uintptr(a.sc(h)),
		a.hwnd, uintptr(id), hInst, 0,
	)
	if ctl != 0 && font != 0 {
		procSendMessageW.Call(ctl, wmSetFont, font, 1)
	}
	return ctl
}

func (a *appState) populateDrives() {
	mask, _, _ := procGetLogicalDrives.Call()
	preferred := -1
	idx := 0
	for ch := byte('Z'); ch >= 'D'; ch-- {
		bit := uint32(1) << (ch - 'A')
		if (uint32(mask) & bit) == 0 {
			lbl, _ := syscall.UTF16PtrFromString(fmt.Sprintf("%c:", ch))
			procSendMessageW.Call(a.driveCombo, cbAddString, 0, uintptr(unsafe.Pointer(lbl)))
			if ch == 'S' || (preferred == -1 && ch == 'Z') {
				preferred = idx
			}
			idx++
		}
	}
	if preferred < 0 {
		preferred = 0
	}
	procSendMessageW.Call(a.driveCombo, cbSetCurSel, uintptr(preferred), 0)
}

func (a *appState) setInputsEnabled(en bool) {
	v := uintptr(0)
	if en {
		v = 1
	}
	for _, h := range []uintptr{a.vaultEdit, a.browseBtn, a.driveCombo, a.passEdit, a.showPass, a.modeRO, a.modeRW} {
		procEnableWindow.Call(h, v)
	}
}

func (a *appState) storeVaultDetails(info sec.VaultInfo, stats sec.VaultStats, status string) {
	sentinel := info.KeyFileRaw
	if sentinel == "" {
		sentinel = "(none / inferred from file)"
	} else {
		sentinel += " (.key)"
	}
	a.mu.Lock()
	a.lastStatus = status
	a.lastD1 = fmt.Sprintf("Format: %s   •   KDF: %s", info.NameMode, info.KDF)
	a.lastD2 = fmt.Sprintf("Verifier: %s   •   Key file: %s", info.VerifierMode, sentinel)
	a.lastD3 = fmt.Sprintf("Contents: %d file(s), %d folder(s)   •   Total decrypted size: %s", stats.Files, stats.Dirs, formatBytes(stats.TotalBytes))
	a.mu.Unlock()
}

func (a *appState) applyResultLabels() {
	a.mu.Lock()
	st, d1, d2, d3 := a.lastStatus, a.lastD1, a.lastD2, a.lastD3
	a.mu.Unlock()
	setText(a.statusLbl, st)
	setText(a.detail1Lbl, d1)
	setText(a.detail2Lbl, d2)
	setText(a.detail3Lbl, d3)
}

func (a *appState) onInspectVault() {
	if a.busy || a.session != nil {
		return
	}
	vaultPath := strings.TrimSpace(getText(a.vaultEdit))
	password := getText(a.passEdit)
	if vaultPath == "" {
		msgBox(a.hwnd, "SolidMount", "Please select an encrypted (.sec) folder first.", mbIconWarn)
		return
	}
	if password == "" {
		msgBox(a.hwnd, "SolidMount", "Please enter the vault password.", mbIconWarn)
		return
	}

	a.busy = true
	a.setInputsEnabled(false)
	procEnableWindow.Call(a.mountBtn, 0)
	procEnableWindow.Call(a.inspectBtn, 0)
	setText(a.inspectBtn, "Verifying...")
	setText(a.statusLbl, "Verifying password and inspecting vault...")
	a.appendLog("Inspecting vault: %s", vaultPath)

	go func() {
		t0 := time.Now()
		v, err := sec.OpenVault(vaultPath, password, true)
		if err != nil {
			a.appendLog("Verification FAILED (%dms): %v", time.Since(t0).Milliseconds(), err)
			a.mu.Lock()
			a.lastErr = err.Error()
			a.mu.Unlock()
			procPostMessageW.Call(a.hwnd, wmInspectEr, 0, 0)
			return
		}
		elapsed := time.Since(t0).Milliseconds()
		info := v.Info()
		stats, serr := v.Stats()
		if serr != nil {
			a.appendLog("Stats scan warning: %v", serr)
		}
		a.appendLog("Password verified in %dms (%s, %s)", elapsed, info.NameMode, info.KDF)
		a.appendLog("Found %d file(s), %d folder(s), %s plaintext", stats.Files, stats.Dirs, formatBytes(stats.TotalBytes))
		a.storeVaultDetails(info, stats, fmt.Sprintf("Password verified in %dms — ready to mount.", elapsed))
		procPostMessageW.Call(a.hwnd, wmInspectOK, 0, 0)
	}()
}

func (a *appState) onMountToggle() {
	if a.busy {
		return
	}
	if a.session != nil {
		mp := ui.session.MountPoint()
		_ = a.session.Unmount()
		a.session = nil
		a.setInputsEnabled(true)
		setText(a.mountBtn, "Mount Drive")
		procEnableWindow.Call(a.inspectBtn, 1)
		procEnableWindow.Call(a.openBtn, 0)
		setText(a.statusLbl, "Drive "+mp+" unmounted.")
		a.appendLog("Unmounted drive %s", mp)
		return
	}

	a.refreshDriverStatus()
	if !a.winfspOK {
		a.appendLog("Mount blocked: WinFsp is not installed")
		ans := msgBox(
			a.hwnd,
			"WinFsp Required",
			"WinFsp is not installed on this PC.\n\nSolidMount uses the official WinFsp driver to mount encrypted folders as a Windows drive.\n\nOpen the official WinFsp download page ("+winfsp.WinFspDownloadURL+") in your browser now?",
			mbYesNo|mbIconInfo,
		)
		if ans == idYes {
			openURLOrPath(winfsp.WinFspDownloadURL)
		}
		return
	}

	vaultPath := strings.TrimSpace(getText(a.vaultEdit))
	password := getText(a.passEdit)
	if vaultPath == "" {
		msgBox(a.hwnd, "SolidMount", "Please select an encrypted (.sec) folder first.", mbIconWarn)
		return
	}
	if password == "" {
		msgBox(a.hwnd, "SolidMount", "Please enter the vault password.", mbIconWarn)
		return
	}

	sel, _, _ := procSendMessageW.Call(a.driveCombo, cbGetCurSel, 0, 0)
	var dbuf [16]uint16
	procSendMessageW.Call(a.driveCombo, cbGetLBText, sel, uintptr(unsafe.Pointer(&dbuf[0])))
	drive := syscall.UTF16ToString(dbuf[:])
	if drive == "" {
		drive = "Z:"
	}

	rwCheck, _, _ := procSendMessageW.Call(a.modeRW, bmGetCheck, 0, 0)
	readOnly := rwCheck != bstChecked
	modeStr := "Read-Only"
	if !readOnly {
		modeStr = "Read / Write"
	}

	a.busy = true
	a.setInputsEnabled(false)
	procEnableWindow.Call(a.mountBtn, 0)
	procEnableWindow.Call(a.inspectBtn, 0)
	setText(a.mountBtn, "Mounting...")
	setText(a.statusLbl, "Verifying password and mounting "+drive+" ...")
	a.appendLog("Mounting %s on %s (%s)...", vaultPath, drive, modeStr)

	go func() {
		t0 := time.Now()
		v, err := sec.OpenVault(vaultPath, password, readOnly)
		if err != nil {
			a.appendLog("Password/vault check FAILED (%dms): %v", time.Since(t0).Milliseconds(), err)
			a.mu.Lock()
			a.lastErr = err.Error()
			a.mu.Unlock()
			procPostMessageW.Call(a.hwnd, wmMountEr, 0, 0)
			return
		}
		elapsed := time.Since(t0).Milliseconds()
		info := v.Info()
		a.appendLog("Password verified in %dms (%s, %s)", elapsed, info.NameMode, info.KDF)
		stats, _ := v.Stats()

		sess, err := winfsp.Mount(v, drive)
		if err != nil {
			a.appendLog("WinFsp mount FAILED on %s: %v", drive, err)
			a.mu.Lock()
			a.lastErr = err.Error()
			a.mu.Unlock()
			procPostMessageW.Call(a.hwnd, wmMountEr, 0, 0)
			return
		}
		a.session = sess
		a.appendLog("Mounted successfully on %s (%s) — %d file(s), %d folder(s), %s", drive, modeStr, stats.Files, stats.Dirs, formatBytes(stats.TotalBytes))
		a.storeVaultDetails(info, stats, fmt.Sprintf("Mounted on %s (%s)", drive, modeStr))
		procPostMessageW.Call(a.hwnd, wmMountOK, 0, 0)
	}()
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func pickFolderModern(owner uintptr, title string) string {
	var dlg uintptr
	const clsctxInprocServer = 1
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidFileOpenDialog)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIFileOpenDialog)),
		uintptr(unsafe.Pointer(&dlg)),
	)
	if hr != 0 || dlg == 0 {
		return browseFolderLegacy(owner, title)
	}
	vtable := *(*[32]uintptr)(unsafe.Pointer(*(*uintptr)(unsafe.Pointer(dlg))))
	defer syscall.SyscallN(vtable[2], dlg)

	var opts uint32
	syscall.SyscallN(vtable[10], dlg, uintptr(unsafe.Pointer(&opts)))
	const fosPickFolders = 0x00000020
	const fosForceFileSystem = 0x00000040
	const fosPathMustExist = 0x00000800
	opts |= fosPickFolders | fosForceFileSystem | fosPathMustExist
	syscall.SyscallN(vtable[9], dlg, uintptr(opts))

	titlePtr, _ := syscall.UTF16PtrFromString(title)
	syscall.SyscallN(vtable[17], dlg, uintptr(unsafe.Pointer(titlePtr)))

	r, _, _ := syscall.SyscallN(vtable[3], dlg, owner)
	if r != 0 {
		return ""
	}

	var item uintptr
	r, _, _ = syscall.SyscallN(vtable[20], dlg, uintptr(unsafe.Pointer(&item)))
	if r != 0 || item == 0 {
		return ""
	}
	itemVtbl := *(*[8]uintptr)(unsafe.Pointer(*(*uintptr)(unsafe.Pointer(item))))
	defer syscall.SyscallN(itemVtbl[2], item)

	var pszPath uintptr
	const sigdnFileSysPath = 0x80058000
	r, _, _ = syscall.SyscallN(itemVtbl[5], item, sigdnFileSysPath, uintptr(unsafe.Pointer(&pszPath)))
	if r != 0 || pszPath == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pszPath)

	var buf []uint16
	for i := 0; i < 4096; i++ {
		ch := *(*uint16)(unsafe.Pointer(pszPath + uintptr(i)*2))
		if ch == 0 {
			break
		}
		buf = append(buf, ch)
	}
	return syscall.UTF16ToString(buf)
}

func browseFolderLegacy(owner uintptr, title string) string {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	var display [260]uint16
	bi := browseInfoW{
		HwndOwner:      owner,
		PszDisplayName: &display[0],
		LpszTitle:      tPtr,
		UlFlags:        0x00000041,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pidl)
	var pathBuf [4096]uint16
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(pathBuf[:])
}

func openURLOrPath(target string) {
	verb, _ := syscall.UTF16PtrFromString("open")
	tgt, _ := syscall.UTF16PtrFromString(target)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(tgt)), 0, 0, swShow)
}

func setCueBanner(edit uintptr, placeholder string) {
	p, _ := syscall.UTF16PtrFromString(placeholder)
	procSendMessageW.Call(edit, emSetCueBanner, 1, uintptr(unsafe.Pointer(p)))
}

func getText(hwnd uintptr) string {
	var buf [4096]uint16
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}

func setText(hwnd uintptr, s string) {
	p, _ := syscall.UTF16PtrFromString(s)
	procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
}

func msgBox(hwnd uintptr, title, msg string, flags uint32) int {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(msg)
	r, _, _ := procMessageBoxW.Call(hwnd, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), uintptr(flags))
	return int(r)
}
