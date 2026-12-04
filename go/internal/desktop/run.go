package desktop

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
)

// Run opens the native window and keeps the application alive while it is
// hidden in the status area.
func (m *App) Run() error {
	return app.RunApplication(func(application *app.Application) error {
		m.quit = application.Quit
		invalidator := &m.inv
		config := app.Config{
			Title:       appName,
			Width:       1120,
			Height:      720,
			MinWidth:    900,
			MinHeight:   580,
			Invalidator: invalidator,
			OnCloseRequest: func(allow func()) {
				if m.trayOK && m.keepTray {
					if m.window != nil {
						m.window.Hide()
					}
					return
				}
				allow()
			},
			OnPointer: func(event gfx.PointerEvent) gfx.EventResult {
				m.session.Touch()
				return gfx.EventResult{}
			},
			OnKey: func(event gfx.KeyEvent) gfx.EventResult {
				m.session.Touch()
				return gfx.EventResult{}
			},
		}
		window, err := ui.OpenWindow(application, config, ui.PageConfig{
			View:        m.page,
			Theme:       &m.theme,
			Invalidator: invalidator,
		})
		if err != nil {
			return err
		}
		m.window = window
		m.trayOK = m.addTray(application, window)
		if m.pendingShow {
			window.Show()
			m.pendingShow = false
		}
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for range ticker.C {
				invalidator.Invalidate()
			}
		}()
		return nil
	})
}

func (m *App) addTray(application *app.Application, window *appWindow) bool {
	if application == nil || window == nil {
		return false
	}
	item, err := application.AddStatusItem(app.StatusItemConfig{
		Tooltip: appName,
		Icon:    app.StatusIcon{Size: 32, RGBA: trayIcon()},
		OnClick: func(app.StatusClick) { window.Show() },
		Menu: func() []app.MenuItem {
			return []app.MenuItem{
				{Title: m.tr("Open", "打开"), ID: "open", OnSelect: window.Show},
				{Title: m.tr("Lock", "锁定"), ID: "lock", OnSelect: func() {
					m.session.Lock()
					m.inv.Post(func() {
						m.screen = screenUnlock
						m.password = ""
					})
					window.Show()
				}},
				{Separator: true},
				{Title: m.tr("Settings", "设置"), ID: "settings", OnSelect: func() {
					m.inv.Post(func() { m.screen = screenSettings })
					window.Show()
				}},
				{Separator: true},
				{Title: m.tr("Exit", "退出"), ID: "exit", OnSelect: func() {
					if m.quit != nil {
						m.quit()
					}
				}},
			}
		},
	})
	if err != nil {
		log.Printf("tray unavailable: %v", err)
		m.trayOK = false
		m.keepTray = false
		return false
	}
	_ = item
	return true
}

// StartSingleInstance binds the bridge port, or asks the running instance to
// show its window. The bool reports whether this process should keep running.
func (m *App) StartSingleInstance() (bool, error) {
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		client := &http.Client{Timeout: 3 * time.Second}
		response, postErr := client.Post(fmt.Sprintf("http://127.0.0.1:%d/activate", port), "application/json", nil)
		if postErr == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return false, nil
			}
		}
		return false, fmt.Errorf("another MyPassword instance is already running, or port %d is in use", port)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handleBridge)
	server := &http.Server{Handler: mux}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("http bridge stopped: %v", err)
		}
	}()
	return true, nil
}

func (m *App) activate() {
	if m.window == nil {
		m.pendingShow = true
		return
	}
	m.inv.Post(func() {
		if m.window != nil {
			m.window.Show()
		}
	})
}

func trayIcon() []byte {
	const size = 32
	rgba := make([]byte, size*size*4)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx, dy := float64(x)-15.5, float64(y)-15.5
			distance := dx*dx + dy*dy
			alpha := uint8(0)
			if distance <= 15.5*15.5 {
				alpha = 0xff
			}
			// A rounded blue tile with a lighter inner shield.
			r, g, b := uint8(37), uint8(99), uint8(235)
			if distance <= 11.5*11.5 {
				r, g, b = 255, 255, 255
			}
			if distance <= 8.5*8.5 {
				r, g, b = 37, 99, 235
			}
			offset := (y*size + x) * 4
			rgba[offset], rgba[offset+1], rgba[offset+2], rgba[offset+3] = r, g, b, alpha
		}
	}
	return rgba
}
