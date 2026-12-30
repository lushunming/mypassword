package desktop

import (
	"time"

	"github.com/vivaui/viva/app"
)

type appWindow = app.Window

func setClipboard(value string) error { return app.SetClipboardText(value) }

func clearClipboardLater(minutes int, value string) {
	if minutes <= 0 {
		return
	}
	time.Sleep(time.Duration(minutes) * time.Minute)
	current, err := app.ClipboardText()
	if err == nil && current == value {
		_ = app.SetClipboardText("")
	}
}

func timeFromMillis(millis int64) time.Time { return time.UnixMilli(millis) }
