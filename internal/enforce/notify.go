package enforce

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// notifyTimeout bounds the helper that shows a notification.
const notifyTimeout = 10 * time.Second

// Notify shows a desktop notification with what the operating system provides
// and agent-tag needs no new dependency for: notify-send on Linux and the
// BSDs, osascript on macOS, a PowerShell toast on Windows. The text reaches
// the helper as arguments or environment variables, never inside a script, so
// a process name or an owner cannot inject commands. It fails when the
// helper is not there, or has no desktop session to show the notification in
// (a service, or root over ssh): the enforcement does not depend on it.
func Notify(title, body string) error {
	title, body = clean(title, 120), clean(body, 300)
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	var c *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		path, err := exec.LookPath("osascript")
		if err != nil {
			return errors.New("osascript not found")
		}
		c = exec.CommandContext(ctx, path, //nolint:gosec // a fixed program found on PATH; the text is an argument of a fixed script
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
			"-e", "end run",
			"--", title, body)
	case "windows":
		path, err := exec.LookPath("powershell.exe")
		if err != nil {
			return errors.New("powershell.exe not found")
		}
		c = exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", toastScript) //nolint:gosec // a fixed program and script; the text travels in the environment
		c.Env = append(os.Environ(), "AGENT_TAG_NOTIFY_TITLE="+title, "AGENT_TAG_NOTIFY_BODY="+body)
	default:
		path, err := exec.LookPath("notify-send")
		if err != nil {
			return errors.New("notify-send not found (install libnotify)")
		}
		c = exec.CommandContext(ctx, path, "--app-name=agent-tag", "--urgency=critical", "--", title, body) //nolint:gosec // a fixed program found on PATH; the text follows "--" as plain arguments
	}
	if out, err := c.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, strings.Join(strings.Fields(msg), " "))
		}
		return err
	}
	return nil
}

// toastScript shows a toast under the application id of Windows PowerShell,
// which every Windows 10 and 11 knows; the text comes from the environment.
const toastScript = `
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$text = $xml.GetElementsByTagName('text')
$text.Item(0).AppendChild($xml.CreateTextNode($env:AGENT_TAG_NOTIFY_TITLE)) | Out-Null
$text.Item(1).AppendChild($xml.CreateTextNode($env:AGENT_TAG_NOTIFY_BODY)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($toast)
`

// clean makes text safe to hand to a notifier: one line, no control
// characters, at most limit runes.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-1]) + "…"
	}
	return s
}
