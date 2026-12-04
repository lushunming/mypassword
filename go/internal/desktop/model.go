package desktop

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"mypassword/internal/core"
)

const appName = "MyPassword"
const port = 27432

type screen int

const (
	screenLocate screen = iota
	screenInit
	screenUnlock
	screenMain
	screenEdit
	screenSettings
	screenPair
)

type App struct {
	vault   *core.Vault
	session *core.Session
	window  interface {
		Show()
		Hide()
	}
	quit        func()
	trayOK      bool
	keepTray    bool
	pendingShow bool
	inv         invalidator
	path        string
	screen      screen
	lang        string
	themeName   string
	theme       uiTheme
	locale      func(string, string) string

	password     string
	password2    string
	oldPassword  string
	newPassword  string
	newPassword2 string
	errorText    string
	infoText     string

	items      []*core.ItemData
	itemList   []*core.ItemData
	selectedID int64
	query      string
	filter     int // 0 all, 1 favorites, 2 trash
	typeFilter int // 0 all
	listState  listState

	autoLock        int64
	clearClipboard  int64
	keepTraySetting bool
	autoLockText    string
	clearClipText   string

	draft      *core.ItemData
	draftType  int
	websites   string
	mobiles    string
	telephones string
	totpSecret string
	totpIssuer string

	genLength string
	genStyle  int
	genResult string

	accordion       *accordionState
	detailAccordion *accordionState
	showSecret      bool
	status          string
	pairRequest     *core.ExtensionConfig
	pairReturn      screen
}

// Small aliases keep the Viva types out of the model declaration above.
type listState = uiListState
type accordionState = uiAccordionState
type invalidator = appInvalidator

func New() (*App, error) {
	m := &App{
		session: core.NewSession(), lang: "zh", themeName: "light", filter: 0,
		autoLock: 10, clearClipboard: 1, keepTraySetting: true, keepTray: true,
		genLength: "16", genStyle: core.StyleAlphabetNumber,
		theme: uiLightTheme(),
	}
	m.accordion = newAccordion(5)
	m.detailAccordion = newAccordion(2)
	m.locale = func(en, zh string) string {
		if m.lang == "en" {
			return en
		}
		return zh
	}
	path, err := vaultPath()
	if err != nil {
		return nil, err
	}
	m.path = path
	if _, err := os.Stat(path); err != nil {
		m.screen = screenLocate
	} else if err := m.openVault(path); err != nil {
		m.screen = screenLocate
		m.errorText = err.Error()
	}
	return m, nil
}

func vaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".mypassword")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	pointer := filepath.Join(dir, "vault.path")
	if data, err := os.ReadFile(pointer); err == nil {
		if value := strings.TrimSpace(string(data)); value != "" {
			if filepath.IsAbs(value) {
				return value, nil
			}
			return filepath.Join(home, value), nil
		}
	}
	return filepath.Join(home, "mypassword.db"), nil
}

func setVaultPath(path string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".mypassword")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "vault.path"), []byte(path), 0o644)
}

func (m *App) openVault(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	vault, err := core.OpenVault(abs)
	if err != nil {
		return err
	}
	m.vault = vault
	m.path = abs
	m.autoLock = vault.GetSettingInt(core.SettingAutoLock, 10)
	m.clearClipboard = vault.GetSettingInt(core.SettingClearClipboard, 1)
	m.autoLockText = fmt.Sprintf("%d", m.autoLock)
	m.clearClipText = fmt.Sprintf("%d", m.clearClipboard)
	if vault.GetSetting(core.SettingLanguage, "") != "" {
		m.lang = vault.GetSetting(core.SettingLanguage, "zh")
	}
	m.themeName = vault.GetSetting(core.SettingTheme, "light")
	if m.themeName == "dark" {
		m.theme = uiDarkTheme()
	}
	m.keepTraySetting = vault.GetSettingInt(core.SettingKeepTrayIcon, 1) != 0
	m.keepTray = m.keepTraySetting
	if vault.IsInitialized() {
		m.screen = screenUnlock
	} else {
		m.screen = screenInit
	}
	m.errorText = ""
	return nil
}

func (m *App) loadItems() {
	m.items = nil
	if m.vault == nil {
		return
	}
	key := m.session.GetKey(int(m.autoLock))
	if key == nil {
		return
	}
	items, err := m.vault.GetItems(key)
	if err != nil {
		m.errorText = err.Error()
		return
	}
	m.items = items
	m.applyFilter()
}

func (m *App) applyFilter() {
	m.itemList = m.itemList[:0]
	query := strings.ToLower(strings.TrimSpace(m.query))
	for _, item := range m.items {
		if m.filter == 1 && !item.Favorite {
			continue
		}
		if m.filter == 2 && !item.Deleted {
			continue
		}
		if m.filter != 2 && item.Deleted {
			continue
		}
		if m.typeFilter != 0 && item.ItemType != m.typeFilter {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(item.Title()+" "+item.Subtitle()), query) {
			continue
		}
		m.itemList = append(m.itemList, item)
	}
	sortItems(m.itemList)
	if len(m.itemList) == 0 {
		m.selectedID = 0
	} else {
		found := false
		for _, item := range m.itemList {
			if item.ID == m.selectedID {
				found = true
				break
			}
		}
		if !found {
			m.selectedID = m.itemList[0].ID
		}
	}
}

func sortItems(items []*core.ItemData) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && strings.ToLower(items[j].Title()+"\x00"+items[j].Subtitle()) < strings.ToLower(items[j-1].Title()+"\x00"+items[j-1].Subtitle()); j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

func (m *App) selectedItem() *core.ItemData {
	for _, item := range m.itemList {
		if item.ID == m.selectedID {
			return item
		}
	}
	return nil
}

func (m *App) beginEdit(item *core.ItemData) {
	if item == nil {
		item = core.NewLogin(core.LoginFields{})
	}
	m.draft = item.Clone()
	m.draftType = m.draft.ItemType
	m.websites, m.mobiles, m.telephones = "", "", ""
	switch m.draft.ItemType {
	case core.ItemTypeLogin:
		m.websites = strings.Join(m.draft.Login.Websites, ", ")
		if m.draft.Login.Totp != nil {
			m.totpSecret = valueOrDefault(m.draft.Login.Totp.Secret, "")
			m.totpIssuer = valueOrDefault(m.draft.Login.Totp.Issuer, "")
		} else {
			m.totpSecret, m.totpIssuer = "", ""
		}
	case core.ItemTypeIdentity:
		m.mobiles = strings.Join(m.draft.Identity.Mobiles, ", ")
		m.telephones = strings.Join(m.draft.Identity.Telephones, ", ")
	}
	m.screen = screenEdit
	m.errorText = ""
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func (m *App) saveDraft() {
	if m.vault == nil || m.draft == nil {
		return
	}
	key := m.session.GetKey(int(m.autoLock))
	if key == nil {
		m.screen = screenUnlock
		return
	}
	switch m.draft.ItemType {
	case core.ItemTypeLogin:
		m.draft.Login.Websites = splitList(m.websites)
		if strings.TrimSpace(m.totpSecret) == "" {
			m.draft.Login.Totp = nil
		} else {
			totp := core.DefaultTotp()
			secret := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(m.totpSecret), " ", ""))
			totp.Secret = &secret
			if m.totpIssuer != "" {
				issuer := m.totpIssuer
				totp.Issuer = &issuer
			}
			m.draft.Login.Totp = &totp
		}
	case core.ItemTypeIdentity:
		m.draft.Identity.Mobiles = splitList(m.mobiles)
		m.draft.Identity.Telephones = splitList(m.telephones)
	}
	var err error
	if m.draft.ID == 0 {
		_, err = m.vault.CreateItem(key, m.draft)
	} else {
		_, err = m.vault.UpdateItem(key, m.draft)
	}
	if err != nil {
		m.errorText = err.Error()
		return
	}
	m.loadItems()
	m.screen = screenMain
	m.errorText = ""
	m.infoText = m.locale("Saved", "已保存")
}

func (m *App) deleteSelected() {
	item := m.selectedItem()
	if item == nil || m.vault == nil {
		return
	}
	key := m.session.GetKey(int(m.autoLock))
	if key == nil {
		m.screen = screenUnlock
		return
	}
	if item.Deleted {
		_, _ = m.vault.RestoreItem(key, item.ID)
	} else {
		_, _ = m.vault.DeleteItem(key, item.ID)
	}
	m.loadItems()
}

func (m *App) toggleFavorite() {
	item := m.selectedItem()
	if item == nil || m.vault == nil {
		return
	}
	_ = m.vault.SetFavorite(item.ID, !item.Favorite)
	m.loadItems()
}

func (m *App) copyText(value string) {
	if value == "" {
		return
	}
	if err := setClipboard(value); err != nil {
		m.status = err.Error()
		return
	}
	m.status = m.locale("Copied", "已复制")
	if m.clearClipboard > 0 {
		delay := int(m.clearClipboard)
		go clearClipboardLater(delay, value)
	}
}

func (m *App) unlock() {
	if m.vault == nil {
		return
	}
	key, ok, err := m.vault.Unlock(m.password)
	if err != nil {
		m.errorText = err.Error()
		return
	}
	if !ok {
		m.errorText = m.locale("Incorrect master password.", "主密码不正确。")
		return
	}
	m.session.SetKey(core.UnlockPassword, key)
	m.password = ""
	m.errorText = ""
	m.loadItems()
	m.screen = screenMain
}

func (m *App) initialize() {
	if m.vault == nil {
		return
	}
	if len([]rune(m.password)) < core.PasswordMinLength {
		m.errorText = fmt.Sprintf(m.locale("Password must be at least %d characters.", "密码至少需要 %d 个字符。"), core.PasswordMinLength)
		return
	}
	if m.password != m.password2 {
		m.errorText = m.locale("Passwords do not match.", "两次输入的密码不一致。")
		return
	}
	key, err := m.vault.InitVault(m.password)
	if err != nil {
		m.errorText = err.Error()
		return
	}
	_ = m.vault.InsertSampleData(key)
	_ = setVaultPath(m.path)
	m.session.SetKey(core.UnlockPassword, key)
	m.password, m.password2 = "", ""
	m.loadItems()
	m.screen = screenMain
}

func (m *App) lock() {
	m.session.Lock()
	m.screen = screenUnlock
	m.password = ""
	m.errorText = ""
}
