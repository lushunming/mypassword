package desktop

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"mypassword/internal/core"
)

const bridgeMaxBody = 4 << 20

type pairRequest struct {
	Name   string `json:"name"`
	Device string `json:"device"`
}

type totpAddRequest struct {
	ItemID int64  `json:"itemId"`
	URI    string `json:"uri"`
}

type totpGetRequest struct {
	ItemID int64 `json:"itemId"`
}

type vaultPasswordRequest struct {
	Password string `json:"password"`
}

type itemRequest struct {
	Item json.RawMessage `json:"item"`
}

type bridgeInfo struct {
	Database    string          `json:"database"`
	Initialized bool            `json:"initialized"`
	Locked      bool            `json:"locked"`
	AppVersion  int             `json:"appVersion"`
	DataVersion int             `json:"dataVersion"`
	Caller      *core.Extension `json:"caller,omitempty"`
}

func (m *App) autoLockMinutes() int {
	if m.vault == nil {
		return 10
	}
	return int(m.vault.GetSettingInt(core.SettingAutoLock, 10))
}

func (m *App) bridgeKey() ([]byte, error) {
	if m.vault == nil {
		return nil, core.NewError(core.CodeVaultLocked, "Vault is locked.")
	}
	key := m.session.GetKey(m.autoLockMinutes())
	if key == nil {
		return nil, core.NewError(core.CodeVaultLocked, "Vault is locked.")
	}
	return key, nil
}

func (m *App) bridgeInfo(extension *core.Extension) bridgeInfo {
	info := bridgeInfo{Database: m.path, Locked: true}
	if m.vault != nil {
		info.Initialized = m.vault.IsInitialized()
		info.Locked = m.session.CheckLocked(m.autoLockMinutes())
		info.AppVersion = m.vault.DB.QueryAppVersion()
		info.DataVersion = m.vault.DataVersion()
	}
	info.Caller = extension
	return info
}

func (m *App) handleBridge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Extension-Id, X-Extension-Timestamp, X-Extension-Signature")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	path := r.URL.Path
	if path == "/health" {
		writeBridgeJSON(w, map[string]bool{"ok": true})
		return
	}
	if path == "/activate" {
		m.activate()
		writeBridgeJSON(w, struct{}{})
		return
	}

	var extension *core.Extension
	if m.vault != nil {
		extension = m.vault.ValidateExtension(
			r.Header.Get("X-Extension-Id"),
			r.Header.Get("X-Extension-Timestamp"),
			r.Header.Get("X-Extension-Signature"),
		)
	}
	if extension == nil && !strings.HasPrefix(path, "/oauth/") && path != "/info" && path != "/pair" {
		writeBridgeError(w, core.NewError(core.CodeUnknownExtension, "Unknown extension."))
		return
	}

	body := make([]byte, 0)
	if r.Method == http.MethodPost {
		data, err := io.ReadAll(io.LimitReader(r.Body, bridgeMaxBody))
		if err != nil {
			writeBridgeError(w, core.BadRequest("Cannot read request body."))
			return
		}
		body = data
	}

	var reply any
	var err error
	switch {
	case r.Method == http.MethodPost && path == "/info":
		reply = struct {
			Data bridgeInfo `json:"data"`
		}{m.bridgeInfo(extension)}
	case r.Method == http.MethodPost && path == "/pair":
		reply, err = m.bridgePair(body)
	case r.Method == http.MethodPost && path == "/totps/add":
		reply, err = m.bridgeTotpAdd(body)
	case r.Method == http.MethodPost && path == "/totps/get":
		reply, err = m.bridgeTotpGet(body)
	case r.Method == http.MethodPost && path == "/passkeys/add":
		reply, err = m.bridgePasskeyAdd(body)
	case r.Method == http.MethodPost && path == "/passkeys/login":
		reply, err = m.bridgePasskeyLogin(body)
	case r.Method == http.MethodPost && path == "/items/create":
		reply, err = m.bridgeItemCreate(body)
	case r.Method == http.MethodPost && path == "/vault/lock":
		reply, err = m.bridgeVaultLock(extension)
	case r.Method == http.MethodPost && path == "/vault/unlock":
		reply, err = m.bridgeVaultUnlock(body)
	case r.Method == http.MethodGet && path == "/items/list":
		itemType, _ := strconv.Atoi(r.URL.Query().Get("type"))
		reply, err = m.bridgeListItems(itemType)
	case r.Method == http.MethodGet:
		parts := bridgePathParts(path)
		if len(parts) == 3 && parts[0] == "items" && parts[2] == "get" {
			id, parseErr := strconv.ParseInt(parts[1], 10, 64)
			if parseErr != nil {
				writeBridgeEmpty(w, http.StatusNotFound)
				return
			}
			reply, err = m.bridgeGetItem(id)
		} else if len(parts) == 3 && parts[0] == "oauth" {
			// OAuth recovery is not part of this build.
			writeBridgeEmpty(w, http.StatusNotFound)
			return
		} else {
			writeBridgeEmpty(w, http.StatusNotFound)
			return
		}
	case r.Method == http.MethodPost:
		parts := bridgePathParts(path)
		if len(parts) == 3 && parts[0] == "items" {
			id, parseErr := strconv.ParseInt(parts[1], 10, 64)
			if parseErr != nil {
				writeBridgeEmpty(w, http.StatusNotFound)
				return
			}
			switch parts[2] {
			case "copy":
				reply, err = m.bridgeCopyPassword(id)
			case "update":
				reply, err = m.bridgeItemUpdate(id, body)
			default:
				writeBridgeEmpty(w, http.StatusNotFound)
				return
			}
		} else {
			writeBridgeEmpty(w, http.StatusNotFound)
			return
		}
	default:
		writeBridgeEmpty(w, http.StatusNotFound)
		return
	}
	if err != nil {
		writeBridgeError(w, err)
		return
	}
	writeBridgeJSON(w, reply)
}

func bridgePathParts(path string) []string {
	return strings.Split(strings.Trim(path, "/"), "/")
}

func writeBridgeJSON(w http.ResponseWriter, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		writeBridgeError(w, core.BadRequest("Cannot encode response: %v", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeBridgeEmpty(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
}

func writeBridgeError(w http.ResponseWriter, err error) {
	code := core.CodeBadRequest
	message := err.Error()
	var vaultErr *core.VaultError
	if errors.As(err, &vaultErr) {
		code, message = vaultErr.Code, vaultErr.Message
	}
	writeBridgeJSON(w, struct {
		Error        core.ErrorCode `json:"error"`
		ErrorMessage string         `json:"errorMessage"`
	}{code, message})
}

func decodeBridgeBody(body []byte, value any) error {
	if len(strings.TrimSpace(string(body))) == 0 {
		return core.BadRequest("Missing request body.")
	}
	if err := json.Unmarshal(body, value); err != nil {
		return core.BadRequest("Invalid JSON: %v", err)
	}
	return nil
}

func (m *App) bridgePair(body []byte) (any, error) {
	if _, err := m.bridgeKey(); err != nil {
		return nil, err
	}
	var request pairRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	config, err := m.vault.SaveExtensionRequest(request.Name, request.Device)
	if err != nil {
		return nil, err
	}
	m.showPairRequest(config)
	return struct {
		Data struct {
			ID   int64  `json:"id"`
			Seed string `json:"seed"`
		} `json:"data"`
	}{Data: struct {
		ID   int64  `json:"id"`
		Seed string `json:"seed"`
	}{config.ID, config.Seed}}, nil
}

func (m *App) showPairRequest(config *core.ExtensionConfig) {
	m.inv.Post(func() {
		if m.window == nil {
			m.pendingShow = true
			return
		}
		m.pairRequest = config
		m.pairReturn = m.screen
		m.screen = screenPair
		m.window.Show()
	})
}

func (m *App) bridgeTotpAdd(body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	var request totpAddRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	if strings.TrimSpace(request.URI) == "" {
		return nil, core.BadRequest("Missing TOTP URI.")
	}
	item, err := m.vault.GetItem(key, request.ItemID)
	if err != nil {
		return nil, err
	}
	if item.Login == nil {
		return nil, core.NotFound("Login item not found: %d", request.ItemID)
	}
	if item.Login.Totp != nil {
		return nil, core.BadRequest("Login item already has TOTP: %d", request.ItemID)
	}
	totp, err := core.ParseOTPAuthURI(request.URI)
	if err != nil {
		return nil, err
	}
	item.Login.Totp = totp
	updated, err := m.vault.UpdateItem(key, item)
	if err != nil {
		return nil, err
	}
	updated.StripSecrets(false)
	m.notifyItemsChanged()
	return struct {
		Item *core.ItemData `json:"item"`
	}{updated}, nil
}

func (m *App) bridgeTotpGet(body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	var request totpGetRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	item, err := m.vault.GetItem(key, request.ItemID)
	if err != nil {
		return nil, err
	}
	if item.Login == nil {
		return nil, core.NotFound("Login item not found: %d", request.ItemID)
	}
	if item.Login.Totp == nil {
		return nil, core.BadRequest("Login item has no data: %d", request.ItemID)
	}
	code, err := core.GetTOTP(item.Login.Totp)
	if err != nil {
		return nil, err
	}
	return struct {
		Data string `json:"data"`
	}{code}, nil
}

func (m *App) bridgePasskeyAdd(body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	var request core.PasskeyAddRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	item, err := m.vault.GetItem(key, request.ItemID)
	if err != nil {
		return nil, err
	}
	if item.Login == nil {
		return nil, core.NotFound("Login item not found: %d", request.ItemID)
	}
	if item.Login.Passkey != nil {
		return nil, core.BadRequest("Login item already has a passkey: %d", request.ItemID)
	}
	built, err := core.BuildPasskey(&request)
	if err != nil {
		return nil, err
	}
	item.Login.Passkey = &built.Data
	if _, err := m.vault.UpdateItem(key, item); err != nil {
		return nil, err
	}
	m.notifyItemsChanged()
	credentialID := core.B64(built.CredentialID)
	return core.PasskeyAddResponse{
		ID:                      credentialID,
		RawID:                   credentialID,
		Type:                    "public-key",
		AuthenticatorAttachment: "platform",
		Response: core.PasskeyRegistrationResponse{
			ClientDataJSON:    core.B64(built.ClientDataJSON),
			AuthenticatorData: core.B64(built.AuthData),
			PublicKey:         core.B64(built.PublicKeySPKI),
			PublicKeyAlg:      built.CredentialAlg,
			AttestationObject: core.B64(built.Attestation),
			Transports:        []string{"internal"},
		},
		ClientExtensionResults: map[string]string{},
	}, nil
}

func (m *App) bridgePasskeyLogin(body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	var request core.PasskeyLoginRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	item, err := m.vault.GetItem(key, request.ItemID)
	if err != nil {
		return nil, err
	}
	if item.Login == nil || item.Login.Passkey == nil {
		return nil, core.NotFound("Login item has no passkey: %d", request.ItemID)
	}
	signed, err := core.SignPasskey(item, &request)
	if err != nil {
		return nil, err
	}
	credentialID := core.B64(signed.CredentialID)
	response := core.PasskeyLoginResponse{
		ID:                      credentialID,
		RawID:                   credentialID,
		Type:                    "public-key",
		AuthenticatorAttachment: "platform",
		Response: core.PasskeyAssertionResponse{
			ClientDataJSON:    core.B64(signed.ClientDataJSON),
			AuthenticatorData: core.B64(signed.AuthData),
			Signature:         core.B64(signed.SignatureDER),
		},
		ClientExtensionResults: map[string]string{},
	}
	if len(signed.UserHandle) > 0 {
		value := core.B64(signed.UserHandle)
		response.Response.UserHandle = &value
	}
	return response, nil
}

func (m *App) bridgeListItems(itemType int) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	var items []*core.ItemData
	if itemType == 0 {
		items, err = m.vault.GetItems(key)
	} else {
		items, err = m.vault.GetItemsByType(key, itemType)
	}
	if err != nil {
		return nil, err
	}
	output := make([]*core.ItemData, 0, len(items))
	for _, item := range items {
		copy := item.Clone()
		copy.StripSecrets(false)
		output = append(output, copy)
	}
	return struct {
		Items []*core.ItemData `json:"items"`
	}{output}, nil
}

func (m *App) bridgeGetItem(id int64) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	item, err := m.vault.GetItem(key, id)
	if err != nil {
		return nil, err
	}
	item.StripSecrets(true)
	return struct {
		Item *core.ItemData `json:"item"`
	}{item}, nil
}

func (m *App) bridgeCopyPassword(id int64) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	item, err := m.vault.GetItem(key, id)
	if err != nil {
		return nil, err
	}
	if item.Login == nil || item.Login.Password == "" {
		return nil, core.NewError(core.CodeNoPassword, "No password found.")
	}
	password := item.Login.Password
	m.inv.Post(func() { m.copyText(password) })
	return struct{}{}, nil
}

func (m *App) bridgeItemCreate(body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	item, err := decodeBridgeItem(body)
	if err != nil {
		return nil, err
	}
	item.ID = 0
	created, err := m.vault.CreateItem(key, item)
	if err != nil {
		return nil, err
	}
	m.notifyItemsChanged()
	return struct {
		Item *core.ItemData `json:"item"`
	}{created}, nil
}

func (m *App) bridgeItemUpdate(id int64, body []byte) (any, error) {
	key, err := m.bridgeKey()
	if err != nil {
		return nil, err
	}
	item, err := decodeBridgeItem(body)
	if err != nil {
		return nil, err
	}
	item.ID = id
	updated, err := m.vault.UpdateItem(key, item)
	if err != nil {
		return nil, err
	}
	m.notifyItemsChanged()
	return struct {
		Item *core.ItemData `json:"item"`
	}{updated}, nil
}

func decodeBridgeItem(body []byte) (*core.ItemData, error) {
	var request itemRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	if len(request.Item) == 0 || string(request.Item) == "null" {
		return nil, core.BadField("Missing fields.")
	}
	var item core.ItemData
	if err := json.Unmarshal(request.Item, &item); err != nil {
		return nil, err
	}
	return &item, nil
}

func (m *App) bridgeVaultLock(extension *core.Extension) (any, error) {
	if m.vault == nil || !m.vault.IsInitialized() {
		return nil, core.BadRequest("Vault is not initialized.")
	}
	m.session.Lock()
	m.inv.Post(func() {
		m.screen = screenUnlock
		m.password = ""
		m.errorText = ""
	})
	return struct {
		Data bridgeInfo `json:"data"`
	}{m.bridgeInfo(extension)}, nil
}

func (m *App) bridgeVaultUnlock(body []byte) (any, error) {
	if m.vault == nil || !m.vault.IsInitialized() {
		return nil, core.BadRequest("Vault is not initialized.")
	}
	var request vaultPasswordRequest
	if err := decodeBridgeBody(body, &request); err != nil {
		return nil, err
	}
	if len([]rune(request.Password)) < core.PasswordMinLength {
		return nil, core.NewError(core.CodeBadPassword, "Bad password.")
	}
	key, ok, err := m.vault.Unlock(request.Password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, core.NewError(core.CodeBadPassword, "Bad password.")
	}
	m.session.SetKey(core.UnlockPassword, key)
	m.inv.Post(func() {
		m.loadItems()
		m.screen = screenMain
		m.errorText = ""
	})
	return struct {
		Data bridgeInfo `json:"data"`
	}{m.bridgeInfo(nil)}, nil
}

func (m *App) notifyItemsChanged() {
	m.inv.Post(func() {
		if m.vault != nil {
			m.loadItems()
		}
	})
}
