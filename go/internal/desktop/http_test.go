package desktop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mypassword/internal/core"
)

func newBridgeTestApp(t *testing.T) *App {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bridge.db")
	vault, err := core.OpenVault(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.InitVault("password123")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.InsertSampleData(key); err != nil {
		t.Fatal(err)
	}
	m := &App{vault: vault, session: core.NewSession(), path: path, lang: "zh", theme: uiLightTheme(), autoLock: 10}
	m.session.SetKey(core.UnlockPassword, key)
	t.Cleanup(func() { _ = vault.Close() })
	return m
}

func bridgeCall(t *testing.T, m *App, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	m.handleBridge(rec, req)
	return rec
}

func signedHeaders(t *testing.T, vault *core.Vault, id int64, seed string) map[string]string {
	t.Helper()
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(seed))
	mac.Write([]byte(timestamp))
	return map[string]string{
		"X-Extension-Id":        strconv.FormatInt(id, 10),
		"X-Extension-Timestamp": timestamp,
		"X-Extension-Signature": hex.EncodeToString(mac.Sum(nil)),
	}
}

func TestBridgeRejectsUnpairedCaller(t *testing.T) {
	m := newBridgeTestApp(t)
	rec := bridgeCall(t, m, http.MethodGet, "/items/list", "", nil)
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error != string(core.CodeUnknownExtension) {
		t.Fatalf("error = %s", payload.Error)
	}
}

func TestBridgePairItemsAndTOTP(t *testing.T) {
	m := newBridgeTestApp(t)
	rec := bridgeCall(t, m, http.MethodPost, "/pair", `{"name":"Chrome","device":"PC"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("pair status = %d: %s", rec.Code, rec.Body)
	}
	var pair struct {
		Data struct {
			ID   int64  `json:"id"`
			Seed string `json:"seed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	if pair.Data.ID == 0 || pair.Data.Seed == "" {
		t.Fatalf("bad pair response: %s", rec.Body)
	}
	headers := signedHeaders(t, m.vault, pair.Data.ID, pair.Data.Seed)
	rec = bridgeCall(t, m, http.MethodPost, "/info", "{}", headers)
	var pendingInfo struct {
		Data struct {
			Caller *core.Extension `json:"caller"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pendingInfo); err != nil {
		t.Fatal(err)
	}
	if pendingInfo.Data.Caller != nil {
		t.Fatalf("pending extension was identified: %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodGet, "/items/list", "", headers)
	if !strings.Contains(rec.Body.String(), string(core.CodeUnknownExtension)) {
		t.Fatalf("pending extension read items: %s", rec.Body)
	}
	if err := m.vault.ApproveExtension(pair.Data.ID, true); err != nil {
		t.Fatal(err)
	}

	rec = bridgeCall(t, m, http.MethodPost, "/info", "{}", headers)
	var info struct {
		Data struct {
			Initialized bool            `json:"initialized"`
			Locked      bool            `json:"locked"`
			Caller      *core.Extension `json:"caller"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if !info.Data.Initialized || info.Data.Locked || info.Data.Caller == nil || info.Data.Caller.Name != "Chrome" {
		t.Fatalf("info = %s", rec.Body)
	}

	rec = bridgeCall(t, m, http.MethodGet, "/items/list", "", headers)
	var list struct {
		Items []struct {
			ID       int64 `json:"id"`
			ItemType int   `json:"item_type"`
			Data     struct {
				Title    string `json:"title"`
				Password string `json:"password"`
			} `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 5 {
		t.Fatalf("items = %d", len(list.Items))
	}
	var loginID int64
	for _, item := range list.Items {
		if item.ItemType == core.ItemTypeLogin {
			loginID = item.ID
			if item.Data.Password != "" {
				t.Fatal("list leaked a password")
			}
		}
	}
	if loginID == 0 {
		t.Fatal("no login item")
	}

	rec = bridgeCall(t, m, http.MethodGet, "/items/"+strconv.FormatInt(loginID, 10)+"/get", "", headers)
	var item struct {
		Item struct {
			Data struct {
				Password string `json:"password"`
			} `json:"data"`
		} `json:"item"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	if item.Item.Data.Password == "" {
		t.Fatal("get did not include the password")
	}

	rec = bridgeCall(t, m, http.MethodPost, "/totps/add", `{"itemId":`+strconv.FormatInt(loginID, 10)+`,"uri":"otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&issuer=Test"}`, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp add = %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodPost, "/totps/get", `{"itemId":`+strconv.FormatInt(loginID, 10)+`}`, headers)
	var code struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &code); err != nil {
		t.Fatal(err)
	}
	if len(code.Data) != 6 {
		t.Fatalf("totp = %q", code.Data)
	}

	create := `{"item":{"item_type":1,"data":{"title":"Created from extension","username":"u","password":"p","websites":["https://example.com"]}}}`
	rec = bridgeCall(t, m, http.MethodPost, "/items/create", create, headers)
	var created struct {
		Item struct {
			ID int64 `json:"id"`
		} `json:"item"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Item.ID == 0 {
		t.Fatalf("create = %s", rec.Body)
	}
	update := `{"item":{"id":` + strconv.FormatInt(created.Item.ID, 10) + `,"item_type":1,"data":{"title":"Updated from extension","username":"u2","password":"p2"}}}`
	rec = bridgeCall(t, m, http.MethodPost, "/items/"+strconv.FormatInt(created.Item.ID, 10)+"/update", update, headers)
	if strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("update = %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodGet, "/items/"+strconv.FormatInt(created.Item.ID, 10)+"/get", "", headers)
	if !strings.Contains(rec.Body.String(), "Updated from extension") {
		t.Fatalf("updated item = %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodPost, "/vault/lock", "{}", headers)
	if !strings.Contains(rec.Body.String(), `"locked":true`) {
		t.Fatalf("lock = %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodGet, "/items/list", "", headers)
	if !strings.Contains(rec.Body.String(), string(core.CodeVaultLocked)) {
		t.Fatalf("locked list = %s", rec.Body)
	}
	rec = bridgeCall(t, m, http.MethodPost, "/vault/unlock", `{"password":"password123"}`, headers)
	if !strings.Contains(rec.Body.String(), `"locked":false`) {
		t.Fatalf("unlock = %s", rec.Body)
	}
}

func TestBridgePasskeyRoundTrip(t *testing.T) {
	m := newBridgeTestApp(t)
	items, err := m.vault.GetItems(m.session.GetKey(10))
	if err != nil || len(items) == 0 {
		t.Fatal(err)
	}
	loginID := items[0].ID
	pair, err := m.vault.SaveExtensionRequest("Chrome", "PC")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.vault.ApproveExtension(pair.ID, true); err != nil {
		t.Fatal(err)
	}
	headers := signedHeaders(t, m.vault, pair.ID, pair.Seed)

	add := `{"itemId":` + strconv.FormatInt(loginID, 10) + `,"origin":"https://example.com","options":{"challenge":"Y2hhbGxlbmdl","rp":{"id":"example.com","name":"Example"},"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},"pubKeyCredParams":[{"alg":-7,"type":"public-key"}]}}`
	rec := bridgeCall(t, m, http.MethodPost, "/passkeys/add", add, headers)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("passkey add = %s", rec.Body)
	}
	var added struct {
		ID       string `json:"id"`
		Response struct {
			PublicKey string `json:"publicKey"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	if added.ID == "" || added.Response.PublicKey == "" {
		t.Fatalf("passkey response = %s", rec.Body)
	}

	login := `{"itemId":` + strconv.FormatInt(loginID, 10) + `,"origin":"https://example.com","options":{"challenge":"Y2hhbGxlbmdl","rpId":"example.com","allowCredentials":[{"id":"` + added.ID + `"}]}}`
	rec = bridgeCall(t, m, http.MethodPost, "/passkeys/login", login, headers)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("passkey login = %s", rec.Body)
	}
	var assertion struct {
		Response struct {
			Signature string `json:"signature"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &assertion); err != nil {
		t.Fatal(err)
	}
	if assertion.Response.Signature == "" {
		t.Fatalf("passkey assertion = %s", rec.Body)
	}
}
