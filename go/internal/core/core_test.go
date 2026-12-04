package core

import (
	"path/filepath"
	"testing"
)

func TestCryptoSReferenceVectors(t *testing.T) {
	salt := []byte("32byte-salt-01234567890123456789")
	key := DerivePBEKey("HelloMyPassword", salt, 1000)
	if got, want := B64(key), "tIN93XrCsToiIhqiV6egL57-mB4Eg6aiMsShYFYRmeA"; got != want {
		t.Fatalf("PBKDF2 = %s, want %s", got, want)
	}
	key = []byte("32byte-skey-01234567890123456789")
	iv := []byte("12byte-iv-xx")
	cdata, err := Encrypt([]byte("Hello MyPassword!"), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := B64(cdata), "2WxvtMZ1RYliSGQ71IklDjmWkqvil25zk7Wp_-tv6M7O"; got != want {
		t.Fatalf("AES-GCM = %s, want %s", got, want)
	}
	plain, err := Decrypt(cdata, key, iv)
	if err != nil || string(plain) != "Hello MyPassword!" {
		t.Fatalf("decrypt = %q, %v", plain, err)
	}
}

func TestTOTPVectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	algorithm := "SHA1"
	data := &TotpData{Secret: &secret, Algorithm: &algorithm, Digits: 8, Period: 30}
	for _, test := range []struct {
		at   int64
		want string
	}{{59, "94287082"}, {1111111109, "07081804"}} {
		got, err := GetTOTPAt(data, test.at)
		if err != nil || got != test.want {
			t.Fatalf("TOTP(%d) = %s, %v; want %s", test.at, got, err, test.want)
		}
	}
}

func TestPasswordGeneration(t *testing.T) {
	for i := 0; i < 20; i++ {
		value, err := GeneratePassword(20, StyleAlphabetNumberSymbol)
		if err != nil {
			t.Fatal(err)
		}
		if len(value) != 20 {
			t.Fatalf("length = %d", len(value))
		}
	}
	if _, err := GeneratePassword(3, StyleAlphabet); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestVaultLifecycleAndItemCRUD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	vault, err := OpenVault(path)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if vault.IsInitialized() {
		t.Fatal("new vault is initialized")
	}
	key, err := vault.InitVault("password")
	if err != nil {
		t.Fatal(err)
	}
	if !vault.IsInitialized() {
		t.Fatal("vault not initialized")
	}
	if _, err := vault.InitVault("password"); err == nil {
		t.Fatal("second init accepted")
	}
	got, ok, err := vault.Unlock("password")
	if err != nil || !ok || string(got) != string(key) {
		t.Fatalf("unlock = %v, %v, %v", got, ok, err)
	}
	if _, ok, err := vault.Unlock("wrong"); err != nil || ok {
		t.Fatalf("wrong password accepted: %v %v", ok, err)
	}

	created, err := vault.CreateItem(key, NewLogin(LoginFields{Title: "GitHub", Username: "alice", Password: "s3cret"}))
	if err != nil {
		t.Fatal(err)
	}
	if created.Title() != "GitHub" || created.ID == 0 {
		t.Fatalf("created = %+v", created)
	}
	created.Login.Title = "GitLab"
	updated, err := vault.UpdateItem(key, created)
	if err != nil || updated.Title() != "GitLab" {
		t.Fatalf("update = %+v, %v", updated, err)
	}
	if deleted, err := vault.DeleteItem(key, created.ID); err != nil || !deleted.Deleted {
		t.Fatalf("delete = %+v, %v", deleted, err)
	}
	if restored, err := vault.RestoreItem(key, created.ID); err != nil || restored.Deleted {
		t.Fatalf("restore = %+v, %v", restored, err)
	}
	items, err := vault.GetItems(key)
	if err != nil || len(items) != 1 {
		t.Fatalf("items = %d, %v", len(items), err)
	}
	if err := vault.SetSetting("theme", "dark"); err != nil {
		t.Fatal(err)
	}
	if got := vault.GetSetting("theme", "light"); got != "dark" {
		t.Fatalf("setting = %s", got)
	}

	vault.Close()
	reopened, err := OpenVault(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	key2, ok, err := reopened.Unlock("password")
	if err != nil || !ok || string(key2) != string(key) {
		t.Fatalf("reopen unlock = %v %v %v", key2, ok, err)
	}
	if _, ok, _ := reopened.Unlock("new-password"); ok {
		t.Fatal("unexpected new password")
	}
	if changed, err := reopened.ChangeMasterPassword("password", "new-password"); err != nil || !changed {
		t.Fatalf("change = %v %v", changed, err)
	}
	if _, ok, _ := reopened.Unlock("new-password"); !ok {
		t.Fatal("new password does not unlock")
	}
}
