package core

import (
	"encoding/json"
	"strconv"
	"sync"
)

const PasswordMinLength = 8

type Vault struct {
	DB     *DB
	mu     sync.RWMutex
	config *VaultConfig
}

func OpenVault(path string) (*Vault, error) {
	db, err := OpenDB(path)
	if err != nil {
		return nil, err
	}
	config, err := db.QueryVaultConfig()
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Vault{DB: db, config: config}, nil
}

func (v *Vault) Close() error { return v.DB.Close() }

func (v *Vault) IsInitialized() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.config != nil
}

func (v *Vault) GetSetting(key, fallback string) string {
	value, ok, err := v.DB.GetSetting(key)
	if err != nil || !ok {
		return fallback
	}
	return value
}

func (v *Vault) GetSettingInt(key string, fallback int64) int64 {
	value, err := strconv.ParseInt(v.GetSetting(key, strconv.FormatInt(fallback, 10)), 10, 64)
	if err != nil {
		return fallback
	}
	return value
}

func (v *Vault) SetSetting(key, value string) error { return v.DB.SetSetting(key, value) }

func (v *Vault) SetSettingInt(key string, value int64) error {
	return v.SetSetting(key, strconv.FormatInt(value, 10))
}

func (v *Vault) DataVersion() int { return v.DB.QueryDataVersion() }

func (v *Vault) InitVault(password string) ([]byte, error) {
	if v.IsInitialized() {
		return nil, BadRequest("Vault already initialized.")
	}
	dek := GenerateKey()
	if err := v.encryptDEK(password, dek); err != nil {
		return nil, err
	}
	return dek, nil
}

func (v *Vault) encryptDEK(password string, dek []byte) error {
	salt := GenerateSalt()
	pbeKey := DerivePBEKey(password, salt, PBEIterations)
	iv := GenerateIV()
	encrypted, err := Encrypt(dek, pbeKey, iv)
	if err != nil {
		return err
	}
	config := &VaultConfig{
		ID: 1, PBEIterations: PBEIterations,
		B64PBESalt: B64(salt), B64EncryptedDEK: B64(encrypted), B64EncryptedDEKIV: B64(iv),
	}
	if err := v.DB.ReplaceVaultConfig(config); err != nil {
		return err
	}
	v.mu.Lock()
	v.config = config
	v.mu.Unlock()
	return nil
}

func (v *Vault) Unlock(password string) ([]byte, bool, error) {
	v.mu.RLock()
	config := v.config
	v.mu.RUnlock()
	if config == nil {
		return nil, false, BadRequest("Vault not initialized.")
	}
	salt, err := B64Decode(config.B64PBESalt)
	if err != nil {
		return nil, false, err
	}
	pbeKey := DerivePBEKey(password, salt, config.PBEIterations)
	encrypted, err := B64Decode(config.B64EncryptedDEK)
	if err != nil {
		return nil, false, err
	}
	iv, err := B64Decode(config.B64EncryptedDEKIV)
	if err != nil {
		return nil, false, err
	}
	dek, err := Decrypt(encrypted, pbeKey, iv)
	if err != nil {
		if vaultErr, ok := err.(*VaultError); ok && vaultErr.Code == CodeBadPassword {
			return nil, false, nil
		}
		return nil, false, err
	}
	if len(dek) != AESKeySize {
		return nil, false, nil
	}
	return dek, true, nil
}

func (v *Vault) ChangeMasterPassword(oldPassword, newPassword string) (bool, error) {
	if !v.IsInitialized() {
		return false, BadRequest("Vault not initialized.")
	}
	dek, ok, err := v.Unlock(oldPassword)
	if err != nil || !ok {
		return false, err
	}
	if err := v.encryptDEK(newPassword, dek); err != nil {
		return false, err
	}
	return true, nil
}

func (v *Vault) ResetMasterPassword(newPassword string, dek []byte) error {
	if !v.IsInitialized() {
		return BadRequest("Vault not initialized.")
	}
	return v.encryptDEK(newPassword, dek)
}

func (v *Vault) GetItem(key []byte, id int64) (*ItemData, error) {
	stored, err := v.DB.GetItem(id)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, NotFound("Item not found: %d", id)
	}
	return decryptItem(key, stored)
}

func (v *Vault) GetItems(key []byte) ([]*ItemData, error) { return v.getItems(key, 0) }

func (v *Vault) GetItemsByType(key []byte, itemType int) ([]*ItemData, error) {
	return v.getItems(key, itemType)
}

func (v *Vault) getItems(key []byte, itemType int) ([]*ItemData, error) {
	stored, err := v.DB.GetItems(itemType)
	if err != nil {
		return nil, err
	}
	out := make([]*ItemData, 0, len(stored))
	for _, item := range stored {
		decrypted, err := decryptItem(key, item)
		if err != nil {
			return nil, err
		}
		out = append(out, decrypted)
	}
	return out, nil
}

func (v *Vault) CreateItem(key []byte, data *ItemData) (*ItemData, error) {
	if field := data.Check(); field != "" {
		return nil, BadField("Invalid field: %s", field)
	}
	item := &StoredItem{
		ID: NextID(), ItemType: data.ItemType, UpdatedAt: NowMillis(),
	}
	if err := encryptFields(key, item, data); err != nil {
		return nil, err
	}
	if err := v.DB.InsertItem(item); err != nil {
		return nil, err
	}
	if err := v.DB.IncDataVersion(); err != nil {
		return nil, err
	}
	return decryptItem(key, item)
}

func (v *Vault) UpdateItem(key []byte, data *ItemData) (*ItemData, error) {
	if field := data.Check(); field != "" {
		return nil, BadField("Invalid field: %s", field)
	}
	existing, err := v.DB.GetItem(data.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, NotFound("Item not found: %d", data.ID)
	}
	if existing.ItemType != data.ItemType {
		return nil, BadField("Item type not match: %d", data.ItemType)
	}
	existing.UpdatedAt = NowMillis()
	if err := encryptFields(key, existing, data); err != nil {
		return nil, err
	}
	if err := v.DB.SaveItemUpdate(existing); err != nil {
		return nil, err
	}
	return decryptItem(key, existing)
}

func (v *Vault) DeleteItem(key []byte, id int64) (*ItemData, error) {
	item, err := v.DB.GetItem(id)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, NotFound("Item not found: %d", id)
	}
	if !item.Deleted {
		item.Deleted = true
		item.UpdatedAt = NowMillis()
		if err := v.DB.SetItemFlags(id, true, item.UpdatedAt); err != nil {
			return nil, err
		}
		if err := v.DB.IncDataVersion(); err != nil {
			return nil, err
		}
	}
	return decryptItem(key, item)
}

func (v *Vault) RestoreItem(key []byte, id int64) (*ItemData, error) {
	item, err := v.DB.GetItem(id)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, NotFound("Item not found: %d", id)
	}
	if item.Deleted {
		item.Deleted = false
		item.UpdatedAt = NowMillis()
		if err := v.DB.SetItemFlags(id, false, item.UpdatedAt); err != nil {
			return nil, err
		}
		if err := v.DB.IncDataVersion(); err != nil {
			return nil, err
		}
	}
	return decryptItem(key, item)
}

func (v *Vault) SetFavorite(id int64, favorite bool) error {
	return v.DB.SetFavorite(id, favorite)
}

func (v *Vault) InsertSampleData(key []byte) error {
	samples := []*ItemData{
		NewLogin(LoginFields{Title: "MyPassword", Username: "example@puppylab.org", Password: "my-password-for-test-1", Websites: []string{"https://mypassword.puppylab.org/login.html"}}),
		NewLogin(LoginFields{Title: "MyPassword", Username: "test@puppylab.org", Password: "my-password-for-test-2", Websites: []string{"https://mypassword.puppylab.org/login.html"}}),
		NewNote(NoteFields{Title: "Wi-Fi Password", Content: "SSID: Home-5G\nPassword: 12345678"}),
		NewNote(NoteFields{Title: "Software License", Content: "MyPassword is a free, open source desktop password manager.\nSource: https://github.com/michaelliao/mypassword\nLicense: GPLv3"}),
		NewIdentity(IdentityFields{Name: "Simpson", Email: "ChunkyLover53@aol.com", PassportNumber: "E-1234567890", IdentityNumber: "ID-1234567890", Mobiles: []string{"+1 123456789"}, Address: "742 Evergreen Terrace, Springfield", ZipCode: "58008", Memo: "an overweight, lazy, and often ignorant, yet deeply devoted man."}),
	}
	for _, sample := range samples {
		if _, err := v.CreateItem(key, sample); err != nil {
			return err
		}
	}
	return nil
}

func encryptFields(key []byte, item *StoredItem, data *ItemData) error {
	plain, err := data.FieldsJSON()
	if err != nil {
		return err
	}
	iv := GenerateIV()
	encrypted, err := Encrypt(plain, key, iv)
	if err != nil {
		return err
	}
	item.B64Data = B64(encrypted)
	item.B64DataIV = B64(iv)
	return nil
}

func decryptItem(key []byte, stored *StoredItem) (*ItemData, error) {
	encrypted, err := B64Decode(stored.B64Data)
	if err != nil {
		return nil, err
	}
	iv, err := B64Decode(stored.B64DataIV)
	if err != nil {
		return nil, err
	}
	plain, err := Decrypt(encrypted, key, iv)
	if err != nil {
		return nil, err
	}
	data, err := FromFieldsJSON(stored.ItemType, plain)
	if err != nil {
		return nil, err
	}
	data.ID, data.Favorite, data.Deleted, data.UpdatedAt = stored.ID, stored.Favorite, stored.Deleted, stored.UpdatedAt
	return data, nil
}

// EncodeItem is a convenience for callers that need the wire shape.
func EncodeItem(data *ItemData) ([]byte, error) { return json.Marshal(data) }
