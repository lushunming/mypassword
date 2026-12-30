package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Extension is the caller identity returned inside /info responses.
type Extension struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Device string `json:"device"`
}

// ExtensionConfig is one row of the ExtensionConfig table.
type ExtensionConfig struct {
	ID      int64
	Approve bool
	Seed    string
	Name    string
	Device  string
}

func (v *Vault) GetExtension(id int64) (*ExtensionConfig, error) {
	return v.DB.GetExtension(id)
}

func (v *Vault) GetExtensions() ([]*ExtensionConfig, error) {
	return v.DB.GetExtensions()
}

// SaveExtensionRequest stores an unapproved pairing request. The browser gets
// the generated seed immediately, but every signed call stays rejected until
// the desktop user approves the request.
func (v *Vault) SaveExtensionRequest(name, device string) (*ExtensionConfig, error) {
	name = strings.TrimSpace(name)
	device = strings.TrimSpace(device)
	if name == "" {
		return nil, BadField("Invalid name")
	}
	if device == "" {
		return nil, BadField("Invalid device")
	}
	seed, err := GeneratePassword(16, StyleAlphabetNumber)
	if err != nil {
		return nil, err
	}
	config := &ExtensionConfig{
		ID:      NextID(),
		Approve: false,
		Seed:    seed,
		Name:    name,
		Device:  device,
	}
	if err := v.DB.InsertExtension(config); err != nil {
		return nil, err
	}
	return config, nil
}

func (v *Vault) ApproveExtension(id int64, approve bool) error {
	config, err := v.DB.GetExtension(id)
	if err != nil {
		return err
	}
	if config == nil {
		return NotFound("Extension request not found.")
	}
	if approve {
		return v.DB.SetExtensionApprove(id, true)
	}
	return v.DB.DeleteExtension(id)
}

// ValidateExtension checks the X-Extension-* signature used by the browser
// extension: lowercase hex HMAC-SHA256(timestamp, seed), valid for 30 seconds.
func (v *Vault) ValidateExtension(idText, timestampText, signature string) *Extension {
	id, err := strconv.ParseInt(strings.TrimSpace(idText), 10, 64)
	if err != nil {
		return nil
	}
	timestamp, err := strconv.ParseInt(strings.TrimSpace(timestampText), 10, 64)
	if err != nil {
		return nil
	}
	now := time.Now().UnixMilli()
	if diff := timestamp - now; diff > 30_000 || diff < -30_000 {
		return nil
	}
	config, err := v.DB.GetExtension(id)
	if err != nil || config == nil || !config.Approve {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(config.Seed))
	mac.Write([]byte(timestampText))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(signature))), []byte(expected)) != 1 {
		return nil
	}
	return &Extension{ID: config.ID, Name: config.Name, Device: config.Device}
}
