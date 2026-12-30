package core

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const (
	ItemTypeLogin    = 1
	ItemTypeNote     = 2
	ItemTypeIdentity = 3
)

type PasskeyData struct {
	RelyingPartyID   string  `json:"relyingPartyId"`
	RelyingPartyName string  `json:"relyingPartyName"`
	B64UserID        string  `json:"b64UserId"`
	Username         string  `json:"username"`
	DisplayName      string  `json:"displayName"`
	Alg              int     `json:"alg"`
	B64CredentialID  string  `json:"b64CredentialId"`
	B64PubKey        string  `json:"b64PubKey"`
	B64PrivKey       *string `json:"b64PrivKey,omitempty"`
	CreatedAt        int64   `json:"createdAt"`
}

type TotpData struct {
	Secret    *string `json:"secret,omitempty"`
	Issuer    *string `json:"issuer,omitempty"`
	Username  *string `json:"username,omitempty"`
	Algorithm *string `json:"algorithm,omitempty"`
	Digits    int     `json:"digits"`
	Period    int     `json:"period"`
}

func DefaultTotp() TotpData {
	algorithm := "SHA1"
	return TotpData{Algorithm: &algorithm, Digits: 6, Period: 30}
}

func (t *TotpData) UnmarshalJSON(data []byte) error {
	type alias TotpData
	value := alias(DefaultTotp())
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if value.Digits <= 0 {
		value.Digits = 6
	}
	if value.Period <= 0 {
		value.Period = 30
	}
	if value.Algorithm == nil || strings.TrimSpace(*value.Algorithm) == "" {
		algorithm := "SHA1"
		value.Algorithm = &algorithm
	}
	*t = TotpData(value)
	return nil
}

type LoginFields struct {
	Title    string       `json:"title"`
	Username string       `json:"username"`
	Password string       `json:"password"`
	Passkey  *PasskeyData `json:"passkey,omitempty"`
	Totp     *TotpData    `json:"totp,omitempty"`
	Websites []string     `json:"websites,omitempty"`
	GA       string       `json:"ga,omitempty"`
	Memo     string       `json:"memo,omitempty"`
}

type NoteFields struct {
	Title   string `json:"title"`
	Content string `json:"content"`
}

type IdentityFields struct {
	Name           string   `json:"name"`
	Email          string   `json:"email"`
	PassportNumber string   `json:"passport_number"`
	IdentityNumber string   `json:"identity_number"`
	TaxNumber      string   `json:"tax_number"`
	Mobiles        []string `json:"mobiles,omitempty"`
	Telephones     []string `json:"telephones,omitempty"`
	Address        string   `json:"address"`
	ZipCode        string   `json:"zip_code"`
	Memo           string   `json:"memo,omitempty"`
}

// ItemData is one decrypted vault item. Exactly one of Login, Note or Identity
// is set according to ItemType.
type ItemData struct {
	ID        int64
	Favorite  bool
	Deleted   bool
	UpdatedAt int64
	ItemType  int
	Login     *LoginFields
	Note      *NoteFields
	Identity  *IdentityFields
}

func NewLogin(f LoginFields) *ItemData { return &ItemData{ItemType: ItemTypeLogin, Login: &f} }
func NewNote(f NoteFields) *ItemData   { return &ItemData{ItemType: ItemTypeNote, Note: &f} }
func NewIdentity(f IdentityFields) *ItemData {
	return &ItemData{ItemType: ItemTypeIdentity, Identity: &f}
}

func (d *ItemData) FieldsJSON() ([]byte, error) {
	switch d.ItemType {
	case ItemTypeLogin:
		return json.Marshal(d.Login)
	case ItemTypeNote:
		return json.Marshal(d.Note)
	case ItemTypeIdentity:
		return json.Marshal(d.Identity)
	default:
		return nil, BadField("Invalid item type: %d", d.ItemType)
	}
}

func FromFieldsJSON(itemType int, raw []byte) (*ItemData, error) {
	item := &ItemData{ItemType: itemType}
	switch itemType {
	case ItemTypeLogin:
		item.Login = &LoginFields{}
		if err := json.Unmarshal(raw, item.Login); err != nil {
			return nil, BadRequest("invalid JSON: %v", err)
		}
	case ItemTypeNote:
		item.Note = &NoteFields{}
		if err := json.Unmarshal(raw, item.Note); err != nil {
			return nil, BadRequest("invalid JSON: %v", err)
		}
	case ItemTypeIdentity:
		item.Identity = &IdentityFields{}
		if err := json.Unmarshal(raw, item.Identity); err != nil {
			return nil, BadRequest("invalid JSON: %v", err)
		}
	default:
		return nil, BadField("Invalid item type: %d", itemType)
	}
	return item, nil
}

func (d *ItemData) Check() string {
	switch d.ItemType {
	case ItemTypeLogin:
		if strings.TrimSpace(d.Login.Title) == "" {
			return "title"
		}
	case ItemTypeNote:
		if strings.TrimSpace(d.Note.Title) == "" {
			return "title"
		}
	case ItemTypeIdentity:
		if strings.TrimSpace(d.Identity.Name) == "" {
			return "name"
		}
	default:
		return "item_type"
	}
	return ""
}

func (d *ItemData) Title() string {
	switch d.ItemType {
	case ItemTypeLogin:
		return strings.TrimSpace(d.Login.Title)
	case ItemTypeNote:
		return strings.TrimSpace(d.Note.Title)
	case ItemTypeIdentity:
		return strings.TrimSpace(d.Identity.Name)
	}
	return ""
}

func (d *ItemData) Subtitle() string {
	switch d.ItemType {
	case ItemTypeLogin:
		return strings.TrimSpace(d.Login.Username)
	case ItemTypeNote:
		text := d.Note.Content
		if pos := strings.IndexByte(text, '\n'); pos >= 0 {
			if pos > 0 {
				text = text[:pos]
			}
		} else if utf8.RuneCountInString(text) > 20 {
			text = string([]rune(text)[:20])
		}
		return strings.TrimSpace(text)
	case ItemTypeIdentity:
		if len(d.Identity.Mobiles) > 0 {
			return strings.TrimSpace(d.Identity.Mobiles[0])
		}
		if len(d.Identity.Telephones) > 0 {
			return strings.TrimSpace(d.Identity.Telephones[0])
		}
		return strings.TrimSpace(d.Identity.Email)
	}
	return ""
}

func (d *ItemData) Clone() *ItemData {
	cp := *d
	if d.Login != nil {
		login := *d.Login
		login.Websites = append([]string(nil), d.Login.Websites...)
		if d.Login.Passkey != nil {
			passkey := *d.Login.Passkey
			if d.Login.Passkey.B64PrivKey != nil {
				value := *d.Login.Passkey.B64PrivKey
				passkey.B64PrivKey = &value
			}
			login.Passkey = &passkey
		}
		if d.Login.Totp != nil {
			totp := *d.Login.Totp
			login.Totp = &totp
		}
		cp.Login = &login
	}
	if d.Note != nil {
		note := *d.Note
		cp.Note = &note
	}
	if d.Identity != nil {
		identity := *d.Identity
		identity.Mobiles = append([]string(nil), d.Identity.Mobiles...)
		identity.Telephones = append([]string(nil), d.Identity.Telephones...)
		cp.Identity = &identity
	}
	return &cp
}

// StripSecrets removes credentials that must not be sent to the browser
// extension. The private key and TOTP secret are never exposed.
func (d *ItemData) StripSecrets(keepPassword bool) {
	if d.Login == nil {
		return
	}
	if !keepPassword {
		d.Login.Password = ""
	}
	if d.Login.Passkey != nil {
		d.Login.Passkey.B64PrivKey = nil
	}
	if d.Login.Totp != nil {
		d.Login.Totp.Secret = nil
	}
}

func (d *ItemData) UnmarshalJSON(raw []byte) error {
	var envelope struct {
		ID        int64           `json:"id"`
		Favorite  bool            `json:"favorite"`
		Deleted   bool            `json:"deleted"`
		UpdatedAt int64           `json:"updated_at"`
		ItemType  int             `json:"item_type"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return BadRequest("invalid JSON: %v", err)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return BadField("Missing fields.")
	}
	item, err := FromFieldsJSON(envelope.ItemType, envelope.Data)
	if err != nil {
		return err
	}
	item.ID = envelope.ID
	item.Favorite = envelope.Favorite
	item.Deleted = envelope.Deleted
	item.UpdatedAt = envelope.UpdatedAt
	*d = *item
	return nil
}

func (d *ItemData) MarshalJSON() ([]byte, error) {
	var data any
	switch d.ItemType {
	case ItemTypeLogin:
		data = d.Login
	case ItemTypeNote:
		data = d.Note
	case ItemTypeIdentity:
		data = d.Identity
	default:
		return nil, BadField("Invalid item type: %d", d.ItemType)
	}
	return json.Marshal(struct {
		ID        int64 `json:"id"`
		Favorite  bool  `json:"favorite"`
		Deleted   bool  `json:"deleted"`
		UpdatedAt int64 `json:"updated_at"`
		ItemType  int   `json:"item_type"`
		Data      any   `json:"data"`
	}{d.ID, d.Favorite, d.Deleted, d.UpdatedAt, d.ItemType, data})
}
