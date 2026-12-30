package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/url"
	"strings"
)

const COSEAlgES256 = -7

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

type PasskeyPubKeyCredParam struct {
	Alg  int    `json:"alg"`
	Type string `json:"type,omitempty"`
}

type PasskeyRp struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type PasskeyUser struct {
	ID          string `json:"id,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Name        string `json:"name,omitempty"`
}

type PasskeyOptions struct {
	Attestation        string                   `json:"attestation,omitempty"`
	Challenge          string                   `json:"challenge,omitempty"`
	Timeout            int64                    `json:"timeout,omitempty"`
	AuthenticatorSel   *PasskeyAuthSelection    `json:"authenticatorSelection,omitempty"`
	PubKeyCredParams   []PasskeyPubKeyCredParam `json:"pubKeyCredParams,omitempty"`
	ExcludeCredentials []AllowCredential        `json:"excludeCredentials,omitempty"`
	Rp                 *PasskeyRp               `json:"rp,omitempty"`
	User               *PasskeyUser             `json:"user,omitempty"`
}

type PasskeyAuthSelection struct {
	ResidentKey         string `json:"residentKey,omitempty"`
	UserVerification    string `json:"userVerification,omitempty"`
	AuthenticatorAttach string `json:"authenticatorAttachment,omitempty"`
}

type PasskeyAddRequest struct {
	ItemID  int64           `json:"itemId"`
	Origin  string          `json:"origin"`
	Options *PasskeyOptions `json:"options"`
}

type AllowCredential struct {
	ID         string   `json:"id,omitempty"`
	Type       string   `json:"type,omitempty"`
	Transports []string `json:"transports,omitempty"`
}

type PasskeyGetOptions struct {
	Challenge        string            `json:"challenge,omitempty"`
	RpID             string            `json:"rpId,omitempty"`
	Timeout          int64             `json:"timeout,omitempty"`
	UserVerification string            `json:"userVerification,omitempty"`
	AllowCredentials []AllowCredential `json:"allowCredentials,omitempty"`
}

type PasskeyLoginRequest struct {
	ItemID  int64              `json:"itemId"`
	Origin  string             `json:"origin"`
	Options *PasskeyGetOptions `json:"options"`
}

type PasskeyRegistrationResponse struct {
	ClientDataJSON    string   `json:"clientDataJSON"`
	AuthenticatorData string   `json:"authenticatorData"`
	PublicKey         string   `json:"publicKey"`
	PublicKeyAlg      int      `json:"publicKeyAlgorithm"`
	AttestationObject string   `json:"attestationObject"`
	Transports        []string `json:"transports"`
}

type PasskeyAddResponse struct {
	ID                      string                      `json:"id"`
	RawID                   string                      `json:"rawId"`
	Type                    string                      `json:"type"`
	AuthenticatorAttachment string                      `json:"authenticatorAttachment"`
	Response                PasskeyRegistrationResponse `json:"response"`
	ClientExtensionResults  map[string]string           `json:"clientExtensionResults"`
}

type PasskeyAssertionResponse struct {
	ClientDataJSON    string  `json:"clientDataJSON"`
	AuthenticatorData string  `json:"authenticatorData"`
	Signature         string  `json:"signature"`
	UserHandle        *string `json:"userHandle,omitempty"`
}

type PasskeyLoginResponse struct {
	ID                      string                   `json:"id"`
	RawID                   string                   `json:"rawId"`
	Type                    string                   `json:"type"`
	AuthenticatorAttachment string                   `json:"authenticatorAttachment"`
	Response                PasskeyAssertionResponse `json:"response"`
	ClientExtensionResults  map[string]string        `json:"clientExtensionResults"`
}

type passkeyBuildResult struct {
	Data           PasskeyData
	CredentialID   []byte
	ClientDataJSON []byte
	AuthData       []byte
	Attestation    []byte
	PublicKeySPKI  []byte
	CredentialAlg  int
}

type passkeySignResult struct {
	CredentialID   []byte
	ClientDataJSON []byte
	AuthData       []byte
	SignatureDER   []byte
	UserHandle     []byte
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func BuildPasskey(req *PasskeyAddRequest) (*passkeyBuildResult, error) {
	if req.Options == nil || req.Options.Rp == nil || req.Options.User == nil {
		return nil, BadRequest("Missing passkey options.")
	}
	rpID := strings.TrimSpace(req.Options.Rp.ID)
	if rpID == "" {
		return nil, BadField("Invalid rpId")
	}
	origin := strings.TrimSpace(req.Origin)
	if origin == "" {
		return nil, BadField("Invalid origin")
	}
	if err := validatePasskeyOrigin(origin, rpID); err != nil {
		return nil, err
	}
	if err := requireES256(req.Options.PubKeyCredParams); err != nil {
		return nil, err
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, NewError(CodeBadRequest, "passkey key generation failed: %v", err)
	}
	rawPub := elliptic.Marshal(elliptic.P256(), privateKey.X, privateKey.Y)
	if len(rawPub) != 65 {
		return nil, BadRequest("unexpected P-256 public key length")
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, BadRequest("PKCS#8 export failed: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, BadRequest("SPKI export failed: %v", err)
	}
	credentialID := RandomBytes(16)

	cose := buildCOSEKey(rawPub[1:33], rawPub[33:65])
	authData := buildAuthenticatorData(rpID, credentialID, cose)
	clientJSON, err := buildClientDataJSON("webauthn.create", req.Options.Challenge, origin)
	if err != nil {
		return nil, err
	}

	w := cborWriter{}
	w.writeMapHeader(3)
	w.writeText("fmt")
	w.writeText("none")
	w.writeText("attStmt")
	w.writeMapHeader(0)
	w.writeText("authData")
	w.writeBytes(authData)

	privText := B64(pkcs8)
	return &passkeyBuildResult{
		Data: PasskeyData{
			RelyingPartyID:   rpID,
			RelyingPartyName: req.Options.Rp.Name,
			B64UserID:        req.Options.User.ID,
			Username:         req.Options.User.Name,
			DisplayName:      req.Options.User.DisplayName,
			Alg:              COSEAlgES256,
			B64CredentialID:  B64(credentialID),
			B64PubKey:        B64(rawPub),
			B64PrivKey:       &privText,
			CreatedAt:        NowMillis(),
		},
		CredentialID:   credentialID,
		ClientDataJSON: clientJSON,
		AuthData:       authData,
		Attestation:    w.bytes(),
		PublicKeySPKI:  spki,
		CredentialAlg:  COSEAlgES256,
	}, nil
}

func SignPasskey(item *ItemData, req *PasskeyLoginRequest) (*passkeySignResult, error) {
	if item == nil || item.Login == nil {
		return nil, NotFound("Login item not found.")
	}
	passkey := item.Login.Passkey
	if passkey == nil {
		return nil, NotFound("Login item has no passkey.")
	}
	if req.Options == nil {
		return nil, BadRequest("Missing passkey options.")
	}
	rpID := strings.TrimSpace(req.Options.RpID)
	if rpID == "" {
		return nil, BadField("Invalid rpId")
	}
	origin := strings.TrimSpace(req.Origin)
	if origin == "" {
		return nil, BadField("Invalid origin")
	}
	if err := validatePasskeyOrigin(origin, rpID); err != nil {
		return nil, err
	}
	if !strings.EqualFold(rpID, passkey.RelyingPartyID) {
		return nil, BadRequest("RP id mismatch: stored='%s' requested='%s'", passkey.RelyingPartyID, rpID)
	}

	credentialID, err := B64Decode(passkey.B64CredentialID)
	if err != nil {
		return nil, err
	}
	if len(req.Options.AllowCredentials) > 0 {
		found := false
		for _, candidate := range req.Options.AllowCredentials {
			if candidate.ID == "" {
				continue
			}
			id, err := B64Decode(candidate.ID)
			if err != nil {
				return nil, err
			}
			if string(id) == string(credentialID) {
				found = true
				break
			}
		}
		if !found {
			return nil, NotFound("Stored passkey not listed in allowCredentials.")
		}
	}
	if passkey.B64PrivKey == nil {
		return nil, NotFound("Passkey private key is missing.")
	}
	pkcs8, err := B64Decode(*passkey.B64PrivKey)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, BadRequest("PKCS#8 import failed: %v", err)
	}
	privateKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, BadRequest("Passkey private key is not ECDSA.")
	}

	clientJSON, err := buildClientDataJSON("webauthn.get", req.Options.Challenge, origin)
	if err != nil {
		return nil, err
	}
	authData := buildAssertionAuthenticatorData(rpID)
	digest := sha256.Sum256(append(append([]byte{}, authData...), SHA256(clientJSON)...))
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return nil, BadRequest("passkey signing failed: %v", err)
	}
	var userHandle []byte
	if passkey.B64UserID != "" {
		userHandle, err = B64Decode(passkey.B64UserID)
		if err != nil {
			return nil, err
		}
	}
	return &passkeySignResult{
		CredentialID:   credentialID,
		ClientDataJSON: clientJSON,
		AuthData:       authData,
		SignatureDER:   signature,
		UserHandle:     userHandle,
	}, nil
}

func validatePasskeyOrigin(origin, rpID string) error {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" {
		return BadRequest("Invalid origin: %s", origin)
	}
	host := strings.ToLower(parsed.Hostname())
	rp := strings.ToLower(strings.TrimSpace(rpID))
	if host != rp && !strings.HasSuffix(host, "."+rp) {
		return BadRequest("Origin host '%s' does not match rp.id '%s'.", host, rpID)
	}
	return nil
}

func requireES256(params []PasskeyPubKeyCredParam) error {
	if len(params) == 0 {
		return BadRequest("No pubKeyCredParams.")
	}
	for _, param := range params {
		if param.Alg == COSEAlgES256 {
			return nil
		}
	}
	return BadRequest("RP does not accept ES256.")
}

func buildClientDataJSON(kind, challenge, origin string) ([]byte, error) {
	return json.Marshal(clientData{Type: kind, Challenge: challenge, Origin: origin, CrossOrigin: false})
}

func buildCOSEKey(x, y []byte) []byte {
	w := cborWriter{}
	w.writeMapHeader(5)
	w.writeInt(1)
	w.writeInt(2)
	w.writeInt(3)
	w.writeInt(COSEAlgES256)
	w.writeInt(-1)
	w.writeInt(1)
	w.writeInt(-2)
	w.writeBytes(x)
	w.writeInt(-3)
	w.writeBytes(y)
	return w.bytes()
}

func buildAuthenticatorData(rpID string, credentialID, coseKey []byte) []byte {
	rpHash := SHA256([]byte(rpID))
	out := make([]byte, 0, 32+1+4+16+2+len(credentialID)+len(coseKey))
	out = append(out, rpHash...)
	out = append(out, flagUP|flagUV|flagAT)
	out = append(out, 0, 0, 0, 0)
	out = append(out, make([]byte, 16)...)
	out = append(out, byte(len(credentialID)>>8), byte(len(credentialID)))
	out = append(out, credentialID...)
	out = append(out, coseKey...)
	return out
}

func buildAssertionAuthenticatorData(rpID string) []byte {
	out := make([]byte, 0, 37)
	out = append(out, SHA256([]byte(rpID))...)
	out = append(out, flagUP|flagUV)
	out = append(out, 0, 0, 0, 0)
	return out
}

// cborWriter implements the small definite-length CBOR subset needed by a
// WebAuthn "none" attestation and a COSE ES256 public key.
type cborWriter struct {
	buf []byte
}

func (w *cborWriter) bytes() []byte { return w.buf }

func (w *cborWriter) head(major byte, value uint64) {
	switch {
	case value < 24:
		w.buf = append(w.buf, major<<5|byte(value))
	case value < 1<<8:
		w.buf = append(w.buf, major<<5|24, byte(value))
	case value < 1<<16:
		w.buf = append(w.buf, major<<5|25, byte(value>>8), byte(value))
	case value < 1<<32:
		w.buf = append(w.buf, major<<5|26, byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	default:
		w.buf = append(w.buf, major<<5|27, byte(value>>56), byte(value>>48), byte(value>>40), byte(value>>32), byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

func (w *cborWriter) writeMapHeader(size int) { w.head(5, uint64(size)) }

func (w *cborWriter) writeText(value string) {
	w.head(3, uint64(len(value)))
	w.buf = append(w.buf, value...)
}

func (w *cborWriter) writeBytes(value []byte) {
	w.head(2, uint64(len(value)))
	w.buf = append(w.buf, value...)
}

func (w *cborWriter) writeInt(value int) {
	if value >= 0 {
		w.head(0, uint64(value))
	} else {
		w.head(1, uint64(-1-value))
	}
}
