package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// --- Input struct ---
type Input struct {
	Email            string   `json:"email"`
	Network          *string  `json:"network,omitempty"`
	Format           *string  `json:"format,omitempty"`
	Coin             *string  `json:"coin,omitempty"`
	ReferenceID      string   `json:"referenceId"` // required
	RealAmount       *float64 `json:"realAmount,omitempty"`
	CryptoAmount     *float64 `json:"cryptoAmount,omitempty"`
	RealCurrency     *string  `json:"realCurrency,omitempty"`
	MerchantPayoutID *string  `json:"merchantPayoutId,omitempty"`
}

// --- Helpers ---
func createPSD2Digest(messageBody []byte) string {
	sum := sha256.Sum256(messageBody)
	return "SHA-256=" + base64.StdEncoding.EncodeToString(sum[:])
}

func parseECPrivateKeyFromPEM(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM")
	}
	// Try PKCS#8
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if ec, ok := key.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, fmt.Errorf("PKCS#8 key is not ECDSA")
	}
	// Try EC key
	if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return ec, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

// Compute RFC7638 thumbprint for P-256 JWK (crv, kty, x, y)
func jwkThumbprintSHA256(priv *ecdsa.PrivateKey) (string, error) {
	if priv == nil || priv.PublicKey.X == nil || priv.PublicKey.Y == nil {
		return "", fmt.Errorf("invalid ECDSA key")
	}

	// 32-byte big-endian
	x := priv.PublicKey.X.Bytes()
	y := priv.PublicKey.Y.Bytes()
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	copy(xb[32-len(x):], x)
	copy(yb[32-len(y):], y)

	xB64 := base64.RawURLEncoding.EncodeToString(xb)
	yB64 := base64.RawURLEncoding.EncodeToString(yb)

	// Canonical JSON string
	s := `{"crv":"P-256","kty":"EC","x":"` + xB64 + `","y":"` + yB64 + `"}`

	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:]), nil
}

// --- Main action ---
func CreateCryptoWithdrawToken(ctx context.Context, in Input, keyPEM []byte, merchantID, graphqlURL string) error {
	// Basic validation
	if (in.RealAmount == nil && in.CryptoAmount == nil) || (in.RealAmount != nil && in.CryptoAmount != nil) {
		return fmt.Errorf("Provide either realAmount or cryptoAmount (exclusively).")
	}
	if in.RealAmount != nil && (in.RealCurrency == nil || *in.RealCurrency == "") {
		return fmt.Errorf("realCurrency is required when realAmount is provided.")
	}

	// GraphQL mutation
	const query = `
mutation CreateCryptoWithdrawToken(
  $network: String,
  $format: String,
  $coin: String,
  $realAmount: Float,
  $cryptoAmount: Float,
  $realCurrency: String,
  $merchantPayoutId: String,
  $referenceId: String!
) {
  createCryptoWithdrawToken(
    network: $network
    format: $format
    coin: $coin
    realAmount: $realAmount
    cryptoAmount: $cryptoAmount
    realCurrency: $realCurrency
    merchantPayoutId: $merchantPayoutId
    referenceId: $referenceId
  ) {
    payment {
      paymentReference
    }
    challenge
  }
}
`

	variables := map[string]any{
		"network":          in.Network,
		"format":           in.Format,
		"coin":             in.Coin,
		"realAmount":       in.RealAmount,
		"cryptoAmount":     in.CryptoAmount,
		"realCurrency":     in.RealCurrency,
		"merchantPayoutId": in.MerchantPayoutID,
		"referenceId":      in.ReferenceID,
	}

	payload := map[string]any{
		"message_id":   uuid.NewString(),
		"message_type": "query",
		"query":        query,
		"variables":    variables,
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	// Prepare challenge
	privKey, err := parseECPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("parse key: %w", err)
	}
	kid, err := jwkThumbprintSHA256(privKey)
	if err != nil {
		return fmt.Errorf("jwk thumbprint: %w", err)
	}

	challenge := map[string]any{
		"message_id":  uuid.NewString(),
		"merchant_id": merchantID,
		"timestamp":   time.Now().Unix(),
		"digest":      createPSD2Digest(payloadJSON),
	}

	claimsJSON, err := json.Marshal(challenge)
	if err != nil {
		return fmt.Errorf("marshal challenge: %w", err)
	}

	// Build header + sign
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.AlgorithmKey, jwa.ES256)
	_ = hdr.Set(jws.KeyIDKey, kid)

	signed, err := jws.Sign(claimsJSON, jws.WithKey(jwa.ES256, privKey, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		return fmt.Errorf("sign JWS: %w", err)
	}
	bearer := string(signed)

	// Send HTTP POST
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, graphqlURL, bytes.NewReader(payloadJSON))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http post: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var respJSON any
	_ = json.Unmarshal(body, &respJSON)

	// Print output (for debugging)
	messageJSON := map[string]any{
		"data":  respJSON,
		"query": payload,
	}
	out, _ := json.MarshalIndent(messageJSON, "", "  ")
	fmt.Println(string(out))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("non-2xx status: %d", resp.StatusCode)
	}
	return nil
}
func Float64Ptr(v float64) *float64 { return &v }

// --- Example main ---
func main() {
	ctx := context.Background()

	keyPEM := []byte(`-----BEGIN EC PRIVATE KEY-----
	......
-----END EC PRIVATE KEY-----`)

	merchantID := "merchant_id"
	graphqlURL := "https://merchant-staging.blockclear.io/gql"

	in := Input{
		ReferenceID: "ref-123",
		CryptoAmount: Float64Ptr(0.01),
	}

	if err := CreateCryptoWithdrawToken(ctx, in, keyPEM, merchantID, graphqlURL); err != nil {
		fmt.Println("error:", err)
	}
}
