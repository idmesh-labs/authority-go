package idmesh

import (
	"testing"
	"time"
)

func nowUnix() int64 { return time.Now().Unix() }

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("secret12345")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("secret12345", hash) {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword("wrong", hash) {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword("secret12345", "not-a-hash") {
		t.Fatal("malformed hash accepted")
	}
}

func TestTOTPCodeAndVerify(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 {
		t.Fatalf("unexpected secret length %d", len(secret))
	}
	now := nowUnix()
	code, err := TOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 6 {
		t.Fatalf("unexpected code %q", code)
	}
	if !VerifyTOTP(secret, code, 1) {
		t.Fatal("current code rejected")
	}
	if VerifyTOTP(secret, "000000", 1) && code == "000000" {
		t.Fatal("impossible")
	}
	decoded, err := Base32Decode(secret)
	if err != nil || len(decoded) != 20 {
		t.Fatalf("base32 decode failed: %v", err)
	}
	if Base32Encode(decoded) != secret {
		t.Fatal("base32 round trip mismatch")
	}
}

func TestJWE(t *testing.T) {
	pair, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := "idmp_secret-token-for-peer"
	sealed, err := JWEEncrypt(pair.PublicKey, []byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := JWEDecrypt(pair.PrivateKey, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != msg {
		t.Fatalf("got %q", plain)
	}
	other, _ := GenerateEncryptionKey()
	if _, err := JWEDecrypt(other.PrivateKey, sealed); err == nil {
		t.Fatal("wrong key decrypted payload")
	}
	if _, err := JWEEncrypt([]byte("short"), []byte(msg)); err == nil {
		t.Fatal("accepted short recipient key")
	}
}

func TestJWTSignVerify(t *testing.T) {
	pair, err := LoadOrCreateKey(t.TempDir() + "/node.key")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := IssueAccessToken(pair, "idm:s1.corp", "alice@idm:s1.corp", "shop", "n1", "aal1", []string{"pwd"}, 600, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyAccessToken(pair, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "idm:s1.corp" || claims.Sub != "alice@idm:s1.corp" || claims.Aud != "shop" || claims.Nonce != "n1" {
		t.Fatalf("unexpected claims %+v", claims)
	}
	expired, _ := IssueAccessToken(pair, "idm:s1.corp", "alice@idm:s1.corp", "shop", "", "aal1", nil, -10, nil)
	if _, err := VerifyAccessToken(pair, expired); err == nil {
		t.Fatal("expired token accepted")
	}
	other, _ := LoadOrCreateKey(t.TempDir() + "/other.key")
	if _, err := VerifyAccessToken(other, tok); err == nil {
		t.Fatal("wrong key accepted token")
	}
}

func TestPKCEAndConstantTime(t *testing.T) {
	v := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	if PKCEChallenge(v) != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("RFC 7636 vector mismatch: %s", PKCEChallenge(v))
	}
	if !ConstantTimeEquals("abc", "abc") || ConstantTimeEquals("abc", "abd") {
		t.Fatal("constant time comparison broken")
	}
}

func TestRateLimiter(t *testing.T) {
	var r RateLimiter
	for i := 0; i < 3; i++ {
		if !r.Allow("ip", 3, 60) {
			t.Fatal("rejected within limit")
		}
	}
	if r.Allow("ip", 3, 60) {
		t.Fatal("allowed over limit")
	}
	r.Reset()
	if !r.Allow("ip", 3, 60) {
		t.Fatal("reset did not clear window")
	}
}
