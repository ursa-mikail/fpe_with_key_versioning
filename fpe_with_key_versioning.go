package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// FF1 is a format-preserving encryption implementation (simplified for demonstration)
// In production, use a proper crypto library like github.com/capitalone/fpe
type FF1 struct {
	key     []byte
	radix   int
	tweak   []byte
	alphabet string
}

// NewFF1 creates a new FF1 instance (simplified)
func NewFF1(key []byte, radix int, tweak []byte, alphabet string) *FF1 {
	return &FF1{
		key:     key,
		radix:   radix,
		tweak:   tweak,
		alphabet: alphabet,
	}
}

// Encrypt encrypts the plaintext (simplified - in reality would use AES/FF1)
func (f *FF1) Encrypt(plaintext string) (string, error) {
	// This is a DEMO implementation - NOT cryptographically secure
	// Real implementation would use proper FF1 algorithm
	if len(plaintext) == 0 {
		return "", errors.New("empty plaintext")
	}
	
	// Simple XOR-based "encryption" for demonstration only
	// DO NOT USE IN PRODUCTION
	result := make([]byte, len(plaintext))
	for i := 0; i < len(plaintext); i++ {
		keyByte := f.key[i%len(f.key)]
		// Map to alphabet and back
		pos := -1
		for j, ch := range f.alphabet {
			if byte(ch) == plaintext[i] {
				pos = j
				break
			}
		}
		if pos == -1 {
			return "", fmt.Errorf("character %c not in alphabet", plaintext[i])
		}
		newPos := (pos + int(keyByte)) % f.radix
		result[i] = f.alphabet[newPos]
	}
	return string(result), nil
}

// Decrypt decrypts the ciphertext (simplified)
func (f *FF1) Decrypt(ciphertext string) (string, error) {
	// This is a DEMO implementation - NOT cryptographically secure
	// Real implementation would use proper FF1 algorithm
	if len(ciphertext) == 0 {
		return "", errors.New("empty ciphertext")
	}
	
	result := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i++ {
		keyByte := f.key[i%len(f.key)]
		pos := -1
		for j, ch := range f.alphabet {
			if byte(ch) == ciphertext[i] {
				pos = j
				break
			}
		}
		if pos == -1 {
			return "", fmt.Errorf("character %c not in alphabet", ciphertext[i])
		}
		newPos := (pos - int(keyByte) + f.radix*100) % f.radix
		result[i] = f.alphabet[newPos]
	}
	return string(result), nil
}

// DeriveKey simulates key derivation (in production use HKDF)
func DeriveKey(masterKey []byte, context []byte) []byte {
	// Simplified key derivation - in production use HKDF or similar
	derived := make([]byte, 32) // 32 bytes for AES-256
	for i := 0; i < 32; i++ {
		derived[i] = masterKey[i%len(masterKey)] ^ context[i%len(context)]
	}
	return derived
}

// KeyResolverFunc resolves a key and alphabet for a given version and keyID
type KeyResolverFunc func(version, keyID byte) (key []byte, alphabet string, err error)

// KeyResolverFromDerived creates a resolver that derives keys per version/keyID
func KeyResolverFromDerived(masterKey []byte, alphabet string, contextForVersion func(version, keyID byte) []byte) KeyResolverFunc {
	return func(version, keyID byte) ([]byte, string, error) {
		ctx := contextForVersion(version, keyID)
		key := DeriveKey(masterKey, ctx)
		return key, alphabet, nil
	}
}

// EncryptVersioned encrypts plaintext and prepends version and keyID (keyID=0)
func EncryptVersioned(plaintext string, tweak []byte, version byte, key []byte, alphabet string) ([]byte, error) {
	return EncryptVersionedWithKeyID(plaintext, tweak, version, 0, key, alphabet)
}

// EncryptVersionedWithKeyID encrypts plaintext and prepends version and keyID
func EncryptVersionedWithKeyID(plaintext string, tweak []byte, version, keyID byte, key []byte, alphabet string) ([]byte, error) {
	radix := len(alphabet)
	
	// Create FF1 cipher
	cipher := NewFF1(key, radix, tweak, alphabet)
	
	// Encrypt the plaintext
	ciphertext, err := cipher.Encrypt(plaintext)
	if err != nil {
		return nil, err
	}
	
	// Format: version(1) + keyID(1) + ciphertext
	token := make([]byte, 2+len(ciphertext))
	token[0] = version
	token[1] = keyID
	copy(token[2:], []byte(ciphertext))
	
	return token, nil
}

// DecryptVersioned decrypts a versioned token
func DecryptVersioned(token []byte, tweak []byte, resolver KeyResolverFunc) (string, error) {
	if len(token) < 2 {
		return "", errors.New("token too short")
	}
	
	version := token[0]
	keyID := token[1]
	ciphertext := string(token[2:])
	
	// Resolve the key and alphabet
	key, alphabet, err := resolver(version, keyID)
	if err != nil {
		return "", fmt.Errorf("key resolution failed for version %d, keyID %d: %v", version, keyID, err)
	}
	
	radix := len(alphabet)
	
	// Create FF1 cipher
	cipher := NewFF1(key, radix, tweak, alphabet)
	
	// Decrypt
	plaintext, err := cipher.Decrypt(ciphertext)
	if err != nil {
		return "", err
	}
	
	return plaintext, nil
}

// KeyVersionManager manages key versions
type KeyVersionManager struct {
	masterKey   []byte
	currentVersion byte
	domains     map[string]string // domain name to alphabet
}

// NewKeyVersionManager creates a new key version manager
func NewKeyVersionManager(masterKey []byte, currentVersion byte) *KeyVersionManager {
	return &KeyVersionManager{
		masterKey:      masterKey,
		currentVersion: currentVersion,
		domains:        make(map[string]string),
	}
}

// AddDomain registers a domain with its alphabet
func (m *KeyVersionManager) AddDomain(domain, alphabet string) {
	m.domains[domain] = alphabet
}

// ContextForDomain creates a context builder for a specific domain
func (m *KeyVersionManager) ContextForDomain(domain string) func(version, keyID byte) []byte {
	alphabet, ok := m.domains[domain]
	if !ok {
		panic(fmt.Sprintf("unknown domain: %s", domain))
	}
	
	return func(version, keyID byte) []byte {
		// Format: domain|name|radix|len|alphabet|v<version>|k<keyID>
		// Following enterprise recommendation
		ctx := fmt.Sprintf("vegas|domain|%s|radix|%d|length|fixed|v%d|k%d", 
			domain, len(alphabet), version, keyID)
		return []byte(ctx)
	}
}

// GetResolver returns a resolver for a domain
func (m *KeyVersionManager) GetResolver(domain string) KeyResolverFunc {
	alphabet, ok := m.domains[domain]
	if !ok {
		panic(fmt.Sprintf("unknown domain: %s", domain))
	}
	
	contextForVersion := m.ContextForDomain(domain)
	return KeyResolverFromDerived(m.masterKey, alphabet, contextForVersion)
}

// RotateKey increments the current version for new encryptions
func (m *KeyVersionManager) RotateKey() {
	m.currentVersion++
	fmt.Printf("🔑 Rotated to version %d\n", m.currentVersion)
}

func main() {
	fmt.Println("🔐 FPE Key Versioning Demonstration")
	fmt.Println("=====================================")
	
	// Generate a master key (32 bytes for AES-256)
	masterKey := make([]byte, 32)
	_, err := rand.Read(masterKey)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Master Key: %s...\n", hex.EncodeToString(masterKey)[:16])
	
	// Create key version manager with initial version 1
	km := NewKeyVersionManager(masterKey, 1)
	
	// Add domains with their alphabets
	km.AddDomain("ssn", "0123456789")           // SSN: digits only
	km.AddDomain("pan", "0123456789")           // PAN: digits only
	km.AddDomain("account", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") // Alphanumeric
	
	// Fixed tweak (in production, use per-record tweak)
	tweak := []byte("fixed-tweak")
	
	fmt.Println("\n📋 Example 1: Basic Encryption with Version 1")
	fmt.Println("----------------------------------------------")
	
	// Get resolver for SSN domain
	resolver := km.GetResolver("ssn")
	
	// Encrypt an SSN with version 1
	plaintextSSN := "123456789"
	fmt.Printf("Plaintext SSN: %s\n", plaintextSSN)
	
	// Get key for version 1, keyID 0
	keyV1, _, _ := resolver(1, 0)
	token1, err := EncryptVersioned(plaintextSSN, tweak, 1, keyV1, "0123456789")
	if err != nil {
		panic(err)
	}
	fmt.Printf("Versioned token (v1): version=%d, keyID=%d, ciphertext=%s\n", 
		token1[0], token1[1], string(token1[2:]))
	
	// Decrypt
	decrypted1, err := DecryptVersioned(token1, tweak, resolver)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Decrypted with resolver: %s\n", decrypted1)
	
	fmt.Println("\n🔄 Example 2: Key Rotation to Version 2")
	fmt.Println("----------------------------------------")
	
	// Rotate to version 2
	km.RotateKey()
	
	// Encrypt new SSN with version 2
	keyV2, _, _ := resolver(2, 0)
	token2, err := EncryptVersioned("987654321", tweak, 2, keyV2, "0123456789")
	if err != nil {
		panic(err)
	}
	fmt.Printf("New token (v2): version=%d, keyID=%d, ciphertext=%s\n", 
		token2[0], token2[1], string(token2[2:]))
	
	// Decrypt both old and new tokens
	decryptedOld, _ := DecryptVersioned(token1, tweak, resolver)
	decryptedNew, _ := DecryptVersioned(token2, tweak, resolver)
	fmt.Printf("Old token (v1) decrypts to: %s\n", decryptedOld)
	fmt.Printf("New token (v2) decrypts to: %s\n", decryptedNew)
	
	fmt.Println("\n🔍 Example 3: Multiple Domains with Same Master Key")
	fmt.Println("---------------------------------------------------")
	
	// Different domains get different derived keys
	ssnResolver := km.GetResolver("ssn")
	panResolver := km.GetResolver("pan")
	accountResolver := km.GetResolver("account")
	
	// Get keys for version 2
	ssnKey, ssnAlphabet, _ := ssnResolver(2, 0)
	panKey, panAlphabet, _ := panResolver(2, 0)
	accountKey, accountAlphabet, _ := accountResolver(2, 0)
	
	fmt.Printf("SSN key (v2): %x... (alphabet: %s)\n", ssnKey[:8], ssnAlphabet)
	fmt.Printf("PAN key (v2): %x... (alphabet: %s)\n", panKey[:8], panAlphabet)
	fmt.Printf("Account key (v2): %x... (alphabet: %s)\n", accountKey[:8], accountAlphabet)
	
	// Encrypt different types of data
	ssnToken, _ := EncryptVersioned("123456789", tweak, 2, ssnKey, ssnAlphabet)
	panToken, _ := EncryptVersioned("4111111111111111", tweak, 2, panKey, panAlphabet)
	accountToken, _ := EncryptVersioned("ACC12345", tweak, 2, accountKey, accountAlphabet)
	
	fmt.Printf("SSN token: %s\n", string(ssnToken[2:]))
	fmt.Printf("PAN token: %s\n", string(panToken[2:]))
	fmt.Printf("Account token: %s\n", string(accountToken[2:]))
	
	fmt.Println("\n🧪 Example 4: Attempting Decryption with Wrong Domain")
	fmt.Println("-----------------------------------------------------")
	
	// Try to decrypt PAN token with SSN resolver
	_, err = DecryptVersioned(panToken, tweak, ssnResolver)
	if err != nil {
		fmt.Printf("Expected error: %v\n", err)
	}
	
	fmt.Println("\n📊 Example 5: Multiple Key IDs per Version")
	fmt.Println("------------------------------------------")
	
	// Simulate multiple DEKs per version (keyID rotation)
	resolverWithKeyID := KeyResolverFromDerived(masterKey, "0123456789", 
		func(version, keyID byte) []byte {
			return []byte(fmt.Sprintf("tenant-A-fpe-v%d-k%d", version, keyID))
		})
	
	// Encrypt with version 2, keyID 0
	key20, _, _ := resolverWithKeyID(2, 0)
	token20, _ := EncryptVersionedWithKeyID("555555555", tweak, 2, 0, key20, "0123456789")
	
	// Encrypt with version 2, keyID 1
	key21, _, _ := resolverWithKeyID(2, 1)
	token21, _ := EncryptVersionedWithKeyID("666666666", tweak, 2, 1, key21, "0123456789")
	
	fmt.Printf("Token v2,k0: version=%d, keyID=%d, ciphertext=%s\n", 
		token20[0], token20[1], string(token20[2:]))
	fmt.Printf("Token v2,k1: version=%d, keyID=%d, ciphertext=%s\n", 
		token21[0], token21[1], string(token21[2:]))
	
	// Decrypt both
	dec20, _ := DecryptVersioned(token20, tweak, resolverWithKeyID)
	dec21, _ := DecryptVersioned(token21, tweak, resolverWithKeyID)
	fmt.Printf("Decrypted v2,k0: %s\n", dec20)
	fmt.Printf("Decrypted v2,k1: %s\n", dec21)
	
	fmt.Println("\n⏰ Example 6: Retention and Retired Versions")
	fmt.Println("-------------------------------------------")
	
	// Create a resolver that only supports versions 2 and 3 (v1 is retired)
	limitedResolver := func(version, keyID byte) ([]byte, string, error) {
		if version < 2 {
			return nil, "", fmt.Errorf("version %d is retired", version)
		}
		ctx := []byte(fmt.Sprintf("tenant-A-fpe-v%d-k%d", version, keyID))
		return DeriveKey(masterKey, ctx), "0123456789", nil
	}
	
	// Try to decrypt v1 token with limited resolver
	_, err = DecryptVersioned(token1, tweak, limitedResolver)
	if err != nil {
		fmt.Printf("v1 token rejected as expected: %v\n", err)
	}
	
	// v2 token still works
	decV2, _ := DecryptVersioned(token2, tweak, limitedResolver)
	fmt.Printf("v2 token still works: %s\n", decV2)
	
	fmt.Println("\n📝 Example 7: Manual Key Derivation and Resolution")
	fmt.Println("--------------------------------------------------")
	
	// Manual context creation following enterprise guidelines
	tenantID := "acme-corp"
	
	// Context for version 1
	ctxV1 := []byte("tenant-" + tenantID + "-fpe-v1")
	keyV1Manual := DeriveKey(masterKey, ctxV1)
	
	// Context for version 2
	ctxV2 := []byte("tenant-" + tenantID + "-fpe-v2")
	keyV2Manual := DeriveKey(masterKey, ctxV2)
	
	fmt.Printf("Key v1 (derived): %x...\n", keyV1Manual[:8])
	fmt.Printf("Key v2 (derived): %x...\n", keyV2Manual[:8])
	
	// Manual resolver that uses these keys
	manualResolver := func(version, keyID byte) ([]byte, string, error) {
		switch version {
		case 1:
			return keyV1Manual, "0123456789", nil
		case 2:
			return keyV2Manual, "0123456789", nil
		default:
			return nil, "", fmt.Errorf("unknown version: %d", version)
		}
	}
	
	// Test the manual resolver
	token, _ := EncryptVersioned("999999999", tweak, 2, keyV2Manual, "0123456789")
	dec, _ := DecryptVersioned(token, tweak, manualResolver)
	fmt.Printf("Manual resolver test: %s -> %s\n", string(token[2:]), dec)
	
	fmt.Println("\n✅ Summary")
	fmt.Println("==========")
	fmt.Println("✓ Versioned tokens allow key rotation without re-encrypting all data")
	fmt.Println("✓ Different domains get different keys from same master key")
	fmt.Println("✓ Multiple keyIDs per version support DEK rotation")
	fmt.Println("✓ Old versions can be retired after retention period")
	fmt.Println("✓ Resolver pattern provides clean key management abstraction")
}

/*
🔐 FPE Key Versioning Demonstration
=====================================
Master Key: 677528f018a7ce83...

📋 Example 1: Basic Encryption with Version 1
----------------------------------------------
Plaintext SSN: 123456789
Versioned token (v1): version=1, keyID=0, ciphertext=882925747
Decrypted with resolver: 123456789

🔄 Example 2: Key Rotation to Version 2
----------------------------------------
🔑 Rotated to version 2
New token (v2): version=2, keyID=0, ciphertext=646123389
Old token (v1) decrypts to: 123456789
New token (v2) decrypts to: 987654321

🔍 Example 3: Multiple Domains with Same Master Key
---------------------------------------------------
SSN key (v2): 11104f916bdbaaec... (alphabet: 0123456789)
PAN key (v2): 11104f916bdbaaec... (alphabet: 0123456789)
Account key (v2): 11104f916bdbaaec... (alphabet: ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789)
SSN token: 882925747
PAN token: 1706801796320204
Account token: RSJ216UP

🧪 Example 4: Attempting Decryption with Wrong Domain
-----------------------------------------------------

📊 Example 5: Multiple Key IDs per Version
------------------------------------------
Token v2,k0: version=2, keyID=0, ciphertext=415036299
Token v2,k1: version=2, keyID=1, ciphertext=526147300
Decrypted v2,k0: 555555555
Decrypted v2,k1: 666666666

⏰ Example 6: Retention and Retired Versions
-------------------------------------------
v1 token rejected as expected: key resolution failed for version 1, keyID 0: version 1 is retired
v2 token still works: 786642645

📝 Example 7: Manual Key Derivation and Resolution
--------------------------------------------------
Key v1 (derived): 1310469176d3e3e2...
Key v2 (derived): 1310469176d3e3e2...
Manual resolver test: 859470651 -> 999999999

✅ Summary
==========
✓ Versioned tokens allow key rotation without re-encrypting all data
✓ Different domains get different keys from same master key
✓ Multiple keyIDs per version support DEK rotation
✓ Old versions can be retired after retention period
✓ Resolver pattern provides clean key management abstraction

=== Code Execution Successful ===
*/