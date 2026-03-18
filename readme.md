# FPE Key Versioning Demonstration

A Go implementation demonstrating Format-Preserving Encryption (FPE) with key versioning and domain separation. This example shows how to manage cryptographic keys for FPE in enterprise environments, supporting key rotation, multiple domains, and versioned tokens.

## ⚠️ Important Security Notice

**This is a demonstration implementation only and is NOT cryptographically secure for production use.** The FF1 implementation uses a simplified XOR-based algorithm for illustration purposes only. For production systems, use established cryptographic libraries such as:

- [github.com/capitalone/fpe](https://github.com/capitalone/fpe) - Proper FF1 implementation
- [cloud.google.com/security/encryption](https://cloud.google.com/security/encryption) - Google Cloud Tink with FPE support

## Features Demonstrated

- **Key Versioning** - Support multiple key versions for rotation
- **Domain Separation** - Derive different keys for different data domains (SSN, PAN, Account numbers)
- **Versioned Tokens** - Prepend version and key ID to ciphertext for routing
- **Key Rotation** - Rotate master keys without re-encrypting all data
- **Key ID Support** - Multiple data encryption keys per version
- **Retired Versions** - Gracefully handle old key versions
- **Context-Based Derivation** - Enterprise-ready key derivation patterns

## Core Concepts

### Key Management Architecture

```
Master Key
├── Domain: SSN (version 1) → DEK-SSN-V1
├── Domain: SSN (version 2) → DEK-SSN-V2
├── Domain: PAN (version 1) → DEK-PAN-V1
└── Domain: PAN (version 2) → DEK-PAN-V2
```


### Token Format

```
┌─────────┬─────────┬─────────────────┐
│ Version │ Key ID │ Ciphertext │
│ (1 byte)│ (1 byte)│ (variable length)│
└─────────┴─────────┴─────────────────┘
```

### Key Rotation
```go
// Rotate to version 2
km.RotateKey()

// New encryptions use version 2
keyV2, _, _ := resolver(2, 0)
newToken, _ := EncryptVersioned("987654321", tweak, 2, keyV2, "0123456789")

// Old tokens still decrypt with version 1 key
decrypted, _ := DecryptVersioned(oldToken, tweak, resolver)
fmt.Printf("Decrypted old token: %s\n", decrypted)
```

### Domain-Specific Keys
```go
// Different domains get different derived keys
ssnResolver := km.GetResolver("ssn")
panResolver := km.GetResolver("pan")

ssnKey, ssnAlphabet, _ := ssnResolver(2, 0)
panKey, panAlphabet, _ := panResolver(2, 0)

// These keys are cryptographically distinct
fmt.Printf("SSN key (v2): %x... (alphabet: %s)\n", ssnKey[:8], ssnAlphabet)
fmt.Printf("PAN key (v2): %x... (alphabet: %s)\n", panKey[:8], panAlphabet)

// Encrypt different types of data
ssnToken, _ := EncryptVersioned("123456789", tweak, 2, ssnKey, ssnAlphabet)
panToken, _ := EncryptVersioned("4111111111111111", tweak, 2, panKey, panAlphabet)
```

### Multiple Key IDs per Version
```go
// Resolver with key ID in context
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
```

### Handling Retired Versions
```go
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
```

### Manual Key Derivation
```go
// Manual context creation following enterprise guidelines
tenantID := "acme-corp"

// Context for version 1
ctxV1 := []byte("tenant-" + tenantID + "-fpe-v1")
keyV1Manual := DeriveKey(masterKey, ctxV1)

// Context for version 2
ctxV2 := []byte("tenant-" + tenantID + "-fpe-v2")
keyV2Manual := DeriveKey(masterKey, ctxV2)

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
```

