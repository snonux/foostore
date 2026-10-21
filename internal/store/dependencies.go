package store

// Decryptor is the only crypto dependency of the geheim store.
//
// The store deliberately depends on decryption alone (Interface Segregation):
// the legacy geheim format is AES-256-CBC with a static PIN-derived IV and no
// MAC, so foostore no longer produces new geheim ciphertext. Because the Store
// never holds an Encrypt method, no code path inside this package can write
// new geheim data, even by accident. *crypto.Cipher still satisfies this
// interface; its Encrypt method only remains for byte-compatibility tests and
// fixture generation.
type Decryptor interface {
	Decrypt([]byte) ([]byte, error)
}
