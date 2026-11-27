<?php

namespace Wexample\SymfonySecurity\Service;

use RuntimeException;

/**
 * A secret kept encrypted at rest — a password, a token — and read back in
 * clear when it is used: AES-256-GCM, with a key held out of the database
 * (`SECRET_ENCRYPTION_KEY`, 32 bytes in base64). What it writes says how it
 * was written (`enc:v1:`, then base64 of nonce, ciphertext and tag): a value
 * without the prefix is a clear one, read as it is, so a base fills in as it
 * goes. No key, nothing is encrypted, and an encrypted value cannot be read:
 * said, never guessed.
 *
 * MIRROR — the Python package wexample-wallet (SecretCipher) writes and
 * reads the same format: what one encrypts the other reads.
 */
final readonly class SecretCipher
{
    public const string PREFIX = 'enc:v1:';

    private const string CIPHER = 'aes-256-gcm';

    private const int NONCE_LENGTH = 12;

    private const int TAG_LENGTH = 16;

    private ?string $key;

    public function __construct(?string $key = null)
    {
        $key = trim((string) $key);
        if ('' === $key) {
            $this->key = null;

            return;
        }

        $decoded = base64_decode($key, true);
        if (false === $decoded || 32 !== strlen($decoded)) {
            throw new RuntimeException('The secret encryption key must be 32 bytes, in base64.');
        }

        $this->key = $decoded;
    }

    /** Whether a key is set: secrets written encrypted. */
    public function isEnabled(): bool
    {
        return null !== $this->key;
    }

    public static function isEncrypted(?string $value): bool
    {
        return null !== $value && str_starts_with($value, self::PREFIX);
    }

    /** Encrypted, when a key is set and it is not already; as it is otherwise. */
    public function encrypt(string $value): string
    {
        if (null === $this->key || self::isEncrypted($value)) {
            return $value;
        }

        $nonce = random_bytes(self::NONCE_LENGTH);
        $tag = '';
        $ciphertext = openssl_encrypt($value, self::CIPHER, $this->key, OPENSSL_RAW_DATA, $nonce, $tag, '', self::TAG_LENGTH);
        if (false === $ciphertext) {
            throw new RuntimeException('A secret could not be encrypted.');
        }

        return self::PREFIX.base64_encode($nonce.$ciphertext.$tag);
    }

    /** In clear: an encrypted value decrypted, a clear one as it is. */
    public function decrypt(string $value): string
    {
        if (! self::isEncrypted($value)) {
            return $value;
        }

        if (null === $this->key) {
            throw new RuntimeException('An encrypted secret cannot be read: no secret encryption key is set.');
        }

        $raw = base64_decode(substr($value, strlen(self::PREFIX)), true);
        if (false === $raw || strlen($raw) < self::NONCE_LENGTH + self::TAG_LENGTH) {
            throw new RuntimeException('An encrypted secret is malformed.');
        }

        $nonce = substr($raw, 0, self::NONCE_LENGTH);
        $tag = substr($raw, -self::TAG_LENGTH);
        $ciphertext = substr($raw, self::NONCE_LENGTH, -self::TAG_LENGTH);
        $clear = openssl_decrypt($ciphertext, self::CIPHER, $this->key, OPENSSL_RAW_DATA, $nonce, $tag);
        if (false === $clear) {
            throw new RuntimeException('An encrypted secret cannot be read with this key.');
        }

        return $clear;
    }
}
