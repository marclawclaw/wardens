#include "envelope.h"

#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <vector>

namespace envelope {
namespace {

const std::string kPrefix = "sealed-letter:1:";
constexpr int kBase64 = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
constexpr size_t kHeader = 64;
constexpr size_t kTag = crypto_aead_xchacha20poly1305_ietf_ABYTES;
/// A key seals one letter, because `R` is new each time, so the nonce need not be.
constexpr unsigned char kNonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES] = {};

struct Wiped {
    Bytes32 bytes{};
    ~Wiped() { sodium_memzero(bytes.data(), bytes.size()); }
};

const unsigned char* data(const std::string& text) { return reinterpret_cast<const unsigned char*>(text.data()); }
unsigned char* data(std::string& text) { return reinterpret_cast<unsigned char*>(text.data()); }

std::string header(const Bytes32& secretId, const Bytes32& ephemeral) {
    std::string bytes(secretId.begin(), secretId.end());
    return bytes.append(ephemeral.begin(), ephemeral.end());
}

/// The letter's key, from the point that both sides know: `r·P = s·R`.
void deriveKey(Wiped& key, const std::string& header, const Bytes32& publicKey, const Wiped& shared) {
    crypto_generichash_state state;
    crypto_generichash_init(&state, nullptr, 0, key.bytes.size());
    crypto_generichash_update(&state, data(kPrefix), kPrefix.size());
    crypto_generichash_update(&state, data(header), header.size());
    crypto_generichash_update(&state, publicKey.data(), publicKey.size());
    crypto_generichash_update(&state, shared.bytes.data(), shared.bytes.size());
    crypto_generichash_final(&state, key.bytes.data(), key.bytes.size());
    sodium_memzero(&state, sizeof state);
}

}  // namespace

std::string seal(const Bytes32& secretId, const Bytes32& key, const std::string& letter) {
    if (sodium_init() < 0) return {};
    Wiped random, shared, letterKey;
    Bytes32 ephemeral;
    crypto_core_ed25519_scalar_random(random.bytes.data());
    if (crypto_scalarmult_ed25519_base_noclamp(ephemeral.data(), random.bytes.data()) != 0
        || crypto_scalarmult_ed25519_noclamp(shared.bytes.data(), random.bytes.data(), key.data()) != 0)
        return {};
    std::string bytes = header(secretId, ephemeral);
    deriveKey(letterKey, bytes, key, shared);

    std::string ciphertext(letter.size() + kTag, '\0');
    crypto_aead_xchacha20poly1305_ietf_encrypt(data(ciphertext), nullptr, data(letter), letter.size(), data(bytes),
                                               bytes.size(), nullptr, kNonce, letterKey.bytes.data());
    bytes += ciphertext;
    std::vector<char> encoded(sodium_base64_encoded_len(bytes.size(), kBase64));
    sodium_bin2base64(encoded.data(), encoded.size(), data(bytes), bytes.size(), kBase64);
    return kPrefix + encoded.data();
}

std::optional<Sealed> parse(const std::string& text) {
    std::string line;
    std::copy_if(text.begin(), text.end(), std::back_inserter(line), [](unsigned char c) { return !std::isspace(c); });
    if (line.compare(0, kPrefix.size(), kPrefix) != 0) return {};
    line.erase(0, kPrefix.size());
    std::string bytes(line.size(), '\0');
    size_t length = 0;
    if (sodium_base642bin(data(bytes), bytes.size(), line.data(), line.size(), nullptr, &length, nullptr, kBase64) != 0
        || length < kHeader + kTag)
        return {};
    Sealed sealed;
    std::copy_n(bytes.begin(), 32, sealed.secretId.begin());
    std::copy_n(bytes.begin() + 32, 32, sealed.ephemeral.begin());
    sealed.ciphertext = bytes.substr(kHeader, length - kHeader);
    return sealed;
}

std::optional<std::string> open(const Sealed& sealed, const Bytes32& secret) {
    if (sodium_init() < 0 || sealed.ciphertext.size() < kTag) return {};
    Wiped shared, letterKey;
    Bytes32 key;
    if (crypto_scalarmult_ed25519_base_noclamp(key.data(), secret.data()) != 0
        || crypto_scalarmult_ed25519_noclamp(shared.bytes.data(), secret.data(), sealed.ephemeral.data()) != 0)
        return {};
    const std::string head = header(sealed.secretId, sealed.ephemeral);
    deriveKey(letterKey, head, key, shared);
    std::string letter(sealed.ciphertext.size() - kTag, '\0');
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(data(letter), nullptr, nullptr, data(sealed.ciphertext),
                                                   sealed.ciphertext.size(), data(head), head.size(), kNonce,
                                                   letterKey.bytes.data()) != 0)
        return {};
    return letter;
}

}  // namespace envelope
