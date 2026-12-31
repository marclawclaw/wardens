// The encryption of a letter, without Qt or Wardens.
#include "../src/envelope.h"

#include <sodium.h>

#include <cstdio>
#include <cstdlib>

using envelope::Bytes32;

namespace {

void check(bool held, const char* what) {
    if (held) return;
    std::fprintf(stderr, "failed: %s\n", what);
    std::exit(1);
}

struct Secret {
    Bytes32 s, key;
    Secret() {
        crypto_core_ed25519_scalar_random(s.data());
        crypto_scalarmult_ed25519_base_noclamp(key.data(), s.data());
    }
};

}  // namespace

int main() {
    check(sodium_init() >= 0, "libsodium starts");
    const Secret secret, other;
    const Bytes32 id{7, 7, 7};

    for (const std::string& letter : {std::string(), std::string("Dear Bo,\nthe key is under the mat. φ 🗝"), std::string(100'000, 'x')}) {
        const std::string text = envelope::seal(id, secret.key, letter);
        const auto sealed = envelope::parse(text);
        check(sealed && sealed->secretId == id, "a sealed letter names its secret");
        check(envelope::open(*sealed, secret.s) == letter, "its secret opens it");
        check(!envelope::open(*sealed, other.s), "another secret does not");
        check(!envelope::open(*sealed, Bytes32{}), "nor does zero");
    }

    const std::string text = envelope::seal(id, secret.key, "a letter");
    check(text != envelope::seal(id, secret.key, "a letter"), "no two sealed letters are alike");
    check(text.find("a letter") == std::string::npos, "the letter does not show");

    std::string wrapped = " ";
    for (const char c : text) wrapped += std::string(1, c) + "\r\n";
    check(envelope::open(envelope::parse(wrapped).value(), secret.s) == "a letter", "line breaks do not matter");

    // One bit in the id, the point and the ciphertext.
    auto changed = envelope::parse(text).value();
    changed.secretId[0] ^= 1;
    check(!envelope::open(changed, secret.s), "another id does not open");
    changed = envelope::parse(text).value();
    changed.ephemeral[0] ^= 1;
    check(!envelope::open(changed, secret.s), "another point does not open");
    for (size_t i = 0; i < envelope::parse(text)->ciphertext.size(); ++i) {
        changed = envelope::parse(text).value();
        changed.ciphertext[i] ^= 1;
        check(!envelope::open(changed, secret.s), "a changed letter does not open");
    }

    for (const std::string& junk : {std::string(), std::string("hello"), std::string("sealed-letter:1:"),
                                    std::string("sealed-letter:1:****"), "sealed-letter:2:" + text.substr(16), text.substr(0, 60)})
        check(!envelope::parse(junk), "junk is no letter");

    // The neutral element, and bytes that are no point.
    check(envelope::seal(id, Bytes32{1}, "a letter").empty(), "a point of small order is no key");
    check(envelope::seal(id, Bytes32{2}, "a letter").empty(), "what is not a point is no key");
    std::puts("envelope: all passed");
}
