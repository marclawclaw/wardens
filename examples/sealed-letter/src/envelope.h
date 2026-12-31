#pragma once

#include <array>
#include <optional>
#include <string>

/// Encrypts a letter to a secret that the wardens hold: anyone can seal with its public key `P = s·G`, and only `s` opens.
namespace envelope {

using Bytes32 = std::array<unsigned char, 32>;

struct Sealed {
    /// The secret's id on Wardens.
    Bytes32 secretId;
    /// `R = r·G`, for a random `r` of this letter alone.
    Bytes32 ephemeral;
    std::string ciphertext;
};

/// The letter as one line of text; empty if `key` is not a public key.
std::string seal(const Bytes32& secretId, const Bytes32& key, const std::string& letter);

/// Spaces and line breaks do not matter: mail adds them.
std::optional<Sealed> parse(const std::string& text);

/// The letter, or nothing if `secret` is not the one it was sealed for or the text was changed.
std::optional<std::string> open(const Sealed& sealed, const Bytes32& secret);

}  // namespace envelope
