.pragma library

/// Where a letter is, from the record of its secret, the secret's last event if it is known, and the shares that opening
/// takes: "" (not known), "making" (its key), "closed", "opening" (its keeper let it be opened, and the wardens are
/// giving their shares), "open" (they have), or "lost" (its wardens gave the secret up, and it never opens).
function stage(secret, event, threshold) {
    if (!secret) return ""
    // The one action that a letter's secret allows is its release.
    if (secret.lastEvent !== null)
        return event && threshold && event.parts.filter(part => !part.wrong).length >= threshold ? "open" : "opening"
    return ({ pending: "making", assigned: "making", active: "closed" })[secret.state.state] || "lost"
}

function read(json, fallback) {
    try {
        return json ? JSON.parse(json) : fallback
    } catch (error) {
        return fallback
    }
}

function short_(hex) {
    return hex && hex.length > 20 ? hex.slice(0, 8) + "…" + hex.slice(-8) : hex || ""
}

function isId(text) {
    return /^[0-9a-fA-F]{64}$/.test(text.trim())
}

/// An account as hex, from hex or from the Base58 that LEZ's wallet shows. Empty if it is neither.
function accountHex(text) {
    const given = text.trim()
    if (isId(given)) return given.toLowerCase()
    const digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    let bytes = []
    for (const letter of given.replace(/^Public\//, "")) {
        let carry = digits.indexOf(letter)
        if (carry < 0) return ""
        for (let i = 0; i < bytes.length; i++) {
            carry += bytes[i] * 58
            bytes[i] = carry & 255
            carry >>= 8
        }
        for (; carry > 0; carry >>= 8) bytes.push(carry & 255)
    }
    for (const letter of given.replace(/^Public\//, "")) {
        if (letter !== "1") break
        bytes.push(0)
    }
    if (bytes.length !== 32) return ""
    return bytes.reverse().map(byte => (byte < 16 ? "0" : "") + byte.toString(16)).join("")
}

/// An account in the Base58 that LEZ's wallet shows, from hex; the text as it is if it is not hex.
function accountBase58(hex) {
    if (!isId(hex)) return hex
    const digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    const bytes = hex.match(/../g).map(pair => parseInt(pair, 16))
    let places = []
    for (const byte of bytes) {
        let carry = byte
        for (let i = 0; i < places.length; i++) {
            carry += places[i] * 256
            places[i] = carry % 58
            carry = Math.floor(carry / 58)
        }
        for (; carry > 0; carry = Math.floor(carry / 58)) places.push(carry % 58)
    }
    for (const byte of bytes) {
        if (byte !== 0) break
        places.push(0)
    }
    return places.reverse().map(place => digits[place]).join("")
}

/// The latest job of a kind about something, or null.
function job(jobs, what, subject) {
    return jobs.find(job => job.what === what && job.subject === subject) || null
}
