.pragma library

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

/// Whether an amount is one that LEZ can hold, and more than none. Amounts are larger than a number can hold, so they
/// stay digits.
function isAmount(text) {
    return /^[1-9]\d{0,37}$/.test(text.trim())
}

/// An amount with its digits in threes.
function grouped(digits) {
    return digits.replace(/\B(?=(\d{3})+(?!\d))/g, "\u202f")
}

/// The bytes that a text takes in UTF-8.
function size(text) {
    return encodeURIComponent(text).replace(/%../g, "x").length
}

/// A length of time in its two largest units.
function duration(ms) {
    const seconds = Math.ceil(ms / 1000)
    const parts = [qsTr("%1 d").arg(Math.floor(seconds / 86400)), qsTr("%1 h").arg(Math.floor(seconds / 3600) % 24),
                   qsTr("%1 min").arg(Math.floor(seconds / 60) % 60), qsTr("%1 s").arg(seconds % 60)]
    const first = seconds >= 86400 ? 0 : seconds >= 3600 ? 1 : seconds >= 60 ? 2 : 3
    return parts.slice(first, first + 2).filter((part, at) => at === 0 || !part.startsWith("0 ")).join(" ")
}

function stageName(stage) {
    return ({ making: qsTr("Its key is being made"), ready: qsTr("Ready to start"), bidding: qsTr("Taking bids"),
              ended: qsTr("Bidding is over"), opening: qsTr("Its key is being released"), openable: qsTr("Ready to open"),
              over: qsTr("Over"), lost: qsTr("Its key is lost") })[stage] || stage
}

/// What an auction needs next, as the job that does it: "" if nobody can do anything now.
function next(stage) {
    return ({ ready: "start", bidding: "bid", ended: "close", openable: "settle" })[stage] || ""
}
