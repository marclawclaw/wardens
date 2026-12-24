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

/// Digits in groups of three. Amounts are larger than a number can hold.
function amount(digits) {
    return String(digits || "0").replace(/\B(?=(\d{3})+(?!\d))/g, "\u202f")
}

function time(ms) {
    return ms ? new Date(ms).toLocaleString(Qt.locale(), "d MMM yyyy, hh:mm") : ""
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

/// Timings in seconds, as JSON; null if empty, undefined if wrong.
function times(text) {
    if (text.trim() === "") return null
    const found = read(text, undefined)
    if (!found || typeof found !== "object" || Array.isArray(found)) return undefined
    // A null is a timing left at its default, as the module gives it back.
    const given = {}
    for (const name in found) if (found[name] !== null) given[name] = found[name]
    return Object.values(given).every(seconds => Number.isInteger(seconds) && seconds > 0) ? given : undefined
}

function isAmount(text) {
    return /^[1-9]\d{0,37}$/.test(text.trim())
}

/// The latest job of a kind about something, or null.
function job(jobs, what, subject) {
    return jobs.find(job => job.what === what && job.subject === subject) || null
}

/// What an audit found, in a line.
function evidence(check) {
    if (check.reason)
        return check.reason
    const e = check.evidence || {}
    switch (check.name) {
    case "cohort":
        return qsTr("Cohort %1: %2 wardens, drawn again from beacon value %3.").arg(e.cohort).arg(e.wardens.length).arg(e.beacon)
    case "assignment":
        return qsTr("Cohort %1, drawn again among %2 from beacon value %3.").arg(e.cohort).arg(e.cohortsListed).arg(e.beacon)
    case "key":
        return qsTr("%1 wardens dealt, and each proved that it knew its part.").arg(e.dealers.length)
    case "shares":
        return qsTr("Every public share fits the key, and %1 wardens accepted them.").arg(e.acceptedBy.length)
    case "encryptedShares":
        return qsTr("Nobody showed a wrong one in the time to do so.")
    case "unchanged":
        return qsTr("Its shares were never passed on or renewed.")
    case "held":
        return e.held ? qsTr("%1 wardens have their seats, and it takes %2.").arg(e.seated.length).arg(e.needed)
                      : qsTr("It is over, so nobody has to.")
    case "events":
        return e.events.length === 0 ? qsTr("Nothing was done with it.") : e.events.map(event =>
            qsTr("Event %1: %2, %3 parts.").arg(event.event).arg(action(event.action)).arg(event.parts.length)).join(" ")
    case "opened":
        return qsTr("Event %1 opens to the secret of this key.").arg(e.event)
    }
    return ""
}

function action(name) {
    return ({ release: qsTr("release"), releaseToNamed: qsTr("release to a named key"), derive: qsTr("derived value"),
              retire: qsTr("retirement") })[name] || name
}
