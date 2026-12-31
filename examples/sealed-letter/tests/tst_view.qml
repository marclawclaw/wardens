import QtQuick
import QtTest

import Logos.Controls

import "../src/qml"

// The view on a stand-in for its backend, with answers in the form that wardens_module gives them.
Item {
    id: root
    width: 1100
    height: 900

    QtObject {
        id: backend
        property bool available: true
        property string statusJson: ""
        property string configJson: ""
        property string programJson: ""
        property string lettersJson: ""
        property string sealedJson: ""
        property string letterId: ""
        property string letterJson: ""
        property string eventJson: ""
        property string letterText: ""
        property string jobsJson: ""
        property string lastError: ""
        property string pollError: ""
        property var calls: []
        function say(...call) { calls = [...calls, call] }
        function askForKey(reader, keeper) { say("askForKey", reader, keeper) }
        function seal(id, text) { say("seal", id, text) }
        function letOpen(id) { say("letOpen", id) }
        function look(sealed) { say("look", sealed); letterId = sealed === "a sealed letter" ? "aa".repeat(32) : "" }
        function read() { say("read") }
        function clearError() { say("clearError"); lastError = "" }
    }

    Main {
        id: view
        anchors.fill: parent
        backend: backend
    }

    TestCase {
        name: "View"
        when: windowShown

        readonly property string me: "22".repeat(32)
        readonly property string other: "44".repeat(32)
        readonly property string myKey: "33".repeat(32)
        readonly property string id: "aa".repeat(32)

        function init() {
            for (const name of ["sealedJson", "letterId", "letterJson", "eventJson", "letterText", "jobsJson", "lastError", "pollError"])
                backend[name] = ""
            backend.configJson = JSON.stringify({ program: "11".repeat(32), account: me })
            backend.programJson = JSON.stringify({ n: 4, t: 2 })
            backend.statusJson = JSON.stringify({ node: { recipient_key: myKey } })
            backend.lettersJson = "[]"
            backend.available = true
            for (const name of ["reader", "keeper", "text", "pasted"]) item(name).text = ""
            backend.calls = []
            view.page = 0
        }

        function secret(changes) {
            return Object.assign({ requester: { account: me }, raiser: { account: me }, recipient: myKey, lastEvent: null,
                                   state: { state: "active", key: "ef".repeat(32) } }, changes)
        }

        function letters(...secrets) {
            backend.lettersJson = JSON.stringify(secrets.map((secret, at) => ({ number: at, id: ["aa", "bb", "cc"][at].repeat(32), secret })))
        }

        function item(name) {
            const found = findChild(view, name)
            verify(found, name)
            return found
        }

        function last() { return backend.calls[backend.calls.length - 1] }

        function test_it_waits_for_wardens_to_be_set_up() {
            verify(!item("notReady").visible)
            backend.configJson = ""
            verify(item("notReady").visible)
            compare(item("notReady").title, "Set up Wardens first")
            backend.available = false
            compare(item("notReady").title, "Waiting for Wardens")
        }

        function test_a_writer_names_a_reader_and_a_keeper() {
            item("askForKey").clicked()
            compare(last(), ["askForKey", myKey, me], "by default the letter is the writer's own")
            item("reader").text = "nothing"
            verify(!item("askForKey").enabled)
            item("reader").text = "AB".repeat(32)
            item("keeper").text = "nobody"
            verify(!item("askForKey").enabled)
            item("keeper").text = "4nmdeJ66put4YiEaGgPvdA9JyQpgWjPFyRSnqN2gq31C"
            item("askForKey").clicked()
            compare(last()[1], "ab".repeat(32))
            compare(last()[2].length, 64)
            backend.jobsJson = JSON.stringify([{ number: 1, what: "askForKey", subject: "", state: "waiting" }])
            verify(!item("askForKey").enabled, "one at a time")
        }

        function test_a_letter_is_written_once_its_key_is_ready() {
            letters(secret({ state: { state: "assigned" } }))
            verify(!item("writing").visible)
            letters(secret(), secret({ requester: { account: other } }))
            verify(item("writing").visible)
            verify(!findChild(view, "written-1"), "another's letter")
            verify(!item("seal").enabled)
            item("text").text = "Dear Bo"
            item("seal").clicked()
            compare(last(), ["seal", id, "Dear Bo"])
            backend.sealedJson = JSON.stringify({ id, text: "sealed-letter:1:xyz" })
            compare(item("sealed").text, "sealed-letter:1:xyz")
            letters(secret({ lastEvent: 0 }))
            verify(!item("writing").visible, "its key is being released")
        }

        function test_a_sealed_text_shows_with_its_own_letter() {
            letters(secret(), secret())
            backend.sealedJson = JSON.stringify({ id, text: "sealed-letter:1:xyz" })
            compare(item("sealed").text, "sealed-letter:1:xyz")
            item("written-1").clicked()
            compare(item("sealed").text, "")
        }

        function test_only_the_keeper_lets_a_letter_be_opened() {
            view.page = 1
            verify(item("nothingKept").visible)
            letters(secret(), secret({ raiser: { account: other } }), secret({ lastEvent: 3 }))
            verify(!item("nothingKept").visible)
            verify(!findChild(view, "kept-1"), "another keeps it")
            verify(!item("letOpen-2").visible, "it was let open already")
            item("letOpen-0").clicked()
            compare(backend.calls.length, 0, "it asks first")
            item("confirmLetOpen").clicked()
            compare(last(), ["letOpen", id])
        }

        function test_the_keeper_is_told_what_letting_it_open_means() {
            view.page = 1
            letters(secret())
            waitForPolish(root.Window.window)
            item("letOpen-0").clicked()
            const dialog = item("confirm")
            tryCompare(dialog, "opened", true)
            waitForPolish(root.Window.window)
            verify(dialog.height >= dialog.implicitHeight, "the message has its room")
            dialog.close()
        }

        function test_a_reader_opens_a_letter_once_the_shares_are_there() {
            view.page = 2
            item("pasted").text = "junk"
            verify(!item("stage").shown)
            item("pasted").text = "a sealed letter"
            verify(item("stage").shown)
            verify(!item("read").visible)

            backend.letterJson = JSON.stringify(secret())
            verify(item("stage").message.startsWith("It is closed."))
            verify(!item("read").enabled)
            backend.letterJson = JSON.stringify(secret({ lastEvent: 0 }))
            backend.eventJson = JSON.stringify({ parts: [{ seat: 1, wrong: false }, { seat: 2, wrong: true }] })
            verify(item("stage").message.includes("1 of 2"))
            verify(!item("read").enabled, "a wrong share does not count")
            backend.eventJson = JSON.stringify({ parts: [{ seat: 1, wrong: false }, { seat: 3, wrong: false }] })
            verify(item("read").enabled)
            item("read").clicked()
            compare(last(), ["read"])
            backend.letterText = "Dear <b>Bo</b>"
            compare(item("letterText").text, "Dear <b>Bo</b>")
            verify(!item("read").visible)
        }

        function test_a_letter_for_another_does_not_open() {
            view.page = 2
            item("pasted").text = "a sealed letter"
            backend.letterJson = JSON.stringify(secret({ recipient: other, lastEvent: 0 }))
            verify(item("stage").message.includes("someone else's key"))
            verify(!item("read").visible)
        }

        function test_errors_show_until_they_are_dismissed() {
            backend.lastError = "refused"
            verify(item("error").shown)
            item("error").dismissed()
            compare(backend.lastError, "")
        }
    }
}
