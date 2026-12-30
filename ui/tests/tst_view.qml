import QtQuick
import QtTest

import Logos.Controls

import "../src/qml"

// The view on a stand-in for its backend, with answers in the form that wardens_module gives them.
Item {
    id: root
    width: 1100
    height: 900

    readonly property string id: "ab".repeat(32)

    QtObject {
        id: backend
        property string statusJson: ""
        property string configJson: ""
        property string programJson: ""
        property string wardenJson: ""
        property string requestsJson: ""
        property string secretId: ""
        property string secretJson: ""
        property string eventJson: ""
        property string jobsJson: ""
        property string lastError: ""
        property string pollError: ""
        property var calls: []
        function say(...call) { calls = [...calls, call] }
        function configure(json) { say("configure", JSON.parse(json)) }
        function registerWarden(bond) { say("registerWarden", bond) }
        function addBond(amount) { say("addBond", amount) }
        function unbond(amount) { say("unbond", amount) }
        function collectBond() { say("collectBond") }
        function leaveCohort(cohort) { say("leaveCohort", cohort) }
        function openSecret(id) { say("openSecret", id); secretId = id }
        function requestSecret(json) { say("requestSecret", JSON.parse(json)) }
        function raiseEvent(secret, action, point) { say("raiseEvent", secret, action, point) }
        function openRelease(secret, dossier, out) { say("openRelease", secret, dossier, out) }
        function disputeRelease(secret, dossier) { say("disputeRelease", secret, dossier) }
        function audit(secret, dossier) { say("audit", secret, dossier) }
        function saveDossier(secret, path) { say("saveDossier", secret, path) }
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

        readonly property var secret: ({ actions: ["release", "retire"], raiser: { program: "ef".repeat(32) }, recipient: "cd".repeat(32), value: "1234567", lastEvent: null,
                                         state: { state: "active", cohort: 4, run: 0, item: 1, key: "ef".repeat(32) } })

        function init() {
            for (const name of ["statusJson", "configJson", "programJson", "wardenJson", "requestsJson", "secretId",
                                "secretJson", "eventJson", "jobsJson", "lastError", "pollError"])
                backend[name] = ""
            backend.calls = []
            view.page = 0
        }

        function setUp() {
            backend.configJson = JSON.stringify({ program: "11".repeat(32), account: "22".repeat(32), deliveryPreset: "",
                                                  times: { turn: 5 } })
            backend.programJson = JSON.stringify({ n: 16, t: 11, seatBond: "1000000", leastBond: "1100000" })
            backend.statusJson = JSON.stringify({ error: null, events: [{ at: 1, what: "say ready for cohort 4" }],
                node: { recipient_key: "33".repeat(32), share_key: "44".repeat(32), chat: "55".repeat(32),
                        cohorts: [{ cohort: 4, seat: 3, phase: "open", seated: true, leaving: false, in_group: 16, heard_in_group: 15, active: 27,
                                    waiting: 37, run: null }] } })
        }

        function item(name) {
            const found = findChild(view, name)
            verify(found, name)
            return found
        }

        function last() { return backend.calls[backend.calls.length - 1] }

        function type(name, text) {
            item(name).text = text
        }

        function test_a_new_warden_is_set_up_and_registers() {
            verify(item("notSetUp").visible)
            view.page = 3
            verify(!item("save").enabled)
            type("program", "11".repeat(32))
            type("account", "nothing")
            verify(!item("save").enabled)
            type("account", "22".repeat(32))
            item("save").clicked()
            compare(last(), ["configure", { program: "11".repeat(32), account: "22".repeat(32), deliveryPreset: "" }])

            setUp()
            view.page = 0
            verify(!item("notSetUp").visible)
            compare(item("bond").caption, "Not known yet")
            verify(!item("register").visible, "it may be a warden already")
            backend.wardenJson = "null"
            compare(item("bond").caption, "Not registered")
            verify(item("register").visible)
            verify(!item("register").enabled)
            type("amount", "0.0000000001")
            verify(!item("register").enabled, "finer than a lepta")
            type("amount", "0")
            verify(!item("register").enabled)
            type("amount", "0.001")
            verify(!item("register").enabled, "less than the program takes")
            type("amount", "0.0011")
            verify(item("register").enabled)
            type("amount", "3.5")
            item("register").clicked()
            compare(last(), ["registerWarden", "3500000000"])
            backend.jobsJson = JSON.stringify([{ number: 1, what: "register", subject: "", state: "failed", error: "refused: Bond" }])
            compare(item("bondJob").message, "refused: Bond")
        }

        function test_settings_keep_what_the_page_does_not_show() {
            setUp()
            view.page = 3
            type("account", "66".repeat(32))
            // Another look at the same settings does not undo what is typed.
            backend.configJson = backend.configJson + " "
            compare(item("account").text, "66".repeat(32))
            item("save").clicked()
            compare(last()[1].times, { turn: 5 })
            compare(last()[1].account, "66".repeat(32))
        }

        function test_an_account_can_be_given_as_the_wallet_shows_it() {
            view.page = 3
            type("program", "11".repeat(32))
            type("account", "B89YsbMh2D1esiMg9CHQ7e7o5UCwxJm5X8ryjPsLLV0B")
            verify(!item("save").enabled, "0 is no Base58 digit")
            type("account", "Public/B89YsbMh2D1esiMg9CHQ7e7o5UCwxJm5X8ryjPsLLVHB")
            type("timings", "{\"turn\": 0}")
            verify(!item("save").enabled, "no turn takes no time")
            type("timings", "{\"turn\": 20, \"deal\": 300}")
            item("save").clicked()
            compare(last()[1].account, "96699a16486ec00f5719ec6eeeb6ed5c9d373c28da2ebc44f3e8d005b7e8d682")
            compare(last()[1].times, { turn: 20, deal: 300 })
            type("timings", "")
            item("save").clicked()
            verify(!("times" in last()[1]))
        }

        function test_timings_left_at_their_default_come_back_as_null() {
            view.page = 3
            backend.configJson = JSON.stringify({ program: "11".repeat(32), account: "96699a16486ec00f5719ec6eeeb6ed5c9d373c28da2ebc44f3e8d005b7e8d682",
                                                  deliveryPreset: "", times: { turn: 20, keep: null } })
            compare(item("timings").text, "{\"turn\":20}")
            compare(item("account").text, "B89YsbMh2D1esiMg9CHQ7e7o5UCwxJm5X8ryjPsLLVHB", "an account reads as the wallet shows it")
            verify(item("save").enabled, "a null timing is one left at its default")
            type("timings", "{\"turn\": 20, \"keep\": null}")
            verify(item("save").enabled)
            item("save").clicked()
            compare(last()[1].times, { turn: 20 })
            compare(last()[1].account, "96699a16486ec00f5719ec6eeeb6ed5c9d373c28da2ebc44f3e8d005b7e8d682")
        }

        function test_a_warden_sees_its_bond_and_what_it_holds() {
            setUp()
            backend.wardenJson = JSON.stringify({ bond: "2000000", unbonding: null, away: false, inPool: true })
            compare(item("bond").value, "0.002\u00a0TestToken", "in tokens, as the wallet shows them")
            compare(item("seats").caption, "Each holds 0.001\u00a0TestToken")
            compare(item("seats").value, "1")
            compare(item("held").value, "27")
            verify(!item("register").visible)
            verify(item("unbond").visible)
            verify(!item("away").visible)
            backend.wardenJson = JSON.stringify({ bond: "1234567000000000", unbonding: { amount: "5", ready: 10 }, away: true, inPool: false })
            compare(item("bond").value, "1\u202f234\u202f567\u00a0TestToken")
            verify(item("bond").caption.startsWith("0.000000005\u00a0TestToken can be collected"), item("bond").caption)
            verify(item("away").visible)
            verify(!item("unbond").visible)
            item("collect").clicked()
            compare(last(), ["collectBond"])
        }

        function test_a_warden_leaves_a_cohort() {
            setUp()
            verify(item("leave-4").visible)
            item("leave-4").clicked()
            compare(last(), ["leaveCohort", "4"])
            const cohort = { cohort: 4, seat: 3, phase: "open", seated: true, leaving: true, in_group: 16,
                             heard_in_group: 15, active: 27, waiting: 37, run: null }
            const status = cohorts => JSON.stringify({ error: null, events: [], node: {
                recipient_key: "33".repeat(32), share_key: "44".repeat(32), chat: "55".repeat(32), cohorts: cohorts } })
            backend.statusJson = status([cohort])
            verify(!item("leave-4").visible)
            compare(item("seats").value, "1", "it keeps the seat until another warden takes it")
            cohort.leaving = false
            cohort.seated = false
            backend.statusJson = status([cohort])
            verify(!item("leave-4").visible)
            compare(item("seats").value, "0")
        }

        function test_an_audit_shows_each_check() {
            setUp()
            view.page = 1
            verify(item("noSecrets").visible)
            backend.requestsJson = JSON.stringify([{ number: 7, id: root.id, secret: secret }])
            verify(!item("noSecrets").visible)
            const row = item("request-7")
            row.clicked()
            compare(last(), ["openSecret", root.id])
            backend.secretJson = JSON.stringify(secret)
            compare(item("state").text, "Held")
            compare(item("cohort").value, "4")
            verify(!item("derived").visible)
            const event = { number: 5, action: "derive", done: false, parts: [], derived: null }
            backend.eventJson = JSON.stringify(event)
            verify(!item("derived").visible)
            backend.eventJson = JSON.stringify(Object.assign({}, event, { done: true, derived: "88".repeat(32) }))
            verify(item("derived").visible)
            compare(item("derived").copyText, "88".repeat(32))
            compare(item("policy").text, "release, retirement")
            type("dossier", " /tmp/dossier ")
            item("audit").clicked()
            compare(last(), ["audit", root.id, "/tmp/dossier"])

            const checks = [
                { name: "cohort", question: "Drawn?", finding: "passed", reason: null,
                  evidence: { cohort: 4, wardens: ["a", "b"], beacon: 9 } },
                { name: "key", question: "Made together?", finding: "unknown", reason: "there is no dossier", evidence: null },
                { name: "events", question: "Used as allowed?", finding: "failed", reason: "event 3 is another secret's",
                  evidence: null }]
            const job = { number: 2, what: "audit", subject: root.id, state: "waiting" }
            backend.jobsJson = JSON.stringify([job])
            verify(!item("audit").enabled)
            verify(!item("finding").visible)
            backend.jobsJson = JSON.stringify([Object.assign({}, job, { state: "done", result: { finding: "failed", checks: checks } })])
            compare(item("finding").severity, LogosNotice.Error)
            compare(item("check-cohort").evidence, "Cohort 4: 2 wardens, drawn again from beacon value 9.")
            compare(item("check-key").evidence, "there is no dossier")
            compare(item("check-events").evidence, "event 3 is another secret's")
            backend.jobsJson = JSON.stringify([Object.assign({}, job, { state: "done", result: { finding: "passed", checks: checks.slice(0, 1) } })])
            compare(item("finding").severity, LogosNotice.Success)
            // Another secret has no audit yet.
            backend.secretId = "00".repeat(32)
            verify(!item("finding").visible)
        }

        function test_every_check_has_its_evidence_in_words() {
            setUp()
            view.page = 1
            backend.secretId = root.id
            const evidence = {
                cohort: { cohort: 4, wardens: ["a"], beacon: 9 }, assignment: { cohort: 4, cohortsListed: 2, beacon: 9 },
                key: { dealers: [1, 2] }, shares: { acceptedBy: [1, 2] }, encryptedShares: {}, unchanged: {},
                held: { held: true, seated: [1, 2, 3], needed: 2 },
                events: { events: [{ event: 5, action: "derive", parts: [1, 2] }] }, opened: { event: 6 } }
            const checks = Object.keys(evidence).map(name => (
                { name: name, question: "?", finding: "passed", reason: null, evidence: evidence[name] }))
            backend.jobsJson = JSON.stringify([{ number: 2, what: "audit", subject: root.id, state: "done",
                                                 result: { finding: "passed", checks: checks } }])
            for (const name in evidence) {
                const said = item("check-" + name).evidence
                verify(said.length > 10 && !/undefined|NaN|%\d/.test(said), name + ": " + said)
            }
        }

        function test_a_secret_is_requested_with_its_policy() {
            setUp()
            view.page = 1
            verify(item("request").enabled, "this node's key and the default policy")
            // As a click does: the box changes, then says so.
            item("allow-derive").toggle()
            item("allow-derive").clicked()
            type("value", "12x")
            verify(!item("request").enabled)
            type("value", "5000.25")
            type("recipient", "abc")
            verify(!item("request").enabled)
            type("recipient", "")
            item("request").clicked()
            const [what, sent] = last()
            compare(what, "requestSecret")
            compare(sent.actions, ["release", "derive", "retire"])
            compare(sent.recipient, "33".repeat(32))
            compare(sent.value, "5000250000000")
            verify(/^[0-9a-f]{64}$/.test(sent.context), sent.context)
            backend.jobsJson = JSON.stringify([{ number: 2, what: "requestSecret", subject: "", state: "waiting" }])
            verify(!item("request").enabled, "one at a time")
            backend.jobsJson = JSON.stringify([{ number: 2, what: "requestSecret", subject: "", state: "done", result: { id: "77".repeat(32) } }])
            verify(item("requestJob").message.indexOf("is requested") >= 0, item("requestJob").message)
        }

        function test_an_unfinished_id_names_no_secret() {
            setUp()
            view.page = 2
            backend.secretId = root.id
            backend.secretJson = JSON.stringify(secret)
            verify(item("raise").visible && item("raise").enabled)
            // Another id, of which a digit is missing.
            type("secret", "99".repeat(31) + "9")
            verify(!item("raise").visible && !item("raise").enabled && !item("openRelease").enabled)
            type("secret", root.id)
            verify(item("raise").visible && item("raise").enabled)
        }

        function test_an_event_is_raised_only_after_a_question() {
            setUp()
            view.page = 2
            backend.secretId = root.id
            backend.secretJson = JSON.stringify(secret)
            item("kind").currentIndex = 1
            const calls = backend.calls.length
            item("raise").clicked()
            compare(backend.calls.length, calls, "nothing yet")
            const dialog = item("confirm")
            tryCompare(dialog, "opened", true)
            findChild(dialog.footer, "confirmRaise").clicked()
            compare(last(), ["raiseEvent", root.id, "retire", ""])
            backend.secretJson = JSON.stringify(Object.assign({}, secret, { state: Object.assign({}, secret.state, { state: "over" }) }))
            verify(!item("raise").enabled)
        }

        function test_a_look_at_the_program_leaves_what_is_typed() {
            setUp()
            view.page = 1
            // By key, as setting the text would undo what else sets it.
            item("value").textInput.forceActiveFocus()
            item("value").textInput.selectAll()
            for (const key of "0.0008") keyClick(key)
            compare(item("value").text, "0.0008")
            const program = JSON.parse(backend.programJson)
            backend.programJson = JSON.stringify(Object.assign(program, { requests: 3 }))
            compare(item("value").text, "0.0008")
        }

        function test_a_point_goes_only_with_an_action_that_takes_one() {
            setUp()
            view.page = 2
            backend.secretId = root.id
            backend.secretJson = JSON.stringify(Object.assign({}, secret, { actions: ["release", "derive"] }))
            verify(!item("point").visible)
            verify(item("raise").enabled)
            item("kind").currentIndex = 1
            verify(item("point").visible)
            verify(!item("raise").enabled, "it takes a point")
            type("point", "44".repeat(32))
            verify(item("raise").enabled)
            const dialog = item("confirm")
            item("raise").clicked()
            tryCompare(dialog, "opened", true)
            findChild(dialog.footer, "confirmRaise").clicked()
            compare(last(), ["raiseEvent", root.id, "derive", "44".repeat(32)])
            tryCompare(dialog, "visible", false)
            // What was typed for the one before stays behind.
            item("kind").currentIndex = 0
            verify(!item("point").visible)
            item("raise").clicked()
            tryCompare(dialog, "opened", true)
            findChild(dialog.footer, "confirmRaise").clicked()
            compare(last(), ["raiseEvent", root.id, "release", ""])
        }

        function test_a_release_is_opened_into_a_file() {
            setUp()
            view.page = 2
            backend.secretId = root.id
            backend.secretJson = JSON.stringify(secret)
            compare(item("parts").text, "This secret was not released.")
            backend.eventJson = JSON.stringify({ action: "release", done: false, parts: [{ seat: 1, wrong: false }, { seat: 2, wrong: true }] })
            compare(item("parts").text, "1 of the 11 shares that it takes are there.")
            verify(!item("openRelease").enabled)
            type("out", "/tmp/secret")
            item("openRelease").clicked()
            compare(last(), ["openRelease", root.id, "", "/tmp/secret"])
            const job = { number: 3, what: "openRelease", subject: root.id, state: "done" }
            backend.jobsJson = JSON.stringify([Object.assign({}, job, { result: { opened: true, path: "/tmp/secret", wrongSeats: [] } })])
            verify(item("openJob").message.includes("/tmp/secret"))
            verify(!item("wrongShares").visible)
            backend.jobsJson = JSON.stringify([Object.assign({}, job, { result: { opened: false, path: "/tmp/secret", wrongSeats: [2] } })])
            verify(item("wrongShares").visible)
            compare(item("openJob").severity, LogosNotice.Warning)
            type("releaseDossier", "/tmp/dossier")
            findChild(item("wrongShares"), "dispute").clicked()
            compare(last(), ["disputeRelease", root.id, "/tmp/dossier"])
        }

        function test_an_error_can_be_put_away_and_comes_back() {
            for (const error of ["wardens_module does not answer", "another"]) {
                backend.lastError = error
                verify(item("error").visible)
                compare(item("error").message, error)
                item("error").hide()
                verify(!item("error").visible)
                compare(last(), ["clearError"])
            }
        }

        function test_bonds_in_another_token_are_in_its_own_units() {
            setUp()
            backend.programJson = JSON.stringify({ n: 16, t: 11, seatBond: "1000000", leastBond: "1100000", asset: { token: "99".repeat(32) } })
            backend.wardenJson = JSON.stringify({ bond: "2000000", unbonding: null, away: false, inPool: true })
            compare(item("bond").value, "2\u202f000\u202f000\u00a0units of token 99999999…99999999")
            type("amount", "1.5")
            verify(!item("unbond").enabled, "its decimals are not known")
            type("amount", "15")
            item("unbond").clicked()
            compare(last(), ["unbond", "15"])
            view.page = 1
            type("value", "1.5")
            verify(!item("request").enabled)
            type("value", "1000")
            verify(item("request").enabled)
        }

        function test_trouble_while_looking_shows_while_it_lasts() {
            verify(!item("pollError").visible)
            backend.pollError = "No LEZ wallet is open, or it has no accounts: open it in the LEZ wallet app"
            verify(item("pollError").visible)
            verify(!item("error").visible, "it is not an error of something asked for")
            setUp()
            const status = JSON.parse(backend.statusJson)
            backend.statusJson = JSON.stringify(Object.assign(status, { error: backend.pollError }))
            verify(!item("nodeError").visible, "said once")
            backend.pollError = ""
            verify(!item("pollError").visible)
            verify(item("nodeError").visible)
        }

        function test_it_fits_a_phone() {
            setUp()
            root.width = 390
            for (const page of [0, 1, 2, 3]) {
                view.page = page
                wait(20)
            }
            root.width = 1100
        }
    }
}
