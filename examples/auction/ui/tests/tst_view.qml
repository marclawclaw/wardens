import QtQuick
import QtTest

import Logos.Controls

import "../src/qml"

// The view on a stand-in for its backend, with answers in the form that auction_module gives them.
Item {
    id: root
    width: 1100
    height: 900

    QtObject {
        id: backend
        property bool available: true
        property string configJson: ""
        property string accountsJson: ""
        property string auctionsJson: ""
        property string jobsJson: ""
        property string lastError: ""
        property string pollError: ""
        property var calls: []
        function say(...call) { calls = [...calls, call] }
        function configure(json) { say("configure", JSON.parse(json)) }
        function openAuction(json) { say("openAuction", JSON.parse(json)) }
        function start(number) { say("start", number) }
        function bid(number, amount) { say("bid", number, amount) }
        function close(number) { say("close", number) }
        function settle(number) { say("settle", number) }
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

        readonly property string me: "96699a16486ec00f5719ec6eeeb6ed5c9d373c28da2ebc44f3e8d005b7e8d682"
        readonly property string meInBase58: "B89YsbMh2D1esiMg9CHQ7e7o5UCwxJm5X8ryjPsLLVHB"
        readonly property string other: "44".repeat(32)
        readonly property string program: "11".repeat(32)
        readonly property real now: 1800000000000

        function init() {
            for (const name of ["accountsJson", "auctionsJson", "jobsJson", "lastError", "pollError"]) backend[name] = ""
            backend.configJson = JSON.stringify({ program, account: me })
            backend.available = true
            view.picked = -1
            view.page = 0
            for (const name of ["title", "reserve", "amount"]) item(name).text = ""
            item("minutes").text = "10"
            backend.calls = []
        }

        function auction(stage, changes) {
            return Object.assign({ number: 0, title: "A painting of the harbour", seller: other, reserve: "100", length: 600000,
                                   secret: "aa".repeat(32), stage, closes: null, shares: null, bids: [], winner: null }, changes)
        }

        function bid(changes) {
            return Object.assign({ bidder: other, sealed: "cafe" + "77".repeat(60), amount: null, mine: false }, changes)
        }

        function show(...auctions) {
            backend.auctionsJson = JSON.stringify({ now, wardens: "55".repeat(32), maxBids: 8, auctions })
        }

        function job(what, subject, state, error) {
            backend.jobsJson = JSON.stringify([{ number: 1, what, subject, state, error }])
        }

        function item(name) {
            const found = findChild(view, name)
            verify(found, name)
            return found
        }

        function last() { return backend.calls[backend.calls.length - 1] }

        /// Every text that the view shows now.
        function texts(of) {
            let found = []
            for (const child of (of || view).children)
                if (child.visible) found = [...found, ...(typeof child.text === "string" ? [child.text] : []), ...texts(child)]
            return found
        }

        function actions() {
            return ["start", "bid", "close", "settle"].filter(name => item(name).visible)
        }

        function test_without_a_program_it_leads_to_the_settings() {
            verify(!item("notReady").visible)
            backend.configJson = ""
            verify(item("notReady").visible)
            compare(item("notReady").title, "Choose the auction program")
            view.page = 1
            verify(item("notReady").visible)
            item("setUp").clicked()
            compare(view.page, 2)
            verify(!item("notReady").visible)
            backend.available = false
            compare(item("notReady").title, "Waiting for the auction module")
        }

        function test_settings_take_an_account_as_the_wallet_shows_it_or_in_hex() {
            backend.configJson = ""
            view.page = 2
            verify(!item("save").enabled)
            item("program").text = "AB".repeat(32)
            verify(!item("save").enabled, "there is no account to use")
            for (const given of [meInBase58, "Public/" + meInBase58, me.toUpperCase()]) {
                item("account").text = given
                item("save").clicked()
                compare(last(), ["configure", { program: "ab".repeat(32), account: me }])
            }
            item("account").text = "nobody"
            verify(!item("save").enabled)
            item("account").text = me
            item("program").text = "AB"
            verify(!item("save").enabled)
        }

        function test_settings_offer_the_first_account_of_the_wallet() {
            backend.configJson = ""
            view.page = 2
            backend.accountsJson = JSON.stringify([me, other])
            compare(item("account").placeholderText, meInBase58)
            item("program").text = program
            item("save").clicked()
            compare(last()[1].account, me)
        }

        function test_settings_show_what_is_saved() {
            view.page = 2
            compare(item("program").text, program)
            compare(item("account").text, meInBase58)
            verify(!item("save").enabled, "nothing is changed")
            item("account").text = other
            // Another look at the same settings does not undo what is typed.
            backend.configJson += " "
            compare(item("account").text, other)
            verify(item("save").enabled)
        }

        function test_a_seller_opens_an_auction() {
            view.page = 1
            verify(!item("openAuction").enabled)
            item("title").text = " A painting "
            item("reserve").text = "340000000000000000000"
            item("minutes").text = "90"
            item("openAuction").clicked()
            compare(last(), ["openAuction", { title: "A painting", reserve: "340000000000000000000", length: 5400000 }])
            job("open", "", "waiting")
            verify(!item("openAuction").enabled, "one at a time")
            job("open", "", "failed", "no wallet is open")
            compare(item("openJob").message, "no wallet is open")
            verify(item("openAuction").enabled)
        }

        function test_what_a_seller_enters_is_checked_data() {
            return [
                { tag: "the longest title", field: "title", text: "é".repeat(40), fits: true },
                { tag: "title too long", field: "title", text: "é".repeat(40) + "e", fits: false },
                { tag: "blank title", field: "title", text: "  ", fits: false },
                { tag: "no reserve", field: "reserve", text: "0", fits: false },
                { tag: "fraction", field: "reserve", text: "1.5", fits: false },
                { tag: "negative", field: "reserve", text: "-1", fits: false },
                { tag: "exponent", field: "reserve", text: "1e3", fits: false },
                { tag: "no time", field: "minutes", text: "0", fits: false },
                { tag: "30 days", field: "minutes", text: "43200", fits: true },
                { tag: "more than 30 days", field: "minutes", text: "43201", fits: false },
                { tag: "half a minute", field: "minutes", text: "0.5", fits: false }
            ]
        }

        function test_what_a_seller_enters_is_checked(data) {
            view.page = 1
            item("title").text = "A painting"
            item("reserve").text = "100"
            verify(item("openAuction").enabled)
            item(data.field).text = data.text
            compare(item("openAuction").enabled, data.fits)
        }

        function test_there_may_be_no_auctions() {
            verify(item("noAuctions").visible)
            compare(item("noAuctions").title, "Looking for auctions")
            show()
            compare(item("noAuctions").title, "No auctions yet")
            item("sell").clicked()
            compare(view.page, 1)
            show(auction("making"))
            view.page = 0
            verify(!item("noAuctions").visible)
        }

        function test_the_newest_auction_shows_until_another_is_picked() {
            show(auction("making", { number: 1, title: "A boat" }), auction("ready"))
            compare(item("lot").text, "A boat")
            item("auction-0").clicked()
            compare(item("lot").text, "A painting of the harbour")
            item("start").clicked()
            compare(last(), ["start", 0])
        }

        function test_each_stage_says_what_can_be_done_data() {
            return [
                { tag: "making", says: "The wardens are making its key.", actions: [] },
                { tag: "ready", says: "Anyone can start the bidding, which then goes on for 10 min.", actions: ["start"] },
                { tag: "bidding", says: "not even the seller", actions: ["bid"] },
                { tag: "ended", says: "Anyone can now have the wardens release the key, and pays their fee.", actions: ["close"] },
                { tag: "opening", says: "1 of the 2 shares", actions: [] },
                { tag: "openable", says: "Anyone can now open the bids", actions: ["settle"] },
                { tag: "over", says: "Nobody bid.", actions: [] },
                { tag: "lost", says: "stay sealed for good", actions: [] }
            ]
        }

        function test_each_stage_says_what_can_be_done(data) {
            show(auction(data.tag, { closes: data.tag === "bidding" ? now + 60000 : null,
                                     shares: data.tag === "opening" ? { given: 1, needed: 2 } : null }))
            verify(item("stage").message.includes(data.says), item("stage").message)
            compare(actions(), data.actions)
        }

        function test_shares_may_not_be_counted_yet() {
            show(auction("opening"))
            compare(item("stage").message, "The wardens are releasing the key.")
        }

        function test_a_bidder_bids() {
            show(auction("bidding", { closes: now + 252000 }))
            compare(item("left").text, "4 min 12 s left")
            for (const wrong of ["", "0", "-5", "1.5", "007", "ten"]) {
                item("amount").text = wrong
                verify(!item("bid").enabled, wrong)
            }
            item("amount").text = "90071992547409931"
            item("bid").clicked()
            compare(last(), ["bid", 0, "90071992547409931"])
            job("bid", "0", "waiting")
            verify(!item("bid").enabled, "one at a time")
            job("bid", "0", "done")
            compare(item("job").message, "Your bid is in, and it is sealed.")
        }

        function test_a_bid_is_for_the_auction_it_was_typed_for() {
            const first = auction("bidding", { closes: now + 60000 })
            show(first)
            item("amount").text = "150"
            show(auction("bidding", { number: 1, closes: now + 60000 }), first)
            item("bid").clicked()
            compare(last(), ["bid", 0, "150"], "a newer one does not take its place")
            item("auction-1").clicked()
            compare(item("amount").text, "")
        }

        function test_time_goes_on_between_looks() {
            show(auction("bidding", { closes: now + 2000 }))
            item("amount").text = "150"
            verify(item("bid").enabled)
            tryCompare(item("left"), "text", "Closing time has come", 4000)
            verify(!item("bid").enabled)
            // A look that finds the same auctions has another time.
            backend.auctionsJson = backend.auctionsJson.replace(String(now), String(now - 58000))
            compare(item("left").text, "1 min left")
        }

        function test_a_full_auction_takes_only_bids_that_replace_one() {
            const bids = Array.from({ length: 8 }, () => bid())
            show(auction("bidding", { closes: now + 60000, bids }))
            item("amount").text = "150"
            verify(!item("bid").enabled)
            bids[3].mine = true
            show(auction("bidding", { closes: now + 60000, bids }))
            verify(item("bid").enabled)
        }

        function test_no_amount_shows_before_it_is_over_data() {
            return ["bidding", "ended", "opening", "openable", "lost"].map(stage => ({ tag: stage }))
        }

        function test_no_amount_shows_before_it_is_over(data) {
            const bids = [bid({ amount: "98765" }), bid({ bidder: me, mine: true, amount: "43210" })]
            const grouped = /98.?765|43.?210/
            show(auction(data.tag, { closes: now + 60000, bids, winner: 0 }))
            verify(!texts().some(text => grouped.test(text)), "sealed")
            compare(item("bid-0").value, "Sealed")
            compare(item("bid-0").subtitle, "cafe7777…77777777")
            compare(item("bid-1").title, "Your bid")
            show(auction("over", { bids, winner: 0 }))
            compare(texts().filter(text => grouped.test(text)).length, 3, "both bids, and the winning one once more")
        }

        function test_the_highest_bid_wins() {
            const bids = [bid({ amount: "150" }), bid({ bidder: me, mine: true, amount: "2500" }), bid()]
            show(auction("over", { bids, winner: 1 }))
            compare(item("stage").message, "It is over. You won with 2\u202f500.")
            compare(item("bid-1").subtitle, "Winner")
            compare(item("bid-0").subtitle, "")
            compare(item("bid-0").value, "150")
            compare(item("bid-2").value, "Did not open")
            bids[1].mine = false
            show(auction("over", { bids, winner: 0 }))
            compare(item("stage").message, "It is over. 5bV6jUfh…xr3joew5 won with 150.")
        }

        function test_nobody_wins_below_the_reserve() {
            show(auction("over", { bids: [bid({ amount: "99" }), bid()] }))
            compare(item("stage").message, "It is over. No bid reached the reserve, so nobody won.")
            compare(item("bid-0").subtitle, "")
            compare(item("bid-1").value, "Did not open")
        }

        function test_closing_is_confirmed_first() {
            show(auction("ended"))
            item("close").clicked()
            compare(backend.calls.length, 0, "it asks first")
            const dialog = item("confirm")
            tryCompare(dialog, "opened", true)
            waitForPolish(root.Window.window)
            verify(dialog.message.includes("the wardens' fee"))
            verify(dialog.height >= dialog.implicitHeight, "the message has its room")
            verify(!dialog.messageItem.truncated)
            item("confirmClose").clicked()
            compare(last(), ["close", 0])
            tryCompare(dialog, "opened", false)
        }

        function test_anyone_opens_the_bids() {
            show(auction("openable"))
            item("settle").clicked()
            compare(last(), ["settle", 0])
            job("settle", "0", "waiting")
            verify(!item("settle").enabled)
            verify(item("job").message.startsWith("Putting the key together"))
            job("settle", "0", "failed", "too few shares")
            compare(item("job").message, "too few shares")
            verify(item("settle").enabled)
        }

        function test_a_job_shows_with_its_auction_while_it_matters() {
            job("start", "0", "done")
            show(auction("ready", { number: 1 }), auction("ready"))
            verify(!item("job").shown, "it is another's")
            item("auction-0").clicked()
            verify(item("job").shown)
            show(auction("bidding", { closes: now + 60000 }))
            verify(!item("job").shown, "the auction has moved on")
            job("bid", "0", "failed", "the bidding is over")
            show(auction("ended"))
            compare(item("job").message, "the bidding is over")
            verify(item("job").shown, "a bid that did not get in is still news")
        }

        function test_on_a_phone_the_auction_replaces_the_list() {
            root.width = 420
            show(auction("ready"))
            item("auction-0").clicked()
            verify(item("start").visible)
            verify(!item("auction-0").visible)
            item("sections").backRequested()
            verify(!item("start").visible)
            verify(item("auction-0").visible)
            root.width = 1100
        }

        function test_the_forms_fit_their_page() {
            const card = item("sections").sectionItem
            for (const [page, name] of [[1, "openAuction"], [2, "save"]]) {
                view.page = page
                waitForPolish(root.Window.window)
                const button = item(name)
                verify(button.width > 0)
                verify(button.mapToItem(card, button.width, 0).x <= card.width - 16, name)
            }
        }

        function test_errors_show_until_they_are_dismissed() {
            backend.lastError = "refused"
            verify(item("error").shown)
            item("error").dismissed()
            compare(backend.lastError, "")
            verify(!item("error").shown)
        }
    }
}
