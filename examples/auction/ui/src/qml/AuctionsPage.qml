import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Auctions.js" as Auctions

// The auctions, and beside them the one that is picked.
Item {
    id: page

    /// Main.qml, with what the backend says.
    property var app
    property alias detailOpen: panes.detailOpen
    readonly property alias showingDetail: panes.showingDetail

    readonly property var auction: !app ? null : app.auctions.find(auction => auction.number === app.picked) || app.auctions[0] || null
    readonly property int number: auction ? auction.number : -1
    readonly property string stage: auction ? auction.stage : ""
    readonly property bool over: stage === "over"
    readonly property var bids: auction ? auction.bids : []
    /// The position of the bid that won, or -1.
    readonly property int winner: auction && auction.stage === "over" && auction.winner !== null ? auction.winner : -1
    readonly property real remaining: auction && auction.stage === "bidding" ? Math.max(0, auction.closes - app.now) : 0
    readonly property bool hasBid: bids.some(bid => bid.mine)
    readonly property bool full: !!app && !!app.found && bids.length >= app.found.maxBids && !hasBid

    /// What can be done now, and the latest job on the auction.
    readonly property string next: Auctions.next(stage)
    readonly property var job: app ? app.jobs.find(job => job.subject === String(number)) || null : null
    readonly property bool busy: !!job && job.state === "waiting"

    signal sell()

    function who(account) {
        const shown = Auctions.short_(Auctions.accountBase58(account))
        return account === app.account ? qsTr("%1 (you)").arg(shown) : shown
    }

    function result() {
        if (auction.bids.length === 0) return qsTr("It is over. Nobody bid.")
        if (auction.winner === null) return qsTr("It is over. No bid reached the reserve, so nobody won.")
        const bid = auction.bids[auction.winner]
        return bid.mine ? qsTr("It is over. You won with %1.").arg(Auctions.grouped(bid.amount))
                        : qsTr("It is over. %1 won with %2.").arg(who(bid.bidder)).arg(Auctions.grouped(bid.amount))
    }

    function stageText() {
        switch (auction ? auction.stage : "") {
        case "making": return qsTr("The wardens are making its key. That takes them some minutes, and then anyone can start the bidding.")
        case "ready": return qsTr("Its key is ready. Anyone can start the bidding, which then goes on for %1.").arg(Auctions.duration(auction.length))
        case "bidding": return qsTr("Anyone can bid. Until closing time nobody can read a bid, not even the seller.")
        case "ended": return qsTr("Bidding is over. Anyone can now have the wardens release the key, and pays their fee.")
        case "opening": return auction.shares
            ? qsTr("The wardens are releasing the key: %1 of the %2 shares it takes are there.").arg(auction.shares.given).arg(auction.shares.needed)
            : qsTr("The wardens are releasing the key.")
        case "openable": return qsTr("The key is released. Anyone can now open the bids, all of them at once, whether their bidders like it or not.")
        case "over": return result()
        case "lost": return qsTr("The wardens gave up its key. Its bids stay sealed for good, and nobody wins.")
        }
        return ""
    }

    LogosStateView {
        objectName: "noAuctions"
        readonly property bool looked: !!page.app && !!page.app.found
        anchors.fill: parent
        visible: !page.auction
        kind: looked ? LogosStateView.Empty : LogosStateView.Loading
        title: looked ? qsTr("No auctions yet") : qsTr("Looking for auctions")
        message: looked ? qsTr("Sell something, and others can bid on it.") : qsTr("Reading the program on LEZ.")
        rightActions: [
            LogosButton {
                objectName: "sell"
                text: qsTr("Sell something")
                variant: LogosButton.Variant.Primary
                onClicked: page.sell()
            }
        ]
    }

    LogosListDetail {
        id: panes
        anchors.fill: parent
        // Within the round corners of the card.
        anchors.topMargin: Theme.spacing.radiusXlarge
        anchors.bottomMargin: Theme.spacing.radiusXlarge
        visible: !!page.auction
        // The bids need the room more than the titles do.
        listWidth: 240
        list: LogosListView {
            objectName: "auctions"
            spacing: 0
            model: page.app ? page.app.auctions : []
            delegate: LogosListRow {
                required property var modelData
                objectName: "auction-" + modelData.number
                width: ListView.view.width
                title: modelData.title
                subtitle: Auctions.stageName(modelData.stage)
                selected: panes.twoPane && page.number === modelData.number
                showChevron: !panes.twoPane
                onClicked: {
                    page.app.picked = modelData.number
                    panes.detailOpen = true
                }
            }
        }
        detail: Page {
            app: page.app

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.tiny
                Heading {
                    objectName: "lot"
                    text: page.auction ? page.auction.title : ""
                }
                LogosText {
                    objectName: "terms"
                    Layout.fillWidth: true
                    text: page.auction ? qsTr("Auction %1, sold by %2. The reserve is %3.").arg(page.number).arg(page.who(page.auction.seller))
                                             .arg(Auctions.grouped(page.auction.reserve)) : ""
                    color: Theme.palette.textSecondary
                    wrapMode: Text.Wrap
                }
            }

            LogosNotice {
                objectName: "stage"
                Layout.fillWidth: true
                severity: page.stage === "lost" ? LogosNotice.Warning
                        : page.winner >= 0 ? LogosNotice.Success : LogosNotice.Info
                message: page.stageText()
            }

            ColumnLayout {
                objectName: "bidding"
                Layout.fillWidth: true
                visible: page.stage === "bidding"
                spacing: Theme.spacing.medium
                Heading {
                    objectName: "left"
                    text: page.remaining > 0 ? qsTr("%1 left").arg(Auctions.duration(page.remaining)) : qsTr("Closing time has come")
                }
                LogosFormField {
                    Layout.fillWidth: true
                    label: qsTr("Your bid")
                    help: page.full ? qsTr("This auction has all the bids it can take.")
                        : page.hasBid ? qsTr("A new bid takes the place of your earlier one.")
                                      : qsTr("A whole number. A bid below the reserve can't win.")
                    error: amount.text === "" || Auctions.isAmount(amount.text) ? "" : qsTr("It is a whole number, more than 0.")
                    LogosTextField {
                        id: amount
                        objectName: "amount"
                        // What is typed is for this auction, even if a newer one turns up.
                        onTextChanged: if (text !== "") page.app.picked = page.number
                        readonly property int auction: page.number
                        onAuctionChanged: text = ""
                    }
                }
                LogosButton {
                    objectName: "bid"
                    text: qsTr("Seal and send the bid")
                    variant: LogosButton.Variant.Primary
                    enabled: Auctions.isAmount(amount.text) && page.remaining > 0 && !page.full && !page.busy
                    onClicked: page.app.backend.bid(page.number, amount.text.trim())
                }
            }
            LogosButton {
                objectName: "start"
                visible: page.next === "start"
                enabled: !page.busy
                text: qsTr("Start the bidding")
                variant: LogosButton.Variant.Primary
                onClicked: page.app.backend.start(page.number)
            }
            LogosButton {
                objectName: "close"
                visible: page.next === "close"
                enabled: !page.busy
                text: qsTr("Close: have the key released")
                variant: LogosButton.Variant.Primary
                onClicked: {
                    confirm.number = page.number
                    confirm.open()
                }
            }
            LogosButton {
                objectName: "settle"
                visible: page.next === "settle"
                enabled: !page.busy
                text: qsTr("Open the bids")
                variant: LogosButton.Variant.Primary
                onClicked: page.app.backend.settle(page.number)
            }
            JobNotice {
                objectName: "job"
                // Once the auction has moved on, its stage says so. But a bid that did not get in is still news.
                job: page.job && (page.job.what === page.next || page.job.what === "bid" && page.job.state !== "done") ? page.job : null
                waitingText: !job ? "" : ({ start: qsTr("Starting the bidding."), bid: qsTr("Sealing your bid and sending it."),
                                            close: qsTr("Asking the wardens to release the key."),
                                            settle: qsTr("Putting the key together from the wardens' shares, and opening the bids.") })[job.what]
                doneText: !job ? "" : job.what === "bid" ? qsTr("Your bid is in, and it is sealed.") : qsTr("LEZ has taken it. It shows here within seconds.")
            }

            ColumnLayout {
                Layout.fillWidth: true
                visible: page.bids.length > 0
                spacing: 0
                Heading {
                    text: qsTr("Bids")
                }
                Repeater {
                    model: page.bids
                    LogosListRow {
                        id: bid
                        required property var modelData
                        required property int index
                        readonly property bool won: page.winner === index
                        objectName: "bid-" + index
                        Layout.fillWidth: true
                        // It is only to be read.
                        hoverEnabled: false
                        focusPolicy: Qt.NoFocus
                        leftPadding: 0
                        rightPadding: 0
                        title: modelData.mine ? qsTr("Your bid") : Auctions.short_(Auctions.accountBase58(modelData.bidder))
                        subtitle: won ? qsTr("Winner") : page.over ? "" : Auctions.short_(modelData.sealed)
                        subtitleItem.color: won ? Theme.palette.success : Theme.palette.textSecondary
                        value: !page.over ? qsTr("Sealed") : modelData.amount === null ? qsTr("Did not open") : Auctions.grouped(modelData.amount)
                        valueItem.color: won ? Theme.palette.success : page.over && modelData.amount !== null ? Theme.palette.text : Theme.palette.textSecondary
                    }
                }
            }
        }
    }

    LogosWarningDialog {
        id: confirm
        objectName: "confirm"
        property int number: -1
        // On the window: the page can be narrower than the message needs.
        anchors.centerIn: Controls.Overlay.overlay
        title: qsTr("Have the key of auction %1 released?").arg(number)
        message: qsTr("You pay the wardens' fee for it. Then everyone can open every bid, and nobody can take that back.")
        leftActions: [
            LogosButton {
                text: qsTr("Cancel")
                onClicked: confirm.close()
            }
        ]
        rightActions: [
            LogosButton {
                objectName: "confirmClose"
                text: qsTr("Release the key")
                variant: LogosButton.Variant.Primary
                onClicked: {
                    confirm.close()
                    page.app.backend.close(confirm.number)
                }
            }
        ]
    }
}
