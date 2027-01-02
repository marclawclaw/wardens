import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Auctions.js" as Auctions

Rectangle {
    id: root

    // The host sets `logos`. Tests set a backend of their own.
    property var backend: typeof logos !== "undefined" && logos ? logos.module("auction_ui") : null

    readonly property var config: Auctions.read(backend ? backend.configJson : "", null)
    readonly property var accounts: Auctions.read(backend ? backend.accountsJson : "", [])
    readonly property var jobs: Auctions.read(backend ? backend.jobsJson : "", [])
    /// What auction_module found, or null until it has looked.
    readonly property var found: Auctions.read(backend ? backend.auctionsJson : "", null)
    // Each look has another `now`. The list is made anew only if the auctions changed.
    readonly property string auctionsFound: JSON.stringify(found ? found.auctions : [])
    readonly property var auctions: JSON.parse(auctionsFound)

    /// Who this is on LEZ, as a seller and a bidder.
    readonly property string account: config ? config.account : ""
    /// The time as auction_module has it, which goes on between its answers.
    property real now: 0
    /// The number of the auction that was picked, or -1 for the newest.
    property int picked: -1

    property alias page: sections.currentIndex

    color: Theme.palette.background

    onFoundChanged: {
        clock.heard = Date.now()
        clock.tick()
    }

    Timer {
        id: clock
        /// When this device heard `found.now`, by its own clock.
        property real heard: 0
        function tick() {
            if (root.found) root.now = root.found.now + Date.now() - heard
        }
        interval: 1000
        repeat: true
        running: root.auctions.some(auction => auction.stage === "bidding")
        onTriggered: tick()
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pageMargin(root.width)
        spacing: Theme.spacing.large

        LogosNotice {
            objectName: "error"
            Layout.fillWidth: true
            severity: LogosNotice.Error
            message: root.backend ? root.backend.lastError : ""
            shown: message.length > 0
            closable: true
            onDismissed: {
                root.backend.clearError()
                shown = Qt.binding(() => message.length > 0)
            }
        }

        // What goes wrong while looking at LEZ. It goes when a look succeeds.
        LogosNotice {
            objectName: "pollError"
            Layout.fillWidth: true
            severity: LogosNotice.Warning
            message: root.backend ? root.backend.pollError : ""
            shown: message.length > 0
        }

        LogosSections {
            id: sections
            objectName: "sections"
            Layout.fillWidth: true
            Layout.fillHeight: true
            title: qsTr("Sealed Auction")
            subtitle: qsTr("Nobody can read a bid before closing time, not even the seller. This is a toy: no money moves.")
            sections: [{ title: qsTr("Auctions") }, { title: qsTr("Sell") }, { title: qsTr("Settings") }]
            canGoBack: currentIndex === 0 && auctions.showingDetail
            backTitle: qsTr("Auctions")
            onBackRequested: auctions.detailOpen = false

            StackLayout {
                anchors.fill: parent
                // Until it is configured, only the settings are of use.
                currentIndex: root.config || sections.currentIndex === 2 ? sections.currentIndex : 3

                AuctionsPage {
                    id: auctions
                    app: root
                    onSell: sections.currentIndex = 1
                }
                SellPage {
                    app: root
                }
                SettingsPage {
                    app: root
                }
                LogosStateView {
                    objectName: "notReady"
                    readonly property bool answered: !!root.backend && root.backend.available
                    kind: answered ? LogosStateView.Empty : LogosStateView.Loading
                    title: answered ? qsTr("Choose the auction program") : qsTr("Waiting for the auction module")
                    message: answered ? qsTr("Enter the program that holds the auctions on LEZ, and the account you sell and bid with.")
                                      : qsTr("It has not answered yet.")
                    rightActions: [
                        LogosButton {
                            objectName: "setUp"
                            text: qsTr("Open the settings")
                            variant: LogosButton.Variant.Primary
                            onClicked: sections.currentIndex = 2
                        }
                    ]
                }
            }
        }
    }
}
