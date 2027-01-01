import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts

import "Auctions.js" as Auctions

Page {
    id: page

    readonly property var opened: app ? app.jobs.find(job => job.what === "open") || null : null
    readonly property bool titleFits: Auctions.size(title.text.trim()) <= 80
    // A minute to 30 days.
    readonly property bool lengthFits: /^[1-9]\d{0,4}$/.test(minutes.text.trim()) && Number(minutes.text) <= 43200

    LogosNotice {
        objectName: "note"
        Layout.fillWidth: true
        message: qsTr("The wardens first make a key for the auction, which takes them some minutes. Bids are sealed with it, and none of the wardens ever has it. The time for bids starts once someone starts the bidding.")
    }
    LogosFormLayout {
        Layout.fillWidth: true
        rightActions: [
            LogosButton {
                objectName: "openAuction"
                text: qsTr("Open the auction")
                variant: LogosButton.Variant.Primary
                enabled: title.text.trim() !== "" && page.titleFits && Auctions.isAmount(reserve.text) && page.lengthFits
                         && !(page.opened && page.opened.state === "waiting")
                onClicked: {
                    page.app.picked = -1
                    page.app.backend.openAuction(JSON.stringify({ title: title.text.trim(), reserve: reserve.text.trim(),
                                                                  length: Number(minutes.text) * 60000 }))
                }
            }
        ]
        LogosFormField {
            label: qsTr("What you sell")
            error: page.titleFits ? "" : qsTr("This is too long. It can take 80 bytes, which is 80 plain letters.")
            LogosTextField {
                id: title
                objectName: "title"
                placeholderText: qsTr("A painting of the harbour")
            }
        }
        LogosFormField {
            label: qsTr("Reserve")
            help: qsTr("The least you sell it for. Everyone sees it.")
            error: reserve.text === "" || Auctions.isAmount(reserve.text) ? "" : qsTr("It is a whole number, more than 0.")
            LogosTextField {
                id: reserve
                objectName: "reserve"
                placeholderText: "100"
            }
        }
        LogosFormField {
            label: qsTr("Minutes for bids")
            help: qsTr("After that, the bids can be opened.")
            error: page.lengthFits ? "" : qsTr("It is a whole number, from 1 to 43200, which is 30 days.")
            LogosTextField {
                id: minutes
                objectName: "minutes"
                text: "10"
            }
        }
    }
    JobNotice {
        objectName: "openJob"
        job: page.opened
        waitingText: qsTr("Opening the auction, and asking the wardens for its key.")
        doneText: qsTr("The auction is open. Under Auctions, you see when its key is ready.")
    }
}
