import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts

import "Auctions.js" as Auctions

Page {
    id: page

    readonly property var config: app ? app.config : null
    /// What is used without an account: the wallet's first one.
    readonly property string first: app && app.accounts.length > 0 ? app.accounts[0] : ""
    readonly property string chosen: account.text.trim() === "" ? first : Auctions.accountHex(account.text)
    readonly property string wanted: program.text.trim().toLowerCase()

    // What was saved, and not each look at it: that would undo what is being typed.
    readonly property string saved: JSON.stringify(config)
    onSavedChanged: {
        program.text = config ? config.program : ""
        account.text = config ? Auctions.accountBase58(config.account) : ""
    }

    LogosFormLayout {
        Layout.fillWidth: true
        rightActions: [
            LogosButton {
                objectName: "save"
                text: qsTr("Save")
                variant: LogosButton.Variant.Primary
                enabled: Auctions.isId(program.text) && page.chosen !== ""
                         && !(page.config && page.config.program === page.wanted && page.config.account === page.chosen)
                onClicked: page.app.backend.configure(JSON.stringify({ program: page.wanted, account: page.chosen }))
            }
        ]
        LogosFormField {
            label: qsTr("Auction program")
            help: qsTr("The program on LEZ that holds the auctions. Everyone who takes part uses the same one.")
            error: program.text === "" || Auctions.isId(program.text) ? "" : qsTr("It is 64 hex digits.")
            LogosTextField {
                id: program
                objectName: "program"
            }
        }
        LogosFormField {
            label: qsTr("Your account")
            help: page.first !== "" ? qsTr("You sell and bid with it, and it pays the fees. Without one, it is the first account of the open wallet.")
                                    : qsTr("You sell and bid with it, and it pays the fees. Open its wallet in the LEZ wallet app.")
            error: account.text.trim() === "" || page.chosen !== "" ? "" : qsTr("An account is as the LEZ wallet shows it, or 64 hex digits.")
            LogosTextField {
                id: account
                objectName: "account"
                placeholderText: Auctions.accountBase58(page.first)
            }
        }
    }
}
