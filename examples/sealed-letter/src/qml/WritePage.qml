import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Letters.js" as Letters

Page {
    id: page

    readonly property var letters: app ? app.letters.filter(letter => letter.secret.requester.account === app.account) : []
    readonly property var asked: app ? Letters.job(app.jobs, "askForKey", "") : null
    /// The letter that is being written: the one that was picked, or else the latest.
    property string picked: ""
    readonly property var letter: letters.find(letter => letter.id === picked) || letters[0] || null
    readonly property string stage: Letters.stage(letter ? letter.secret : null, null, 0)
    readonly property var sealedLetter: app && letter && app.sealedLetter && app.sealedLetter.id === letter.id ? app.sealedLetter : null

    function stageName(stage) {
        return ({ making: qsTr("The wardens are making its key"), closed: qsTr("Its key is ready"),
                  opening: qsTr("Its keeper let it be opened"), lost: qsTr("The wardens gave up its key") })[stage] || ""
    }

    Heading {
        text: qsTr("Who it is for")
    }
    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Reader's key")
        help: qsTr("The reader finds it under Read. Without one, the letter is for you.")
        error: reader.text === "" || Letters.isId(reader.text) ? "" : qsTr("A key is 64 hex digits.")
        LogosTextField {
            id: reader
            objectName: "reader"
            placeholderText: page.app ? page.app.readerKey : ""
        }
    }
    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Keeper's account")
        help: qsTr("The only one who can let the reader open it. The keeper can't read it. Without one, you are the keeper.")
        error: keeper.text === "" || Letters.accountHex(keeper.text) !== "" ? "" : qsTr("An account is as the LEZ wallet shows it, or 64 hex digits.")
        LogosTextField {
            id: keeper
            objectName: "keeper"
            placeholderText: page.app ? Letters.accountBase58(page.app.account) : ""
        }
    }
    LogosButton {
        objectName: "askForKey"
        readonly property string to: page.app ? reader.text.trim().toLowerCase() || page.app.readerKey : ""
        readonly property string by: page.app ? keeper.text.trim() === "" ? page.app.account : Letters.accountHex(keeper.text) : ""
        text: qsTr("Get a key for a letter")
        variant: LogosButton.Variant.Primary
        enabled: Letters.isId(to) && by !== "" && !(page.asked && page.asked.state === "waiting")
        onClicked: {
            page.picked = ""
            page.app.backend.askForKey(to, by)
        }
    }
    JobNotice {
        objectName: "askJob"
        job: page.asked
        waitingText: qsTr("Asking the wardens for a key.")
        doneText: qsTr("The wardens make the key together within minutes, and none of them ever has it.")
    }

    Heading {
        visible: page.letters.length > 0
        text: qsTr("Your letters")
    }
    ColumnLayout {
        Layout.fillWidth: true
        visible: page.letters.length > 0
        spacing: 0
        Repeater {
            model: page.letters
            LogosListRow {
                required property var modelData
                objectName: "written-" + modelData.number
                Layout.fillWidth: true
                title: Letters.short_(modelData.id)
                subtitle: page.stageName(Letters.stage(modelData.secret, null, 0))
                value: qsTr("For %1").arg(modelData.secret.recipient === page.app.readerKey ? qsTr("you") : Letters.short_(modelData.secret.recipient))
                selected: !!page.letter && page.letter.id === modelData.id
                onClicked: page.picked = modelData.id
            }
        }
    }

    ColumnLayout {
        objectName: "writing"
        Layout.fillWidth: true
        visible: page.stage === "closed"
        spacing: Theme.spacing.medium
        Heading {
            text: qsTr("Letter %1").arg(page.letter ? Letters.short_(page.letter.id) : "")
        }
        LogosTextArea {
            id: text
            objectName: "text"
            Layout.fillWidth: true
            Layout.minimumHeight: 140
            placeholderText: qsTr("Dear reader,")
        }
        LogosButton {
            objectName: "seal"
            text: qsTr("Seal")
            variant: LogosButton.Variant.Primary
            enabled: text.text.trim() !== ""
            onClicked: page.app.backend.seal(page.letter.id, text.text)
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.sealedLetter
            label: qsTr("Sealed letter")
            help: qsTr("Give this text to the reader in any way you like. It is not kept here, so copy it now.")
            RowLayout {
                width: parent.width
                spacing: Theme.spacing.small
                LogosTextArea {
                    objectName: "sealed"
                    Layout.fillWidth: true
                    readOnly: true
                    wrapMode: TextEdit.WrapAnywhere
                    text: page.sealedLetter ? page.sealedLetter.text : ""
                }
                LogosCopyButton {
                    objectName: "copySealed"
                    Layout.alignment: Qt.AlignTop
                    value: page.sealedLetter ? page.sealedLetter.text : ""
                }
            }
        }
    }
}
