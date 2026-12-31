import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Letters.js" as Letters

Page {
    id: page

    readonly property string letterId: app && app.backend ? app.backend.letterId : ""
    readonly property string letterText: app && app.backend ? app.backend.letterText : ""
    readonly property var secret: app && letterId !== "" ? app.letter : null
    readonly property bool mine: !!secret && secret.recipient === app.readerKey
    readonly property int threshold: app && app.program ? app.program.t : 0
    readonly property string stage: Letters.stage(secret, app ? app.event : null, threshold)
    readonly property int shares: app && app.event ? app.event.parts.filter(part => !part.wrong).length : 0
    readonly property var reading: app ? Letters.job(app.jobs, "read", letterId) : null

    function stageText(stage) {
        return ({ "": qsTr("Looking for its key on LEZ."), making: qsTr("The wardens are still making its key."),
                  closed: qsTr("It is closed. Its keeper has not let you open it yet."),
                  opening: qsTr("Its keeper lets you open it. The wardens are giving you their shares of the key: %1 of %2 are there.").arg(shares).arg(threshold || "?"),
                  open: qsTr("You can open it."), lost: qsTr("The wardens gave up its key, so it can't be opened any more.") })[stage]
    }

    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Your reader key")
        help: qsTr("Give it to whoever writes to you.")
        LogosCopyableText {
            objectName: "readerKey"
            text: Letters.short_(copyText)
            copyText: page.app ? page.app.readerKey : ""
        }
    }
    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Sealed letter")
        error: pasted.text.trim() === "" || page.letterId !== "" ? "" : qsTr("This is not a whole sealed letter.")
        LogosTextArea {
            id: pasted
            objectName: "pasted"
            width: parent.width
            wrapMode: TextEdit.WrapAnywhere
            placeholderText: qsTr("Paste the text that the writer gave you.")
            onTextChanged: page.app.backend.look(text)
        }
    }
    LogosNotice {
        objectName: "stage"
        Layout.fillWidth: true
        readonly property bool another: !!page.secret && !!page.app.readerKey && !page.mine
        severity: another || page.stage === "lost" ? LogosNotice.Warning
                : page.stage === "open" ? LogosNotice.Success : LogosNotice.Info
        message: another ? qsTr("This letter is for someone else's key, so you can't open it.") : page.stageText(page.stage)
        shown: page.letterId !== "" && page.letterText === ""
    }
    LogosButton {
        objectName: "read"
        visible: page.mine && page.letterText === ""
        enabled: page.stage === "open" && !(page.reading && page.reading.state === "waiting")
        text: qsTr("Open the letter")
        variant: LogosButton.Variant.Primary
        onClicked: page.app.backend.read()
    }
    JobNotice {
        objectName: "readJob"
        job: page.reading
        waitingText: qsTr("Putting the key together from the wardens' shares.")
    }
    ColumnLayout {
        Layout.fillWidth: true
        visible: page.letterText !== ""
        spacing: Theme.spacing.medium
        Heading {
            text: qsTr("The letter")
        }
        LogosFrame {
            Layout.fillWidth: true
            LogosSelectableText {
                objectName: "letterText"
                width: parent.width
                text: page.letterText
                textFormat: TextEdit.PlainText
                wrapMode: TextEdit.Wrap
            }
        }
    }
}
