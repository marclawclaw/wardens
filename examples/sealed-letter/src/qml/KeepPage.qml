import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Letters.js" as Letters

Page {
    id: page

    readonly property var letters: app ? app.letters.filter(letter => letter.secret.raiser.account === app.account) : []
    /// The letter that the keeper is asked about.
    property string asked: ""

    function stageName(stage) {
        return ({ making: qsTr("The wardens are making its key"), closed: qsTr("Closed"),
                  opening: qsTr("You let its reader open it"), lost: qsTr("The wardens gave up its key") })[stage] || ""
    }

    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Your account")
        help: qsTr("Give it to a writer who wants you as the keeper.")
        LogosCopyableText {
            objectName: "account"
            text: page.app ? Letters.accountBase58(page.app.account) : ""
            copyText: text
        }
    }

    Heading {
        text: qsTr("Letters that you keep")
    }
    LogosStateView {
        objectName: "nothingKept"
        Layout.fillWidth: true
        visible: page.letters.length === 0
        title: qsTr("None yet")
        message: qsTr("A letter is here once a writer names you as its keeper.")
    }
    Repeater {
        model: page.letters
        ColumnLayout {
            id: kept
            required property var modelData
            readonly property string stage: Letters.stage(modelData.secret, null, 0)
            readonly property var job: page.app ? Letters.job(page.app.jobs, "letOpen", modelData.id) : null
            Layout.fillWidth: true
            spacing: Theme.spacing.small
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.medium
                LogosListRow {
                    objectName: "kept-" + kept.modelData.number
                    Layout.fillWidth: true
                    showSeparator: false
                    title: Letters.short_(kept.modelData.id)
                    subtitle: page.stageName(kept.stage)
                    value: qsTr("For %1").arg(kept.modelData.secret.recipient === page.app.readerKey ? qsTr("you") : Letters.short_(kept.modelData.secret.recipient))
                }
                LogosButton {
                    objectName: "letOpen-" + kept.modelData.number
                    visible: kept.stage === "closed"
                    enabled: !(kept.job && kept.job.state === "waiting")
                    text: qsTr("Let the reader open it")
                    onClicked: {
                        page.asked = kept.modelData.id
                        confirm.open()
                    }
                }
            }
            JobNotice {
                objectName: "letOpenJob-" + kept.modelData.number
                job: kept.job
                doneText: qsTr("The wardens give the reader their shares of the key once this is final on LEZ.")
            }
        }
    }

    LogosWarningDialog {
        id: confirm
        objectName: "confirm"
        // On the window: the page is only as tall as what it lists.
        anchors.centerIn: Controls.Overlay.overlay
        title: qsTr("Let the reader open this letter?")
        message: qsTr("The wardens will release the key of letter %1 to its reader. It cannot be taken back, and you pay the wardens for it.")
                     .arg(Letters.short_(page.asked))
        leftActions: [
            LogosButton {
                text: qsTr("Cancel")
                onClicked: confirm.close()
            }
        ]
        rightActions: [
            LogosButton {
                objectName: "confirmLetOpen"
                text: qsTr("Let it open")
                variant: LogosButton.Variant.Primary
                onClicked: {
                    confirm.close()
                    page.app.backend.letOpen(page.asked)
                }
            }
        ]
    }
}
