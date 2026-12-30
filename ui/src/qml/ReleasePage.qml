import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Format.js" as Format

Page {
    id: page

    readonly property string secretId: app && app.backend ? app.backend.secretId : ""
    // What the field names. While an id is being typed, the page has nothing to say about the one before.
    readonly property bool named: secretId !== "" && field.text.trim().toLowerCase() === secretId
    readonly property var secret: app && named ? app.secret : null
    readonly property string action: kind.actions[kind.currentIndex] || ""
    readonly property bool takesPoint: Format.takesPoint(action)
    readonly property var raised: app ? Format.job(app.jobs, "raiseEvent", secretId) : null
    readonly property var opened: app ? Format.job(app.jobs, "openRelease", secretId) : null
    readonly property var result: opened && opened.state === "done" ? opened.result : null

    LogosFormField {
        Layout.fillWidth: true
        label: qsTr("Secret")
        error: field.text === "" || Format.isId(field.text) ? "" : qsTr("An id is 64 hex digits.")
        LogosTextField {
            id: field
            objectName: "secret"
            text: page.secretId
            onTextChanged: if (Format.isId(text)) page.app.backend.openSecret(text.trim().toLowerCase())
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !!page.secret
        spacing: Theme.spacing.medium
        Heading {
            text: qsTr("Raise an event")
        }
        LogosText {
            Layout.fillWidth: true
            text: qsTr("It counts only if the secret's policy lets this account raise it. An application's events come from its program.")
            color: Theme.palette.textSecondary
            wrapMode: Text.Wrap
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Action")
            help: qsTr("One that the secret's policy allows.")
            LogosComboBox {
                id: kind
                objectName: "kind"
                readonly property var actions: page.secret ? page.secret.actions : []
                model: actions.map(Format.action)
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: page.takesPoint
            label: page.action === "derive" ? qsTr("Point") : qsTr("Key")
            help: page.action === "derive" ? qsTr("The wardens multiply the secret by it.") : qsTr("The key that the release opens to.")
            error: point.text === "" || Format.isId(point.text) ? "" : qsTr("It is 64 hex digits.")
            LogosTextField {
                id: point
                objectName: "point"
            }
        }
        LogosButton {
            objectName: "raise"
            text: qsTr("Raise")
            enabled: !!page.secret && page.secret.state.state === "active" && kind.count > 0
                     && (!page.takesPoint || Format.isId(point.text))
            onClicked: confirm.open()
        }
        JobNotice {
            objectName: "raiseJob"
            job: page.raised
            doneText: page.raised && page.raised.result ? qsTr("Event %1 is on LEZ. The wardens wait until it is final.").arg(page.raised.result.number) : ""
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !!page.secret
        spacing: Theme.spacing.medium
        Heading {
            text: qsTr("Open a release")
        }
        LogosText {
            objectName: "parts"
            Layout.fillWidth: true
            readonly property var event: page.app ? page.app.event : null
            text: !event || !["release", "releaseToNamed"].includes(event.action) ? qsTr("This secret was not released.")
                : qsTr("%1 of the %2 shares that it takes are there.").arg(event.parts.filter(part => !part.wrong).length)
                                                                        .arg(page.app.program ? page.app.program.t : "?")
            color: Theme.palette.textSecondary
            wrapMode: Text.Wrap
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Write the secret to")
            help: qsTr("A new file that only you can read. The secret is not shown here.")
            LogosTextField {
                id: out
                objectName: "out"
                placeholderText: "/path/to/secret"
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Dossier")
            help: qsTr("Needed only if a share is wrong, to tell whose.")
            LogosTextField {
                id: dossier
                objectName: "releaseDossier"
            }
        }
        LogosButton {
            objectName: "openRelease"
            text: qsTr("Open")
            variant: LogosButton.Variant.Primary
            enabled: !!page.secret && out.text.trim() !== ""
            onClicked: page.app.backend.openRelease(page.secretId, dossier.text.trim(), out.text.trim())
        }
        JobNotice {
            objectName: "openJob"
            job: page.opened
            waitingText: qsTr("Reading the shares.")
            incomplete: !!page.result && !page.result.opened
            doneText: !page.result ? "" : page.result.opened ? qsTr("The secret is in %1.").arg(page.result.path)
                                        : qsTr("Too few right shares are there yet.")
        }
        LogosNotice {
            objectName: "wrongShares"
            Layout.fillWidth: true
            severity: LogosNotice.Warning
            title: qsTr("Wrong shares")
            message: page.result && page.result.wrongSeats.length > 0
                ? qsTr("Seats %1 gave wrong shares. Showing that to LEZ makes those shares public, and costs the wardens their bonds.").arg(page.result.wrongSeats.join(", ")) : ""
            shown: message.length > 0
            actions: [
                LogosButton {
                    objectName: "dispute"
                    text: qsTr("Show LEZ")
                    onClicked: page.app.backend.disputeRelease(page.secretId, dossier.text.trim())
                }
            ]
        }
        JobNotice {
            job: page.app ? Format.job(page.app.jobs, "disputeRelease", page.secretId) : null
            doneText: qsTr("LEZ has it.")
        }
    }

    LogosWarningDialog {
        id: confirm
        objectName: "confirm"
        title: qsTr("Raise this event?")
        message: qsTr("A %1 of secret %2. It cannot be taken back, and you pay the wardens for it. After a release the secret is its recipient's.")
                     .arg(Format.action(page.action)).arg(page.secretId)
        leftActions: [
            LogosButton {
                text: qsTr("Cancel")
                onClicked: confirm.close()
            }
        ]
        rightActions: [
            LogosButton {
                objectName: "confirmRaise"
                text: qsTr("Raise")
                variant: LogosButton.Variant.Primary
                onClicked: {
                    confirm.close()
                    page.app.backend.raiseEvent(page.secretId, page.action, page.takesPoint ? point.text.trim() : "")
                }
            }
        ]
    }
}
