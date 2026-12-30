import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Format.js" as Format

Page {
    id: page

    readonly property var asset: app && app.program ? app.program.asset : "native"
    // Its own property, and not each look at the program: that would undo what is being typed.
    readonly property bool nativeAsset: Format.native(asset)

    signal release()

    readonly property string secretId: app && app.backend ? app.backend.secretId : ""
    readonly property bool showingDetail: secretId !== ""
    readonly property var secret: app ? app.secret : null
    readonly property var audit: app ? Format.job(app.jobs, "audit", secretId) : null
    readonly property var found: audit && audit.state === "done" ? audit.result : null
    readonly property var requested: app ? Format.job(app.jobs, "requestSecret", "") : null
    readonly property string ownKey: app && app.status.node ? app.status.node.recipient_key : ""
    readonly property var actionNames: ["release", "releaseToNamed", "derive", "retire"]
    property var allowed: ["release", "retire"]
    readonly property var chosen: actionNames.filter(name => allowed.includes(name))

    // A label for the request. Nothing depends on it being hard to guess.
    function freshContext() {
        let digits = ""
        for (let i = 0; i < 64; i++) digits += Math.floor(Math.random() * 16).toString(16)
        return digits
    }

    function stateName(state) {
        return ({ pending: qsTr("Waiting for a cohort"), assigned: qsTr("Being made"), active: qsTr("Held"),
                  over: qsTr("Over") })[state] || state
    }

    function findingColor(finding) {
        return finding === "passed" ? Theme.palette.success : finding === "failed" ? Theme.palette.error : Theme.palette.warning
    }

    function findingName(finding) {
        return ({ passed: qsTr("Passed"), failed: qsTr("Failed"), unknown: qsTr("Can't tell") })[finding] || finding
    }

    // The list, and a way to open any other.
    ColumnLayout {
        Layout.fillWidth: true
        visible: !page.showingDetail
        spacing: Theme.spacing.medium

        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Open a secret by its id")
            error: search.text === "" || Format.isId(search.text) ? "" : qsTr("An id is 64 hex digits.")
            LogosTextField {
                id: search
                objectName: "search"
                onTextChanged: if (Format.isId(text)) page.app.backend.openSecret(text.trim().toLowerCase())
            }
        }
        LogosStateView {
            objectName: "noSecrets"
            Layout.fillWidth: true
            visible: !!page.app && page.app.requests.length === 0
            title: qsTr("No secrets yet")
            message: qsTr("Request one below. An application's program can request them too.")
        }
        Repeater {
            model: page.app ? page.app.requests : []
            LogosListRow {
                required property var modelData
                objectName: "request-" + modelData.number
                Layout.fillWidth: true
                title: Format.short_(modelData.id)
                subtitle: page.stateName(modelData.secret.state.state)
                value: modelData.secret.state.cohort === undefined ? "" : qsTr("Cohort %1").arg(modelData.secret.state.cohort)
                showChevron: true
                onClicked: page.app.backend.openSecret(modelData.id)
            }
        }

        Heading {
            text: qsTr("Request a secret")
        }
        LogosText {
            Layout.fillWidth: true
            text: qsTr("A cohort makes it, and nobody ever has all of it until it is released. This account pays, and only its events count for it.")
            color: Theme.palette.textSecondary
            wrapMode: Text.Wrap
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Policy")
            help: qsTr("What you may later have the wardens do with it.")
            Flow {
                spacing: Theme.spacing.medium
                Repeater {
                    model: page.actionNames
                    LogosCheckbox {
                        required property string modelData
                        objectName: "allow-" + modelData
                        text: Format.action(modelData)
                        checked: page.allowed.includes(modelData)
                        onClicked: page.allowed = checked ? [...page.allowed, modelData]
                                                          : page.allowed.filter(name => name !== modelData)
                    }
                }
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Released to")
            help: qsTr("The key that a release opens to. This node's own key is the default.")
            error: recipient.text === "" || Format.isId(recipient.text) ? "" : qsTr("A key is 64 hex digits.")
            LogosTextField {
                id: recipient
                objectName: "recipient"
                placeholderText: page.ownKey
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Value at risk")
            help: qsTr("What it is worth to you, in %1. Cohorts take it only if their bonds cover it.").arg(Format.unitName(page.asset))
            error: value.text === "" || Format.units(value.text, page.asset) !== "" ? "" : page.nativeAsset ? qsTr("An amount, to 9 decimal places.") : qsTr("A whole number.")
            LogosTextField {
                id: value
                objectName: "value"
                // A thousand of what LEZ counts.
                text: page.nativeAsset ? "0.000001" : "1000"
            }
        }
        LogosButton {
            objectName: "request"
            readonly property string to: recipient.text.trim() || page.ownKey
            text: qsTr("Request")
            variant: LogosButton.Variant.Primary
            enabled: page.chosen.length > 0 && Format.isId(to) && Format.units(value.text, page.asset) !== ""
                     && !(page.requested && page.requested.state === "waiting")
            onClicked: page.app.backend.requestSecret(JSON.stringify({ actions: page.chosen, recipient: to.toLowerCase(),
                                                                       value: Format.units(value.text, page.asset), context: page.freshContext() }))
        }
        JobNotice {
            objectName: "requestJob"
            job: page.requested
            waitingText: qsTr("Sending the request to LEZ.")
            doneText: page.requested && page.requested.result ? qsTr("Secret %1 is requested. A cohort makes it within minutes.").arg(Format.short_(page.requested.result.id)) : ""
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: page.showingDetail
        spacing: Theme.spacing.large

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium
            LogosCopyableText {
                objectName: "id"
                text: Format.short_(page.secretId)
                copyText: page.secretId
            }
            LogosBadge {
                objectName: "state"
                visible: !!page.secret
                text: page.secret ? page.stateName(page.secret.state.state) : ""
                color: page.secret && page.secret.state.state === "active" ? Theme.palette.success : Theme.palette.info
            }
        }

        LogosCardGrid {
            Layout.fillWidth: true
            visible: !!page.secret
            LogosStatCard {
                objectName: "cohort"
                label: qsTr("Cohort")
                value: page.secret && page.secret.state.cohort !== undefined ? String(page.secret.state.cohort) : "–"
            }
            LogosStatCard {
                label: qsTr("Value at risk")
                value: page.secret ? Format.tokens(page.secret.value, page.asset) : ""
            }
            LogosStatCard {
                objectName: "lastEvent"
                label: qsTr("Last event")
                value: page.app && page.app.event ? Format.action(page.app.event.action) : qsTr("None")
                caption: page.app && page.app.event ? qsTr("%1 parts, %2").arg(page.app.event.parts.length)
                    .arg(page.app.event.done ? qsTr("over") : qsTr("under way")) : ""
            }
        }

        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.app && !!page.app.event && !!page.app.event.derived
            label: qsTr("Derived value")
            help: qsTr("The secret times the point that the last event names. It does not give the secret away.")
            LogosCopyableText {
                objectName: "derived"
                text: Format.short_(copyText)
                copyText: page.app && page.app.event && page.app.event.derived ? page.app.event.derived : ""
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.secret && !!page.secret.state.key
            label: qsTr("Public key")
            LogosCopyableText {
                objectName: "key"
                text: Format.short_(copyText)
                copyText: page.secret && page.secret.state.key ? page.secret.state.key : ""
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.secret
            label: qsTr("Released to")
            LogosCopyableText {
                text: Format.short_(copyText)
                copyText: page.secret ? page.secret.recipient : ""
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.secret
            label: qsTr("Policy")
            help: qsTr("What its raiser may have the wardens do with it.")
            LogosText {
                objectName: "policy"
                text: page.secret ? page.secret.actions.map(Format.action).join(", ") : ""
            }
        }
        LogosFormField {
            Layout.fillWidth: true
            visible: !!page.secret
            label: qsTr("Raiser")
            help: qsTr("The only one whose events count for it: usually the program that asked for it.")
            LogosCopyableText {
                readonly property var raiser: page.secret ? page.secret.raiser : null
                text: Format.short_(copyText)
                copyText: !raiser ? "" : raiser.program || Format.accountBase58(raiser.account || "")
            }
        }

        Heading {
            text: qsTr("Audit")
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Dossier")
            help: qsTr("A file from any warden of the cohort. Leave it empty if this warden is one of them.")
            LogosTextField {
                id: dossier
                objectName: "dossier"
                placeholderText: "/path/to/dossier"
            }
        }
        Flow {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium
            LogosButton {
                objectName: "audit"
                text: qsTr("Audit")
                variant: LogosButton.Variant.Primary
                enabled: !!page.secret && !(page.audit && page.audit.state === "waiting")
                onClicked: page.app.backend.audit(page.secretId, dossier.text.trim())
            }
            LogosButton {
                objectName: "saveDossier"
                text: qsTr("Save a dossier there")
                enabled: !!page.secret && dossier.text.trim() !== ""
                onClicked: page.app.backend.saveDossier(page.secretId, dossier.text.trim())
            }
            LogosButton {
                text: qsTr("Release")
                onClicked: page.release()
            }
        }
        JobNotice {
            job: page.app ? Format.job(page.app.jobs, "saveDossier", page.secretId) : null
            doneText: qsTr("The dossier is saved. Nothing in it is secret.")
        }
        JobNotice {
            objectName: "auditJob"
            job: page.audit
            waitingText: qsTr("Reading LEZ and checking.")
        }

        ColumnLayout {
            Layout.fillWidth: true
            visible: !!page.found
            spacing: Theme.spacing.small

            LogosNotice {
                objectName: "finding"
                Layout.fillWidth: true
                severity: !page.found || page.found.finding === "unknown" ? LogosNotice.Warning
                        : page.found.finding === "passed" ? LogosNotice.Success : LogosNotice.Error
                title: !page.found ? "" : page.found.finding === "passed" ? qsTr("Nothing is wrong with this secret")
                     : page.found.finding === "failed" ? qsTr("Something is wrong with this secret")
                     : qsTr("Nothing is wrong, but not everything could be checked")
                message: qsTr("No audit can show that wardens did not put their shares together in secret.")
            }
            Repeater {
                model: page.found ? page.found.checks : []
                RowLayout {
                    id: check
                    required property var modelData
                    objectName: "check-" + modelData.name
                    readonly property string evidence: Format.evidence(modelData)
                    Layout.fillWidth: true
                    spacing: Theme.spacing.medium
                    LogosBadge {
                        Layout.alignment: Qt.AlignTop
                        text: page.findingName(check.modelData.finding)
                        color: page.findingColor(check.modelData.finding)
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: Theme.spacing.tiny
                        LogosText {
                            Layout.fillWidth: true
                            text: check.modelData.question
                            wrapMode: Text.Wrap
                        }
                        LogosText {
                            Layout.fillWidth: true
                            text: check.evidence
                            textFormat: Text.PlainText
                            color: Theme.palette.textSecondary
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }
        }
    }
}
