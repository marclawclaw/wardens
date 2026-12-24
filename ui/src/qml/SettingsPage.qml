import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Format.js" as Format

Page {
    id: page

    readonly property var config: app ? app.config : null
    readonly property var node: app && app.status.node ? app.status.node : null

    function load() {
        program.text = config ? config.program : ""
        account.text = config ? Format.accountBase58(config.account) : ""
        preset.text = config ? config.deliveryPreset : ""
        const times = config && config.times ? Format.times(JSON.stringify(config.times)) : null
        timings.text = times && Object.keys(times).length ? JSON.stringify(times) : ""
    }

    // What was saved, and not each look at it: that would undo what is being typed.
    readonly property string saved: JSON.stringify(config)
    onSavedChanged: load()

    LogosFormLayout {
        Layout.fillWidth: true
        rightActions: [
            LogosButton {
                objectName: "save"
                text: qsTr("Save")
                variant: LogosButton.Variant.Primary
                enabled: Format.isId(program.text) && Format.accountHex(account.text) !== ""
                         && Format.times(timings.text) !== undefined
                onClicked: {
                    const config = Object.assign({}, page.config || {}, {
                        program: program.text.trim().toLowerCase(), account: Format.accountHex(account.text),
                        deliveryPreset: preset.text.trim(), times: Format.times(timings.text)
                    })
                    if (!config.times) delete config.times
                    page.app.backend.configure(JSON.stringify(config))
                }
            }
        ]
        LogosFormField {
            label: qsTr("Program")
            help: qsTr("The wardens program on LEZ.")
            error: program.text === "" || Format.isId(program.text) ? "" : qsTr("It is 64 hex digits.")
            LogosTextField {
                id: program
                objectName: "program"
            }
        }
        LogosFormField {
            label: qsTr("Account")
            help: qsTr("An account of the open LEZ wallet, as the wallet shows it or in hex. It bonds, signs and pays the fees.")
            error: account.text === "" || Format.accountHex(account.text) !== "" ? "" : qsTr("Not an account.")
            LogosTextField {
                id: account
                objectName: "account"
            }
        }
        LogosFormField {
            label: qsTr("Chat network")
            help: qsTr("Leave it empty for Logos Chat's own choice.")
            LogosTextField {
                id: preset
                objectName: "preset"
            }
        }
        LogosFormField {
            label: qsTr("Timings")
            help: qsTr("Only on a test network that uses its own: seconds, as JSON, the same for every warden. Leave it empty otherwise.")
            error: Format.times(timings.text) !== undefined ? "" : qsTr("Not timings, such as {\"turn\": 20}.")
            LogosTextField {
                id: timings
                objectName: "timings"
                placeholderText: "{\"turn\": 20, \"deal\": 300}"
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !!page.node
        spacing: Theme.spacing.medium
        Heading {
            text: qsTr("This node")
        }
        Repeater {
            model: page.node ? [
                { label: qsTr("Key for releases"), value: page.node.recipient_key, help: qsTr("Secrets released to it can be opened here.") },
                { label: qsTr("Key for shares"), value: page.node.share_key, help: "" },
                { label: qsTr("Chat address"), value: page.node.chat, help: "" }
            ] : []
            LogosFormField {
                id: own
                required property var modelData
                Layout.fillWidth: true
                label: modelData.label
                help: modelData.help
                LogosCopyableText {
                    text: Format.short_(own.modelData.value)
                    copyText: own.modelData.value
                }
            }
        }
        LogosNotice {
            Layout.fillWidth: true
            severity: LogosNotice.Info
            message: qsTr("The keys are in the module's folder and nowhere else. Without them this warden's shares are lost, and it pays a fine for each seat.")
        }
    }
}
