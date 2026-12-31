import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Letters.js" as Letters

Rectangle {
    id: root

    // The host sets `logos`. Tests set a backend of their own.
    property var backend: typeof logos !== "undefined" && logos ? logos.module("sealed_letter_ui") : null

    readonly property var config: Letters.read(backend ? backend.configJson : "", null)
    readonly property var status: Letters.read(backend ? backend.statusJson : "", ({}))
    readonly property var program: Letters.read(backend ? backend.programJson : "", null)
    readonly property var letters: Letters.read(backend ? backend.lettersJson : "", [])
    readonly property var sealedLetter: Letters.read(backend ? backend.sealedJson : "", null)
    readonly property var letter: Letters.read(backend ? backend.letterJson : "", null)
    readonly property var event: Letters.read(backend ? backend.eventJson : "", null)
    readonly property var jobs: Letters.read(backend ? backend.jobsJson : "", [])

    /// Who this is on LEZ, as a writer and a keeper, and the key that letters to this node are for.
    readonly property string account: config ? config.account : ""
    readonly property string readerKey: status.node ? status.node.recipient_key : ""

    property alias page: sections.currentIndex

    color: Theme.palette.background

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

        LogosStateView {
            objectName: "notReady"
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: !root.config
            title: root.backend && root.backend.available ? qsTr("Set up Wardens first") : qsTr("Waiting for Wardens")
            message: root.backend && root.backend.available
                ? qsTr("Sealed Letter uses the program and the account in the settings of the Wardens app.")
                : qsTr("The Wardens module has not answered yet.")
        }

        LogosSections {
            id: sections
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: !!root.config
            title: qsTr("Sealed Letter")
            subtitle: qsTr("A letter that nobody can read until its keeper says so")
            sections: [{ title: qsTr("Write") }, { title: qsTr("Keep") }, { title: qsTr("Read") }]

            StackLayout {
                anchors.fill: parent
                currentIndex: sections.currentIndex

                WritePage {
                    app: root
                }
                KeepPage {
                    app: root
                }
                ReadPage {
                    app: root
                }
            }
        }
    }
}
