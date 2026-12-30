import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Format.js" as Format

Rectangle {
    id: root

    // The host sets `logos`. Tests set a backend of their own.
    property var backend: typeof logos !== "undefined" && logos ? logos.module("wardens_ui") : null

    readonly property var config: Format.read(backend ? backend.configJson : "", null)
    readonly property var status: Format.read(backend ? backend.statusJson : "", ({}))
    readonly property var program: Format.read(backend ? backend.programJson : "", null)
    readonly property var warden: Format.read(backend ? backend.wardenJson : "", null)
    /// Whether LEZ has said if the account is a warden.
    readonly property bool wardenKnown: !!backend && backend.wardenJson !== ""
    readonly property var requests: Format.read(backend ? backend.requestsJson : "", [])
    readonly property var secret: Format.read(backend ? backend.secretJson : "", null)
    readonly property var event: Format.read(backend ? backend.eventJson : "", null)
    readonly property var jobs: Format.read(backend ? backend.jobsJson : "", [])
    readonly property string error: backend ? backend.lastError : ""
    readonly property string pollError: backend ? backend.pollError : ""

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
            message: root.error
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
            message: root.pollError
            shown: message.length > 0
        }

        LogosSections {
            id: sections
            Layout.fillWidth: true
            Layout.fillHeight: true
            title: qsTr("Wardens")
            subtitle: root.program ? qsTr("Any %1 of a cohort's %2 wardens can release its secrets").arg(root.program.t).arg(root.program.n)
                                   : root.config ? qsTr("Connecting") : qsTr("Not set up yet")
            sections: [{ title: qsTr("Warden") }, { title: qsTr("Secrets") }, { title: qsTr("Release") },
                       { title: qsTr("Settings") }]
            canGoBack: currentIndex === 1 && secrets.showingDetail
            backTitle: qsTr("Secrets")
            onBackRequested: root.backend.openSecret("")

            StackLayout {
                anchors.fill: parent
                currentIndex: sections.currentIndex

                WardenPage {
                    app: root
                    onSetUp: sections.currentIndex = 3
                }
                SecretsPage {
                    id: secrets
                    app: root
                    onRelease: sections.currentIndex = 2
                }
                ReleasePage {
                    app: root
                }
                SettingsPage {
                    app: root
                }
            }
        }
    }
}
