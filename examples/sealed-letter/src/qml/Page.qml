import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Theme

// A section's page: its parts under each other, scrolling when they do not fit.
LogosScrollView {
    id: page

    /// Main.qml, with what the backend says.
    property var app
    default property alias content: column.data

    contentWidth: availableWidth
    padding: Theme.spacing.large

    ColumnLayout {
        id: column
        width: page.availableWidth
        spacing: Theme.spacing.xlarge
    }
}
