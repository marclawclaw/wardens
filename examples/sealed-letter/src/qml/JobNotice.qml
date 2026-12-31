import QtQuick
import QtQuick.Layouts

import Logos.Controls

// How something that was asked for goes: a job of the module, or null.
LogosNotice {
    property var job: null
    property string waitingText: qsTr("Waiting for LEZ.")
    property string doneText: ""
    /// It ended, but not with what was asked for.
    property bool incomplete: false

    Layout.fillWidth: true
    severity: !job || job.state === "waiting" ? LogosNotice.Info
            : job.state !== "done" ? LogosNotice.Error : incomplete ? LogosNotice.Warning : LogosNotice.Success
    message: !job ? "" : job.state === "waiting" ? waitingText : job.state === "done" ? doneText : job.error || ""
    shown: message.length > 0
}
