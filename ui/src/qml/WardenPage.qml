import QtQuick
import QtQuick.Layouts

import Logos.Controls
import Logos.Layouts
import Logos.Theme

import "Format.js" as Format

Page {
    id: page

    readonly property var asset: app && app.program ? app.program.asset : "native"

    readonly property string leastBond: app && app.program ? app.program.leastBond : "0"
    readonly property bool enough: Format.atLeast(amount.text, leastBond, asset)

    signal setUp()

    readonly property var node: app && app.status.node ? app.status.node : null
    readonly property var cohorts: node ? node.cohorts : []
    readonly property var warden: app ? app.warden : null
    readonly property var log: app && app.status.events ? app.status.events.slice().reverse() : []
    readonly property var bonding: {
        const kinds = ["register", "addBond", "unbond", "collectBond"]
        return app ? app.jobs.find(job => kinds.includes(job.what)) || null : null
    }

    LogosStateView {
        objectName: "notSetUp"
        Layout.fillWidth: true
        visible: !!page.app && !page.app.config
        title: qsTr("No warden yet")
        message: qsTr("Choose the program and the account that bonds and signs.")
        rightActions: [
            LogosButton {
                text: qsTr("Set up")
                variant: LogosButton.Variant.Primary
                onClicked: page.setUp()
            }
        ]
    }

    LogosNotice {
        objectName: "nodeError"
        Layout.fillWidth: true
        severity: LogosNotice.Warning
        title: qsTr("The node cannot do all of its work")
        message: page.app && page.app.status.error ? page.app.status.error : ""
        // The app says it above, when it is why nothing can be read.
        shown: message.length > 0 && message !== page.app.pollError
    }

    LogosNotice {
        objectName: "away"
        Layout.fillWidth: true
        severity: LogosNotice.Warning
        title: qsTr("Out of the pool")
        message: qsTr("This warden was away when it was needed. It goes back by itself while the node runs.")
        shown: !!page.warden && page.warden.away
    }

    LogosCardGrid {
        Layout.fillWidth: true
        visible: !!page.app && !!page.app.config
        LogosStatCard {
            objectName: "bond"
            label: qsTr("Free bond")
            value: page.warden ? Format.tokens(page.warden.bond, page.asset) : "–"
            caption: page.app && !page.app.wardenKnown ? qsTr("Not known yet")
                   : !page.warden ? qsTr("Not registered")
                   : page.warden.unbonding ? qsTr("%1 can be collected on %2").arg(Format.tokens(page.warden.unbonding.amount, page.asset))
                                                                              .arg(Format.time(page.warden.unbonding.ready))
                   : page.warden.inPool ? qsTr("Can be drawn") : qsTr("Too little to be drawn")
        }
        LogosStatCard {
            objectName: "seats"
            label: qsTr("Seats")
            value: String(page.cohorts.filter(cohort => cohort.seated).length)
            caption: page.app && page.app.program ? qsTr("Each holds %1").arg(Format.tokens(page.app.program.seatBond, page.asset)) : ""
        }
        LogosStatCard {
            objectName: "held"
            label: qsTr("Secrets held")
            value: String(page.cohorts.reduce((sum, cohort) => sum + cohort.active, 0))
            caption: qsTr("%1 to be made").arg(page.cohorts.reduce((sum, cohort) => sum + cohort.waiting, 0))
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: !!page.app && !!page.app.program && page.app.wardenKnown
        spacing: Theme.spacing.medium

        Heading {
            text: page.warden ? qsTr("Bond") : qsTr("Become a warden")
        }
        LogosFormField {
            Layout.fillWidth: true
            label: qsTr("Amount")
            error: page.warden || amount.text === "" || page.enough ? "" : qsTr("It takes at least %1.").arg(Format.tokens(page.leastBond, page.asset))
            help: page.warden ? "" : qsTr("At least %1. A seat takes %2 of it.")
                .arg(Format.tokens(page.leastBond, page.asset))
                .arg(Format.tokens(page.app && page.app.program ? page.app.program.seatBond : 0, page.asset))
            LogosTextField {
                id: amount
                objectName: "amount"
                validator: RegularExpressionValidator { regularExpression: /\d{0,29}(\.\d{0,9})?/ }
            }
        }
        Flow {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium
            LogosButton {
                objectName: "register"
                visible: !page.warden
                text: qsTr("Register")
                variant: LogosButton.Variant.Primary
                enabled: Format.isAmount(amount.text, page.asset) && page.enough
                onClicked: page.app.backend.registerWarden(Format.units(amount.text, page.asset))
            }
            LogosButton {
                objectName: "addBond"
                visible: !!page.warden
                text: qsTr("Add")
                enabled: Format.isAmount(amount.text, page.asset)
                onClicked: page.app.backend.addBond(Format.units(amount.text, page.asset))
            }
            LogosButton {
                objectName: "unbond"
                visible: !!page.warden && !page.warden.unbonding
                text: qsTr("Ask back")
                enabled: Format.isAmount(amount.text, page.asset)
                onClicked: page.app.backend.unbond(Format.units(amount.text, page.asset))
            }
            LogosButton {
                objectName: "collect"
                visible: !!page.warden && !!page.warden.unbonding
                text: qsTr("Collect")
                onClicked: page.app.backend.collectBond()
            }
        }
        JobNotice {
            objectName: "bondJob"
            job: page.bonding
            doneText: qsTr("LEZ has it.")
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: page.cohorts.length > 0
        spacing: 0
        Heading {
            text: qsTr("Cohorts")
        }
        Repeater {
            model: page.cohorts
            LogosListRow {
                required property var modelData
                Layout.fillWidth: true
                title: qsTr("Cohort %1, seat %2").arg(modelData.cohort).arg(modelData.seat)
                subtitle: modelData.phase === "gathering" ? qsTr("Its wardens are saying that they are here")
                        : modelData.run ? qsTr("Making %1 secrets: %2 deals, %3 checked").arg(modelData.run.secrets)
                                              .arg(modelData.run.deals).arg(modelData.run.verdicts)
                        : qsTr("%1 wardens in its group, %2 heard lately").arg(modelData.in_group).arg(modelData.heard_in_group)
                value: !modelData.seated ? qsTr("left, %1 held").arg(modelData.active)
                     : modelData.leaving ? qsTr("leaving, %1 held").arg(modelData.active)
                     : qsTr("%1 held").arg(modelData.active)
                // Another warden is drawn for the seat. Until then this one keeps its duties.
                accessory: LogosButton {
                    objectName: "leave-" + modelData.cohort
                    visible: modelData.seated && !modelData.leaving && modelData.phase === "open"
                    text: qsTr("Leave")
                    onClicked: page.app.backend.leaveCohort(String(modelData.cohort))
                }
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        visible: page.log.length > 0
        spacing: 0
        Heading {
            text: qsTr("What the node did")
        }
        Repeater {
            model: page.log.slice(0, 30)
            LogosListRow {
                required property var modelData
                Layout.fillWidth: true
                title: modelData.what
                subtitle: Format.time(modelData.at)
            }
        }
    }
}
