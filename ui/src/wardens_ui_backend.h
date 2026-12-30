#pragma once

#include "logos_module_context.h"
#include "rep_wardens_ui_source.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QTimer>

#include <functional>
#include <memory>

/// Relays between the view and wardens_module. It decides nothing: the module checks what it is asked, and LEZ what it
/// sends.
class WardensUiBackend : public WardensUiSimpleSource, public LogosModuleContext {
public:
    void configure(QString configJson) override;
    void registerWarden(QString bond) override;
    void addBond(QString amount) override;
    void unbond(QString amount) override;
    void leaveCohort(QString cohort) override;
    void collectBond() override;
    void openSecret(QString id) override;
    void requestSecret(QString requestJson) override;
    void raiseEvent(QString secret, QString action, QString point) override;
    void openRelease(QString secret, QString dossierPath, QString outPath) override;
    void disputeRelease(QString secret, QString dossierPath) override;
    void audit(QString secret, QString dossierPath) override;
    void saveDossier(QString secret, QString path) override;
    void refresh() override;
    void clearError() override;

protected:
    void onContextReady() override;

private:
    using Then = std::function<void(const QJsonValue&)>;

    /// For an answer of the module: its result goes to `then`, and an error to the view.
    template <typename Answer>
    auto answered(Then then);
    /// For an answer while looking: an error goes to `round`, which shows it when all of it is in.
    struct Round;
    template <typename Answer>
    auto polled(std::shared_ptr<Round> round, Then then);
    void ended(const Round& round);
    /// The same for the number of a job, about `subject`, that the view is to see through to its end.
    auto started(const QString& what, const QString& subject);
    void lookAtSecret(const QString& id, std::shared_ptr<Round> round);
    void followJobs();
    void setJob(int number, const QJsonObject& job);

    QTimer* m_poll = nullptr;
    QTimer* m_jobs = nullptr;
    QJsonArray m_begun;
    /// Rounds of looking in a row that failed.
    int m_failedRounds = 0;
};
