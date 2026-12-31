#pragma once

#include "envelope.h"
#include "logos_module_context.h"
#include "rep_sealed_letter_ui_source.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QTimer>

#include <functional>
#include <map>
#include <memory>
#include <optional>

/// Seals and opens letters, and has wardens_module do the rest.
class SealedLetterUiBackend : public SealedLetterUiSimpleSource, public LogosModuleContext {
public:
    void askForKey(QString reader, QString keeper) override;
    void seal(QString id, QString text) override;
    void letOpen(QString id) override;
    void look(QString sealed) override;
    void read() override;
    void refresh() override;
    void clearError() override;

protected:
    void onContextReady() override;

private:
    using Then = std::function<void(const QJsonValue&)>;
    /// What is left to do with a job's result. It gives an error, or an empty text.
    using Finish = std::function<QString(const QJsonValue&)>;

    /// For an answer of the module: its result goes to `then`, and an error to the view.
    template <typename Answer>
    auto answered(Then then);
    /// For an answer while looking: an error goes to `round`, which shows it when all of it is in.
    struct Round;
    template <typename Answer>
    auto polled(std::shared_ptr<Round> round, Then then);
    void ended(const Round& round);
    /// The same for the number of a job, about `subject`, that the view is to see through to its end.
    auto started(const QString& what, const QString& subject, Finish finish = {});
    void lookAtLetter(std::shared_ptr<Round> round);
    void followJobs();
    void setJob(int number, QJsonObject job);

    QTimer* m_poll = nullptr;
    QTimer* m_jobs = nullptr;
    QJsonArray m_begun;
    std::map<int, Finish> m_finish;
    std::optional<envelope::Sealed> m_sealed;
    /// Rounds of looking in a row that failed.
    int m_failedRounds = 0;
};
