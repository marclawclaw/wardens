#pragma once

#include "logos_module_context.h"
#include "rep_auction_ui_source.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QTimer>

#include <functional>
#include <memory>

/// Relays between the view and auction_module.
class AuctionUiBackend : public AuctionUiSimpleSource, public LogosModuleContext {
public:
    void configure(QString config) override;
    void openAuction(QString lot) override;
    void start(int number) override;
    void bid(int number, QString amount) override;
    void close(int number) override;
    void settle(int number) override;
    void refresh() override;
    void clearError() override;

protected:
    void onContextReady() override;

private:
    using Then = std::function<void(const QJsonValue&)>;

    /// For an answer of the module: its result goes to `then`, and an error to the view.
    auto answered(Then then);
    /// For an answer while looking: an error goes to `round`, which shows it when all of it is in.
    struct Round;
    auto polled(std::shared_ptr<Round> round, Then then);
    void ended(const Round& round);
    /// The same as `answered` for the number of a job, about `subject`, that the view is to see through to its end.
    auto started(const QString& what, const QString& subject);
    void followJobs();
    void setJob(int number, const QJsonObject& job);

    QTimer* m_poll = nullptr;
    QTimer* m_jobs = nullptr;
    QJsonArray m_begun;
    /// Rounds of looking in a row that failed.
    int m_failedRounds = 0;
};
